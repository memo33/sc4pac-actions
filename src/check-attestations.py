#!/usr/bin/env python3
"""Verify checksummed assets and GitHub attestations declared in sc4pac YAML files.

This uses the gh cli, so `GH_TOKEN: ${{ github.token }}` is needed on Github runners.

Requires PyYAML and cryptography, see actions/attestation-check/requirements.in.
"""

import argparse
import json
import subprocess
import sys
import os
import hashlib
import tempfile
from pathlib import Path
import re
import yaml
import base64
from cryptography import x509
from cryptography.hazmat import asn1

FORE_CYAN = "\033[0;36m"
FORE_GREEN = "\033[0;32m"
FORE_RED = "\033[0;31m"
STYLE_DIM = "\033[2m"
STYLE_BRIGHT = "\033[1m"
STYLE_RESET_ALL = "\033[0m"

ATTESTATION_URL_PATTERN = re.compile(r"^https://github\.com/([^/]+)/([^/]+)/attestations/([0-9]+)$")
GITHUB_RELEASE_PATTERN = re.compile(r"^https://github\.com/([^/]+)/([^/]+)/releases/")

# Fulcio object identifiers, see https://github.com/sigstore/fulcio/blob/main/docs/oid-info.md
OID_SIGNER_URI = x509.oid.ObjectIdentifier("1.3.6.1.4.1.57264.1.9")
OID_SIGNER_DIGEST = x509.oid.ObjectIdentifier("1.3.6.1.4.1.57264.1.10")
OID_SOURCE_DIGEST = x509.oid.ObjectIdentifier("1.3.6.1.4.1.57264.1.13")

def iter_yaml_paths(dirs_or_files):
    for d in dirs_or_files:
        paths = [Path(d)] if not os.path.isdir(d) else \
            (Path(root, fname) for (root, dirs, files) in os.walk(d) for fname in files)
        for path in paths:
            if path.suffix == ".yaml":
                yield path


def iter_docs(paths):
    for path in iter_yaml_paths(paths):
        try:
            with path.open("r", encoding="utf-8") as f:
                for doc in yaml.safe_load_all(f):
                    if doc is not None:
                        yield path, doc
        except (OSError, yaml.YAMLError) as exc:
            yield path, {"__parse_error__": str(exc)}


def iter_assets(doc):
    if "__parse_error__" in doc:
        return
    if "url" in doc:
        yield doc
    elif "packages" in doc or ("assets" in doc and "group" not in doc):
        yield from doc.get("assets", [])


def run_command(command, *, capture=True):
    try:
        result = subprocess.run(command, check=True, capture_output=capture, text=True)
        return result, None
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or exc.stdout or "").strip()
        return exc, detail


def sha256_file(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def escape_md(value):
    return str(value).replace("|", "\\|").replace("\n", " ")


def github_repo_from_url(url):
    match = GITHUB_RELEASE_PATTERN.match(url)
    if not match:
        return None
    return f"{match.group(1)}/{match.group(2)}"


def parse_attestation_http_url(url):
    match = ATTESTATION_URL_PATTERN.fullmatch(url)
    if not match:
        return None
    return f"{match.group(1)}/{match.group(2)}", match.group(3)


def normalize_workflow(url):
    if url.startswith("https://"):
        return url
    elif url.startswith("github.com/"):
        return f"https://{url}"
    else:
        return f"https://github.com/{url}"


def verify_attestation(asset, yaml_path, download_dir, yes=None):
    asset_id = asset.get("assetId", "<unknown>")
    attestation = asset.get("attestation")
    checksum = asset.get("checksum", {})
    url = asset.get("url")

    def mk_fail(detail):
        return {
            "asset": asset_id,
            "yaml": str(yaml_path),
            "status": "FAIL",
            "detail": detail,
        }

    failures = []
    artifact_path = None

    if not attestation:
        return None

    if not url:
        return mk_fail("missing artifact URL")

    repo = github_repo_from_url(url)
    if not repo:
        failures.append("asset URL is not a GitHub releases URL")

    http_url = attestation.get("attestationHttpUrl") or ""
    parsed_http = parse_attestation_http_url(http_url)
    if not parsed_http:
        failures.append(
            "attestationHttpUrl should have format "
            "https://github.com/OWNER/REPO/attestations/<ID>"
        )
    else:
        http_repo, attestation_id = parsed_http
        if repo and http_repo != repo:
            failures.append(
                f"attestationHttpUrl repository {http_repo!r} differs from artifact repository {repo!r}"
            )

    expected_sha256 = checksum.get("sha256")
    if not (
        isinstance(expected_sha256, str)
        and len(expected_sha256) == 64
        and re.fullmatch(r"[a-fA-F0-9]{64}", expected_sha256)
    ):
        failures.append("missing or invalid checksum.sha256")

    if failures:
        return mk_fail("; ".join(failures))

    _, attestation_id = parsed_http
    expected_sha256 = expected_sha256.lower()

    # ========== check attestationHttpUrl ==========
    # This is only a plausibility check to ensure the http url points to the right attestation. The actual cryptographic verification is done by `gh attestation verify`.
    gh_api, gh_api_error = run_command([
        "gh", "api", f"/repos/{repo}/attestations/sha256:{expected_sha256}",
    ])  # pagination not handled, so currently there must not be more than 30 attestations for the sha256
    if gh_api_error is not None:
        return mk_fail(f"failed to lookup attestation for repo {repo!r} and sha256 {expected_sha256}: {gh_api_error}")

    try:
        api_result = json.loads(gh_api.stdout)
    except json.JSONDecodeError as exc:
        return mk_fail(f"invalid JSON returned by gh api: {exc}")

    attestations = api_result.get("attestations", [])
    bundle = None
    for item in attestations:
        bundle_url = item.get("bundle_url", "")
        if f"/{attestation_id}.json.sn" in bundle_url.split("?", 1)[0]:
            bundle = item.get("bundle")
            break
    if not bundle:
        return mk_fail(f"attestationHttpUrl ID {attestation_id} was not found in attestations for repository {repo!r} and sha256 {expected_sha256}")

    der = base64.b64decode(bundle["verificationMaterial"]["certificate"]["rawBytes"])
    cert = x509.load_der_x509_certificate(der)
    cert_source_digest = asn1.decode_der(str, cert.extensions.get_extension_for_oid(OID_SOURCE_DIGEST).value.value)
    if (not cert_source_digest) or (cert_source_digest != attestation["sourceDigest"]):
        return mk_fail(f"`sourceDigest` {attestation['sourceDigest']} does not match `attestationHttpUrl` source digest {cert_source_digest}")
    cert_signer_digest = asn1.decode_der(str, cert.extensions.get_extension_for_oid(OID_SIGNER_DIGEST).value.value)
    if (not cert_signer_digest) or (cert_signer_digest != attestation["signerDigest"]):
        return mk_fail(f"`signerDigest` {attestation['signerDigest']} does not match `attestationHttpUrl` signer digest {cert_signer_digest}")
    cert_signer_uri = \
        asn1.decode_der(str, cert.extensions.get_extension_for_oid(OID_SIGNER_URI).value.value) \
            .split("@", 1)[0]
    if (not cert_signer_uri) or (normalize_workflow(cert_signer_uri) != normalize_workflow(attestation["signerWorkflow"])):
        return mk_fail(f"`signerWorkflow` {attestation['signerWorkflow']!r} does not match `attestationHttpUrl` signer URI {cert_signer_uri!r}")

    # ========== download asset and verify sha256 ==========
    filename = url.split("?", 1)[0].rsplit("/", 1)[-1] or f"{asset_id}.download"
    artifact_path = download_dir / filename
    counter = 1
    while artifact_path.exists():
        artifact_path = download_dir / f"{counter}-{filename}"
        counter += 1

    print("Downloading " + FORE_CYAN + url + STYLE_RESET_ALL)
    download_result, download_error = run_command([
        "curl", "-L", "--fail", "--silent", "--show-error",
        "--retry", "1",
        "--output", str(artifact_path),
        url,
    ])
    if download_error is not None:
        return mk_fail(f"download failed: {download_error}")

    actual_sha256 = sha256_file(artifact_path)
    if actual_sha256.lower() != expected_sha256:
        return mk_fail(f"sha256 mismatch: expected {expected_sha256}, got {actual_sha256}")

    # ========== verify attestation ==========
    print("Verifying...")
    gh_verify, gh_verify_error = run_command([
        "gh", "attestation", "verify", str(artifact_path),
        "--deny-self-hosted-runners",
        "--repo", repo,
        "--source-digest", attestation["sourceDigest"],
        "--signer-workflow", attestation["signerWorkflow"],
        "--signer-digest", attestation["signerDigest"],
    ])
    if gh_verify_error is not None:
        return mk_fail(f"gh attestation verify failed: {gh_verify_error}")

    return {
        "asset": asset_id,
        "yaml": str(yaml_path),
        "status": "PASS",
        "detail": dict(
            url=url,
            sha256=actual_sha256,
            repository=repo,
            sourceDigest=attestation['sourceDigest'],
            signerWorkflow=attestation['signerWorkflow'],
            signerDigest=attestation['signerDigest'],
            attestationHttpUrl=http_url,
        ),
    }


def write_github_summary(path, results):
    lines = [
        "## Attestations verified",
        "",
    ]
    if not results:
        lines.extend([
            "No attestations found in yaml files that have been modified.",
            "",
        ])
    else:
        lines.extend([
            "| Status | Asset | YAML | Details |",
            "|:--|:--|:--|:--|",
        ])
        channel_repo = os.environ.get("GITHUB_REPOSITORY") or "UNKNOWN-REPO/UNKNOWN-OWNER"
        channel_sha = os.environ.get("GITHUB_SHA") or "main"
        for result in results:
            yaml_path = result["yaml"]
            lines.append(
                "| {status} | `{asset}` | {yaml} | {detail} |".format(
                    status="✅ Pass" if result["status"] == "PASS" else "❌ Fail",
                    asset=escape_md(result["asset"]),
                    yaml=escape_md(f"[{yaml_path}](https://github.com/{channel_repo}/blob/{channel_sha}/{yaml_path})"),
                    detail=escape_md(d if not isinstance(d := result["detail"], dict) else f"[attestation]({d['attestationHttpUrl']}) for <{d['url']}>"),
                )
            )
        num_passes = sum(r["status"] == "PASS" for r in results)
        num_failures = sum(r["status"] == "FAIL" for r in results)
        lines.extend([
            "",
            f"**{num_passes} passed, {num_failures} failed.**",
            "",
        ])

    summary_path = Path(path)
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    with summary_path.open("a", encoding="utf-8") as f:
        f.write("\n".join(lines))


def main():
    parser = argparse.ArgumentParser(
        description="Verify checksummed assets and GitHub attestations declared in sc4pac YAML files."
    )
    parser.add_argument("paths", nargs="+", help="YAML files or directories to scan")
    parser.add_argument("--github-summary", metavar="FILE", help="Append a Markdown summary table to this file")
    args = parser.parse_args()

    results = []

    with tempfile.TemporaryDirectory(prefix="sc4pac-attestation-") as temp_dir:
        download_dir = Path(temp_dir)

        for yaml_path, doc in iter_docs(args.paths):
            if "__parse_error__" in doc:
                results.append(
                    {
                        "asset": "<file>",
                        "yaml": str(yaml_path),
                        "status": "FAIL",
                        "detail": f"YAML parse error: {doc['__parse_error__']}",
                    }
                )
                continue

            for asset in iter_assets(doc):
                if not isinstance(asset, dict) or "attestation" not in asset:
                    continue
                result = verify_attestation(asset, yaml_path, download_dir)
                results.append(result)
                prefix = (FORE_GREEN + "PASS" if result["status"] == "PASS" else FORE_RED + "FAIL") + STYLE_RESET_ALL
                print(f"[{prefix}] {result['asset']} {result['yaml']}:")
                indent = 7
                detail = result['detail']
                if isinstance(detail, dict):
                    width = max((len(k) for k in detail.keys()), default=0)+1
                    for k, v in detail.items():
                        label = f"{k}:"
                        print(" " * indent + f"{STYLE_DIM}{label:<{width}}{STYLE_RESET_ALL} {v}")
                else:
                    print(" " * indent + f"{detail}")

    if args.github_summary:
        write_github_summary(args.github_summary, results)

    num_passes = sum(r["status"] == "PASS" for r in results)
    num_failures = sum(r["status"] == "FAIL" for r in results)
    if not results:
        print("No attestations found.")
    else:
        print(f"{STYLE_BRIGHT}Attestation summary:{STYLE_RESET_ALL} {num_passes} passed, {num_failures} failed.")

    return 1 if num_failures else 0


if __name__ == "__main__":
    sys.exit(main())
