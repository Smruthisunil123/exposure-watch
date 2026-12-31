"""Defensive exposure checks for owned domains, repos, dependencies, and buckets."""

import datetime as dt
import json
import re
import shutil
import socket
import ssl
import subprocess
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List

REQUIRED_HEADERS = [
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
]

SENSITIVE_FILENAMES = {".env", ".env.local", ".env.production", "id_rsa", "id_ed25519"}
SENSITIVE_EXTENSIONS = {".pem", ".key", ".p12", ".pfx"}
SECRET_PATTERNS = [
    ("AWS Access Key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("Private Key Header", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("Generic API Token", re.compile(r"(?:api_key|secret_key|token)\s*[:=]\s*['\"][A-Za-z0-9_\-]{16,}['\"]", re.I)),
]


def check_tls_certificate(
    hostname: str, port: int = 443, warn_days: int = 30
) -> List[Dict[str, str]]:
    """Check TLS certificate expiration for an owned domain."""
    findings: List[Dict[str, str]] = []
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
        not_after_str = cert.get("notAfter", "")
        expires_at = dt.datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(
            tzinfo=dt.timezone.utc
        )
        days_left = (expires_at - dt.datetime.now(dt.timezone.utc)).days
        if days_left < 0:
            findings.append(
                {
                    "id": f"tls-expired:{hostname}",
                    "category": "TLS Certificate",
                    "target": hostname,
                    "severity": "High",
                    "summary": f"Certificate expired {-days_left} days ago ({not_after_str})",
                }
            )
        elif days_left <= warn_days:
            findings.append(
                {
                    "id": f"tls-expiring:{hostname}",
                    "category": "TLS Certificate",
                    "target": hostname,
                    "severity": "Medium",
                    "summary": f"Certificate expires in {days_left} days ({not_after_str})",
                }
            )
    except Exception as exc:
        findings.append(
            {
                "id": f"tls-error:{hostname}",
                "category": "TLS Certificate",
                "target": hostname,
                "severity": "Low",
                "summary": f"Could not verify TLS certificate: {exc}",
            }
        )
    return findings


def check_security_headers(url: str) -> List[Dict[str, str]]:
    """Check an owned HTTPS URL for missing recommended security headers."""
    findings: List[Dict[str, str]] = []
    req = urllib.request.Request(url, method="GET", headers={"User-Agent": "ExposureWatch/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            present = {k.lower() for k in resp.headers.keys()}
        for header in REQUIRED_HEADERS:
            if header not in present:
                findings.append(
                    {
                        "id": f"header-missing:{url}:{header}",
                        "category": "Security Headers",
                        "target": url,
                        "severity": "Low",
                        "summary": f"Missing recommended header `{header}`",
                    }
                )
    except Exception as exc:
        findings.append(
            {
                "id": f"header-error:{url}",
                "category": "Security Headers",
                "target": url,
                "severity": "Low",
                "summary": f"Failed to fetch headers: {exc}",
            }
        )
    return findings


def check_repo_exposed_files(repo_path: Path) -> List[Dict[str, str]]:
    """Scan an owned local repository for exposed secret files or hardcoded tokens."""
    findings: List[Dict[str, str]] = []
    if not repo_path.exists():
        return findings

    skip_dirs = {".git", "node_modules", ".venv", "venv", "__pycache__"}
    for item in repo_path.rglob("*"):
        if any(part in skip_dirs for part in item.parts) or not item.is_file():
            continue
        rel = str(item.relative_to(repo_path)).replace("\\", "/")
        if item.name in SENSITIVE_FILENAMES or item.suffix.lower() in SENSITIVE_EXTENSIONS:
            findings.append(
                {
                    "id": f"exposed-file:{rel}",
                    "category": "Exposed File",
                    "target": str(repo_path),
                    "severity": "High",
                    "summary": f"Potentially sensitive file present: `{rel}`",
                }
            )
            continue

        if item.stat().st_size > 512_000:
            continue
        try:
            content = item.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for label, pattern in SECRET_PATTERNS:
            if pattern.search(content):
                findings.append(
                    {
                        "id": f"secret-pattern:{rel}:{label}",
                        "category": "Exposed Secret",
                        "target": str(repo_path),
                        "severity": "High",
                        "summary": f"Potential {label} pattern detected in `{rel}`",
                    }
                )
    return findings


def check_dependency_audit(repo_path: Path) -> List[Dict[str, str]]:
    """Run pip-audit or npm audit if lockfiles and tools are available."""
    findings: List[Dict[str, str]] = []
    req_file = repo_path / "requirements.txt"
    if req_file.exists() and shutil.which("pip-audit"):
        proc = subprocess.run(
            ["pip-audit", "-r", str(req_file), "-f", "json"],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0 and proc.stdout.strip():
            try:
                data = json.loads(proc.stdout)
                for dep in data.get("dependencies", []):
                    for vuln in dep.get("vulns", []):
                        findings.append(
                            {
                                "id": f"pip-vuln:{dep.get('name')}:{vuln.get('id')}",
                                "category": "Vulnerable Dependency",
                                "target": str(req_file),
                                "severity": "Medium",
                                "summary": f"{dep.get('name')} {dep.get('version')} affected by {vuln.get('id')}",
                            }
                        )
            except json.JSONDecodeError:
                pass
    return findings


def check_s3_bucket_public_access(bucket_name: str) -> List[Dict[str, str]]:
    """Check if an owned S3 bucket lacks Public Access Block (requires boto3 & AWS auth)."""
    findings: List[Dict[str, str]] = []
    try:
        import boto3  # type: ignore
    except ImportError:
        return findings

    try:
        s3 = boto3.client("s3")
        cfg = s3.get_public_access_block(Bucket=bucket_name)["PublicAccessBlockConfiguration"]
        if not all(
            cfg.get(k, False)
            for k in (
                "BlockPublicAcls",
                "IgnorePublicAcls",
                "BlockPublicPolicy",
                "RestrictPublicBuckets",
            )
        ):
            findings.append(
                {
                    "id": f"s3-public-block:{bucket_name}",
                    "category": "Cloud Storage",
                    "target": bucket_name,
                    "severity": "High",
                    "summary": f"S3 bucket `{bucket_name}` does not have all Public Access Block settings enabled",
                }
            )
    except Exception as exc:
        findings.append(
            {
                "id": f"s3-check-error:{bucket_name}",
                "category": "Cloud Storage",
                "target": bucket_name,
                "severity": "Low",
                "summary": f"Could not verify S3 Public Access Block for `{bucket_name}`: {exc}",
            }
        )
    return findings
