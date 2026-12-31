"""ExposureWatch CLI: scheduled attack-surface monitor for owned assets."""

import argparse
import datetime as dt
import json
from pathlib import Path
from typing import Any, Dict, List

from baseline import diff_findings, load_baseline, save_baseline
from checks import (
    check_dependency_audit,
    check_repo_exposed_files,
    check_s3_bucket_public_access,
    check_security_headers,
    check_tls_certificate,
)


def run_checks(config: Dict[str, Any]) -> List[Dict[str, str]]:
    """Execute all configured exposure checks against owned assets."""
    findings: List[Dict[str, str]] = []
    warn_days = int(config.get("tls_warn_days", 30))

    for domain in config.get("domains", []):
        findings.extend(check_tls_certificate(domain, warn_days=warn_days))

    for url in config.get("urls", []):
        findings.extend(check_security_headers(url))

    for repo in config.get("local_repos", []):
        repo_path = Path(repo)
        findings.extend(check_repo_exposed_files(repo_path))
        findings.extend(check_dependency_audit(repo_path))

    for bucket in config.get("s3_buckets", []):
        findings.extend(check_s3_bucket_public_access(bucket))

    return findings


def render_markdown_report(
    new_findings: List[Dict[str, str]],
    unchanged_findings: List[Dict[str, str]],
    resolved_findings: List[Dict[str, str]],
) -> str:
    """Format baseline-diffed exposure findings into a Markdown summary report."""
    now_str = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        "# ExposureWatch Weekly Report",
        "",
        f"- **Generated:** `{now_str}`",
        f"- **New Exposures:** `{len(new_findings)}`",
        f"- **Existing (Baseline):** `{len(unchanged_findings)}`",
        f"- **Resolved Since Last Run:** `{len(resolved_findings)}`",
        "",
        "## New Exposures (Action Required)",
        "",
    ]

    if not new_findings:
        lines.append("No new exposures detected since the last baseline.")
    else:
        lines.extend(
            [
                "| Severity | Category | Target | Summary |",
                "| :--- | :--- | :--- | :--- |",
            ]
        )
        for item in new_findings:
            lines.append(
                f"| {item['severity']} | {item['category']} | `{item['target']}` | {item['summary']} |"
            )

    lines.extend(["", "## Resolved Since Last Run", ""])
    if not resolved_findings:
        lines.append("None.")
    else:
        for item in resolved_findings:
            lines.append(f"- **{item['category']}** (`{item['target']}`): {item['summary']}")

    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description="Run ExposureWatch checks")
    parser.add_argument("--config", default="config.json", help="Path to config JSON")
    parser.add_argument("--baseline", default="baseline.json", help="Path to baseline JSON")
    parser.add_argument("--output", default="reports/latest_report.md", help="Markdown report path")
    parser.add_argument(
        "--update-baseline",
        action="store_true",
        help="Save current findings as the new baseline",
    )
    args = parser.parse_args()

    config = json.loads(Path(args.config).read_text(encoding="utf-8"))
    current = run_checks(config)
    baseline_path = Path(args.baseline)
    previous = load_baseline(baseline_path)

    new_f, unchanged_f, resolved_f = diff_findings(current, previous)
    report_md = render_markdown_report(new_f, unchanged_f, resolved_f)

    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(report_md, encoding="utf-8")

    if args.update_baseline:
        save_baseline(baseline_path, current)

    print(
        f"ExposureWatch complete: {len(new_f)} new, {len(unchanged_f)} existing, {len(resolved_f)} resolved."
    )


if __name__ == "__main__":
    main()
