# ExposureWatch

A lightweight, scheduled attack-surface monitor that checks **assets you own** (your own domains, your own GitHub repositories, and your own cloud storage buckets) for common exposure issues and reports **only what is new since the last baseline**.

---

## Ground Rules & Rules of Engagement

> [!IMPORTANT]
> **Legal & Ethical Boundaries**
> - **Only monitor targets you own or operate** (your own domain, your own GitHub repositories, and your own cloud account).
> - **Never scan, probe, or monitor anyone else's domain, repository, or cloud infrastructure.**
> - **Write findings as a defensive posture report, not an exploitation guide.**

---

## Threat Model

| Asset Type | Risk Monitored | Detection Mechanism | Out of Scope |
| :--- | :--- | :--- | :--- |
| **Owned Domains / Web Apps** | Expired or soon-to-expire TLS certificates; missing HTTP security headers (`HSTS`, `CSP`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`) | Direct TLS handshake (`ssl`) + HTTP `HEAD`/`GET` header inspection | Active vulnerability scanning, brute-forcing, or port scanning |
| **Owned Repositories** | Accidentally committed `.env` files, private keys (`*.pem`, `*.key`, `id_rsa`), hardcoded tokens, and known vulnerable dependencies | Local/repo file & pattern scan + `pip-audit` / `npm audit` | Private third-party dependencies you do not maintain |
| **Owned Cloud Storage** | Publicly accessible S3 buckets | `boto3` `get_public_access_block` / bucket ACL check (when AWS credentials are configured) | Cross-account enumeration |

### Why Baseline Diffing?
Security monitors fail when they send the same noisy alert every week. ExposureWatch stores known findings in `baseline.json` and highlights **New Exposures** separately from **Resolved** and **Existing** items.

---

## Quick Start

1. Copy `config.example.json` to `config.json` and add **only your own** domains, local repo paths, or buckets:
   ```powershell
   Copy-Item config.example.json config.json
   ```
2. Run ExposureWatch against your config:
   ```powershell
   python .\src\exposure_watch.py --config config.json --baseline baseline.json --output reports\latest_report.md
   ```
3. To accept current findings as the new baseline:
   ```powershell
   python .\src\exposure_watch.py --config config.json --baseline baseline.json --output reports\latest_report.md --update-baseline
   ```
4. Run unit tests:
   ```powershell
   python -m unittest discover -s tests -p "test_*.py" -v
   ```

---

## Weekly GitHub Actions Automation

[`.github/workflows/weekly-watch.yml`](.github/workflows/weekly-watch.yml) runs every Monday at `08:00 UTC` (and supports manual `workflow_dispatch`), executes `exposure_watch.py`, and uploads the generated Markdown report as a workflow artifact.

---

## Pre-Resume Checklist
- [ ] Replace `config.example.json` targets with your own domain, your own GitHub repo, and/or your own cloud account.
- [ ] Run the script on your own assets and verify the weekly GitHub Action succeeds.
- [ ] Commit your own sanitized report (never commit real secrets or private tokens).

**Resume Line Template:**
> Built a scheduled monitor that checks certificate expiry, security headers, exposed secrets and vulnerable dependencies across my own assets, with a weekly alert report.
