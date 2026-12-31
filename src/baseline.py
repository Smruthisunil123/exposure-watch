"""Baseline comparison utilities so reports highlight only new exposures."""

import json
from pathlib import Path
from typing import Dict, List, Tuple


def load_baseline(path: Path) -> List[Dict[str, str]]:
    """Load previous baseline findings from JSON, or return empty list."""
    if not path.exists():
        return []
    return json.loads(path.read_text(encoding="utf-8"))


def save_baseline(path: Path, findings: List[Dict[str, str]]) -> None:
    """Persist current findings as the new baseline."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(findings, indent=2) + "\n", encoding="utf-8")


def diff_findings(
    current: List[Dict[str, str]], baseline: List[Dict[str, str]]
) -> Tuple[List[Dict[str, str]], List[Dict[str, str]], List[Dict[str, str]]]:
    """Return (new_findings, unchanged_findings, resolved_findings) keyed by finding id."""
    baseline_by_id = {f["id"]: f for f in baseline}
    current_by_id = {f["id"]: f for f in current}

    new_findings = [f for fid, f in current_by_id.items() if fid not in baseline_by_id]
    unchanged_findings = [
        f for fid, f in current_by_id.items() if fid in baseline_by_id
    ]
    resolved_findings = [
        f for fid, f in baseline_by_id.items() if fid not in current_by_id
    ]
    return new_findings, unchanged_findings, resolved_findings
