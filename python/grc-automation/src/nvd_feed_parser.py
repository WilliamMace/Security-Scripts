#!/usr/bin/env python3
"""Parse a local NVD 2.0-style JSON file. No network access is performed."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from pathlib import Path

SEVERITY_RANK = {
    "NONE": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
    "UNKNOWN": -1,
}


@dataclass(frozen=True)
class CveRecord:
    cve_id: str
    published: str
    severity: str
    score: float | None
    description: str

    def meets(self, min_severity: str | None, keyword: str | None) -> bool:
        if min_severity:
            if SEVERITY_RANK.get(self.severity.upper(), -1) < SEVERITY_RANK.get(min_severity.upper(), 99):
                return False
        if keyword:
            haystack = f"{self.cve_id} {self.description}".lower()
            if keyword.lower() not in haystack:
                return False
        return True


def _severity_and_score(metrics: dict) -> tuple[str, float | None]:
    # Prefer CVSS v3.1, then v3.0, then v2, as present in NVD 2.0 payloads.
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if not entries:
            continue
        primary = next((e for e in entries if e.get("type") == "Primary"), entries[0])
        data = primary.get("cvssData") or {}
        severity = (data.get("baseSeverity") or primary.get("baseSeverity") or "UNKNOWN").upper()
        score = data.get("baseScore")
        return severity, float(score) if score is not None else None
    return "UNKNOWN", None


def _english_description(cve: dict) -> str:
    for item in cve.get("descriptions") or []:
        if item.get("lang") == "en":
            return (item.get("value") or "").strip()
    if cve.get("descriptions"):
        return (cve["descriptions"][0].get("value") or "").strip()
    return ""


def parse_feed(path: Path) -> list[CveRecord]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    vulnerabilities = payload.get("vulnerabilities")
    if not isinstance(vulnerabilities, list):
        raise ValueError("JSON must contain a 'vulnerabilities' list (NVD 2.0 style).")
    records: list[CveRecord] = []
    for wrapper in vulnerabilities:
        cve = wrapper.get("cve") or {}
        cve_id = cve.get("id") or "UNKNOWN"
        severity, score = _severity_and_score(cve.get("metrics") or {})
        records.append(
            CveRecord(
                cve_id=cve_id,
                published=(cve.get("published") or "")[:10],
                severity=severity,
                score=score,
                description=_english_description(cve),
            )
        )
    return records


def format_report(records: list[CveRecord]) -> str:
    lines = [f"Matching CVE records: {len(records)}", ""]
    for record in records:
        score = f"{record.score:.1f}" if record.score is not None else "n/a"
        summary = record.description.replace("\n", " ")
        if len(summary) > 180:
            summary = summary[:177] + "..."
        lines.append(f"- {record.cve_id}  {record.severity}  {score}  published {record.published or 'n/a'}")
        lines.append(f"  {summary}")
    return "\n".join(lines).rstrip() + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, help="Path to a local NVD-style JSON file.")
    parser.add_argument(
        "--min-severity",
        choices=sorted(k for k in SEVERITY_RANK if k != "UNKNOWN"),
        help="Inclusive minimum base severity.",
    )
    parser.add_argument("--keyword", help="Case-insensitive keyword filter on CVE id and description.")
    args = parser.parse_args(argv)
    records = [r for r in parse_feed(Path(args.input)) if r.meets(args.min_severity, args.keyword)]
    records.sort(key=lambda r: (-SEVERITY_RANK.get(r.severity, -1), -(r.score or -1), r.cve_id))
    sys.stdout.write(format_report(records))
    return 1 if records else 0


if __name__ == "__main__":
    sys.exit(main())
