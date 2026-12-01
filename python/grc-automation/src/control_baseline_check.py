#!/usr/bin/env python3
"""Compare a control inventory CSV against a baseline CSV."""

from __future__ import annotations

import argparse
import csv
import sys
from dataclasses import dataclass
from pathlib import Path

IMPLEMENTED = {"implemented", "inherited", "hybrid implemented"}
PARTIAL = {"partially implemented", "partial", "planned"}
NOT_IMPLEMENTED = {"not implemented", "missing", "n/a-not-selected"}


@dataclass(frozen=True)
class ControlRow:
    control_id: str
    title: str
    status: str

    @property
    def status_normalized(self) -> str:
        return self.status.strip().lower()

    def is_satisfied(self) -> bool:
        return self.status_normalized in IMPLEMENTED


def load_controls(path: Path, id_col: str = "control_id", title_col: str = "title", status_col: str | None = "status") -> dict[str, ControlRow]:
    with path.open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames is None or id_col not in reader.fieldnames:
            raise ValueError(f"{path} must include a {id_col} column.")
        rows: dict[str, ControlRow] = {}
        for raw in reader:
            control_id = raw[id_col].strip()
            title = raw.get(title_col, "").strip() if title_col in (reader.fieldnames or []) else ""
            if status_col and status_col in (reader.fieldnames or []):
                status = raw[status_col].strip()
            else:
                status = "implemented"
            rows[control_id] = ControlRow(control_id=control_id, title=title, status=status)
        return rows


@dataclass
class BaselineReport:
    missing: list[str]
    not_implemented: list[ControlRow]
    partial: list[ControlRow]
    implemented: list[ControlRow]
    extra: list[ControlRow]

    @property
    def has_gaps(self) -> bool:
        return bool(self.missing or self.not_implemented or self.partial)


def compare(inventory: dict[str, ControlRow], baseline: dict[str, ControlRow]) -> BaselineReport:
    missing = sorted(cid for cid in baseline if cid not in inventory)
    extra = sorted(
        (inventory[cid] for cid in inventory if cid not in baseline),
        key=lambda row: row.control_id,
    )
    not_implemented: list[ControlRow] = []
    partial: list[ControlRow] = []
    implemented: list[ControlRow] = []
    for cid, base_row in sorted(baseline.items()):
        if cid not in inventory:
            continue
        row = inventory[cid]
        status = row.status_normalized
        if row.is_satisfied():
            implemented.append(row)
        elif status in PARTIAL:
            partial.append(row)
        else:
            not_implemented.append(row)
    return BaselineReport(
        missing=missing,
        not_implemented=not_implemented,
        partial=partial,
        implemented=implemented,
        extra=extra,
    )


def format_report(report: BaselineReport, baseline_count: int) -> str:
    lines = [
        "Control baseline check",
        f"Baseline controls: {baseline_count}",
        f"Implemented or inherited: {len(report.implemented)}",
        f"Partially implemented / planned: {len(report.partial)}",
        f"Not implemented: {len(report.not_implemented)}",
        f"Missing from inventory: {len(report.missing)}",
        f"In inventory but not in baseline: {len(report.extra)}",
        "",
    ]
    if report.missing:
        lines.append("Missing from inventory:")
        for cid in report.missing:
            lines.append(f"- {cid}")
        lines.append("")
    if report.not_implemented:
        lines.append("Not implemented:")
        for row in report.not_implemented:
            lines.append(f"- {row.control_id}  {row.status}  {row.title}".rstrip())
        lines.append("")
    if report.partial:
        lines.append("Partially implemented or planned:")
        for row in report.partial:
            lines.append(f"- {row.control_id}  {row.status}  {row.title}".rstrip())
        lines.append("")
    if not report.has_gaps:
        lines.append("No baseline gaps.")
    return "\n".join(lines).rstrip() + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", required=True, help="CSV of implemented / tracked controls.")
    parser.add_argument("--baseline", required=True, help="CSV of required baseline controls.")
    args = parser.parse_args(argv)
    inventory = load_controls(Path(args.inventory))
    baseline = load_controls(Path(args.baseline), status_col=None)
    report = compare(inventory, baseline)
    sys.stdout.write(format_report(report, len(baseline)))
    return 1 if report.has_gaps else 0


if __name__ == "__main__":
    sys.exit(main())
