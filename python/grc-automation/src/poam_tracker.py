#!/usr/bin/env python3
"""Flag overdue POA&M items in a CSV register."""

from __future__ import annotations

import argparse
import csv
import sys
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path

OPEN_STATUSES = {"open", "in progress", "delayed"}
CLOSED_STATUSES = {"completed", "canceled", "cancelled", "risk accepted"}


@dataclass(frozen=True)
class PoamItem:
    poam_id: str
    control_id: str
    title: str
    severity: str
    status: str
    scheduled_completion: date | None
    actual_completion: date | None

    @property
    def status_normalized(self) -> str:
        return self.status.strip().lower()

    def is_open(self) -> bool:
        if self.status_normalized in CLOSED_STATUSES:
            return False
        if self.actual_completion is not None:
            return False
        return True

    def is_overdue(self, as_of: date) -> bool:
        if not self.is_open():
            return False
        if self.scheduled_completion is None:
            return False
        return self.scheduled_completion < as_of


def parse_date(value: str) -> date | None:
    text = (value or "").strip()
    if not text:
        return None
    return datetime.strptime(text, "%Y-%m-%d").date()


def load_poam(path: Path) -> list[PoamItem]:
    items: list[PoamItem] = []
    with path.open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        required = {
            "poam_id",
            "control_id",
            "weakness_title",
            "severity",
            "status",
            "scheduled_completion",
            "actual_completion",
        }
        if reader.fieldnames is None or not required.issubset(set(reader.fieldnames)):
            missing = required - set(reader.fieldnames or [])
            raise ValueError(f"POA&M CSV missing required columns: {', '.join(sorted(missing))}")
        for row in reader:
            items.append(
                PoamItem(
                    poam_id=row["poam_id"].strip(),
                    control_id=row["control_id"].strip(),
                    title=row["weakness_title"].strip(),
                    severity=row["severity"].strip(),
                    status=row["status"].strip(),
                    scheduled_completion=parse_date(row["scheduled_completion"]),
                    actual_completion=parse_date(row["actual_completion"]),
                )
            )
    return items


def overdue_items(items: list[PoamItem], as_of: date) -> list[PoamItem]:
    found = [item for item in items if item.is_overdue(as_of)]
    severity_rank = {"critical": 0, "high": 1, "moderate": 2, "medium": 2, "low": 3}
    return sorted(
        found,
        key=lambda item: (
            severity_rank.get(item.severity.lower(), 9),
            item.scheduled_completion or date.max,
            item.poam_id,
        ),
    )


def format_report(items: list[PoamItem], as_of: date, overdue: list[PoamItem]) -> str:
    open_count = sum(1 for item in items if item.is_open())
    lines = [
        f"POA&M tracker as of {as_of.isoformat()}",
        f"Items: {len(items)} total, {open_count} open, {len(overdue)} overdue",
        "",
    ]
    if not overdue:
        lines.append("No overdue items.")
        return "\n".join(lines)
    lines.append("Overdue items:")
    for item in overdue:
        due = item.scheduled_completion.isoformat() if item.scheduled_completion else "n/a"
        days = (as_of - item.scheduled_completion).days if item.scheduled_completion else 0
        lines.append(
            f"- {item.poam_id}  {item.control_id}  {item.severity}  {item.status}  "
            f"due {due} ({days} day(s) late)  {item.title}"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, help="Path to a POA&M CSV file.")
    parser.add_argument(
        "--as-of",
        default=date.today().isoformat(),
        help="Evaluation date (YYYY-MM-DD). Defaults to today.",
    )
    args = parser.parse_args(argv)
    as_of = parse_date(args.as_of)
    if as_of is None:
        raise ValueError("--as-of must be YYYY-MM-DD")
    items = load_poam(Path(args.input))
    overdue = overdue_items(items, as_of)
    print(format_report(items, as_of, overdue))
    return 1 if overdue else 0


if __name__ == "__main__":
    sys.exit(main())
