from __future__ import annotations

from datetime import date
from pathlib import Path

import pytest

from poam_tracker import (
    format_report,
    load_poam,
    main,
    overdue_items,
    parse_date,
)

DATA = Path(__file__).resolve().parent.parent / "data" / "sample_poam.csv"


def test_parse_date_empty_and_valid():
    assert parse_date("") is None
    assert parse_date("  ") is None
    assert parse_date("2026-11-15") == date(2026, 11, 15)


def test_parse_date_rejects_bad_format():
    with pytest.raises(ValueError):
        parse_date("11/15/2026")


def test_load_sample_poam():
    items = load_poam(DATA)
    assert len(items) == 6
    ids = {item.poam_id for item in items}
    assert "ARP-POAM-002" in ids
    completed = next(item for item in items if item.poam_id == "ARP-POAM-006")
    assert completed.actual_completion == date(2026, 10, 21)
    assert not completed.is_open()


def test_overdue_as_of_december_2026():
    items = load_poam(DATA)
    overdue = overdue_items(items, date(2026, 12, 1))
    assert [item.poam_id for item in overdue] == ["ARP-POAM-002"]
    assert overdue[0].status.lower() == "delayed"


def test_completed_item_is_never_overdue():
    items = load_poam(DATA)
    overdue = overdue_items(items, date(2027, 12, 31))
    ids = {item.poam_id for item in overdue}
    assert "ARP-POAM-006" not in ids
    # All remaining open items with due dates in 2026-2027 become overdue by this date
    assert "ARP-POAM-001" in ids
    assert "ARP-POAM-002" in ids


def test_as_of_before_due_dates_none_overdue():
    items = load_poam(DATA)
    overdue = overdue_items(items, date(2026, 11, 15))
    # scheduled_completion < as_of, so an item due on 2026-11-15 is not overdue that day
    assert overdue == []


def test_format_and_cli_exit_code(capsys):
    items = load_poam(DATA)
    overdue = overdue_items(items, date(2026, 12, 1))
    text = format_report(items, date(2026, 12, 1), overdue)
    assert "1 overdue" in text
    assert "ARP-POAM-002" in text
    assert main(["--input", str(DATA), "--as-of", "2026-12-01"]) == 1
    assert main(["--input", str(DATA), "--as-of", "2026-11-01"]) == 0


def test_missing_columns(tmp_path: Path):
    path = tmp_path / "bad.csv"
    path.write_text("poam_id,status\nX,Open\n", encoding="utf-8")
    with pytest.raises(ValueError, match="missing required columns"):
        load_poam(path)
