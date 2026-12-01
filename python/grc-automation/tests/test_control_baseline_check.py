from __future__ import annotations

from pathlib import Path

from control_baseline_check import compare, format_report, load_controls, main

DATA = Path(__file__).resolve().parent.parent / "data"
INVENTORY = DATA / "sample_controls.csv"
BASELINE = DATA / "baseline_controls.csv"


def test_sample_inventory_has_expected_gaps():
    inventory = load_controls(INVENTORY)
    baseline = load_controls(BASELINE, status_col=None)
    report = compare(inventory, baseline)
    assert report.missing == ["SC-12"]
    partial_ids = [row.control_id for row in report.partial]
    assert partial_ids == ["AU-6", "IA-5", "RA-5", "SC-28", "SI-4"]
    assert report.not_implemented == []
    extra_ids = [row.control_id for row in report.extra]
    assert extra_ids == ["PL-2"]
    assert report.has_gaps
    # 29 baseline controls: 1 missing, 5 partial, 23 implemented
    assert len(baseline) == 29
    assert len(report.implemented) == 23


def test_format_report_lists_gaps():
    report = compare(load_controls(INVENTORY), load_controls(BASELINE, status_col=None))
    text = format_report(report, 29)
    assert "Missing from inventory:" in text
    assert "SC-12" in text
    assert "Partially implemented or planned:" in text
    assert "IA-5" in text


def test_cli_returns_failure_on_gaps():
    assert main(["--inventory", str(INVENTORY), "--baseline", str(BASELINE)]) == 1


def test_clean_inventory_passes(tmp_path: Path):
    baseline = load_controls(BASELINE, status_col=None)
    inventory_path = tmp_path / "clean.csv"
    lines = ["control_id,title,status"]
    for cid, row in baseline.items():
        lines.append(f"{cid},{row.title},Implemented")
    inventory_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert main(["--inventory", str(inventory_path), "--baseline", str(BASELINE)]) == 0


def test_not_implemented_is_a_gap(tmp_path: Path):
    baseline = tmp_path / "base.csv"
    inventory = tmp_path / "inv.csv"
    baseline.write_text("control_id,title\nAC-2,Account Management\n", encoding="utf-8")
    inventory.write_text(
        "control_id,title,status\nAC-2,Account Management,Not implemented\n",
        encoding="utf-8",
    )
    report = compare(load_controls(inventory), load_controls(baseline, status_col=None))
    assert [row.control_id for row in report.not_implemented] == ["AC-2"]
    assert report.has_gaps
