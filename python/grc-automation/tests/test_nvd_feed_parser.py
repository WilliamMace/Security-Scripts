from __future__ import annotations

from pathlib import Path

import pytest

from nvd_feed_parser import parse_feed, main, CveRecord

DATA = Path(__file__).resolve().parent.parent / "data" / "sample_nvd.json"


def test_parse_sample_feed():
    records = parse_feed(DATA)
    ids = [r.cve_id for r in records]
    assert ids == [
        "CVE-2021-44228",
        "CVE-2023-44487",
        "CVE-2014-0160",
        "CVE-2099-00000",
    ]
    log4shell = records[0]
    assert log4shell.severity == "CRITICAL"
    assert log4shell.score == 10.0
    assert "Log4j" in log4shell.description
    sample = records[3]
    assert sample.severity == "MEDIUM"
    assert sample.score == 4.3
    assert "SAMPLE RECORD ONLY" in sample.description


def test_prefers_cvss_v31_over_v2():
    heartbleed = next(r for r in parse_feed(DATA) if r.cve_id == "CVE-2014-0160")
    assert heartbleed.severity == "HIGH"
    assert heartbleed.score == 7.5


def test_keyword_and_severity_filters():
    records = parse_feed(DATA)
    critical = [r for r in records if r.meets("CRITICAL", None)]
    assert [r.cve_id for r in critical] == ["CVE-2021-44228"]
    high_plus = [r for r in records if r.meets("HIGH", None)]
    assert {r.cve_id for r in high_plus} == {"CVE-2021-44228", "CVE-2023-44487", "CVE-2014-0160"}
    sample = [r for r in records if r.meets(None, "fictional")]
    assert [r.cve_id for r in sample] == ["CVE-2099-00000"]
    none_match = [r for r in records if r.meets("HIGH", "fictional")]
    assert none_match == []


def test_cli_min_severity_and_exit(capsys):
    assert main(["--input", str(DATA), "--min-severity", "CRITICAL"]) == 1
    out = capsys.readouterr().out
    assert "CVE-2021-44228" in out
    assert "CVE-2099-00000" not in out
    assert main(["--input", str(DATA), "--keyword", "no-such-token-xyz"]) == 0


def test_missing_vulnerabilities_key(tmp_path: Path):
    path = tmp_path / "bad.json"
    path.write_text('{"resultsPerPage": 0}\n', encoding="utf-8")
    with pytest.raises(ValueError, match="vulnerabilities"):
        parse_feed(path)


def test_cve_record_unknown_severity_does_not_meet_minimum():
    record = CveRecord("CVE-0000-0000", "2020-01-01", "UNKNOWN", None, "x")
    assert not record.meets("LOW", None)
    assert record.meets(None, None)
