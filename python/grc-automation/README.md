# GRC Automation Scripts

Small Python utilities for routine GRC / ISSO hygiene tasks:

- Flag overdue Plan of Action and Milestones (POA&M) items in a CSV register
- Compare a control implementation inventory against a baseline list
- Parse a **local** National Vulnerability Database (NVD) style JSON file and list CVE records by severity

All sample inputs are synthetic or public-format illustrations stored in this repository. The scripts do not open network connections.

## Why this exists

These are the kinds of short automations I would use to keep a POA&M honest, find missing baseline controls, and review a vulnerability feed without pasting data into a spreadsheet by hand. They are portfolio samples, not a production GRC platform.

The POA&M column layout is compatible with `rmf-ato-sample-package/docs/poam.csv` in the companion sample authorization package (a copy is also in `data/sample_poam.csv`).

## Scripts

| Script | Purpose |
| --- | --- |
| `src/poam_tracker.py` | Read a POA&M CSV and flag items that are overdue as of a given date |
| `src/control_baseline_check.py` | Compare a control inventory CSV to a baseline CSV |
| `src/nvd_feed_parser.py` | Parse a local NVD 2.0-style JSON document and filter findings |

## Repository structure

```
grc-automation-scripts/
├── README.md
├── LICENSE
├── requirements.txt
├── pytest.ini
├── src/
│   ├── poam_tracker.py
│   ├── control_baseline_check.py
│   └── nvd_feed_parser.py
├── data/
│   ├── sample_poam.csv
│   ├── sample_controls.csv
│   ├── baseline_controls.csv
│   └── sample_nvd.json
└── tests/
    ├── test_poam_tracker.py
    ├── test_control_baseline_check.py
    └── test_nvd_feed_parser.py
```

## Setup and tests

Python 3.11+ is sufficient. The scripts use only the standard library. `pytest` is required to run the tests.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pytest
```

## Examples

```bash
# Overdue items as of 1 December 2026
python src/poam_tracker.py --input data/sample_poam.csv --as-of 2026-12-01

# Baseline coverage
python src/control_baseline_check.py \
  --inventory data/sample_controls.csv \
  --baseline data/baseline_controls.csv

# Local NVD-style feed, high and critical only
python src/nvd_feed_parser.py --input data/sample_nvd.json --min-severity HIGH
```

Exit codes:

- `poam_tracker.py` returns `1` if any overdue items are found, `0` otherwise
- `control_baseline_check.py` returns `1` if any baseline controls are missing or not implemented, `0` otherwise
- `nvd_feed_parser.py` returns `1` if any records meet the filter, `0` if none do

## Data notes

- Dates in the POA&M CSV use ISO 8601 (`YYYY-MM-DD`).
- Control identifiers are NIST SP 800-53 Revision 5 style (`AC-2`, `SC-28`).
- `data/sample_nvd.json` is a truncated, locally stored document in the general shape of the NVD 2.0 API response. It includes well-known public CVE examples plus clearly marked sample entries. It is not a live feed and may be outdated. **Do not treat it as a complete or current vulnerability source.**

## What this is not

- Not a network client for nvd.nist.gov or any other API
- Not official NIST, NVD, or CISA software
- Not authorized for processing CUI or operational vulnerability data in this public form

## License

MIT License.

Views my own.
