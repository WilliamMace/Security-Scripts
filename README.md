# Security-Scripts

A collection of PowerShell and Python scripts for cybersecurity automation, designed for federal IT environments and GRC workflows.

## Overview

This repository contains practical scripts for security professionals working in DoD and federal environments. Each script is designed to automate common security tasks including STIG compliance checking, CVE lookup, compliance reporting, and GRC hygiene.

## Repository Structure

```
Security-Scripts/
|-- powershell/
|   |-- stig-compliance/       # DISA STIG compliance automation
|
|-- python/
|   |-- cve-lookup/             # CVE lookup and risk scoring tool
|   |-- compliance-reporting/   # NIST 800-53 compliance report generation
|   |-- grc-automation/         # POA&M tracker, baseline check, NVD parser
```

## Scripts

### PowerShell

| Script | Description | Status |
|--------|-------------|--------|
| STIG Compliance Checker | Automates DISA STIG compliance checks for Windows systems | Complete |

### Python

| Script | Description | Status |
|--------|-------------|--------|
| CVE Lookup Tool | Queries NVD for CVE details and risk scoring | Complete |
| NIST 800-53 Report Generator | Generates compliance reports mapped to NIST controls | Complete |
| [GRC Automation Scripts](python/grc-automation/) | Flags overdue POA&M items, compares a control inventory to a baseline, and parses a local NVD-style JSON feed | Complete |

## Frameworks and Standards

- NIST SP 800-53 Rev 5
- NIST Risk Management Framework (RMF)
- DISA STIGs
- FISMA
- CMMC

## Requirements

- PowerShell 5.1+ or PowerShell 7+
- Python 3.9+
- See individual script folders for specific dependencies

## Usage

Detailed usage instructions are provided in each script's folder.

## Contributing

This is a personal portfolio project. Suggestions and feedback are welcome via Issues.

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Author

**William Mace**
- Cybersecurity & GRC Professional
- Program Analyst | U.S. Department of Defense
- [LinkedIn](https://www.linkedin.com/in/williamamace)
- [GitHub](https://github.com/WilliamMace)
