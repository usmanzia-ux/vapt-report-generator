# Contributing

Thanks for your interest in contributing to VAPT Report Generator. This is a
small, single-purpose tool: turn scanner output (Nmap, Nessus, Nuclei, Burp,
OWASP ZAP, Acunetix, or a generic JSON/YAML findings file) into a consistent,
client-ready report with CVSS v3.1 scoring. Contributions that keep that
focus — new parsers, new reporters/templates, bug fixes, docs — are welcome.

## Setup

Requires Python 3.9 or newer.

```bash
git clone https://github.com/usmanzia-ux/vapt-report-generator.git
cd vapt-report-generator
pip install -e .

# Development dependencies (pytest, coverage, docx/pdf test helpers)
pip install -e ".[dev]"

# Optional extras
pip install -e ".[pdf]"    # PDF output via WeasyPrint
pip install -e ".[docx]"   # Word (.docx) templates and output
```

## Running the tests

The CVSS math and every parser/reporter are covered by `pytest`:

```bash
pytest
```

Please run the test suite before opening a PR, and add tests for new parsers,
reporters, or scoring behaviour.

## Trying it out

```bash
vaptreport examples/sample_findings.json -o report.pdf
```

Running `vaptreport` with no arguments starts the interactive wizard.

## Ground rules

- **Never commit real engagement data** — no real scanner exports, client
  names, hostnames, IPs, credentials, or report output from actual assessments.
  Use the files under `examples/` or synthetic findings instead.
- Keep report output HTML-escaped: scanner evidence fields are untrusted
  input, and a payload in an evidence field must not execute when a report
  is opened.
- CVSS scores come from the spec-compliant v3.1 calculator in the codebase —
  please don't replace it with a lookup table.
- Small, focused PRs are easier to review. One parser, reporter, or fix per PR.

## Pull request flow

1. Fork the repository and create a branch from `main`.
2. Make your change, add or update tests, and run `pytest`.
3. Open a pull request describing what changed and how you verified it.

By contributing, you agree that your contributions are licensed under the
MIT License (see `LICENSE`).
