"""Run a synthetic CSV scan or inspect a local document by path."""

from argparse import ArgumentParser
from pathlib import Path

from openllm_shield import Shield


def main() -> None:
    """Show decisions and source locations without printing document values."""
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path, nargs="?")
    options = parser.parse_args()
    shield = Shield()
    if options.path is None:
        report = shield.scan_document(
            b"Topic,Contact\nReports,demo@example.org\n", format="csv"
        )
    else:
        report = shield.scan_document(options.path)
    print(f"Decision {report.action.value}, risk {report.risk_score}/100")
    for issue in (*report.issues, *report.scan_issues):
        print(issue.value)
    for match in report.findings:
        for span in match.spans:
            print(match.finding.rule_id, span.location, span.start, span.end)


if __name__ == "__main__":
    main()
