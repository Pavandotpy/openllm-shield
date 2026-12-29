"""Aggregate overlapping findings into a bounded heuristic score."""

from collections.abc import Iterable, Iterator
from dataclasses import dataclass

from ..models import Finding, Severity


def _overlap_groups(
    findings: Iterable[Finding],
) -> Iterator[tuple[int, int, Severity]]:
    """Merge spans and retain the peak severity of each group."""
    ordered = iter(sorted(findings, key=lambda finding: finding.start))
    first = next(ordered, None)
    if first is None:
        return

    start, end, severity = first.start, first.end, first.severity
    for finding in ordered:
        if finding.start < end:
            end = max(end, finding.end)
            severity = max(severity, finding.severity)
        else:
            yield start, end, severity
            start, end, severity = finding.start, finding.end, finding.severity
    yield start, end, severity


@dataclass(frozen=True, slots=True)
class RiskScorer:
    """Add one severity weight per group of overlapping findings, up to 100."""

    low: int = 10
    medium: int = 25
    high: int = 50
    critical: int = 80

    def __post_init__(self) -> None:
        weights = (self.low, self.medium, self.high, self.critical)
        if any(
            type(weight) is not int or not 0 <= weight <= 100
            for weight in weights
        ):
            raise ValueError("severity weights must be integers from 0 to 100")
        if weights != tuple(sorted(weights)):
            raise ValueError("severity weights must be non-decreasing")

    def score(self, findings: Iterable[Finding]) -> int:
        """Return a prioritization score on a 0 to 100 scale."""
        weights = (self.low, self.medium, self.high, self.critical)
        total = sum(
            weights[severity - 1] for _, _, severity in _overlap_groups(findings)
        )
        return min(100, total)
