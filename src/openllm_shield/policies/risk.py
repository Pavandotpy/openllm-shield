"""Aggregate overlapping findings into a bounded heuristic score."""

from collections.abc import Iterable, Iterator
from dataclasses import dataclass

from ..models import Finding, Severity


def _overlap_groups(
    findings: Iterable[Finding],
) -> Iterator[tuple[int, int, list[Finding]]]:
    """Group findings connected by overlapping half-open spans."""
    ordered = iter(sorted(findings, key=lambda finding: finding.start))
    first = next(ordered, None)
    if first is None:
        return

    start, end = first.start, first.end
    group = [first]
    for finding in ordered:
        if finding.start < end:
            end = max(end, finding.end)
            group.append(finding)
        else:
            yield start, end, group
            start, end = finding.start, finding.end
            group = [finding]
    yield start, end, group


@dataclass(frozen=True, slots=True)
class RiskGroup:
    """One independent scoring contribution and the rule IDs behind it."""

    start: int
    end: int
    severity: Severity
    weight: int
    rule_ids: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class RiskAssessment:
    """Explain a score using only metadata and configured severity weights."""

    groups: tuple[RiskGroup, ...]

    @property
    def raw_score(self) -> int:
        """Return the sum of weights before applying the cap."""
        return sum(group.weight for group in self.groups)

    @property
    def score(self) -> int:
        """Return the bounded heuristic used for prioritization."""
        return min(100, self.raw_score)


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
        return self.assess(findings).score

    def assess(self, findings: Iterable[Finding]) -> RiskAssessment:
        """Explain a score without needing access to the scanned text."""
        weights = (self.low, self.medium, self.high, self.critical)
        groups = []
        for start, end, group in _overlap_groups(findings):
            peak = max(finding.severity for finding in group)
            rule_ids = tuple(sorted({finding.rule_id for finding in group}))
            groups.append(RiskGroup(start, end, peak, weights[peak - 1], rule_ids))
        return RiskAssessment(tuple(groups))
