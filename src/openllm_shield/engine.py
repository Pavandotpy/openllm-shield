"""Coordinate local scanners, risk scoring, and policy enforcement."""

from collections.abc import Iterable

from .models import Finding, ScanIssue, ScanResult, Target
from .policies.engine import Policy
from .policies.risk import RiskScorer
from .scanners.base import Scanner
from .scanners.pii import PiiScanner
from .scanners.prompt import PromptScanner
from .scanners.secrets import SecretScanner

_MAX_FINDINGS = 2_048


class Shield:
    """Inspect untrusted input and output using a shared local pipeline."""

    def __init__(
        self,
        *,
        scanners: Iterable[Scanner] | None = None,
        policy: Policy | None = None,
        risk_scorer: RiskScorer | None = None,
        max_chars: int = 32_768,
    ) -> None:
        if type(max_chars) is not int or max_chars < 1:
            raise ValueError("max_chars must be a positive integer")
        self._max_chars = max_chars
        if scanners is None:
            scanners = (PromptScanner(), PiiScanner(), SecretScanner())
        self._scanners = tuple(scanners)
        self._policy = Policy() if policy is None else policy
        self._risk_scorer = (
            RiskScorer() if risk_scorer is None else risk_scorer
        )

    def scan_input(self, text: str) -> ScanResult:
        """Inspect text at the boundary before it enters an LLM application."""
        return self._scan(text, Target.INPUT)

    def scan_output(self, text: str) -> ScanResult:
        """Inspect complete model-generated text before releasing it."""
        return self._scan(text, Target.OUTPUT)

    def _scan(self, text: str, target: Target) -> ScanResult:
        if not isinstance(text, str):
            raise TypeError("scan text must be a string")

        findings: list[Finding] = []
        issues: list[ScanIssue] = []
        if len(text) > self._max_chars:
            issues.append(ScanIssue.INPUT_TOO_LARGE)
        else:
            for scanner in self._scanners:
                try:
                    for finding in scanner.scan(text, target):
                        if len(findings) >= _MAX_FINDINGS:
                            issues.append(ScanIssue.TOO_MANY_FINDINGS)
                            break
                        if (
                            type(finding) is not Finding
                            or finding.end > len(text)
                        ):
                            raise ValueError("invalid scanner finding")
                        findings.append(finding)
                except Exception:
                    # Plugin exceptions may include the submitted text.
                    issues.append(ScanIssue.SCANNER_FAILED)
                if ScanIssue.TOO_MANY_FINDINGS in issues:
                    break

        ordered = tuple(
            sorted(
                set(findings),
                key=lambda finding: (
                    finding.start,
                    finding.end,
                    finding.rule_id,
                    finding.category,
                    finding.severity,
                ),
            )
        )
        scan_issues = tuple(dict.fromkeys(issues))
        score = self._risk_scorer.score(ordered)
        action, release_text = self._policy.enforce(
            text, ordered, score, scan_issues
        )
        return ScanResult(
            target, action, score, ordered, scan_issues, release_text
        )
