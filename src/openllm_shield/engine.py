"""Coordinate local scanners, risk scoring, and policy enforcement."""

from collections.abc import Iterable
from os import PathLike

from .documents import DocumentFormat, DocumentLimits, DocumentReport
from .documents._extraction import ExtractionError
from .documents.scanner import DocumentLinkScanner, identify_format, prepare_document
from .exceptions import RegistryError
from .models import (
    Action,
    Finding,
    ScanIssue,
    ScanResult,
    ScannerDiagnostic,
    Target,
)
from .policies.engine import Policy
from .policies.risk import RiskScorer
from .scanners.base import Scanner
from .scanners.registry import ScannerRegistry

_MAX_FINDINGS = 2_048
_DOCUMENT_LINK_SCANNER = DocumentLinkScanner()


class Shield:
    """Inspect untrusted input and output using a shared local pipeline."""

    def __init__(
        self,
        *,
        scanners: Iterable[Scanner] | None = None,
        scanner_registry: ScannerRegistry | None = None,
        scanner_names: Iterable[str] | None = None,
        policy: Policy | None = None,
        risk_scorer: RiskScorer | None = None,
        max_chars: int = 32_768,
    ) -> None:
        if type(max_chars) is not int or max_chars < 1:
            raise ValueError("max_chars must be a positive integer")
        self._max_chars = max_chars
        if scanners is not None:
            if scanner_registry is not None or scanner_names is not None:
                raise RegistryError(
                    "explicit scanners and registry selection cannot be combined"
                )
            self._scanners = tuple(
                (f"scanner_{index}", scanner)
                for index, scanner in enumerate(scanners, start=1)
            )
        else:
            registry = (
                ScannerRegistry.defaults()
                if scanner_registry is None
                else scanner_registry
            )
            if isinstance(scanner_names, str):
                raise RegistryError("scanner names must be a collection of names")
            names = registry.names() if scanner_names is None else tuple(scanner_names)
            self._scanners = tuple((name, registry.get(name)) for name in names)
            if len(set(names)) != len(names):
                raise RegistryError("scanner selection contains duplicate names")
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

    def scan_document(
        self,
        source: str | PathLike[str] | bytes,
        *,
        format: DocumentFormat | str | None = None,
        limits: DocumentLimits | None = None,
    ) -> DocumentReport:
        """Inspect a local document or explicitly typed bytes before releasing text."""
        if limits is None:
            limits = DocumentLimits()
        document_format = None
        try:
            document_format = identify_format(source, format)
            prepared = prepare_document(
                source, document_format, limits, self._max_chars
            )
        except ExtractionError as error:
            return DocumentReport(document_format, Action.BLOCK, issues=(error.issue,))

        result = self._scan(prepared.text, Target.DOCUMENT, release_end=prepared.body_end)
        return DocumentReport(
            document_format,
            result.action,
            risk_score=result.risk_score,
            findings=tuple(prepared.locate(finding) for finding in result.findings),
            scan_issues=result.issues,
            diagnostics=result.diagnostics,
            text=result.text,
        )

    def _scan(
        self, text: str, target: Target, *, release_end: int | None = None
    ) -> ScanResult:
        if not isinstance(text, str):
            raise TypeError("scan text must be a string")

        findings: list[Finding] = []
        issues: list[ScanIssue] = []
        diagnostics: list[ScannerDiagnostic] = []
        if len(text) > self._max_chars:
            issues.append(ScanIssue.INPUT_TOO_LARGE)
        else:
            scanners = self._scanners
            if target is Target.DOCUMENT:
                scanners = (*scanners, ("document.links", _DOCUMENT_LINK_SCANNER))
            for name, scanner in scanners:
                try:
                    for finding in scanner.scan(text, target):
                        if len(findings) >= _MAX_FINDINGS:
                            issues.append(ScanIssue.TOO_MANY_FINDINGS)
                            diagnostics.append(
                                ScannerDiagnostic(name, ScanIssue.TOO_MANY_FINDINGS)
                            )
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
                    diagnostics.append(
                        ScannerDiagnostic(name, ScanIssue.SCANNER_FAILED)
                    )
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
        if release_end is None:
            action, release_text = self._policy.enforce(text, ordered, score, scan_issues)
        else:
            action, release_text = self._policy.enforce(
                text, ordered, score, scan_issues, release_end=release_end
            )
        return ScanResult(
            target, action, score, ordered, scan_issues, release_text,
            diagnostics=tuple(diagnostics),
        )
