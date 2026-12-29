"""Immutable scan results and the metadata exchanged by security components."""

import re
from dataclasses import dataclass, field
from enum import IntEnum, StrEnum

_RULE_IDENTIFIER = re.compile(r"[a-z][a-z0-9_.-]{0,63}")
_MODEL_PROMPT_RULE = "prompt.ml_suspected"


class Action(StrEnum):
    """Disposition of the submitted text."""

    ALLOW = "allow"
    REDACT = "redact"
    BLOCK = "block"
    REVIEW = "review"


class Category(StrEnum):
    """Classification shared by scanners and policy configuration."""

    PROMPT_INJECTION = "prompt_injection"
    PII = "pii"
    SECRET = "secret"
    SUSPICIOUS_LINK = "suspicious_link"


class Severity(IntEnum):
    """Ordered significance of an individual finding."""

    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


class Target(StrEnum):
    """Trust boundary at which a caller invokes Shield."""

    INPUT = "input"
    OUTPUT = "output"
    DOCUMENT = "document"


class ScanIssue(StrEnum):
    """Operational failures safe to expose without exception details."""

    INPUT_TOO_LARGE = "input_too_large"
    SCANNER_FAILED = "scanner_failed"
    TOO_MANY_FINDINGS = "too_many_findings"


@dataclass(frozen=True, slots=True)
class Finding:
    """Rule metadata and a half-open character span in the original text."""

    rule_id: str
    category: Category
    severity: Severity
    start: int
    end: int

    def __post_init__(self) -> None:
        if not isinstance(self.rule_id, str) or not _RULE_IDENTIFIER.fullmatch(
            self.rule_id
        ):
            raise ValueError("invalid finding rule identifier")
        if not isinstance(self.category, Category):
            raise TypeError("finding category must be a Category")
        if not isinstance(self.severity, Severity):
            raise TypeError("finding severity must be a Severity")
        if type(self.start) is not int or type(self.end) is not int:
            raise TypeError("finding offsets must be integers")
        if not 0 <= self.start < self.end:
            raise ValueError("finding must have a nonempty, nonnegative span")


@dataclass(frozen=True, slots=True)
class ScannerDiagnostic:
    """An operational issue attributed to a scanner without exception text."""

    scanner: str
    issue: ScanIssue


@dataclass(frozen=True, slots=True)
class ScanResult:
    """Policy verdict, metadata, and releasable text when policy permits it."""

    target: Target
    action: Action
    risk_score: int
    findings: tuple[Finding, ...]
    issues: tuple[ScanIssue, ...]
    text: str | None = field(repr=False)
    diagnostics: tuple[ScannerDiagnostic, ...] = ()
