"""Immutable document reports and bounded extraction settings."""

from dataclasses import dataclass, field, fields
from enum import StrEnum

from ..models import Action, Finding, ScanIssue, ScannerDiagnostic


class DocumentFormat(StrEnum):
    """Supported document types, written as their file extensions."""

    TXT = "txt"
    CSV = "csv"
    DOCX = "docx"
    PDF = "pdf"


class DocumentIssue(StrEnum):
    """Safe explanations when extraction could not complete."""

    UNSUPPORTED_FORMAT = "unsupported_format"
    READ_FAILED = "read_failed"
    FILE_TOO_LARGE = "file_too_large"
    MISSING_DEPENDENCY = "missing_dependency"
    INVALID_DOCUMENT = "invalid_document"
    ENCRYPTED = "encrypted"
    EXTRACTION_LIMIT = "extraction_limit"
    EXTRACTION_TIMEOUT = "extraction_timeout"
    NO_EXTRACTABLE_TEXT = "no_extractable_text"


class DocumentSection(StrEnum):
    """Type of source material associated with a document finding."""

    LINE = "line"
    CELL = "cell"
    PAGE = "page"
    PARAGRAPH = "paragraph"
    METADATA = "metadata"
    HIDDEN_TEXT = "hidden_text"
    LINK = "link"


@dataclass(frozen=True, slots=True)
class DocumentLimits:
    """Per-document budgets in addition to Shield's text and finding limits."""

    max_bytes: int = 8 * 1024 * 1024
    max_sections: int = 4_096
    max_pdf_pages: int = 128
    max_docx_entries: int = 1_024
    max_docx_expanded_bytes: int = 32 * 1024 * 1024
    pdf_timeout_seconds: int = 15

    def __post_init__(self) -> None:
        for setting in fields(self):
            value = getattr(self, setting.name)
            if type(value) is not int or value < 1:
                raise ValueError(f"{setting.name} must be a positive integer")


@dataclass(frozen=True, slots=True)
class DocumentLocation:
    """Identify a source section using one-based indices and safe labels."""

    kind: DocumentSection
    index: int | None = None
    column: int | None = None
    part: str | None = None
    field: str | None = None


@dataclass(frozen=True, slots=True)
class DocumentSpan:
    """Half-open character offsets relative to an extracted source section."""

    location: DocumentLocation
    start: int
    end: int


@dataclass(frozen=True, slots=True)
class DocumentFinding:
    """Scanner finding and its intersections with extracted source sections."""

    finding: Finding
    spans: tuple[DocumentSpan, ...]


@dataclass(frozen=True, slots=True)
class DocumentReport:
    """Document verdict and any extracted body text permitted for release."""

    format: DocumentFormat | None
    action: Action
    risk_score: int = 0
    findings: tuple[DocumentFinding, ...] = ()
    issues: tuple[DocumentIssue, ...] = ()
    scan_issues: tuple[ScanIssue, ...] = ()
    diagnostics: tuple[ScannerDiagnostic, ...] = ()
    text: str | None = field(default=None, repr=False)

    @property
    def complete(self) -> bool:
        """Whether extraction and configured scanners finished without issues."""
        return not (self.issues or self.scan_issues)
