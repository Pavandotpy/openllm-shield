"""Shared extraction records and limits for untrusted documents."""

from collections.abc import Iterable
from dataclasses import dataclass, field

from .models import DocumentIssue, DocumentLimits, DocumentLocation


class ExtractionError(Exception):
    """Report an extraction issue without retaining parser exception text."""

    def __init__(self, issue: DocumentIssue) -> None:
        self.issue = issue
        super().__init__(issue.value)


@dataclass(frozen=True, slots=True)
class Chunk:
    """A source section to inspect, optionally included in releasable text."""

    text: str = field(repr=False)
    location: DocumentLocation
    include_in_body: bool = True
    separator: str = "\n"


def collect(
    chunks: Iterable[Chunk], limits: DocumentLimits, max_chars: int
) -> list[Chunk]:
    """Enforce aggregate character and section budgets as chunks arrive."""
    sections: list[Chunk] = []
    length = 0
    first_body_separator = None
    first_aux_separator = None
    for chunk in chunks:
        if chunk.include_in_body and first_body_separator is None:
            first_body_separator = len(chunk.separator)
        if not chunk.include_in_body and first_aux_separator is None:
            first_aux_separator = len(chunk.separator)
        length += len(chunk.text) + len(chunk.separator)
        first_separator = (
            first_body_separator
            if first_body_separator is not None
            else first_aux_separator or 0
        )
        if length - first_separator > max_chars or len(sections) >= limits.max_sections:
            raise ExtractionError(DocumentIssue.EXTRACTION_LIMIT)
        sections.append(chunk)
    return sections
