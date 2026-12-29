"""Prepare document text and map shared scanner findings back to sources."""

import csv
import json
import re
import stat
import subprocess
import sys
from bisect import bisect_right
from collections.abc import Iterator
from dataclasses import dataclass, field
from io import StringIO
from os import PathLike
from pathlib import Path
from urllib.parse import urlsplit

from ..models import Category, Finding, Severity, Target
from ._docx import extract_docx
from ._extraction import Chunk, ExtractionError, collect
from .models import (
    DocumentFinding,
    DocumentFormat,
    DocumentIssue,
    DocumentLimits,
    DocumentLocation,
    DocumentSection,
    DocumentSpan,
)

_LINK = re.compile(
    r"\b(?:https?://|(?:file|javascript|vbscript):|data:[a-z0-9.+/-]+[;,])"
    r"[^\s<>\"']+",
    re.IGNORECASE | re.ASCII,
)


class DocumentLinkScanner:
    """Flag selected suspicious URI forms without resolving or opening them."""

    def scan(self, text: str, target: Target) -> Iterator[Finding]:
        """Report active schemes and HTTP URLs with embedded user information."""
        for match in _LINK.finditer(text):
            candidate = match[0]
            if candidate.lower().startswith(("http://", "https://")):
                try:
                    if "@" not in urlsplit(candidate).netloc:
                        continue
                except ValueError:
                    # A parser-rejected authority is itself suspicious.
                    pass
            yield Finding(
                "document.suspicious_link", Category.SUSPICIOUS_LINK,
                Severity.MEDIUM, *match.span(),
            )


@dataclass(frozen=True, slots=True)
class PreparedDocument:
    """Canonical scan text with an indexed range for each source section."""

    text: str = field(repr=False)
    body_end: int
    starts: tuple[int, ...]
    ends: tuple[int, ...]
    locations: tuple[DocumentLocation, ...]

    def locate(self, finding: Finding) -> DocumentFinding:
        """Find source intersections without scanning preceding sections."""
        spans = []
        index = bisect_right(self.ends, finding.start)
        while index < len(self.ends) and self.starts[index] < finding.end:
            start = self.starts[index]
            spans.append(DocumentSpan(
                self.locations[index], max(start, finding.start) - start,
                min(self.ends[index], finding.end) - start,
            ))
            index += 1
        return DocumentFinding(finding, tuple(spans))


def identify_format(
    source: str | PathLike[str] | bytes, format: DocumentFormat | str | None
) -> DocumentFormat:
    """Resolve the explicit format or a filesystem path's extension."""
    hint = format
    if hint is None and not isinstance(source, bytes):
        hint = Path(source).suffix
    if isinstance(hint, str):
        try:
            return DocumentFormat(hint.lower().removeprefix("."))
        except ValueError:
            pass
    raise ExtractionError(DocumentIssue.UNSUPPORTED_FORMAT)


def prepare_document(
    source: str | PathLike[str] | bytes, format: DocumentFormat,
    limits: DocumentLimits, max_chars: int,
) -> PreparedDocument:
    """Extract bounded content and assemble the shared scanner's input."""
    content = _read(source, limits.max_bytes)
    try:
        if format is DocumentFormat.PDF:
            chunks = _pdf_chunks(content, limits, max_chars)
        elif format is DocumentFormat.DOCX:
            chunks = extract_docx(content, limits)
        else:
            chunks = _text_chunks(content, format)
        sections = collect(chunks, limits, max_chars)
    except ExtractionError:
        raise
    except Exception:
        raise ExtractionError(DocumentIssue.INVALID_DOCUMENT) from None

    pieces: list[str] = []
    starts: list[int] = []
    ends: list[int] = []
    locations: list[DocumentLocation] = []
    offset = body_end = 0
    body = [chunk for chunk in sections if chunk.include_in_body]
    auxiliary = [chunk for chunk in sections if not chunk.include_in_body]
    for chunk in (*body, *auxiliary):
        if pieces:
            pieces.append(chunk.separator)
            offset += len(chunk.separator)
        pieces.append(chunk.text)
        if chunk.text:
            starts.append(offset)
            offset += len(chunk.text)
            ends.append(offset)
            locations.append(chunk.location)
        if chunk.include_in_body:
            body_end = offset
    return PreparedDocument("".join(pieces), body_end, tuple(starts), tuple(ends), tuple(locations))


def _read(source: str | PathLike[str] | bytes, limit: int) -> bytes:
    if isinstance(source, bytes):
        content = source
    else:
        path = Path(source)
        try:
            if not stat.S_ISREG(path.stat().st_mode):
                raise ExtractionError(DocumentIssue.READ_FAILED)
            with path.open("rb") as file:
                content = file.read(limit + 1)
        except (OSError, ValueError):
            raise ExtractionError(DocumentIssue.READ_FAILED) from None
    if len(content) > limit:
        raise ExtractionError(DocumentIssue.FILE_TOO_LARGE)
    return content


def _text_chunks(content: bytes, format: DocumentFormat) -> Iterator[Chunk]:
    encoding = "utf-16" if content.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
    text = content.decode(encoding)
    if "\x00" in text:
        raise ExtractionError(DocumentIssue.INVALID_DOCUMENT)
    if format is DocumentFormat.TXT:
        for index, line in enumerate(StringIO(text, newline=None), 1):
            yield Chunk(line, DocumentLocation(DocumentSection.LINE, index), separator="")
    else:
        for row, cells in enumerate(csv.reader(StringIO(text, newline=""), strict=True), 1):
            for column, cell in enumerate(cells, 1):
                yield Chunk(
                    cell, DocumentLocation(DocumentSection.CELL, row, column),
                    separator="\n" if column == 1 else "\t",
                )


def _pdf_chunks(content: bytes, limits: DocumentLimits, max_chars: int) -> Iterator[Chunk]:
    arguments = (
        sys.executable, "-I", "-m", "openllm_shield.documents._pdf_worker",
        str(limits.max_bytes), str(max_chars), str(limits.max_pdf_pages), str(limits.max_sections),
    )
    try:
        result = subprocess.run(
            arguments, input=content, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=limits.pdf_timeout_seconds, check=True,
        )
    except subprocess.TimeoutExpired:
        raise ExtractionError(DocumentIssue.EXTRACTION_TIMEOUT) from None
    payload = json.loads(result.stdout)
    if "issue" in payload:
        raise ExtractionError(DocumentIssue(payload["issue"]))
    for chunk in payload["chunks"]:
        location = chunk["location"]
        location["kind"] = DocumentSection(location["kind"])
        yield Chunk(
            chunk["text"], DocumentLocation(**location),
            chunk["include_in_body"], chunk["separator"],
        )
