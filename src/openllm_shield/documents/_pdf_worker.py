"""Extract PDF text in a short-lived process with private parser output."""

import json
import sys
from collections.abc import Iterator
from dataclasses import asdict
from io import BytesIO

from ._extraction import Chunk, ExtractionError, collect
from .models import DocumentIssue, DocumentLimits, DocumentLocation, DocumentSection

_INFO_FIELDS = (
    "Title", "Author", "Subject", "Keywords", "Creator", "Producer",
    "CreationDate", "ModDate",
)
_STREAM_BYTES = 8 * 1024 * 1024


def _extract(content: bytes, page_limit: int, section_limit: int) -> Iterator[Chunk]:
    try:
        from pypdf import PdfReader, apply_configuration
        from pypdf.errors import LimitReachedError
    except ImportError:
        raise ExtractionError(DocumentIssue.MISSING_DEPENDENCY) from None

    try:
        with apply_configuration(
            maximum_declared_stream_length=_STREAM_BYTES,
            array_based_stream_maximum_output_length=_STREAM_BYTES,
            ascii85_maximum_output_length=_STREAM_BYTES,
            brotli_maximum_output_length=_STREAM_BYTES,
            jbig2_maximum_output_length=_STREAM_BYTES,
            lzw_maximum_output_length=_STREAM_BYTES,
            run_length_maximum_output_length=_STREAM_BYTES,
            zlib_maximum_output_length=_STREAM_BYTES,
            stream_decoding_work_maximum_length=4 * _STREAM_BYTES,
            page_tree_maximum_page_entries=4 * page_limit,
            annotations_maximum_per_page=section_limit,
            jbig2dec_binary=None,
        ):
            reader = PdfReader(
                BytesIO(content), strict=True, xref_stream_maximum_entries=200_000
            )
            if reader.is_encrypted:
                raise ExtractionError(DocumentIssue.ENCRYPTED)
            if len(reader.pages) > page_limit:
                raise ExtractionError(DocumentIssue.EXTRACTION_LIMIT)
            has_text = False
            for index, page in enumerate(reader.pages, 1):
                text = page.extract_text()
                has_text = has_text or bool(text.strip())
                yield Chunk(text, DocumentLocation(DocumentSection.PAGE, index))
                for reference in page.annotations or ():
                    annotation = reference.get_object()
                    if isinstance(contents := annotation.get("/Contents"), str):
                        yield Chunk(
                            contents,
                            DocumentLocation(DocumentSection.METADATA, index, field="annotation"),
                            include_in_body=False,
                        )
                    if annotation.get("/Subtype") == "/Link" and "/A" in annotation:
                        link = annotation["/A"]
                        if link.get("/S") == "/URI" and isinstance(uri := link.get("/URI"), str):
                            yield Chunk(
                                uri, DocumentLocation(DocumentSection.LINK, index),
                                include_in_body=False,
                            )
            if not has_text:
                raise ExtractionError(DocumentIssue.NO_EXTRACTABLE_TEXT)
            metadata = reader.metadata
            if metadata is not None:
                for key in _INFO_FIELDS:
                    if isinstance(value := metadata.get("/" + key), str):
                        yield Chunk(
                            value, DocumentLocation(DocumentSection.METADATA, field=key.lower()),
                            include_in_body=False,
                        )
    except LimitReachedError:
        raise ExtractionError(DocumentIssue.EXTRACTION_LIMIT) from None


def _main() -> None:
    max_bytes, max_chars, max_pages, max_sections = map(int, sys.argv[1:])
    limits = DocumentLimits(
        max_bytes=max_bytes, max_pdf_pages=max_pages, max_sections=max_sections
    )
    output: dict[str, object]
    try:
        content = sys.stdin.buffer.read(max_bytes + 1)
        if len(content) > max_bytes:
            raise ExtractionError(DocumentIssue.FILE_TOO_LARGE)
        chunks = collect(_extract(content, max_pages, max_sections), limits, max_chars)
        output = {"chunks": [asdict(chunk) for chunk in chunks]}
    except ExtractionError as error:
        output = {"issue": error.issue.value}
    except Exception:
        output = {"issue": DocumentIssue.INVALID_DOCUMENT.value}
    sys.stdout.write(json.dumps(output, ensure_ascii=True))


if __name__ == "__main__":
    _main()
