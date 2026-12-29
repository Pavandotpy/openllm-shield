"""Read bounded OOXML parts without unpacking or following relationships."""

import re
from collections.abc import Iterator
from io import BytesIO
from xml.etree.ElementTree import Element
from zipfile import ZipFile

from ._extraction import Chunk, ExtractionError
from .models import DocumentIssue, DocumentLimits, DocumentLocation, DocumentSection

_WORD_NAMESPACE = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
_STRICT_WORD_NAMESPACE = "http://purl.oclc.org/ooxml/wordprocessingml/main"
_BODY = "word/document.xml"
_EXTRA_TEXT = {"word/footnotes.xml", "word/endnotes.xml", "word/comments.xml"}
_HEADER_FOOTER = re.compile(r"word/(?:header|footer)[0-9]*\.xml")
_CORE_FIELDS = {
    "category", "contentStatus", "created", "creator", "description", "identifier",
    "keywords", "language", "lastModifiedBy", "lastPrinted", "modified", "revision",
    "subject", "title", "version",
}
_PROPERTIES = ("core", "app", "custom")


def extract_docx(content: bytes, limits: DocumentLimits) -> Iterator[Chunk]:
    """Read Word body, relationships, and document properties as inert text."""
    try:
        from defusedxml.ElementTree import fromstring
    except ImportError:
        raise ExtractionError(DocumentIssue.MISSING_DEPENDENCY) from None

    with ZipFile(BytesIO(content)) as archive:
        entries = archive.infolist()
        names = {item.filename for item in entries}
        if (
            len(entries) > limits.max_docx_entries
            or sum(item.file_size for item in entries) > limits.max_docx_expanded_bytes
        ):
            raise ExtractionError(DocumentIssue.EXTRACTION_LIMIT)
        if len(names) != len(entries) or {"[Content_Types].xml", _BODY} - names:
            raise ExtractionError(DocumentIssue.INVALID_DOCUMENT)
        if any(item.flag_bits & 1 for item in entries):
            raise ExtractionError(DocumentIssue.ENCRYPTED)

        def read_part(name: str) -> Element:
            maximum = min(limits.max_docx_expanded_bytes, 4 * 1024 * 1024)
            if archive.getinfo(name).file_size > maximum:
                raise ExtractionError(DocumentIssue.EXTRACTION_LIMIT)
            with archive.open(name) as part:
                data = part.read(maximum + 1)
            if len(data) > maximum:
                raise ExtractionError(DocumentIssue.EXTRACTION_LIMIT)
            return fromstring(data, forbid_dtd=True)

        parts = [_BODY, *(sorted(name for name in names if _HEADER_FOOTER.fullmatch(name)))]
        parts.extend(sorted(names & _EXTRA_TEXT))
        for name in parts:
            yield from _word_chunks(read_part(name), name)
            filename = name.removeprefix("word/")
            relationships = f"word/_rels/{filename}.rels"
            if relationships in names:
                for index, relationship in enumerate(read_part(relationships), 1):
                    target = relationship.get("Target")
                    if target and relationship.get("Type", "").endswith("/hyperlink"):
                        yield Chunk(
                            target,
                            DocumentLocation(DocumentSection.LINK, index, part=filename),
                            include_in_body=False,
                        )

        for part_name in _PROPERTIES:
            path = f"docProps/{part_name}.xml"
            if path in names:
                yield from _property_chunks(read_part(path), part_name)


def _word_chunks(root: Element, name: str) -> Iterator[Chunk]:
    namespace = root.tag.partition("}")[0] + "}"
    if namespace not in (f"{{{_WORD_NAMESPACE}}}", f"{{{_STRICT_WORD_NAMESPACE}}}"):
        raise ExtractionError(DocumentIssue.INVALID_DOCUMENT)
    start = root
    if name == _BODY:
        body = root.find(namespace + "body")
        if root.tag != namespace + "document" or body is None:
            raise ExtractionError(DocumentIssue.INVALID_DOCUMENT)
        start = body

    part = name.removeprefix("word/")
    for index, paragraph in enumerate(start.iter(namespace + "p"), 1):
        visible, hidden = _paragraph_text(paragraph, namespace)
        if visible:
            yield Chunk(
                visible, DocumentLocation(DocumentSection.PARAGRAPH, index, part=part),
                include_in_body=name not in _EXTRA_TEXT,
            )
        if hidden:
            yield Chunk(
                hidden, DocumentLocation(DocumentSection.HIDDEN_TEXT, index, part=part),
                include_in_body=False,
            )

    if name == "word/comments.xml":
        for index, comment in enumerate(root.iter(namespace + "comment"), 1):
            for label in ("author", "initials"):
                if value := comment.get(namespace + label):
                    yield Chunk(
                        value,
                        DocumentLocation(DocumentSection.METADATA, index, part=part, field=label),
                        include_in_body=False,
                    )


def _paragraph_text(paragraph: Element, ns: str) -> tuple[str, str]:
    visible: list[str] = []
    hidden: list[str] = []
    stack = [(child, False) for child in reversed(paragraph)]
    while stack:
        node, concealed = stack.pop()
        tag = node.tag.removeprefix(ns)
        if tag == "p":
            # Text boxes can contain their own paragraphs.
            continue
        if tag == "r":
            properties = node.find(ns + "rPr")
            if properties is not None:
                concealed = concealed or any(
                    item.tag in (ns + "vanish", ns + "webHidden", ns + "specVanish")
                    and item.get(ns + "val", "true") not in ("0", "false", "off")
                    for item in properties
                )
        concealed = concealed or tag in {"del", "moveFrom", "delText", "instrText", "delInstrText"}
        destination = hidden if concealed else visible
        if tag in {"t", "delText", "instrText", "delInstrText"}:
            destination.append(node.text or "")
        elif tag == "tab":
            destination.append("\t")
        elif tag in {"br", "cr"}:
            destination.append("\n")
        elif tag == "fldSimple" and (instruction := node.get(ns + "instr")):
            hidden.append(instruction)
        stack.extend((child, concealed) for child in reversed(node))
    return "".join(visible), "".join(hidden)


def _property_chunks(root: Element, part: str) -> Iterator[Chunk]:
    for index, node in enumerate(root, 1):
        tag = node.tag.rsplit("}", 1)[-1]
        label = tag if part == "core" and tag in _CORE_FIELDS else "property"
        values = "\n".join(piece for piece in node.itertext() if piece.strip())
        if part == "custom" and (name := node.get("name")):
            values = f"{name}\n{values}"
        if values:
            yield Chunk(
                values,
                DocumentLocation(DocumentSection.METADATA, index, part=part, field=label),
                include_in_body=False,
            )
