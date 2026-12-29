# Milestone 3 document security

The document API extracts text locally, checks it with the existing scanner and policy pipeline, and maps findings back to source sections. The base package handles TXT and CSV. The `documents` extra adds PDF through `pypdf` and DOCX through `defusedxml` and Python’s ZIP reader. See the [pypdf security limits](https://pypdf.readthedocs.io/en/stable/user/security.html) and [defusedxml documentation](https://github.com/tiran/defusedxml).

## Use the report at the LLM boundary

```python
from openllm_shield import Action, DocumentLimits, Shield

shield = Shield(max_chars=32_768)
report = shield.scan_document(
    b"Topic,Contact\r\nReports,demo@example.org\r\n",
    format="csv",
    limits=DocumentLimits(max_bytes=1_048_576),
)

if report.complete and report.action in (Action.ALLOW, Action.REDACT):
    text_for_model = report.text

for match in report.findings:
    for span in match.spans:
        print(match.finding.rule_id, span.location, span.start, span.end)
```

The email is redacted and reported at record 2, column 2. Locations are one-based. Spans use zero-based, half-open offsets within the extracted section. CSV indices count logical records, including records with line breaks inside quoted cells. A finding can intersect several sections. For instance, an instruction split across two CSV fields may carry spans for both cells.

`complete` means the configured extraction and scanners finished within their supported coverage. `issues` reports document extraction failures. `scan_issues` and `diagnostics` report issues from the regular scanners. Extraction failures always block. Scanner failures use the configured fail-open or fail-closed policy. The example checks `complete` to withhold incomplete results even when fail-open is configured.

## Format coverage

| Format | Extracted body and source locations | Additional inspected content |
| --- | --- | --- |
| TXT | UTF-8 or BOM-marked UTF-16 text, indexed by line. Line endings are normalized to `\n`. | Links in text. |
| CSV | Comma-delimited records in UTF-8 or BOM-marked UTF-16. Standard quoted fields are supported. Releasable text uses tabs between cells and newlines between records. | Links in cells. |
| PDF | Text layer from each page in parser order. | Standard PDF Info properties, annotation contents, and URI link annotations. |
| DOCX | Word document, table, header, and footer paragraphs in extraction order. Text split into formatting runs is joined. | Core, application, and custom properties, link relationships for supported parts, comments, notes, directly marked hidden runs, deleted text, and field instructions. |

HTML, OCR, password-protected documents, embedded file contents, PDF XMP metadata, and inherited Word style visibility are outside this extraction coverage. A wholly textless PDF is blocked with `no_extractable_text`. A PDF with both text and image regions can supply extracted text. Image content requires a separate OCR step. PDF extraction follows the text layer, including text that may be visually hidden. [pypdf text extraction guide](https://pypdf.readthedocs.io/en/stable/user/extract-text.html)

## Design and boundaries

Each extractor emits small sections with source metadata. Shield assembles body sections followed by auxiliary sections and runs the scanners once on that combined input. Risk and policy therefore see the whole document, including its auxiliary content. The release step clips output to the body so metadata, link targets, and separated hidden sections do not flow into the model when policy allows release. A document can have a `REDACT` result with unchanged body text when only auxiliary data matched.

The document link rule runs on all document scans. It flags selected URI schemes, HTTP or HTTPS authorities containing user information, and malformed authorities rejected by the URL parser. The default action for `Category.SUSPICIOUS_LINK` is `REVIEW`, and policies can override it. Link inspection is lexical and performs no network access. For trusted custom scanners, `Target.DOCUMENT` identifies the scan boundary. Keep paths caller-controlled so end users cannot choose arbitrary files on the application host.

By default a document has an 8 MiB file budget, 4,096-section limit, and Shield's 32,768-character aggregate scan limit. PDFs are limited to 128 pages and run in a worker with additional parser limits and a 15-second timeout. DOCX limits include 1,024 ZIP entries, 32 MiB total reported expanded size, and a 4 MiB ceiling per inspected XML part. The DOCX reader rejects DTDs and reads parts without writing them to disk. The PDF worker discards parser diagnostics and reports fixed issue codes. For a gateway that accepts arbitrary public uploads, run parsing behind a separate service boundary with enforced memory, CPU, and request concurrency budgets.

Use `report.text` as the basis for downstream requests. It contains extracted text after policy processing. The API does not rewrite or sanitize the original binary. `repr(report)` omits text. Select fields explicitly for telemetry because dataclass serialization includes permitted text.
