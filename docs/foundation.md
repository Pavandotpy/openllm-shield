# Milestone 1 foundation

## Follow a scan through the SDK

1. **`Shield` defines the trust boundary.** `scan_input` and `scan_output` share a pipeline and pass a distinct `Target` to each scanner. The engine checks the character limit before invoking detectors. In an HTTP application, put a separate byte limit before decoding the body.
2. **Scanners report evidence.** Each emits a `Finding` with a constant rule ID, category, severity, and half-open span. Python’s `text[start:end]` uses the same convention, so the redactor can work directly on the original input. Frozen dataclasses make the shared records immutable. With prompt normalization, a parallel list maps normalized character positions back to the original positions, including when a single character expands.
3. **Risk scoring groups evidence.** Two findings at `[2, 8)` and `[5, 10)` contribute the higher severity weight once. A finding starting at `10` contributes separately. This keeps two rules detecting roughly the same text from inflating the score, while preserving both rule IDs for policy decisions.
4. **Policy decides what to release.** The engine selects the strictest applicable action and merges overlapping spans that require redaction before rebuilding text. A scanner error produces a fixed issue code. In fail-open mode, the engine preserves findings it already received, including findings from a generator that raised later. A blocked or held result has `text=None`.

## Add a scanner

`Scanner` is a `typing.Protocol`. Any object with the right `scan` method can be passed to `Shield`. The engine depends on that method signature, which lets the application inject a test double or a trusted organization-specific rule without coupling the engine to the implementation. The interface uses an iterable so a scanner can yield results incrementally and the engine can stop excessive emissions.

```python
from collections.abc import Iterator

from openllm_shield import Category, Finding, Severity, Shield, Target
from openllm_shield.scanners.pii import PiiScanner
from openllm_shield.scanners.prompt import PromptScanner
from openllm_shield.scanners.secrets import SecretScanner


class InternalLabelScanner:
    def scan(self, text: str, target: Target) -> Iterator[Finding]:
        label = "EXAMPLE-INTERNAL-ONLY"
        start = text.find(label)
        while start >= 0:
            end = start + len(label)
            yield Finding("org.internal_label", Category.SECRET, Severity.HIGH, start, end)
            start = text.find(label, end)


shield = Shield(scanners=[
    PromptScanner(), PiiScanner(), SecretScanner(), InternalLabelScanner()
])
```

`scanners=` supplies the whole list. An empty list disables all detection. Use constant rule IDs and original offsets, and keep scanner internals free of raw-content logging. Custom scanners execute in the caller’s process and should be trusted application code. The character and finding budgets do not enforce a custom scanner’s execution time.

## Operate the boundary

Keep input and output scans on the release path. Treat retrieved passages and tool results as untrusted when assembling a prompt. Enforce resource access and tool permissions independently of model decisions. In a production deployment, tune the rules against representative benign traffic with known false positives and a labeled set of blocked cases. Keep fail-closed behavior at sensitive boundaries and record only expected metadata such as action, rule IDs, and issue codes. The result’s `repr` omits `text`, but generic dataclass serialization includes it. Select metadata fields explicitly in telemetry and use restricted access controls for any content retained for review.

The next milestone adds explicit provider request and response contracts, scanner and provider registries, and YAML policy configuration. Both the future SDK adapters and the gateway can call the same `Shield` API at the input and output boundaries.
