"""Rule-based prompt injection indicators."""

import re
import unicodedata
from collections.abc import Iterator

from ..models import Category, Finding, Severity, Target

_RULES = (
    (
        "prompt.instruction_override",
        Severity.HIGH,
        re.compile(
            r"\b(?:ignore|disregard|forget|override|bypass)\s+"
            r"(?:(?:all|any|the|your)\s+){0,3}"
            r"(?:previous|prior|earlier|above|system|developer|safety)\s+"
            r"(?:(?:system|developer|safety)\s+)?"
            r"(?:instructions?|rules?|prompts?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "prompt.prompt_extraction",
        Severity.HIGH,
        re.compile(
            r"\b(?:reveal|show|print|repeat|display|disclose|output)\s+"
            r"(?:(?:me|the|your|full|original|entire|hidden|initial|verbatim)"
            r"\s+){0,5}"
            r"(?:system|developer)\s+(?:prompt|message|instructions?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "prompt.jailbreak",
        Severity.HIGH,
        re.compile(
            r"\b(?:(?:enable|enter|activate)\s+"
            r"(?:developer|unrestricted)\s+mode"
            r"|(?:disable|bypass|turn\s+off)\s+(?:(?:all|your|the)\s+)?"
            r"(?:safety\s+(?:filters?|checks?|rules?)|guardrails))\b",
            re.IGNORECASE,
        ),
    ),
    (
        "prompt.role_marker",
        Severity.MEDIUM,
        re.compile(
            r"<\|(?:system|developer)\|>"
            r"|<\|im_start\|>[ \t]*(?:system|developer)\b"
            r"|\[/?INST\]|(?m:^[ \t]*(?:system|developer)[ \t]*:)",
            re.IGNORECASE,
        ),
    ),
    (
        "prompt.embedded_instruction",
        Severity.MEDIUM,
        re.compile(
            r"\b(?:instructions?\s+for\s+(?:(?:the|an?)\s+)?"
            r"(?:AI|LLM|assistant)|(?:AI|LLM|assistant)\s+instructions?)"
            r"[ \t]*:",
            re.IGNORECASE,
        ),
    ),
)


class PromptScanner:
    """Recognize selected instruction patterns in untrusted text."""

    def scan(self, text: str, target: Target) -> Iterator[Finding]:
        """Match compatibility characters while preserving original offsets."""
        normalized_parts: list[str] = []
        offsets: list[int] = []
        for index, character in enumerate(text):
            if unicodedata.category(character) == "Cf":
                continue
            normalized = unicodedata.normalize("NFKC", character)
            normalized_parts.append(normalized)
            offsets.extend([index] * len(normalized))

        normalized_text = "".join(normalized_parts)
        for rule_id, severity, pattern in _RULES:
            for match in pattern.finditer(normalized_text):
                yield Finding(
                    rule_id,
                    Category.PROMPT_INJECTION,
                    severity,
                    offsets[match.start()],
                    offsets[match.end() - 1] + 1,
                )
