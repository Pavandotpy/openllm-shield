"""Local secret detection that exposes offsets and rule IDs only."""

import re
from collections.abc import Iterator

from ..models import Category, Finding, Severity, Target

_RULES = (
    (
        "secret.cloud_access_key",
        Severity.HIGH,
        re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    ),
    (
        "secret.token",
        Severity.HIGH,
        re.compile(
            r"(?<!\w)(?:gh[pousr]_[A-Za-z0-9]{20,}"
            r"|github_pat_[A-Za-z0-9_]{20,}"
            r"|sk-[A-Za-z0-9_-]{20,})(?!\w)"
        ),
    ),
    (
        "secret.bearer_token",
        Severity.HIGH,
        re.compile(
            r"\bbearer[ \t]+(?P<value>[a-z0-9._~+/\-]{8,}=*)", re.IGNORECASE
        ),
    ),
    (
        "secret.credential_assignment",
        Severity.HIGH,
        re.compile(
            r"(?<!\w)(?:[a-z0-9]{1,32}[_-]){0,6}"
            r"(?:api[_ -]?key|access[_ -]?token"
            r"|client[_ -]?secret|secret[_ -]?(?:access[_ -]?)?key"
            r"|db[_ -]?password|password|passwd|pwd|token)"
            r"[\"']?[ \t]*(?:=|:)[ \t]*"
            r"(?P<value>\"(?:\\[^\r\n]|[^\"\\\r\n])*(?:\"|\\?(?=\r?$))"
            r"|'(?:\\[^\r\n]|[^'\\\r\n])*(?:'|\\?(?=\r?$))"
            r"|(?!(?:[\"']))[^\s,;}\"']+)",
            re.IGNORECASE | re.MULTILINE,
        ),
    ),
    (
        "secret.database_uri",
        Severity.HIGH,
        re.compile(
            r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?)"
            r"://[^\s:/@<>\"']+:[^\s/@<>\"']+@[^\s<>\"']+",
            re.IGNORECASE,
        ),
    ),
    (
        "secret.private_key",
        Severity.CRITICAL,
        re.compile(
            r"-----BEGIN (?P<label>(?:[A-Z0-9]+ ){0,3}PRIVATE KEY)-----"
            r"[\s\S]*?(?:-----END (?P=label)-----|\Z)"
        ),
    ),
)


class SecretScanner:
    """Recognize selected credentials and private key material."""

    def scan(self, text: str, target: Target) -> Iterator[Finding]:
        """Use value-only spans for assignments and bearer headers."""
        for rule_id, severity, pattern in _RULES:
            for match in pattern.finditer(text):
                span = (
                    match.span("value") if "value" in pattern.groupindex
                    else match.span()
                )
                yield Finding(rule_id, Category.SECRET, severity, *span)
