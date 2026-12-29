"""Pattern-based personal data detection with candidate validation."""

import re
from collections.abc import Iterator

from ..models import Category, Finding, Severity, Target

_EMAIL = re.compile(
    r"(?<![\w.%+\-])[a-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@"
    r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,10}"
    r"[a-z]{2,63}(?![\w-]|\.[\w-])",
    re.IGNORECASE | re.ASCII,
)
_PHONE = re.compile(
    r"(?<![\w+])(?:\+[1-9](?:[ .-]?[0-9]){7,14}"
    r"|(?:1[ .-]?)?(?:\([2-9][0-9]{2}\)|[2-9][0-9]{2})"
    r"[ .-]?[2-9][0-9]{2}[ .-]?[0-9]{4})(?!\w)"
)
_CARD = re.compile(r"(?<![0-9])(?:[0-9][ -]?){12,18}[0-9](?![0-9])")
_SSN = re.compile(
    r"(?<!\w)(?!000|666|9[0-9]{2})[0-9]{3}"
    r"-(?!00)[0-9]{2}-(?!0000)[0-9]{4}(?!\w)"
)


def _valid_card(candidate: str) -> bool:
    digits = [int(character) for character in candidate if character not in " -"]
    if len(set(digits)) < 2:
        return False
    total = 0
    for index, digit in enumerate(reversed(digits)):
        if index % 2:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


class PiiScanner:
    """Find email, phone, payment card, and US SSN candidates."""

    def scan(self, text: str, target: Target) -> Iterator[Finding]:
        """Report candidate spans without including the personal data."""
        rules = (
            ("pii.email", Severity.MEDIUM, _EMAIL),
            ("pii.phone", Severity.MEDIUM, _PHONE),
            ("pii.us_ssn", Severity.HIGH, _SSN),
        )
        for rule_id, severity, pattern in rules:
            for match in pattern.finditer(text):
                yield Finding(rule_id, Category.PII, severity, *match.span())

        for match in _CARD.finditer(text):
            if _valid_card(match[0]):
                yield Finding(
                    "pii.payment_card", Category.PII, Severity.HIGH, *match.span()
                )
