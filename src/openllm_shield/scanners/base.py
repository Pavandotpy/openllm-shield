"""Extension contract for detectors."""

from collections.abc import Iterable
from typing import Protocol

from ..models import Finding, Target


class Scanner(Protocol):
    """Implement this method to supply findings to the Shield pipeline."""

    def scan(self, text: str, target: Target) -> Iterable[Finding]:
        """Yield findings with original offsets and constant, data-free IDs."""
        ...
