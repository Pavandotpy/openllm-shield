"""Selection of named scanner instances for Shield."""

from ..core.registry import Registry
from ..exceptions import RegistryError
from .base import Scanner
from .pii import PiiScanner
from .prompt import PromptScanner
from .secrets import SecretScanner


class ScannerRegistry(Registry[Scanner]):
    """Register trusted scanners and select them by name."""

    def register(self, name: str, extension: Scanner) -> None:
        if not callable(getattr(extension, "scan", None)) or isinstance(
            extension, type
        ):
            raise RegistryError("expected a scanner instance")
        super().register(name, extension)

    @classmethod
    def defaults(cls) -> "ScannerRegistry":
        """Create a fresh registry with the standard local scanners."""
        registry = cls()
        registry.register("prompt", PromptScanner())
        registry.register("pii", PiiScanner())
        registry.register("secrets", SecretScanner())
        return registry
