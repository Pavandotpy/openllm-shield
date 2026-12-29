"""Provider registration and opt-in discovery of installed entry points."""

from importlib.metadata import entry_points

from ..core.registry import Registry
from ..exceptions import RegistryError
from .base import BaseProvider

_ENTRY_POINT_GROUP = "openllm_shield.providers"


class ProviderRegistry(Registry[BaseProvider]):
    """Hold manually registered providers and load selected trusted plugins."""

    def register(self, name: str, extension: BaseProvider) -> None:
        if not isinstance(extension, BaseProvider):
            raise RegistryError("expected a BaseProvider instance")
        super().register(name, extension)

    def discover(self) -> tuple[str, ...]:
        """List installed provider plugin names without importing adapters."""
        try:
            plugins = entry_points(group=_ENTRY_POINT_GROUP)
        except Exception:
            raise RegistryError("provider plugin discovery failed") from None
        return tuple(sorted({plugin.name for plugin in plugins}))

    def load_plugin(self, name: str, **options: object) -> BaseProvider:
        """Import and register a selected entry point factory's provider."""
        self._validate_name(name)
        if name in self._items:
            raise RegistryError("extension name already registered")
        try:
            matches = tuple(entry_points(group=_ENTRY_POINT_GROUP, name=name))
        except Exception:
            raise RegistryError("provider plugin discovery failed") from None
        if len(matches) != 1:
            raise RegistryError("expected exactly one installed provider plugin")
        try:
            provider = matches[0].load()(**options)
        except Exception:
            raise RegistryError("provider plugin could not be loaded") from None
        self.register(name, provider)
        return provider
