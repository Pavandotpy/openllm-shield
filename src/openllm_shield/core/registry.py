"""Explicit, named extension registration shared by scanners and providers."""

import re
from typing import Generic, TypeVar

from ..exceptions import RegistryError

_Plugin = TypeVar("_Plugin")


class Registry(Generic[_Plugin]):
    """Keep named extensions in registration order and reject collisions."""

    def __init__(self) -> None:
        self._items: dict[str, _Plugin] = {}

    @staticmethod
    def _validate_name(name: str) -> None:
        if not isinstance(name, str) or not re.fullmatch(
            r"[a-z][a-z0-9_-]{0,63}", name
        ):
            raise RegistryError("invalid extension name")

    def register(self, name: str, extension: _Plugin) -> None:
        """Register an extension under a unique name."""
        self._validate_name(name)
        if name in self._items:
            raise RegistryError("extension name already registered")
        self._items[name] = extension

    def get(self, name: str) -> _Plugin:
        """Resolve an explicitly registered extension."""
        self._validate_name(name)
        try:
            return self._items[name]
        except KeyError:
            raise RegistryError("extension is not registered") from None

    def names(self) -> tuple[str, ...]:
        """List registered names in selection order."""
        return tuple(self._items)
