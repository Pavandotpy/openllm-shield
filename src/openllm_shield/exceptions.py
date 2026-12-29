"""Public errors for configuration and extension setup."""


class PolicyConfigError(ValueError):
    """A YAML policy could not be loaded or validated."""


class RegistryError(ValueError):
    """An extension could not be registered, selected, or loaded."""


class ProviderError(RuntimeError):
    """A provider call failed without exposing request or response content."""


class ProviderRequestError(ProviderError):
    """The request is outside the adapter's supported contract."""


class ProviderTransportError(ProviderError):
    """The provider connection or HTTP request failed."""


class ProviderResponseError(ProviderError):
    """The provider did not return a usable text response."""


class PromptModelError(RuntimeError):
    """The optional local prompt classifier could not load or score text."""
