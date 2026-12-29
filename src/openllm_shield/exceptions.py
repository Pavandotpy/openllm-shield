"""Public errors for configuration and extension setup."""


class PolicyConfigError(ValueError):
    """A YAML policy could not be loaded or validated."""


class RegistryError(ValueError):
    """An extension could not be registered, selected, or loaded."""
