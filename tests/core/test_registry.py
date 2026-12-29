import pytest

from openllm_shield import (
    Action,
    FailureMode,
    Policy,
    RegistryError,
    ScanIssue,
    ScannerDiagnostic,
    ScannerRegistry,
    Shield,
)
from openllm_shield.scanners.pii import PiiScanner


def test_select_scanners_by_name_without_changing_default_shield():
    registry = ScannerRegistry.defaults()
    assert registry.names() == ("prompt", "pii", "secrets")
    text = "Password=synthetic-demo. Contact demo@example.org."
    selected = Shield(scanner_registry=registry, scanner_names=["pii"])
    assert selected.scan_input(text).text == (
        "Password=synthetic-demo. Contact [REDACTED]."
    )
    assert Shield().scan_input(text).text == (
        "Password=[REDACTED] Contact [REDACTED]."
    )


def test_named_configuration_errors_are_reported_at_construction():
    registry = ScannerRegistry.defaults()
    with pytest.raises(RegistryError, match="already registered"):
        registry.register("pii", PiiScanner())
    with pytest.raises(RegistryError, match="expected a scanner instance"):
        registry.register("other", PiiScanner)
    with pytest.raises(RegistryError, match="invalid extension name"):
        registry.register("invalid name", PiiScanner())
    with pytest.raises(RegistryError, match="not registered"):
        Shield(scanner_registry=registry, scanner_names=["unknown"])
    with pytest.raises(RegistryError, match="duplicate names"):
        Shield(scanner_registry=registry, scanner_names=["pii", "pii"])
    with pytest.raises(RegistryError, match="collection"):
        Shield(scanner_names="pii")
    with pytest.raises(RegistryError, match="cannot be combined"):
        Shield(scanners=[PiiScanner()], scanner_registry=registry)


def test_diagnostics_name_individual_failures_without_exception_text(caplog):
    class BrokenScanner:
        def scan(self, text, target):
            raise RuntimeError(text)

    registry = ScannerRegistry.defaults()
    registry.register("first", BrokenScanner())
    registry.register("second", BrokenScanner())
    shield = Shield(
        scanner_registry=registry,
        scanner_names=["first", "pii", "second"],
        policy=Policy(failure_mode=FailureMode.OPEN),
    )
    result = shield.scan_input("demo@example.org")
    assert result.action is Action.REDACT
    assert result.issues == (ScanIssue.SCANNER_FAILED,)
    assert result.diagnostics == (
        ScannerDiagnostic("first", ScanIssue.SCANNER_FAILED),
        ScannerDiagnostic("second", ScanIssue.SCANNER_FAILED),
    )
    assert "demo@example.org" not in repr(result)
    assert caplog.records == []


def test_registry_selection_is_fixed_when_shield_is_created():
    registry = ScannerRegistry()
    shield = Shield(scanner_registry=registry)
    registry.register("pii", PiiScanner())
    assert shield.scan_input("demo@example.org").action is Action.ALLOW
    assert Shield(scanner_registry=registry).scan_input("demo@example.org").action is Action.REDACT
