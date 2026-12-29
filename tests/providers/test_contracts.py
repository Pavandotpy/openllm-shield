import sys
from importlib.metadata import EntryPoint

import pytest

from openllm_shield import (
    BaseProvider,
    ChatRequest,
    ChatResponse,
    Message,
    ProviderRegistry,
    RegistryError,
    Role,
)


def test_chat_contract_copies_messages_and_omits_content_from_repr():
    messages = [Message(Role.USER, "synthetic request")]
    request = ChatRequest("test-model", messages)
    messages.clear()
    assert request.messages == (Message(Role.USER, "synthetic request"),)
    assert "synthetic request" not in repr(request)
    assert "synthetic request" not in repr(request.messages[0])
    assert "synthetic response" not in repr(ChatResponse("test-model", "synthetic response"))


def test_invalid_chat_contracts_fail_early():
    with pytest.raises(TypeError):
        BaseProvider()
    with pytest.raises(TypeError, match="Role and text"):
        Message("user", "demo")
    with pytest.raises(ValueError, match="model identifier"):
        ChatRequest(" ", [Message(Role.USER, "demo")])
    with pytest.raises(ValueError, match="valid message"):
        ChatRequest("test-model", [])
    with pytest.raises(ValueError, match="valid message"):
        ChatRequest("test-model", "demo")
    with pytest.raises(TypeError, match="response text"):
        ChatResponse("test-model", 123)


def test_discover_and_load_an_installed_entry_point(tmp_path, monkeypatch):
    package = tmp_path / "shield_test_plugin.py"
    package.write_text(
        "from openllm_shield import BaseProvider, ChatResponse\n"
        "class FixtureProvider(BaseProvider):\n"
        "    def __init__(self, *, reply):\n"
        "        self.reply = reply\n"
        "    def chat(self, request):\n"
        "        return ChatResponse(request.model, self.reply)\n",
        encoding="utf-8",
    )
    dist = tmp_path / "shield_test_plugin-1.0.dist-info"
    dist.mkdir()
    (dist / "METADATA").write_text("Name: shield-test-plugin\nVersion: 1.0\n", encoding="utf-8")
    (dist / "entry_points.txt").write_text(
        "[openllm_shield.providers]\nfixture = shield_test_plugin:FixtureProvider\n",
        encoding="utf-8",
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    registry = ProviderRegistry()
    assert "fixture" in registry.discover()
    assert "shield_test_plugin" not in sys.modules
    assert registry.names() == ()
    try:
        provider = registry.load_plugin("fixture", reply="synthetic response")
        assert registry.get("fixture") is provider
        assert registry.names() == ("fixture",)
        request = ChatRequest("test-model", (Message(Role.USER, "demo"),))
        assert provider.chat(request) == ChatResponse("test-model", "synthetic response")
        with pytest.raises(RegistryError, match="already registered"):
            registry.load_plugin("fixture")
    finally:
        sys.modules.pop("shield_test_plugin", None)


def test_provider_registry_refuses_invalid_and_ambiguous_plugins(monkeypatch):
    registry = ProviderRegistry()
    with pytest.raises(RegistryError, match="BaseProvider instance"):
        registry.register("fixture", object())
    plugin = EntryPoint("fixture", "missing_fixture_package:Provider", "openllm_shield.providers")
    monkeypatch.setattr("openllm_shield.providers.registry.entry_points", lambda **_: (plugin, plugin))
    with pytest.raises(RegistryError, match="exactly one"):
        registry.load_plugin("fixture")
    monkeypatch.setattr("openllm_shield.providers.registry.entry_points", lambda **_: (plugin,))
    with pytest.raises(RegistryError, match="could not be loaded") as error:
        registry.load_plugin("fixture")
    assert "missing_fixture_package" not in str(error.value)
    assert registry.names() == ()
