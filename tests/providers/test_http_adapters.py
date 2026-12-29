import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

import pytest

from openllm_shield import ChatRequest, Message, ProviderRequestError, ProviderResponseError
from openllm_shield import ProviderTransportError, Role
from openllm_shield.providers import (
    AnthropicProvider, GeminiProvider, LlamaCppProvider, OllamaProvider,
    OpenAICompatibleProvider, OpenAIProvider, VLLMProvider,
)

_REQUEST = ChatRequest("fixture-model", [
    Message(Role.SYSTEM, "Guide"), Message(Role.USER, "Sample request"),
])
_OPENAI_REPLY = {
    "model": "served-model",
    "choices": [{"finish_reason": "stop", "message": {"role": "assistant", "content": "Answer"}}],
}


@pytest.fixture
def http_endpoint():
    captured = []
    reply = {"status": 200, "headers": {}, "body": _OPENAI_REPLY}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            data = self.rfile.read(int(self.headers["Content-Length"]))
            captured.append((self.path, dict(self.headers.items()), json.loads(data)))
            body = reply["body"]
            encoded = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(reply["status"])
            for key, value in reply["headers"].items():
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def log_message(self, format, *args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": .02}, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}", reply, captured
        finally:
            server.shutdown()
            thread.join()


@pytest.mark.parametrize(
    "adapter", [OpenAICompatibleProvider, OpenAIProvider, VLLMProvider, LlamaCppProvider]
)
def test_openai_compatible_wire_contract(http_endpoint, adapter):
    url, _, captured = http_endpoint
    response = adapter(base_url=url + "/v1", api_key="fixture-key").chat(_REQUEST)
    path, headers, payload = captured[0]
    assert path == "/v1/chat/completions"
    assert headers["Authorization"] == "Bearer fixture-key"
    assert payload == {"model": "fixture-model", "stream": False, "messages": [
        {"role": "system", "content": "Guide"}, {"role": "user", "content": "Sample request"},
    ]}
    assert response.model == "served-model" and response.text == "Answer"


def test_native_anthropic_contract(http_endpoint):
    url, reply, captured = http_endpoint
    reply["body"] = {"model": "served-model", "role": "assistant", "stop_reason": "end_turn",
                     "content": [{"type": "thinking", "thinking": "internal"},
                                 {"type": "text", "text": "Answer"}]}
    response = AnthropicProvider(base_url=url + "/v1", api_key="fixture-key").chat(_REQUEST)
    path, headers, payload = captured[0]
    headers = {key.lower(): value for key, value in headers.items()}
    assert path == "/v1/messages"
    assert headers["x-api-key"] == "fixture-key" and headers["anthropic-version"] == "2023-06-01"
    assert payload["system"] == [{"type": "text", "text": "Guide"}]
    assert payload["messages"] == [{"role": "user", "content": "Sample request"}]
    assert payload["max_tokens"] == 1024 and payload["stream"] is False
    assert response.text == "Answer"


def test_native_gemini_contract(http_endpoint):
    url, reply, captured = http_endpoint
    reply["body"] = {"modelVersion": "served-model", "candidates": [{"finishReason": "STOP",
        "content": {"role": "model", "parts": [{"thought": True, "text": "internal"}, {"text": "Answer"}]}}]}
    request = ChatRequest("models/fixture-model", [*_REQUEST.messages, Message(Role.ASSISTANT, "Earlier")])
    response = GeminiProvider(base_url=url + "/v1beta", api_key="fixture-key").chat(request)
    path, headers, payload = captured[0]
    assert path == "/v1beta/models/fixture-model:generateContent"
    assert {key.lower(): value for key, value in headers.items()}["x-goog-api-key"] == "fixture-key"
    assert payload["systemInstruction"] == {"parts": [{"text": "Guide"}]}
    assert payload["contents"] == [{"role": "user", "parts": [{"text": "Sample request"}]},
                                   {"role": "model", "parts": [{"text": "Earlier"}]}]
    assert response.text == "Answer" and response.model == "served-model"


def test_native_ollama_contract(http_endpoint):
    url, reply, captured = http_endpoint
    reply["body"] = {"model": "fixture-model", "done": True,
                     "message": {"role": "assistant", "content": "Answer", "thinking": "internal"}}
    assert OllamaProvider(url).chat(_REQUEST).text == "Answer"
    path, _, payload = captured[0]
    assert path == "/api/chat" and payload["stream"] is False
    assert payload["messages"][0] == {"role": "system", "content": "Guide"}


@pytest.mark.parametrize("body", [b"fixture invalid json", [], {"choices": []},
    {"choices": [{"finish_reason": {}, "message": {}}]},
    {"choices": [{"finish_reason": "tool_calls", "message": {"role": "assistant", "content": ""}}]},
])
def test_invalid_provider_payloads_raise_safe_errors(http_endpoint, body):
    url, reply, _ = http_endpoint
    reply["body"] = body
    with pytest.raises(ProviderResponseError) as error:
        OpenAICompatibleProvider(url).chat(_REQUEST)
    assert "fixture invalid json" not in str(error.value)


def test_transport_refuses_redirects_and_limits_response_bytes(http_endpoint):
    url, reply, captured = http_endpoint
    provider = OpenAICompatibleProvider(url, api_key="fixture-key", max_response_bytes=5)
    reply["status"] = 307
    reply["headers"] = {"Location": url + "/different"}
    with pytest.raises(ProviderTransportError, match="HTTP 307"):
        provider.chat(_REQUEST)
    assert len(captured) == 1
    reply["status"] = 200
    with pytest.raises(ProviderResponseError, match="byte limit"):
        provider.chat(_REQUEST)


def test_invalid_configuration_and_unsupported_system_order_fail_before_network(http_endpoint):
    url, _, captured = http_endpoint
    with pytest.raises(ValueError, match="HTTPS"):
        OpenAICompatibleProvider("http://example.org/v1", api_key="fixture-key")
    with pytest.raises(ValueError, match="invalid provider base URL"):
        OpenAICompatibleProvider("https://user@example.org/v1")
    with pytest.raises(ProviderRequestError, match="precede dialogue"):
        AnthropicProvider(base_url=url, api_key="fixture-key").chat(
            ChatRequest("fixture-model", tuple(reversed(_REQUEST.messages)))
        )
    with pytest.raises(ProviderRequestError, match="model identifier"):
        GeminiProvider(base_url=url, api_key="fixture-key").chat(
            ChatRequest("invalid/fixture", _REQUEST.messages)
        )
    assert captured == []
