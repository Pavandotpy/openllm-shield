"""Anthropic's native Messages adapter."""

from ..exceptions import ProviderResponseError
from ._chat import leading_system, text_response
from ._http import JsonTransport, key_header
from .base import BaseProvider, ChatRequest, ChatResponse


class AnthropicProvider(BaseProvider):
    """Translate complete text requests to the versioned Messages API."""

    def __init__(
        self, *, api_key: str, base_url: str = "https://api.anthropic.com/v1",
        max_tokens: int = 1024, timeout: float = 30,
        max_response_bytes: int = 4 * 1024 * 1024,
    ) -> None:
        headers = key_header("x-api-key", api_key)
        if not headers or type(max_tokens) is not int or max_tokens < 1:
            raise ValueError("Anthropic requires an API key and a positive token limit")
        headers["anthropic-version"] = "2023-06-01"
        self._max_tokens = max_tokens
        self._http = JsonTransport(
            base_url, timeout=timeout, max_response_bytes=max_response_bytes, headers=headers
        )

    def chat(self, request: ChatRequest) -> ChatResponse:
        system, dialogue = leading_system(request)
        payload = {
            "model": request.model, "max_tokens": self._max_tokens, "stream": False,
            "messages": [{"role": message.role.value, "content": message.text} for message in dialogue],
        }
        if system:
            payload["system"] = [{"type": "text", "text": text} for text in system]
        result = self._http.post("/messages", payload)
        blocks = result.get("content")
        if (result.get("role") != "assistant" or result.get("stop_reason") not in
                ("end_turn", "max_tokens", "stop_sequence") or not isinstance(blocks, list)):
            raise ProviderResponseError("Anthropic returned no usable text response")
        parts = []
        for block in blocks:
            if not isinstance(block, dict):
                raise ProviderResponseError("Anthropic returned an invalid content block")
            if block.get("type") in ("thinking", "redacted_thinking"):
                continue
            if block.get("type") != "text" or not isinstance(block.get("text"), str):
                raise ProviderResponseError("Anthropic returned unsupported content")
            parts.append(block["text"])
        if not parts:
            raise ProviderResponseError("Anthropic returned no assistant text")
        return text_response(result.get("model"), "\n".join(parts))
