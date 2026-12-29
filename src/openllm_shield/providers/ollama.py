"""Ollama's native non-streaming chat adapter."""

from ..exceptions import ProviderResponseError
from ._chat import assistant_response, message_dicts
from ._http import JsonTransport, key_header
from .base import BaseProvider, ChatRequest, ChatResponse


class OllamaProvider(BaseProvider):
    """Call an Ollama server's native /api/chat endpoint."""

    def __init__(
        self, base_url: str = "http://127.0.0.1:11434", *, api_key: str | None = None,
        timeout: float = 30, max_response_bytes: int = 4 * 1024 * 1024,
    ) -> None:
        self._http = JsonTransport(
            base_url, timeout=timeout, max_response_bytes=max_response_bytes,
            headers=key_header("Authorization", api_key, "Bearer "),
        )

    def chat(self, request: ChatRequest) -> ChatResponse:
        result = self._http.post("/api/chat", {
            "model": request.model, "messages": message_dicts(request), "stream": False,
        })
        if result.get("done") is not True:
            raise ProviderResponseError("Ollama did not return a completed response")
        return assistant_response(result.get("model"), result.get("message"))
