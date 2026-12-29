"""Non-streaming text chat against an OpenAI-compatible API base URL."""

from ..exceptions import ProviderResponseError
from ._chat import assistant_response, first_object, message_dicts
from ._http import JsonTransport, key_header
from .base import BaseProvider, ChatRequest, ChatResponse


class OpenAICompatibleProvider(BaseProvider):
    """Use the Chat Completions text subset of a configured endpoint."""

    def __init__(
        self, base_url: str, *, api_key: str | None = None,
        timeout: float = 30, max_response_bytes: int = 4 * 1024 * 1024,
    ) -> None:
        self._http = JsonTransport(
            base_url, timeout=timeout, max_response_bytes=max_response_bytes,
            headers=key_header("Authorization", api_key, "Bearer "),
        )

    def chat(self, request: ChatRequest) -> ChatResponse:
        result = self._http.post("/chat/completions", {
            "model": request.model, "messages": message_dicts(request), "stream": False,
        })
        choice = first_object(result.get("choices"))
        if choice.get("finish_reason") not in ("stop", "length"):
            raise ProviderResponseError("provider did not finish with a text response")
        return assistant_response(result.get("model"), choice.get("message"))
