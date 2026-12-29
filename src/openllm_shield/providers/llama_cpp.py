"""Adapter for the llama.cpp OpenAI-compatible server."""

from .openai_compatible import OpenAICompatibleProvider


class LlamaCppProvider(OpenAICompatibleProvider):
    """Use llama-server's text-chat endpoint with its standard local URL."""

    def __init__(
        self, base_url: str = "http://127.0.0.1:8080/v1", *, api_key: str | None = None,
        timeout: float = 30, max_response_bytes: int = 4 * 1024 * 1024,
    ) -> None:
        super().__init__(base_url, api_key=api_key, timeout=timeout,
                         max_response_bytes=max_response_bytes)
