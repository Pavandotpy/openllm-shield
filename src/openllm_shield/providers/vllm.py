"""Adapter for the vLLM OpenAI-compatible chat server."""

from .openai_compatible import OpenAICompatibleProvider


class VLLMProvider(OpenAICompatibleProvider):
    """Use vLLM's text-chat endpoint with its standard local server URL."""

    def __init__(
        self, base_url: str = "http://127.0.0.1:8000/v1", *, api_key: str | None = None,
        timeout: float = 30, max_response_bytes: int = 4 * 1024 * 1024,
    ) -> None:
        super().__init__(base_url, api_key=api_key, timeout=timeout,
                         max_response_bytes=max_response_bytes)
