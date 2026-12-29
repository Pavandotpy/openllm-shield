"""OpenAI's hosted Chat Completions adapter."""

from .openai_compatible import OpenAICompatibleProvider


class OpenAIProvider(OpenAICompatibleProvider):
    """Use the hosted API with an explicit OpenAI credential."""

    def __init__(
        self, *, api_key: str, base_url: str = "https://api.openai.com/v1",
        timeout: float = 30, max_response_bytes: int = 4 * 1024 * 1024,
    ) -> None:
        if api_key is None:
            raise ValueError("OpenAI requires an API key")
        super().__init__(base_url, api_key=api_key, timeout=timeout,
                         max_response_bytes=max_response_bytes)
