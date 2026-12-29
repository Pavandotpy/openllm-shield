"""Google Gemini's native generateContent adapter."""

import re

from ..exceptions import ProviderRequestError, ProviderResponseError
from ._chat import first_object, leading_system, text_response
from ._http import JsonTransport, key_header
from .base import BaseProvider, ChatRequest, ChatResponse, Role


class GeminiProvider(BaseProvider):
    """Translate synchronous text chat to Gemini's native API."""

    def __init__(
        self, *, api_key: str, base_url: str = "https://generativelanguage.googleapis.com/v1beta",
        timeout: float = 30, max_response_bytes: int = 4 * 1024 * 1024,
    ) -> None:
        headers = key_header("x-goog-api-key", api_key)
        if not headers:
            raise ValueError("Gemini requires an API key")
        self._http = JsonTransport(
            base_url, timeout=timeout, max_response_bytes=max_response_bytes, headers=headers
        )

    def chat(self, request: ChatRequest) -> ChatResponse:
        model = request.model.removeprefix("models/")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", model):
            raise ProviderRequestError("invalid Gemini model identifier")
        system, dialogue = leading_system(request)
        payload = {"contents": [
            {"role": "user" if message.role is Role.USER else "model", "parts": [{"text": message.text}]}
            for message in dialogue
        ]}
        if system:
            payload["systemInstruction"] = {"parts": [{"text": text} for text in system]}
        result = self._http.post(f"/models/{model}:generateContent", payload)
        candidate = first_object(result.get("candidates"))
        content = candidate.get("content")
        if (candidate.get("finishReason") not in ("STOP", "MAX_TOKENS")
                or not isinstance(content, dict) or content.get("role") != "model"
                or not isinstance(content.get("parts"), list)):
            raise ProviderResponseError("Gemini returned no usable text response")
        texts = []
        for part in content["parts"]:
            if not isinstance(part, dict):
                raise ProviderResponseError("Gemini returned an invalid part")
            if part.get("thought") is True:
                continue
            if not isinstance(part.get("text"), str) or "functionCall" in part:
                raise ProviderResponseError("Gemini returned unsupported content")
            texts.append(part["text"])
        if not texts:
            raise ProviderResponseError("Gemini returned no assistant text")
        return text_response(result.get("modelVersion", model), "\n".join(texts))
