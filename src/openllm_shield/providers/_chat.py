"""Small shared translations for provider text-chat adapters."""

from typing import Any

from ..exceptions import ProviderRequestError, ProviderResponseError
from .base import ChatRequest, ChatResponse, Message, Role


def message_dicts(request: ChatRequest) -> list[dict[str, str]]:
    """Translate messages for APIs that use role/content pairs."""
    return [{"role": message.role.value, "content": message.text} for message in request.messages]


def leading_system(request: ChatRequest) -> tuple[list[str], list[Message]]:
    """Split contiguous system messages for APIs with a separate system field."""
    system = []
    dialogue: list[Message] = []
    for message in request.messages:
        if message.role is Role.SYSTEM:
            if dialogue:
                raise ProviderRequestError("system messages must precede dialogue")
            system.append(message.text)
        else:
            dialogue.append(message)
    if not dialogue:
        raise ProviderRequestError("provider requires a dialogue message")
    return system, dialogue


def first_object(value: object) -> dict[str, Any]:
    """Require the first choice or candidate to be a JSON object."""
    if not isinstance(value, list) or not value or not isinstance(value[0], dict):
        raise ProviderResponseError("provider returned no text candidate")
    return value[0]


def text_response(model: object, text: object) -> ChatResponse:
    """Validate fields before passing a response to the application."""
    if not isinstance(model, str) or not model.strip() or not isinstance(text, str):
        raise ProviderResponseError("provider returned invalid model or text fields")
    return ChatResponse(model, text)


def assistant_response(model: object, message: object) -> ChatResponse:
    """Decode the role/content object shared by two chat wire formats."""
    if (
        not isinstance(message, dict) or message.get("role") != "assistant"
        or message.get("tool_calls") or message.get("function_call") or message.get("refusal")
    ):
        raise ProviderResponseError("provider did not return a plain assistant message")
    return text_response(model, message.get("content"))
