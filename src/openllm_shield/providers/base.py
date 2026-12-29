"""Provider-neutral contracts for synchronous text chat."""

from abc import ABC, abstractmethod
from collections.abc import Sequence
from dataclasses import dataclass, field
from enum import StrEnum


class Role(StrEnum):
    """Roles in the common text chat request."""

    SYSTEM = "system"
    USER = "user"
    ASSISTANT = "assistant"


@dataclass(frozen=True, slots=True)
class Message:
    """One text message in a conversation."""

    role: Role
    text: str = field(repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.role, Role) or not isinstance(self.text, str):
            raise TypeError("message requires a Role and text string")


@dataclass(frozen=True, slots=True)
class ChatRequest:
    """An ordered conversation and the adapter's model identifier."""

    model: str
    messages: Sequence[Message] = field(repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.model, str) or not self.model.strip():
            raise ValueError("request requires a model identifier")
        if not isinstance(self.messages, Sequence):
            raise TypeError("messages must be a sequence")
        messages = tuple(self.messages)
        if not messages or any(not isinstance(item, Message) for item in messages):
            raise ValueError("request requires at least one valid message")
        object.__setattr__(self, "messages", messages)


@dataclass(frozen=True, slots=True)
class ChatResponse:
    """The text and model identifier returned to the caller by an adapter."""

    model: str
    text: str = field(repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.model, str) or not self.model.strip():
            raise ValueError("response requires a model identifier")
        if not isinstance(self.text, str):
            raise TypeError("response text must be a string")


class BaseProvider(ABC):
    """Translate between the common chat contract and a provider's API."""

    @abstractmethod
    def chat(self, request: ChatRequest) -> ChatResponse:
        """Return one completed text response for the supplied conversation."""
        raise NotImplementedError
