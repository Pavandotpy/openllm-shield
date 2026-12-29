"""Authenticated HTTP boundary for complete text requests and responses."""

import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from secrets import compare_digest

try:
    from fastapi import FastAPI, HTTPException, Request
    from starlette.concurrency import run_in_threadpool
    from starlette.requests import ClientDisconnect
except ModuleNotFoundError as error:
    if error.name != "fastapi":
        raise
    raise ImportError("the gateway requires the openllm-shield[gateway] extra") from None

from ..engine import Shield
from ..models import Action, ScanIssue, ScanResult
from ..providers import BaseProvider, ChatRequest, ChatResponse, Message, ProviderRegistry, Role


@dataclass(frozen=True, slots=True)
class GatewayRoute:
    """Bind one public route name to trusted provider and model settings."""

    provider: str
    model: str
    system_prompt: str | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.provider, str) or not self.provider.strip():
            raise ValueError("a gateway route requires a provider name")
        if not isinstance(self.model, str) or not self.model.strip():
            raise ValueError("a gateway route requires a model name")
        if self.system_prompt is not None and not isinstance(self.system_prompt, str):
            raise TypeError("gateway system prompt must be text")


def create_app(
    *, registry: ProviderRegistry, routes: Mapping[str, GatewayRoute],
    bearer_token: str, shield: Shield | None = None, max_body_bytes: int = 65_536,
) -> FastAPI:
    """Create a gateway using explicit server-side routes and authentication."""
    if (not isinstance(bearer_token, str) or not bearer_token
            or any(not 33 <= ord(c) <= 126 for c in bearer_token)):
        raise ValueError("gateway bearer token must be nonempty printable ASCII")
    if type(max_body_bytes) is not int or max_body_bytes < 1:
        raise ValueError("gateway body limit must be a positive integer")
    if not routes:
        raise ValueError("configure at least one gateway route")
    bindings: dict[str, tuple[GatewayRoute, BaseProvider]] = {}
    for name, route in routes.items():
        if not isinstance(name, str) or not name.strip() or not isinstance(route, GatewayRoute):
            raise ValueError("gateway routes must map nonempty names to GatewayRoute values")
        bindings[name] = (route, registry.get(route.provider))

    scanner = Shield() if shield is None else shield
    token = bearer_token.encode("ascii")
    app = FastAPI(title="OpenLLM Shield Gateway")

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/v1/chat")
    async def chat(request: Request) -> dict[str, str]:
        scheme, _, credential = request.headers.get("authorization", "").partition(" ")
        if scheme.lower() != "bearer" or not credential.isascii() or not compare_digest(
            credential.encode("ascii"), token
        ):
            raise HTTPException(401, detail={"code": "unauthorized"}, headers={"WWW-Authenticate": "Bearer"})

        payload = await _read_payload(request, max_body_bytes)
        if (
            not isinstance(payload, dict) or payload.keys() != {"route", "text"}
            or not isinstance(payload["route"], str) or not isinstance(payload["text"], str)
        ):
            raise HTTPException(422, detail={"code": "invalid_chat_request"})
        route_name = payload["route"]
        if route_name not in bindings:
            raise HTTPException(404, detail={"code": "unknown_route"})
        route, provider = bindings[route_name]
        text = await run_in_threadpool(_checked_chat, scanner, route, provider, payload["text"])
        return {"route": route_name, "text": text}

    return app


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate JSON field")
    return fields


async def _read_payload(request: Request, limit: int) -> object:
    content_type = request.headers.get("content-type", "").partition(";")[0].strip().lower()
    if content_type != "application/json":
        raise HTTPException(415, detail={"code": "expected_json"})

    declared_length = request.headers.get("content-length")
    if declared_length is not None:
        try:
            if not declared_length.isdecimal():
                raise ValueError("invalid content length")
            length = int(declared_length)
        except ValueError:
            raise HTTPException(400, detail={"code": "invalid_content_length"}) from None
        if length > limit:
            raise HTTPException(413, detail={"code": "body_too_large"})

    body = bytearray()
    try:
        async for chunk in request.stream():
            if len(body) + len(chunk) > limit:
                raise HTTPException(413, detail={"code": "body_too_large"})
            body.extend(chunk)
        return json.loads(body.decode("utf-8"), object_pairs_hook=_unique_fields)
    except (ClientDisconnect, ValueError, RecursionError):
        raise HTTPException(400, detail={"code": "invalid_json"}) from None


def _release(result: ScanResult, stage: str) -> str:
    if result.issues:
        if stage == "input" and ScanIssue.INPUT_TOO_LARGE in result.issues:
            raise HTTPException(413, detail={"code": "input_too_large"})
        raise HTTPException(503, detail={"code": f"{stage}_scan_incomplete"})
    if result.action is Action.REVIEW:
        raise HTTPException(409, detail={"code": f"{stage}_review"})
    if result.action is Action.BLOCK or result.text is None:
        raise HTTPException(403, detail={"code": f"{stage}_blocked"})
    return result.text


def _inspect(scan: Callable[[str], ScanResult], text: str, stage: str) -> str:
    try:
        result = scan(text)
    except Exception:
        raise HTTPException(503, detail={"code": f"{stage}_scan_incomplete"}) from None
    return _release(result, stage)


def _checked_chat(shield: Shield, route: GatewayRoute, provider: BaseProvider, text: str) -> str:
    clean_input = _inspect(shield.scan_input, text, "input")
    messages = [Message(Role.USER, clean_input)]
    if route.system_prompt is not None:
        messages.insert(0, Message(Role.SYSTEM, route.system_prompt))
    try:
        response = provider.chat(ChatRequest(route.model, messages))
    except Exception:
        # A provider plugin may include prompt or credential data in exceptions.
        raise HTTPException(502, detail={"code": "provider_error"}) from None
    if not isinstance(response, ChatResponse):
        raise HTTPException(502, detail={"code": "provider_error"})
    return _inspect(shield.scan_output, response.text, "output")
