"""Bounded HTTP transport for explicitly configured provider endpoints."""

import json
import math
from contextlib import suppress
from http.client import HTTPException
from typing import Any
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from ..exceptions import ProviderRequestError, ProviderResponseError, ProviderTransportError


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class JsonTransport:
    """POST JSON without automatically forwarding credentials on redirects."""

    def __init__(
        self, base_url: str, *, timeout: float, max_response_bytes: int,
        headers: dict[str, str] | None = None,
    ) -> None:
        try:
            url = urlsplit(base_url)
            url.port  # Validate the port before constructing any request.
        except ValueError:
            raise ValueError("invalid provider base URL") from None
        if (
            url.scheme not in {"https", "http"} or not url.hostname
            or url.username is not None or url.password is not None
            or url.query or url.fragment or any(c.isspace() for c in base_url)
        ):
            raise ValueError("invalid provider base URL")
        if headers and url.scheme == "http" and url.hostname not in {
            "localhost", "127.0.0.1", "::1"
        }:
            raise ValueError("provider credentials require HTTPS outside loopback")
        if type(timeout) not in (int, float) or not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("provider timeout must be a positive finite number")
        if type(max_response_bytes) is not int or max_response_bytes < 1:
            raise ValueError("provider response limit must be a positive integer")
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout
        self._limit = max_response_bytes
        self._headers = {"Content-Type": "application/json", "Accept": "application/json"}
        self._headers.update(headers or {})
        self._opener = build_opener(_NoRedirect())

    def post(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        """Return a JSON object while withholding any raw upstream errors."""
        try:
            data = json.dumps(payload, allow_nan=False).encode("utf-8")
        except (TypeError, ValueError):
            raise ProviderRequestError("provider request could not be serialized") from None
        request = Request(self._base_url + path, data, self._headers, method="POST")
        try:
            with self._opener.open(request, timeout=self._timeout) as response:
                content = response.read(self._limit + 1)
        except HTTPError as error:
            with suppress(OSError):
                error.close()
            raise ProviderTransportError(f"provider returned HTTP {error.code}") from None
        except (OSError, ValueError, HTTPException):
            raise ProviderTransportError("provider connection failed") from None
        if len(content) > self._limit:
            raise ProviderResponseError("provider response exceeds the byte limit")
        try:
            decoded = json.loads(content)
        except (ValueError, UnicodeError, RecursionError):
            raise ProviderResponseError("provider returned invalid JSON") from None
        if not isinstance(decoded, dict):
            raise ProviderResponseError("provider returned an invalid response object")
        return decoded


def key_header(name: str, key: str | None, prefix: str = "") -> dict[str, str]:
    """Construct an optional credential header without echoing invalid values."""
    if key is None:
        return {}
    if not isinstance(key, str) or not key or any(not 33 <= ord(c) <= 126 for c in key):
        raise ValueError("invalid provider API key")
    return {name: prefix + key}
