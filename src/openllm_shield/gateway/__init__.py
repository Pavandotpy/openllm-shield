"""Optional FastAPI security gateway."""

from .app import GatewayRoute, create_app

__all__ = ["GatewayRoute", "create_app"]
