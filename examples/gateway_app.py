"""Example gateway routed to a local Ollama model."""

from os import environ

from openllm_shield import ProviderRegistry
from openllm_shield.gateway import GatewayRoute, create_app
from openllm_shield.providers import OllamaProvider

registry = ProviderRegistry()
registry.register("ollama", OllamaProvider())
app = create_app(
    registry=registry,
    routes={"local": GatewayRoute("ollama", environ["SHIELD_OLLAMA_MODEL"])},
    bearer_token=environ["SHIELD_GATEWAY_TOKEN"],
)
