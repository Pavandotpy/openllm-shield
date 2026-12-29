# Milestone 2 extensibility

## Configure a scanner pipeline

`ScannerRegistry` maps a name to a scanner instance. `Shield` resolves the selection at construction, so a missing name fails at startup. With names omitted, a registry uses registration order. Supplying `scanner_names` without a registry selects from the built-in registry. Existing applications can continue passing scanner objects directly via `scanners=`.

```python
from openllm_shield import ScannerRegistry, Shield

registry = ScannerRegistry.defaults()
shield = Shield(scanner_registry=registry, scanner_names=("prompt", "pii", "secrets"))
result = shield.scan_output("Contact demo@example.org.")
```

In a gateway, initialize the registry at startup and select the scanners appropriate to each route. Custom instances shared across concurrent requests should be safe for concurrent use. Keep names and rule IDs constant and free of sensitive content.

## Load a policy and explain a decision

Install the optional YAML extra with `python -m pip install -e ".[yaml]"` in the project environment. The [example policy](../examples/policy.yaml) shows the accepted fields. Omitted settings inherit the Python defaults. The loader accepts one UTF-8 mapping of at most 16 KiB and rejects duplicate keys, unknown fields, explicit tags, and anchors or aliases. Treat policy as deployment configuration and fail startup on `PolicyConfigError`.

```python
from openllm_shield import RiskScorer, Shield, load_policy

scorer = RiskScorer()
shield = Shield(policy=load_policy("examples/policy.yaml"), risk_scorer=scorer)
result = shield.scan_input("Contact demo@example.org.")
assessment = scorer.assess(result.findings)

for group in assessment.groups:
    print(group.rule_ids, group.weight)
```

`assess()` groups overlapping spans and explains each contribution with its rule IDs, offsets, and highest severity weight. `raw_score` reports the sum and `score` caps it at 100. `result.diagnostics` attributes scan failures or finding-budget exhaustion to scanner names without exposing exception messages. A score calculated from a scan with issues reflects the findings collected so far.

## Write and register a provider adapter

`BaseProvider` is an abstract base class. An adapter implements `chat(ChatRequest) -> ChatResponse` and translates between the SDK’s types and the external API. `ChatRequest` freezes the ordered conversation, and message text and response text are omitted from `repr`. The application controls when it invokes `Shield` before a provider call and before releasing the provider response.

Register an adapter instance with `ProviderRegistry.register(name, adapter)`. To distribute an adapter as a separate Python package, declare an entry point in that package's `pyproject.toml`.

```toml
[project.entry-points."openllm_shield.providers"]
my_adapter = "my_adapter:create_provider"
```

`discover()` reads installed package metadata without importing adapter modules. `load_plugin("my_adapter", ...)` calls the selected factory and registers its `BaseProvider` instance. A collision or installation with multiple entry points of the same name causes a `RegistryError`. Factory options are passed as keyword arguments. Load only trusted installed plugins because importing the module and calling the factory execute its code in your process.

The common contract covers synchronous text chat. Milestone 4 adds adapter-specific translation and response validation. See the [provider guide](providers.md) for supported APIs and verification scope.
