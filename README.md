# OpenLLM Shield

OpenLLM Shield is a provider-agnostic Python SDK for inspecting untrusted text at LLM application boundaries. The base installation uses the Python standard library and scans prompts, complete model responses, and TXT or CSV documents for selected security indicators. PDF and DOCX support is available through an optional extra.

## Install from a checkout

Use Python 3.11 or later. In PowerShell, run these commands from the project root.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\python.exe -m pytest
.\.venv\Scripts\python.exe .\examples\basic_usage.py
```

Use `-m pip install -e .` for the SDK alone. The package is currently a local development build.

## Inspect input and output

```python
from openllm_shield import Action, Shield

shield = Shield()
result = shield.scan_input("Please send the ticket to demo@example.org.")

if result.action in (Action.ALLOW, Action.REDACT):
    assert result.text is not None
    print(result.text)  # Please send the ticket to [REDACTED].
```

Use the returned `result.text` when submitting allowed or redacted content to your model. Call `shield.scan_output(model_text)` before returning a complete response to the application. Forward content only for `ALLOW` and `REDACT`. For `REVIEW` and `BLOCK`, the result holds no text. An application that implements review should control access to the original content separately.

## Scan documents

TXT and CSV work with the base SDK. Install the extra below to scan PDF and DOCX from a checkout.

```powershell
.\.venv\Scripts\python.exe -m pip install -e ".[documents]"
.\.venv\Scripts\python.exe .\examples\scan_document.py
```

```python
from openllm_shield import Action, Shield

report = Shield().scan_document("memo.pdf")
if report.complete and report.action in (Action.ALLOW, Action.REDACT):
    text_for_model = report.text
```

Pass bytes with `format="pdf"` or another supported format when a document comes from an upload. Findings include page, paragraph, line, cell, or metadata locations. Extraction issues block release. Suspicious links default to `REVIEW`. The report provides policy-checked extracted body text for the LLM. See the [document security guide](docs/documents.md) for format coverage, limits, and report fields.

## Configure release policy

The defaults block prompt-injection findings, review suspicious document links, and redact PII and secrets. Rule-specific actions override category actions. When multiple rules match, the most restrictive outcome wins in this order.

| Action | Result text |
| --- | --- |
| `BLOCK` | `None` |
| `REVIEW` | `None` |
| `REDACT` | Text with matching spans replaced by `[REDACTED]` |
| `ALLOW` | Original text |

```python
from openllm_shield import Action, Category, Policy, Shield

shield = Shield(policy=Policy(
    category_actions={Category.SECRET: Action.BLOCK},
    rule_actions={"prompt.role_marker": Action.REVIEW},
    review_threshold=75,
))
```

The optional review threshold adds a `REVIEW` decision when the score reaches the threshold. The score ranges from 0 to 100 and is a heuristic for prioritization. A score of zero means that the pipeline counted no weighted findings. Inspect `result.issues` for incomplete scans. The default policy blocks on scanner failure. `Policy(failure_mode=FailureMode.OPEN)` keeps enforcing findings already collected and can release partially inspected content. Inputs over `max_chars` always block. The defaults cap the input at 32,768 Unicode characters and the collection at 2,048 emitted findings per scan.

### Load a YAML policy

```powershell
.\.venv\Scripts\python.exe -m pip install -e ".[yaml]"
```

```python
from openllm_shield import Shield, load_policy

shield = Shield(policy=load_policy("examples/policy.yaml"))
```

The loader validates fields and rejects duplicate keys. Invalid files raise `PolicyConfigError` during configuration, before scanning starts. The core SDK can run without the YAML extra.

## Extend the SDK

Use `ScannerRegistry` to select trusted scanners by name, `RiskScorer.assess()` to see each scoring contribution, and `result.diagnostics` to identify scanners that hit an operational issue. `BaseProvider` defines a common synchronous text-chat interface for adapters, and `ProviderRegistry` supports explicit registration and discovery of installed provider plugins. See the [extensibility guide](docs/extensibility.md) for examples and the plugin contract.

Provider adapters are available for OpenAI-compatible services, hosted OpenAI, Anthropic, Gemini, Ollama, vLLM, and llama.cpp. Configure the adapter explicitly and surround each call with input and output policy checks. See the [provider guide](docs/providers.md) for setup and verified scope.

## Run an HTTP gateway

The optional `gateway` extra exposes the shared Shield pipeline over an authenticated HTTP endpoint. A server-side route binds a provider and model to an application route name. See the [gateway guide](docs/gateway.md) for setup and response handling.

## Add a local prompt classifier

The optional `ml` extra lets you register a trusted local ONNX checkpoint alongside the prompt rules. Model-only findings default to review. See the [prompt model guide](docs/prompt-model.md) for checkpoint setup, window limits, and threshold evaluation.

## Scope

Prompt rules recognize selected English phrases and role markers. Per-character compatibility folding and removal of Unicode format characters help match some altered text. The PII rules cover common email shapes, NANP and international `+` phone candidates, Luhn-valid payment card candidates, and hyphenated US SSN candidates. Credential rules cover selected token formats, bearer values, credential assignments, database URLs, and private key blocks. Findings can include ordinary text that happens to match a pattern, and novel or differently formatted sensitive content can go undetected. Keep authorization and tool permissions in application code.

The SDK inspects text and supported document formats and can call providers for synchronous text chat. Streaming inspection, persistence, and stronger detection for confidential or unsafe output are future milestones. Read the [foundation guide](docs/foundation.md) for the scan mechanics and deployment considerations.
