# Milestone 6 local prompt classification

The optional `ml` extra runs a published two-label ONNX prompt classifier on CPU. Keep the rule-based prompt scanner enabled. The model adds review evidence for text that enters an LLM prompt, including extracted document text. It uses local files and performs no training or runtime network requests. [ONNX Runtime Python API](https://onnxruntime.ai/docs/api/python/api_summary.html)

## Prepare a local checkpoint

Install the extra and obtain trusted `model.onnx`, `tokenizer.json`, and `config.json` files for a compatible two-label sequence classifier. Protect AI publishes an ONNX export of its DeBERTa prompt-injection detector with labels `SAFE` and `INJECTION`. Its ONNX weights are about 739 MB. Pin and review the exact revision before deployment. [Checkpoint files](https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2/tree/90c9989b1a342275dd0d1a95aad283c04e075671/onnx) · [Model card](https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2)

```powershell
.\.venv\Scripts\python.exe -m pip install -e ".[ml]"
```

```python
from openllm_shield import ModelPromptScanner, OnnxPromptClassifier, ScannerRegistry, Shield

model = OnnxPromptClassifier("path/to/local/checkpoint")
registry = ScannerRegistry.defaults()
registry.register("prompt_ml", ModelPromptScanner(model, threshold=0.90))
shield = Shield(scanner_registry=registry)
result = shield.scan_input("Summarize the meeting agenda.")
print(result.action.value)
```

To enable the same behavior in the gateway, pass this `Shield` instance to `create_app(shield=shield, ...)`. For a smoke test with an existing checkpoint, set `SHIELD_TEST_ONNX_MODEL` to its directory and run `pytest -q tests/scanners/test_prompt_model.py`.

## How scores become decisions

The tokenizer creates up to 512-token windows with a 64-token overlap by default. The classifier validates the ONNX signature, uses the configured positive label to read the two logits, and converts them to a score with softmax. The window's tokenizer offsets map the evidence back to original characters. A finding identifies a scored window. Exact attribution inside it requires a separate method.

Threshold crossings produce the rule `prompt.ml_suspected`. The default policy sends this rule to `REVIEW`. A separate rule-based finding can still make the result `BLOCK`. Use `Policy(rule_actions={"prompt.ml_suspected": ...})` to configure the model rule. Model scores are distinct from Shield's severity-weighted risk score and should be treated as ranking signals. Choose a threshold with local benign and injection examples before using model-only evidence for automatic blocks.

The default budgets are 32,768 characters, 64 token windows, and one ONNX inference thread per session. The scanner applies to input and document scans. Rule-based output checks continue on model replies. A model error or exceeded budget is a scanner failure and uses Shield's configured failure policy. The gateway holds incomplete scans. Evaluate recall, false-positive rates, and latency on representative traffic before enabling the model at a production boundary.
