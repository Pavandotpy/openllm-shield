# Changelog

## 0.6.0 (unreleased)

- Add opt-in CPU inference for local ONNX prompt classifiers, with bounded token windows and model-only review by default.

## 0.5.0 (unreleased)

- Add an optional authenticated FastAPI gateway with bounded JSON requests, server-side routes, and input and output policy enforcement.

## 0.4.0 (unreleased)

- Add synchronous text-chat adapters for cloud and local providers, with bounded HTTP transport and safe response validation.

## 0.3.0 (unreleased)

- Scan TXT, CSV, PDF, and DOCX with the shared Shield pipeline and source-relative findings.
- Inspect selected metadata, hidden text, and links while exposing only policy-checked extracted body text.
- Add bounded extraction, document failure reports, and optional PDF and DOCX dependencies.

## 0.2.0 (unreleased)

- Add synchronous text-chat models, a provider interface, and explicit provider plugin discovery.
- Add scanner registry selection, optional YAML policy validation, and per-scanner diagnostics.
- Explain risk scores with overlap groups and contributing rule IDs.

## 0.1.0 (unreleased)

- Add a provider-independent text scanning SDK with prompt, PII, and secret rules.
- Add overlap-aware risk scoring, span redaction, and configurable release policy.
- Add scanner failure handling, a PowerShell setup guide, and automated tests.
