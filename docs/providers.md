# Milestone 4 provider integrations

The SDK includes HTTP adapters for synchronous text chat. It uses Python's standard library for transport, so the adapters require no vendor Python SDK. Provider selection and credentials belong to trusted application configuration.

| Adapter | Wire API | Default or required base URL |
| --- | --- | --- |
| `OpenAICompatibleProvider` | `POST /chat/completions` | Supply the API root, usually ending in `/v1` |
| `OpenAIProvider` | OpenAI Chat Completions with bearer credentials | `https://api.openai.com/v1` |
| `AnthropicProvider` | `POST /messages` with `x-api-key` and an API version | `https://api.anthropic.com/v1` |
| `GeminiProvider` | `POST /models/{model}:generateContent` with `x-goog-api-key` | `https://generativelanguage.googleapis.com/v1beta` |
| `OllamaProvider` | `POST /api/chat` with streaming disabled | `http://127.0.0.1:11434` |
| `VLLMProvider` | vLLM's OpenAI-compatible chat endpoint | `http://127.0.0.1:8000/v1` |
| `LlamaCppProvider` | llama-server's OpenAI-compatible chat endpoint | `http://127.0.0.1:8080/v1` |

The adapters are tested against local HTTP fixtures based on the published contracts. Validate your selected provider, deployed version, model, and configuration with a live smoke test before enabling it. Streaming, tool calls, structured outputs, and multimodal input are outside this text-chat contract. [OpenAI](https://developers.openai.com/api/reference/resources/chat) · [Anthropic](https://platform.claude.com/docs/en/api/messages/create) · [Gemini](https://ai.google.dev/api/generate-content) · [Ollama](https://docs.ollama.com/api/chat) · [vLLM](https://docs.vllm.ai/en/latest/serving/openai_compatible_server/) · [llama.cpp](https://github.com/ggml-org/llama.cpp/tree/master/tools/server)

## Route allowed text through a configured provider

```python
from openllm_shield import Action, ChatRequest, Message, ProviderRegistry, Role, Shield
from openllm_shield.providers import OllamaProvider

providers = ProviderRegistry()
providers.register("local", OllamaProvider())
shield = Shield()
result = shield.scan_input("Summarize the meeting agenda.")
if result.action in (Action.ALLOW, Action.REDACT) and result.text is not None:
    request = ChatRequest("your-installed-model", [Message(Role.USER, result.text)])
    reply = providers.get("local").chat(request)
    checked = shield.scan_output(reply.text)
    if checked.action in (Action.ALLOW, Action.REDACT):
        print(checked.text)
```

The adapter translates request roles and validates upstream responses. Anthropic and Gemini take a leading system section separately from user and assistant dialogue. Text adapters with separate thinking fields omit those fields. Responses that have no usable text, return tool calls, or are refused raise `ProviderResponseError`. Connection failures and HTTP errors raise `ProviderTransportError` with safe messages. Redirects are disabled, response bytes are bounded, and API key headers require HTTPS except on loopback. Treat configuration, selected models, and registered adapters as application-controlled values. Provider calls are synchronous and the transport timeout applies to blocking I/O.
