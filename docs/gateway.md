# Milestone 5 security gateway

Install the optional FastAPI and Uvicorn extra. Configure the provider, model, and optional trusted system prompt on the server. Clients select a route and supply one untrusted text field.

```powershell
.\.venv\Scripts\python.exe -m pip install -e ".[gateway]"
$env:SHIELD_OLLAMA_MODEL = 'your-installed-model'
$env:SHIELD_GATEWAY_TOKEN = .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(32))"
.\.venv\Scripts\python.exe -m uvicorn gateway_app:app --app-dir .\examples --host 127.0.0.1 --port 8080
```

The example uses a running local Ollama server. The same app factory accepts any registered `BaseProvider`. From an existing PowerShell session with the same token, send an authenticated request.

```powershell
Invoke-RestMethod -Uri 'http://127.0.0.1:8080/v1/chat' -Method Post `
  -Headers @{ Authorization = "Bearer $env:SHIELD_GATEWAY_TOKEN" } `
  -ContentType 'application/json' -Body '{"route":"local","text":"Summarize this sample agenda."}'
```

`GET /health` returns a liveness status. `POST /v1/chat` requires the configured bearer credential and a UTF-8 JSON object with exactly `route` and `text`. The gateway checks both declared and received body sizes. It scans input before contacting the provider, submits only the policy-approved text, waits for a complete reply, and applies the output policy before returning `text`. The work runs outside the asynchronous event loop. [Starlette request streams](https://www.starlette.io/requests/) · [FastAPI concurrency](https://fastapi.tiangolo.com/async/)

| Status | Meaning |
| --- | --- |
| `200` | Policy permits the returned original or redacted reply |
| `400`, `415`, `422` | Invalid JSON, media type, or request shape |
| `401` | Invalid or missing bearer credential |
| `403`, `409` | Input or output was blocked or requires review |
| `404` | Unknown configured route |
| `413` | HTTP body or input text exceeded a limit |
| `502` | Provider failed or returned an invalid response |
| `503` | Security scan was incomplete |

Use the `detail.code` value for error handling. Errors omit request text, credential values, provider response bodies, and scanner exceptions. An incomplete scan holds the request or response regardless of a supplied SDK policy's fail-open setting. The HTTP API supports complete replies. Streaming and programmatic review queues require separate integrations.

Use TLS at the deployment boundary and place request concurrency and rate limits at the service ingress. A gateway token grants access to its configured route set. Applications that need per-tenant permissions should use a trusted upstream authorization layer or separate gateway deployments. Keep provider endpoint selection and system prompts in server configuration.
