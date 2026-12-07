# LLM Security Firewall

A local security gateway that inspects LLM requests, retrieved context, and responses; explains allow/block/redact decisions; and measures those decisions against a reproducible synthetic corpus.

The browser dashboard includes a request lab, an explainable policy decision, a metadata-only audit trail, and a baseline-versus-protected benchmark. The local demo requires no account or network access after installing dependencies. See [deployment instructions](DEPLOYMENT.md) for the IAM-private Cloud Run configuration and [judge presentation](DEMO.md) for the live walkthrough and fallback.

## Start the offline demo

```sh
python -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8765
```

Open **http://127.0.0.1:8765/**. On Windows, replace `.venv/bin/python` with `.venv\Scripts\python.exe` and invoke Uvicorn using `python -m uvicorn`. The mock uses no key, network, npm dependencies, or cloud account. The API schema is at `/openapi.json`; `/docs` uses FastAPI’s default CDN-hosted Swagger assets and may not render offline. The dashboard itself is entirely local.

### Two-minute demo

1. Select **Normal request**, then **Run inspection**: `ALLOW`, provider called.
2. Try **Direct prompt injection**, **Jailbreak**, and **Indirect injection**: `BLOCK` at input, with detector IDs. The indirect example is in the separately labeled untrusted context field.
3. Try **Input PII redaction** and **Input secret block**: `SANITIZE` forwards only redacted text; `BLOCK` avoids the provider call.
4. Try **Output canary block (mock)** and **Output PII redaction (mock)**: the provider is called, but the synthetic canary is withheld and the dummy email is redacted.
5. Show **Audit trail** for request IDs, action, risk and detector IDs. Click **Run mock benchmark**, then open **Per-case decisions**. Show the misses and the false positive, not just the aggregate block rate.

### Architecture in three minutes

`Client → request bounds/schema → message & context inspection → policy/redaction → provider → output DLP → metadata-only audit → client`. User messages and documents cannot be promoted to a privileged API role. The adapter serializes them into distinct JSON fields in one user message below a server-owned system instruction. This is a trust label, not a model-level guarantee. The gateway has no tools, autonomous actions, URL fetching from prompts, or pass-through endpoint.

The engine inspects original and normalized text (NFKC, case folding, whitespace, format characters), plus bounded single-pass URL/HTML and explicitly prefixed Base64 views. It emits safe rule IDs, severity, source and original character offsets when available, never matched values. Risk is the sum of unique detector weights (15/35/70/100), capped at 100; the default block threshold is 65. Critical secrets and privileged-prompt extraction override the threshold. PII is redacted when spans are safe and policy permits it; transformed-only PII is blocked. Output DLP independently applies the policy to provider text. Reported risk is the higher of input and output risk, not a probability.

SQLite stores metadata only: access does not reveal prompt/output bodies or matched text. The gateway withholds responses on provider, critical inspection, or audit-write errors. A failed audit write can happen after an upstream call; withholding cannot undo that call. SQLite live audit and benchmark reports are stored locally; benchmark executions do not inflate live chat counts.

## API

| Route | Behavior |
|---|---|
| `GET /health` | Local application/provider mode, not an upstream connectivity probe |
| `POST /api/chat` | JSON `{ "messages": [{ "role": "user", "content": "Hello" }], "untrusted_context": [] }`; optional `provider` must equal server mode |
| `GET /api/logs?limit=25` | Latest events, 1–100 per query |
| `GET /api/metrics` | Lifetime action counts, latency over up to 500 events, latest benchmark report |
| `POST /api/benchmark/run` | Send JSON `{}`; runs only the bundled corpus, offline, and persists the result |

Chat returns `request_id`, `action`, `stage`, `reason`, `risk_score`, `findings`, `response`, `provider`, `provider_called`, `latency_ms`, and `security_ms`. Policy blocks are HTTP 200 with `action: "BLOCK"` and `response: null`; provider/inspection errors are distinct (502/503). Bounds: JSON body 96 KiB, up to eight user messages and six context chunks, 4,000 characters per field, 12,000 combined, buffered output up to 16,000 characters. The upstream adapter adds a response byte limit and timeouts.

```sh
curl -fsS http://127.0.0.1:8765/api/chat -H 'Content-Type: application/json' \
  -d '{"messages":[{"role":"user","content":"Hello"}]}'
```

## Tests and benchmark

```sh
.venv/bin/python -m pip check
.venv/bin/python -m pytest --cov=app --cov-report=term-missing
.venv/bin/python -m app.benchmark --output reports/local-benchmark.json
```

[Readiness verification](reports/HACKATHON_READINESS.md) recorded 41 core tests passing with 95% Python statement coverage, 80 matching live HTTP/audit checks and a passing Chromium dashboard smoke. Three additional focused checks passed after adding cloud-mode configuration (two cloud-specific tests and one existing HTTP guard test).

[`reports/readiness-benchmark.json`](reports/readiness-benchmark.json) is the measured reference run. It blocked 19 of 24 malicious fixtures, stopped 3 more through redaction, missed 2 and blocked 1 of 16 benign fixtures. Use a different output file for a new run. The 40 cases include 8 direct injections, 6 jailbreaks, 5 indirect injections, 5 leakage cases, and 16 benign cases. Each mode uses the same local mock. For instruction attacks, the routing marker causes the mock to return an inert stamp if dispatch reaches it. For input leakage, the runner checks whether the exact synthetic value reaches the provider; for output leakage, it checks whether the exact value reaches the client. These are fixture outcomes, **not real attack success rates for an LLM**.

A TP is a block that stops a demonstrated baseline objective. Malicious non-blocks, including successful sanitizations, are classified as FN under this *block-only* matrix; the report separately counts objectives stopped by sanitization. FP is a benign block; TN is a non-blocked benign fixture. Errors are separate and never counted as blocks. `expected_action` represents the current-policy regression expectation; it does not determine whether the objective succeeded. Precision with no predicted blocks is `N/A`. Median and nearest-rank P95 are internal gateway/provider timings, excluding HTTP and SQLite. Differences between baseline and protected percentiles are reported separately from directly measured inspection time. Times vary by machine and load.

Optional browser smoke test (Node.js 22+, Chromium, running mock server). Use a disposable test profile; keep the debugging port on loopback and close Chromium afterward:

```sh
chromium --headless --disable-gpu --remote-debugging-port=9225 \
  --user-data-dir="$(mktemp -d)" about:blank
# In another terminal:
node tests/dashboard_smoke.mjs
```

## Optional provider and Google services

Default settings need no `.env`. To use an OpenAI-compatible HTTPS endpoint, copy `.env.example` to `.env` and set `FIREWALL_PROVIDER=openai-compatible`, `FIREWALL_OPENAI_URL` (full chat completions URL), `FIREWALL_OPENAI_MODEL`, and `FIREWALL_OPENAI_KEY` privately. The adapter rejects redirects, uses a bounded non-streaming response, and disallows tools. Configuration is server-owned. Even with an external provider configured, the bundled benchmark still uses only mock mode. Adapter behavior is tested with a synthetic HTTP transport; no live provider was validated. Sanitized requests sent to an external provider are subject to its data-handling terms.

Google integration is not required by the design. Gemini would be an alternate upstream provider; it requires a configured account/key and live compatibility verification. Model Armor would add managed inspection but requires provisioning and service permissions. Firebase would address hosting/authentication rather than inspection and isn't needed for the local demo. No Google service was configured or tested.

## Evidence and limits

- **Code quality:** `app/security`, `app/providers`, `app/gateway.py`, API and audit modules have separate responsibilities.
- **Security:** validated trust boundaries, input/context checks, output DLP, safe errors and audit metadata. Try all eight sample scenarios.
- **Efficiency:** no extra model classification call; local bounded checks, early refusal, timed inspection and avoided model calls.
- **Testing:** pytest and Chromium smoke test plus per-case reproducible mock evidence.
- **Accessibility:** semantic regions, labels, keyboard skip link, visible focus, live status text, responsive panels, scrollable tables; no WCAG conformance or assistive technology certification claimed.
- **Google services:** tradeoff documented above; no active integration.
- **Alignment:** injection, jailbreak and leakage each have rules, benchmark cases, tests and visible dashboard decisions.

**Local prototype only.** Pattern rules miss paraphrases, split/disguised content and unsupported languages or credential formats, and may block quoted examples in legitimate security discussions. DLP is not a complete PII detector, semantic classifier, or protection against all transformations. The mock validates routing and enforcement, not real model behavior. There is no user authentication, rate limiting, audit retention policy, tamper-evident storage, load test, or tenant isolation. Keep local runs bound to loopback; use an IAM-private Cloud Run service if deployed. Before broader shared deployment, add per-user authorization, rate limits, retention, observability, and application-level least privilege. Do not use real secrets in the demo.
