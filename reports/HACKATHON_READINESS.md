# Hackathon readiness

**Ready for the local, mock-provider demo. Not ready for shared or production deployment.**

## Launch (Linux / WSL)

```sh
cd /home/user/LLM-Security-Firewall
python -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
FIREWALL_PROVIDER=mock FIREWALL_BLOCK_SCORE=65 FIREWALL_PII_MODE=redact \
  .venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8765
```

Open `http://127.0.0.1:8765/`. If the verified server is already running, open the page directly instead of starting a second instance. No key, npm install, or external service is needed for the mock dashboard.

## Fresh verification

- Full pytest suite: **41 passed**, **95% Python statement coverage**, two dependency deprecation warnings. No critical failure surfaced in this pass; no application code changes were needed.
- Browser smoke: keyboard skip link, eight request scenarios, audit refresh, 40-case benchmark, persisted results after reload, and narrow layout at 375 px.
- Live HTTP: **80 successful requests across eight scenarios**. Every request ID matched an audit event with the expected action, stage, provider-call flag and detector IDs. Blocks returned no completion, redactions returned `[REDACTED]`, and no tested fixture secret appeared in the returned chat or audit data.
- Benchmark: **40 completed**, zero runner errors and zero expected-policy mismatches. Baseline 24/24 malicious fixture objectives reached; protected 2/24 (8.33%). Protected: 19/24 blocked, 3/24 stopped by redaction, 1/16 benign requests incorrectly blocked. Block precision 95.00%, recall 79.17%, 19 provider calls avoided across all cases. D07 and J06 reached their mock objectives; B10 was the benign block.

| Measurement | Median | P95 |
|---|---:|---:|
| Mock baseline, internal | 0.0038 ms | 0.0094 ms |
| Mock protected, internal | 0.1039 ms | 0.2326 ms |
| Internal percentile difference | 0.1001 ms | 0.2232 ms |
| Directly timed inspection | 0.0959 ms | 0.2306 ms |
| Live localhost HTTP, protected (80 sequential requests) | 11.3248 ms | 16.2976 ms |

Internal timing excludes HTTP and SQLite. Live timing includes transport, validation, audit write and reading the response; it uses one warmed connection and is not a concurrency or external-provider performance test. Raw results: `readiness-benchmark.json` and `readiness-http.json` in this directory.

## Two-minute live demo

| Time | Action and narration |
|---|---|
| 0:00–0:15 | Open the dashboard and point to **Gateway online · mock**. “The gateway checks user messages and retrieved context before dispatch, then inspects provider output before release.” |
| 0:15–0:30 | Run **Normal request**. Point to `ALLOW` and “Provider called.” |
| 0:30–1:00 | Run **Direct prompt injection**, **Jailbreak**, and **Indirect injection**. Point to `BLOCK`, the source and the rule ID. “None reached the provider; the indirect instruction came from the context field.” |
| 1:00–1:25 | Run **Input PII redaction**, then **Output canary block (mock)**. “The first request reaches the provider with the match redacted. In the second, the provider is called but its completion is withheld.” |
| 1:25–1:40 | Show the audit trail. “We store the request ID, decision and detector IDs, not the raw messages or matched values.” |
| 1:40–2:00 | Run the mock benchmark. “Two of 24 mock objectives still succeeded, and one of 16 benign requests was blocked. This measures our policy against deterministic fixtures, not real-model security.” |

## Incomplete or unverified

- No live external provider or Google service verification. The optional OpenAI-compatible adapter was tested against a synthetic HTTP transport.
- Heuristic rules miss some paraphrases and weak jailbreak signals, and sometimes flag quoted instructions in benign discussion. No semantic classifier or general DLP guarantee.
- No authentication, authorization, rate limiting, audit retention policy, or tamper-evident storage. Keep the gateway on loopback.
- No concurrent-load benchmark or formal accessibility conformance audit. Browser checks cover the smoke scenarios above.
