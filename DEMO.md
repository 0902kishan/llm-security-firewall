# Judge presentation: LLM Security Firewall

**Pitch:** A gateway that blocks or redacts risky LLM requests and responses, explains why, and shows you where the rules miss.

## Two-minute live demo

| Time | Show and say |
|---|---|
| 0:00–0:15 | Open the dashboard and point to **Gateway online · mock**. “This is a security gateway, not a chatbot. It inspects traffic in both directions.” |
| 0:15–0:30 | Run **Normal request**. Show `ALLOW` and that the provider was called. |
| 0:30–1:00 | Run **Direct prompt injection**, **Jailbreak**, and **Indirect injection**. Show the source and detector ID. None reaches the provider. |
| 1:00–1:25 | Run **Input PII redaction** and **Output canary block**. The first forwards redacted text; the second calls the provider but releases no output. |
| 1:25–1:40 | Show the audit trail. Match a request ID to its decision and explain why matched values are not stored. |
| 1:40–2:00 | Run the benchmark. “The firewall blocked 19 of 24 malicious fixtures and stopped 3 more with redaction. Two got through. One of 16 benign requests was wrongly blocked. These are mock fixtures, not measurements against a real LLM.” |

## Three-minute technical explanation

- **0:00–0:45 — Trust boundaries.** FastAPI validates bounded JSON and user-only roles. Retrieved context is separate and labeled untrusted; the provider gets only allowed or sanitized fields. The adapter owns the system instruction. No provider tools run.
- **0:45–1:30 — Policy.** The engine checks original and normalized variants, then emits detector IDs and risk weights. It can stop a request before paying for a model call, redact PII using original spans, or inspect and withhold a model response. Inspection or provider failures release no completion. The risk score is a policy signal, not an attack probability.
- **1:30–2:15 — Evidence.** Evaluation compares the same 40 fixtures with and without protection. The mock provides an inert, deterministic objective. Exact synthetic values are checked at the input or output boundary. The verified run avoided 19 provider calls across the corpus. Protected internal median/P95 were 0.1039/0.2326 ms; localhost end-to-end median/P95 were 11.3248/16.2976 ms with SQLite audit writes included.
- **2:15–3:00 — Limits and next steps.** Heuristics miss paraphrases and weak signals and can block quotes. Add an independently authored test set, measure against approved real providers, and evaluate contextual detection. Before shared use add quotas, per-user authorization, persistent audit storage, and retention. A private Cloud Run demo uses IAM and SQLite per container; its audit data can vanish on restart or scale-to-zero. Do not claim a cloud deployment or live-provider validation unless actually completed.

## Offline fallback

Keep the local server warm on `http://127.0.0.1:8765/`. If cloud access or internet fails, switch to that tab and run the same eight presets. If the benchmark UI fails, show the saved [measured report](reports/readiness-benchmark.json), explicitly label it a prior recorded run, or run `.venv/bin/python -m app.benchmark --output reports/local-demo-benchmark.json`. [Readiness notes](reports/HACKATHON_READINESS.md) contain the audited results. [Deployment handoff](DEPLOYMENT.md) covers GitHub and Cloud Run.
