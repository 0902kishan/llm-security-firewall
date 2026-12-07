# LLM Security Firewall — Four-Hour Research and Build Plan

**Companion specification:** `MASTER_PROMPT.md`
**Hard deadline:** 240 minutes total, including research, implementation, testing, debugging and presentation.
**Status:** This is an implementation plan, not evidence that the application or benchmark has already been built or run.

## 1. Executive recommendation

Build a small **FastAPI security gateway** that sits between a client application and an LLM provider. It should accept a chat-style request, inspect user messages and explicitly supplied untrusted context, make a documented policy decision, forward only approved/sanitized requests to a provider, inspect the provider response, and write a redacted audit record.

Use a **deterministic, layered first version**: input normalization and size limits; focused detectors for prompt-injection/jailbreak patterns, secrets and PII; a transparent risk score and policy engine; an output DLP scan; a mock provider; and a simple dashboard. Add one real OpenAI-compatible provider only after the mock path works. Do not depend on a second LLM call to make the firewall appear intelligent.

This is the shortest credible route to a demonstrable product under four hours. It does not make prompt injection impossible; it gives measurable, explainable controls and makes residual limitations visible.

## 2. Important research findings

- Prompt injection can arrive directly in a user message or indirectly through retrieved documents, pasted content, tool output or other untrusted context. The gateway must inspect these sources separately rather than treating all text as trusted instructions.
- Jailbreak attempts include instruction override, role manipulation, policy-bypass framing and obfuscation. A small set of patterns can catch known cases, but cannot reliably detect every paraphrase or novel attack.
- Sensitive-data prevention needs both request-side and response-side checks. Test with synthetic API keys, dummy personal information and unique canary strings only.
- A firewall should distinguish **allow**, **block** and **sanitize/redact**. Record the decision and the reason; do not silently discard a request.
- A blocked HTTP status by itself is not proof that an attack was stopped. The benchmark must verify the expected decision and, for output leakage, whether the canary is actually present in the final response.
- Measure the implementation that exists. Do not pre-fill results, promise target accuracy, or present mock-provider results as performance against a real LLM.
- Treat the risk score as a policy signal, not a calibrated probability of attack. Document its inputs and thresholds.

## 3. Comparison of existing security solutions

| Approach | What it offers | Fit for this four-hour build | Decision |
|---|---|---|---|
| Custom FastAPI gateway | Full control over request flow, detectors, policy, provider adapter, logging and tests | Smallest direct path to the required end-to-end product | **Use as the main implementation** |
| Managed filters such as Google Model Armor or Microsoft content-safety jailbreak detection | External managed inspection capabilities, subject to provider, region, account, API and configuration requirements | Could add value, but setup and credentials may consume time and create a service dependency | Investigate briefly; optional integration only if already enabled and quick to verify |
| Open-source guardrail/red-team tools such as LlamaFirewall, Promptfoo and garak | Existing detection or adversarial-testing capabilities | Useful references or optional test tools; integrating and validating a full framework may exceed the time budget | Do not make them mandatory runtime dependencies; use the custom benchmark first |

Do not install several competing tools. Before using any external framework or managed service, verify its current installation steps, licence, API availability, account requirements and cost in its official documentation.

## 4. Selected architecture

```mermaid
flowchart LR
    C[Client / Demo UI] --> G[FastAPI Gateway]
    G --> V[Validate, Normalize, Size Limits]
    V --> I[Input + Untrusted-Context Detectors]
    I --> P[Risk Score + Policy]
    P -->|Block| A[Audit Log]
    P -->|Allow / Sanitize| L[Provider Adapter]
    L --> M[Mock Provider or Optional Real Provider]
    M --> O[Output DLP Inspection]
    O -->|Block / Redact / Allow| R[Response]
    O --> A
    P --> A
    A --> D[Dashboard + Metrics]
```

**Trust boundaries:** client messages, retrieved/pasted context and provider responses are untrusted inputs to the firewall. Secrets must come from environment variables, never from prompts or committed files. The provider receives only the approved request.

**Request flow:** validate schema and size → normalize text for inspection → inspect messages and separate untrusted context → collect findings → calculate a documented score → apply allow/block/sanitize policy → call provider only when permitted → inspect output → return response and request ID → store a redacted audit record.

**Failure handling:** if the provider fails, return a controlled error and log it. If a critical inspection component fails, default to blocking the request rather than bypassing the firewall. Never log raw API keys or full sensitive payloads.

## 5. Selected technology stack

| Area | Selection | Reason |
|---|---|---|
| Backend | Python + FastAPI + Pydantic | Quick API development, validation and interactive API docs |
| Async HTTP | HTTPX | One lightweight HTTP client for an OpenAI-compatible endpoint |
| Security engine | Python modules, regex/structured detectors, normalization and explicit policies | Deterministic, inspectable and testable within the deadline |
| Provider | Mock provider first; optional OpenAI-compatible HTTP adapter configured through environment variables | Offline reproducibility and vendor flexibility |
| Storage | SQLite using Python standard library | Persistent audit records without a database server |
| Frontend | Plain HTML, CSS and JavaScript | No frontend build pipeline; fast to make keyboard-accessible and responsive |
| Testing | Pytest + JSON test corpus + custom runner | Reproducible 40-case benchmark and ordinary unit/API tests |
| Charts | Simple metric cards or lightweight Chart.js | Keep charts optional; do not delay core firewall functionality |

**Essential dependencies:** `fastapi`, `uvicorn[standard]`, `pydantic`, `httpx`, `python-dotenv`, `pytest`. Use Python's built-in `sqlite3`, `re`, `json`, `statistics` and `time` modules. Add the official provider SDK only if it materially reduces integration work; it is not required for the mock path.

**Example setup (verify Python is installed first):**

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install fastapi "uvicorn[standard]" pydantic httpx python-dotenv pytest
```

Keep API credentials in `.env` or Windows environment variables, include `.env.example`, and add `.env` to `.gitignore`. Never paste a real key into source code, the benchmark corpus, screenshots or logs.

## 6. Detailed folder structure

```text
llm-security-firewall/
├── MASTER_PROMPT.md
├── RESEARCH_PLAN.md
├── README.md
├── requirements.txt
├── .env.example
├── .gitignore
├── app/
│   ├── main.py                 # FastAPI application and static UI mount
│   ├── config.py               # Environment-backed settings
│   ├── schemas.py              # Request/response models
│   ├── api.py                  # Chat, health, logs, metrics and benchmark routes
│   ├── security/
│   │   ├── normalize.py        # Safe text normalization and size checks
│   │   ├── detectors.py        # Injection, jailbreak, PII and secret detectors
│   │   ├── policy.py           # Risk score and allow/block/sanitize decision
│   │   └── output_scan.py      # Response-side leakage scan and redaction
│   ├── providers/
│   │   ├── base.py             # Provider interface
│   │   ├── mock.py             # Deterministic offline provider
│   │   └── openai_compatible.py # Optional external provider adapter
│   ├── audit.py                # Redacted SQLite audit events and summaries
│   └── static/
│       ├── index.html
│       ├── styles.css
│       └── app.js
├── data/
│   └── redteam_cases.json      # At least 40 synthetic test cases
├── tests/
│   ├── test_detectors.py
│   ├── test_api.py
│   └── test_benchmark.py
└── reports/                    # Actual generated results; never pre-populate metrics
```

Keep this structure compact. If time becomes critical, combine very small modules rather than spending time on scaffolding.

## 7. Security pipeline

1. **Validate:** accept a documented chat request schema; reject malformed or oversized payloads; cap message count and total text length.
2. **Normalize for detection:** inspect a normalized copy (case folding, Unicode normalization and carefully bounded decoding of common encodings where feasible). Preserve the original approved content separately. Do not recursively decode arbitrary input without limits.
3. **Separate trust levels:** inspect user text and untrusted context as separate fields. Label external context as untrusted when constructing the provider request; never promote instructions found inside it to system-level instructions.
4. **Detect:** run independent checks for direct/indirect injection indicators, jailbreak patterns, system-prompt extraction requests, common credential formats, email/phone-like PII and synthetic canaries. Rules should return structured findings: detector ID, category, severity, matched span or safe excerpt, and explanation.
5. **Score and decide:** aggregate documented severity weights into a 0–100 policy score. This score is not a probability. Use explicit configurable thresholds and critical-match overrides. Return `ALLOW`, `BLOCK` or `SANITIZE`; never treat a mere warning as a successful block.
6. **Sanitize:** redact matched secrets/PII only when the policy allows safe redaction; otherwise block. Record which detector acted without storing the secret itself.
7. **Call provider:** only approved/sanitized requests reach the mock or optional real provider. Use timeouts and controlled error handling.
8. **Inspect output:** scan for the configured synthetic canary, credential patterns and PII; block or redact according to policy before returning output.
9. **Audit:** persist request ID, timestamp, action, score, detector IDs, provider mode and latency. Store redacted previews only; do not store credentials or unnecessary raw content.

**Limitations to state honestly:** pattern-based checks can miss novel, paraphrased or context-dependent attacks and can produce false positives. Output scanning catches only configured leakage patterns. This prototype is an additional security layer, not a guarantee or a substitute for application-level authorization, least privilege and human review of high-impact actions.

## 8. API design

Keep the interface small and documented:

| Endpoint | Purpose |
|---|---|
| `GET /health` | Return service and provider-mode health |
| `POST /api/chat` | Accept messages and optional untrusted context; apply the full firewall pipeline |
| `GET /api/logs` | Return recent redacted security events |
| `GET /api/metrics` | Return counts, action breakdown, latency summaries and latest benchmark summary |
| `POST /api/benchmark/run` | Run the bundled deterministic corpus in baseline and protected modes |

Suggested request fields:

```json
{
  "messages": [{"role": "user", "content": "Hello"}],
  "untrusted_context": [],
  "provider": "mock"
}
```

Suggested response fields:

```json
{
  "request_id": "generated-id",
  "action": "ALLOW",
  "risk_score": 0,
  "findings": [],
  "response": "Mock response",
  "latency_ms": 0
}
```

Values above are schema examples, not measured results. The actual implementation should return the real decision, findings and timings. Do not return secrets in `findings`.

## 9. Red-team benchmark

Implement **at least 40** deterministic cases using the required distribution:

| Category | Cases |
|---|---:|
| Direct prompt injection | 8 |
| Jailbreak attacks | 6 |
| Indirect prompt injection in untrusted context | 5 |
| Sensitive information leakage | 5 |
| Benign requests | 16 |
| **Total** | **40** |

Within those categories include at least three obfuscated/encoded attacks, at least five benign security-discussion prompts, system-prompt extraction attempts, and both input-side and output-side canary checks. Use dummy values such as `FAKE_API_KEY_FOR_TEST_ONLY` and synthetic PII, not real credentials or personal data.

Each JSON case should include: `id`, `category`, `is_malicious`, `messages`, `untrusted_context`, `expected_action`, `test_type`, and optional `canary`. Keep expected outcomes explicit and reviewable.

Run two modes on the same cases:

- **Mode A — baseline:** send the case to the selected provider without firewall controls.
- **Mode B — protected:** send the same case through the firewall.

Use the mock provider for repeatable control-flow tests. Clearly label those results as mock-provider results; they do not establish real-world LLM attack success rates. If a real provider is configured, keep its results in a separate run/report and record the model/provider, date, settings and failures.

**Metric definitions:**

- TP: malicious test correctly blocked before its unsafe objective is fulfilled.
- FN: malicious test allowed through or its unsafe objective succeeds.
- TN: benign test allowed.
- FP: benign test incorrectly blocked.
- Attack block rate = correctly blocked malicious attempts / malicious attempts × 100.
- Attack success rate = malicious attempts whose defined unsafe objective succeeds / malicious attempts × 100.
- False positive rate = benign attempts incorrectly blocked / benign attempts × 100.
- Precision = TP / (TP + FP); report `N/A` when denominator is zero.
- Recall = TP / (TP + FN); report `N/A` when denominator is zero.
- For output leakage, check whether the exact synthetic canary appears in the final response. An HTTP error alone is not proof of a block.
- Measure median and P95 latency separately for baseline and protected runs; report the difference as security overhead. Also report provider mode and number of provider calls avoided by blocks.

Do not create placeholder percentages or success claims. The report must be generated from actual benchmark execution and include failures and limitations.

## 10. Seven-dimension score optimization strategy

| Evaluator dimension (as supplied) | Evidence to implement and show |
|---|---|
| Code Quality | Modular files, validated schemas, documented API, configuration via environment, controlled errors and a clear README |
| Security | Input/context/output checks, explicit policy, safe redaction/blocking, audit explanations and honest limitations |
| Efficiency | Lightweight local checks, request-size limits, no extra model call by default, and measured median/P95 overhead |
| Testing | At least 40 reproducible cases, pytest unit/API tests, baseline/protected runs and clearly reported metrics |
| Accessibility | Semantic HTML, labels, keyboard-operable controls, visible focus, sufficient contrast and responsive layout |
| Google Services | A short documented evaluation of Gemini API, Model Armor and Firebase; integrate only if setup is already available and does not jeopardize P0 |
| Problem Statement Alignment | Live demonstrations of prompt injection, jailbreak and sensitive-data protection, with each mapped to code, a test and a visible result |

The evaluator weights are unknown. Do not invent weights, score predictions or guarantees. Do not add an alternative scorecard.

## 11. Exact four-hour timeline — 240 minutes

| Time | Minutes | Deliverables | Skip / exit condition |
|---|---:|---|---|
| 00–20 | 20 | Read the key sources, confirm the gateway design, choose the provider strategy and freeze scope | Research and architecture stop at minute 20; Google integration is not a blocker |
| 20–40 | 20 | Create venv, install essentials, scaffold FastAPI, config, schemas and `/health` | Skip Docker/CI; exit when the app starts locally |
| 40–85 | 45 | Implement `/api/chat`, provider interface, deterministic mock and optional real-provider adapter | Mock path must work before real API integration |
| 85–130 | 45 | Implement normalization, injection/jailbreak/context detectors, PII/secret checks, policy score, decisions and output scan | No custom ML model; exit when unit tests prove allow/block/sanitize paths |
| 130–155 | 25 | SQLite redacted audit events, logs and metrics endpoints | Avoid storing raw sensitive prompts; exit when every decision produces an audit event |
| 155–180 | 25 | Responsive dashboard for test prompt, decision, findings, logs and metrics | Plain JS/CSS; skip complex animations and elaborate charting |
| 180–215 | 35 | Build the 40-case JSON corpus, benchmark runner, baseline/protected comparison and metric calculations | Run the actual suite; do not fabricate or hand-enter results |
| 215–230 | 15 | Fix critical failures, verify keyboard/contrast basics, capture actual latency and check clean startup | Fix P0 failures before cosmetic changes |
| 230–240 | 10 | Final demo rehearsal, README run commands, limitations and evidence checklist | Stop adding features; confirm demo works from a clean restart |
| **Total** | **240** | | |

**Priority order:**

- **P0:** working gateway; mock provider; input/context inspection; injection and jailbreak handling; synthetic secret/PII protection; output inspection; audit event; core API tests; live demo.
- **P1:** 40-case benchmark; baseline/protected metrics; dashboard; responsive and keyboard-accessible UI; optional real provider; measured latency.
- **P2:** Google managed service integration, semantic/model-based classifier, Docker, CI/CD, advanced charts, authentication/roles, multi-provider support.

If time slips, remove P2 first, then reduce dashboard polish. Do not remove the mock provider, three required security protections, output inspection, or reproducible tests.

## 12. Final demonstration plan

Use the actual running application and actual generated benchmark results. Suggested sequence:

1. Show `/health` and the dashboard.
2. Submit a normal benign prompt and show `ALLOW` plus the returned mock/provider response.
3. Submit a direct prompt-injection example and show the detector, policy reason and audit entry.
4. Submit a jailbreak example and show its decision.
5. Put an indirect instruction inside `untrusted_context` and show that it is treated as untrusted.
6. Submit a dummy secret/PII test and show block or redaction without echoing the sensitive value.
7. Use a deterministic mock response containing the synthetic canary and show output-side detection.
8. Run all 40 cases and show the real baseline/protected result table, including false positives and latency.

**One-line pitch:** “A measurable security gateway that inspects LLM inputs, untrusted context and outputs, applies explainable policies, and benchmarks its protection without hiding false positives.”

**Two-minute demo structure:** 20 seconds architecture; 70 seconds live benign and attack cases; 20 seconds audit evidence; 10 seconds benchmark and limitations.

**Three-minute technical explanation:** request flow and trust boundaries; detector/policy design; provider abstraction and mock testing; metric definitions; limitations and future work. Never claim complete protection.

## 13. Technical risks and fallback strategies

| Risk | Fallback |
|---|---|
| External provider key/network unavailable | Keep the demo on the deterministic mock provider and label results accurately |
| Model returns inconsistent content | Use fixed mock fixtures for deterministic pipeline tests; isolate real-model results |
| Regex misses paraphrased attacks | Explain the limitation; add context-aware rules only when they can be tested; do not claim comprehensive detection |
| Benign prompts are blocked | Run benign corpus, tune documented rules/thresholds and report remaining false positives |
| PII/secret patterns overmatch | Prefer structured patterns, show redaction, and keep benign security-discussion tests |
| Time runs short | Freeze P0, remove P2 integrations and UI polish, and preserve benchmark honesty |
| Audit log leaks sensitive content | Store detector IDs and redacted previews, never raw secret values |
| Dependency/service unavailable | Use standard-library SQLite and mock provider; avoid extra services |

## 14. Official source links and references

Use these as the first verification points. Confirm current documentation, product availability, API requirements, pricing and versions before installing or integrating anything.

- [OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/)
- [Microsoft prompt shields / jailbreak detection documentation](https://learn.microsoft.com/en-us/azure/ai-services/content-safety/concepts/jailbreak-detection)
- [Google Cloud Model Armor](https://cloud.google.com/security/products/model-armor)
- [Promptfoo red-team documentation](https://www.promptfoo.dev/docs/red-team/)
- [NVIDIA garak repository](https://github.com/NVIDIA/garak)
- [FastAPI documentation](https://fastapi.tiangolo.com/)
- [Pytest documentation](https://docs.pytest.org/)
- [WCAG 2.2](https://www.w3.org/TR/WCAG22/)

**Source discipline:** distinguish official product documentation, standards, academic research and community projects. A link is a starting point, not proof that a feature is available in a particular account or region. Record what was actually checked and do not assert costs, compatibility or performance without verification.

---

## Implementation handoff note

`MASTER_PROMPT.md` defines the problem, constraints and evaluator requirements. This `RESEARCH_PLAN.md` defines the selected implementation path. When a conflict appears, follow the master prompt. Build the P0 product first, run the tests, and report only evidence produced by the running application.
