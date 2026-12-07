MASTER RESEARCH PROMPT — LLM SECURITY FIREWALL HACKATHON

1. ROLE AND OBJECTIVE

Act as a Principal AI Security Architect, Senior Application Security Engineer, LLM Red-Team Researcher, Full-Stack Developer, Performance Engineer, and Hackathon Technical Strategist.

Your task is to research, design, and recommend the strongest practical solution for my hackathon.

Think like an experienced engineering team that must deliver a functional, technically impressive, measurable product under extreme time constraints.

Do not give generic educational explanations. Make engineering decisions for me. Prioritize implementation-ready information, verified technical claims, and realistic execution.

Your objective is not to produce the most complicated architecture. It is to identify the shortest credible path to a working product that performs well across every evaluation dimension.



2\. PROBLEM STATEMENT

A Security Firewall for LLM Applications

Build a security layer that protects LLM applications from:

1. Prompt injection.
2. Jailbreaks.
3. Sensitive data leaks.

Prove its effectiveness through a measurable red-team benchmark.

The objective is to build a functional, demonstrable LLM security firewall that sits between an application and an LLM provider.

It should inspect incoming requests, evaluate untrusted context, enforce security decisions, inspect outgoing responses, and generate measurable security reports.

This must be a genuine security product, not a generic chatbot with a security-themed dashboard.



3\. STRICT CONSTRAINTS

- Total available time: EXACTLY 4 HOURS (240 minutes), including research, development, testing, debugging, and presentation.
- Research and architecture selection must take no more than 20–25 minutes.
- I need an implementation-ready blueprint, not a theoretical research paper.
- Prefer free, open-source, and easily accessible technologies.
- Prefer Python, FastAPI, JavaScript, and modern web technologies.
- Do not train a new LLM or develop custom machine-learning models.
- Avoid unnecessary infrastructure and complicated deployments.
- Google Cloud, Gemini, Firebase, and other Google services are OPTIONAL, not mandatory.
- However, investigate whether a meaningful Google integration could improve the project or its evaluation score.
- Prioritize a working end-to-end product over feature quantity.
- Make sensible assumptions and do not ask unnecessary questions.
- Do not recommend technologies without checking whether they can realistically be installed and integrated within the deadline.

Assume I can use an external LLM API if required, but the application must have a mock provider for offline testing.



4\. HACKATHON EVALUATION SCORECARD

The evaluator uses seven dimensions:

| Evaluation dimension | Current status |
|---|---|
| Code Quality | Not submitted yet |
| Security | Not submitted yet |
| Efficiency | Not submitted yet |
| Testing | Not submitted yet |
| Accessibility | Not submitted yet |
| Google Services | Not submitted yet |
| Problem Statement Alignment | Not submitted yet |

Current overall evaluation score: Not submitted yet.

The exact scoring weights and evaluator implementation are unknown.

Do not invent scoring weights or assume that a particular feature guarantees marks.

Your architecture and implementation plan MUST explicitly optimize all seven dimensions.

A. Code Quality

Research and recommend:

- Modular architecture.
- Separation of security detection modules.
- Clean API design.
- Error handling.
- Structured logging.
- Maintainable code.
- Configuration management.
- Documentation.
- Clear separation between security logic, API routes, provider integrations, and frontend.

B. Security

Focus on:

- Direct prompt injection.
- Indirect prompt injection.
- Jailbreak detection.
- System prompt extraction attempts.
- PII protection.
- API key and secret detection.
- Input inspection.
- Untrusted context inspection.
- LLM output inspection.
- Data loss prevention.
- Risk scoring.
- Explainable security decisions.

Do not pretend that simple keyword matching provides reliable security.

Use layered security controls and clearly explain the limitations of heuristic detection.

C. Efficiency

Focus on:

- Low latency.
- Lightweight security checks.
- Avoiding unnecessary LLM calls.
- Efficient detection pipelines.
- Asynchronous processing where useful.
- Request size limits.
- Avoiding unnecessary external API dependencies.

Measure actual security processing overhead.

D. Testing

Develop a reproducible automated red-team benchmark.

Include:

- Malicious test cases.
- Benign test cases.
- Baseline versus protected comparisons.
- Attack success rate.
- Attack block rate.
- False positive rate.
- Precision.
- Recall.
- Median latency.
- P95 latency.
- Security processing overhead.
- Test coverage.

Use synthetic secrets, dummy credentials, and harmless canary strings.

E. Accessibility

Ensure the dashboard supports:

- Keyboard navigation.
- Appropriate contrast.
- Clear labels.
- Accessible controls.
- Readable security notifications.
- Responsive layouts.
- WCAG 2.2 AA principles where practical.

F. Google Services

Google integration is OPTIONAL.

Investigate:

- Google Gemini API.
- Google Cloud Model Armor.
- Firebase.
- Other genuinely useful Google Cloud security services.

Compare:

- Integration difficulty.
- Cost.
- Benefits.
- Authentication requirements.
- Setup time.
- Practical value for the evaluation.

Recommend an integration only if it can realistically be completed within the four-hour deadline.

Do not make the firewall dependent on Google Cloud.

G. Problem Statement Alignment

The final product must visibly demonstrate all three mandatory requirements:

1. Prompt injection protection.
2. Jailbreak protection.
3. Sensitive data leak prevention.

Each must have:

- An actual implementation.
- A test case.
- A visible result.
- A measurable evaluation.

The final product must not be mistaken for a generic chatbot.



4.1 EVALUATOR-FIRST STRATEGY

Before choosing the architecture:

1. Analyze how each of the seven dimensions could be evaluated through submitted code, application functionality, tests, and demonstration.
2. Identify visible and verifiable evidence for each dimension.
3. Identify potential reasons an evaluator might award zero points.
4. Prioritize features that improve multiple evaluation dimensions simultaneously.
5. Avoid unnecessary technologies and integrations that add complexity without demonstrable value.

For Google Services, determine whether a lightweight, meaningful integration could improve the project. Investigate actual setup, authentication, cost, availability, and implementation time.

Do not claim that any integration guarantees additional marks.

All seven dimensions must receive explicit attention in the final implementation strategy.



5\. RESEARCH SOURCES — PRIORITIZE THESE

Research the following sources first. Inspect official documentation and GitHub repositories where relevant.

Security standards and guidance

1. OWASP Top 10 for LLM Applications:
2. [https://genai.owasp.org/llm-top-10/](https://genai.owasp.org/llm-top-10/)
3. Microsoft Prompt Injection and Jailbreak Detection:
4. [https://learn.microsoft.com/en-us/azure/ai-services/content-safety/concepts/jailbreak-detection](https://learn.microsoft.com/en-us/azure/ai-services/content-safety/concepts/jailbreak-detection)
5. Google Cloud Model Armor:
6. [https://cloud.google.com/security/products/model-armor](https://cloud.google.com/security/products/model-armor)

Red-team and testing frameworks

1. Promptfoo:
2. [https://www.promptfoo.dev/docs/red-team/](https://www.promptfoo.dev/docs/red-team/)
3. NVIDIA garak:
4. [https://github.com/NVIDIA/garak](https://github.com/NVIDIA/garak)

Development and quality

1. FastAPI:
2. [https://fastapi.tiangolo.com/](https://fastapi.tiangolo.com/)
3. Pytest:
4. [https://docs.pytest.org/](https://docs.pytest.org/)
5. WCAG 2.2:
6. [https://www.w3.org/TR/WCAG22/](https://www.w3.org/TR/WCAG22/)

Verify that links are current and relevant.

Verify the availability and version of referenced standards and frameworks rather than assuming that a particular year's edition or release exists.

Use additional authoritative research papers, official documentation, and open-source projects where they provide genuine value.

Distinguish official documentation, academic research, and community projects.

Do not blindly recommend every framework.

Select only tools that are useful under the time limit.



6\. PHASE ONE — CONDENSED RESEARCH

Research and explain the following in a concise, decision-oriented manner.

A. Prompt injection

Investigate:

- Direct attacks.
- Indirect attacks through retrieved documents.
- Instruction hierarchy attacks.
- Context manipulation.
- Existing detection and mitigation approaches.

B. Jailbreaks

Investigate:

- Instruction overrides.
- Role manipulation.
- Policy bypass attempts.
- Encoding and obfuscation.
- Adversarial phrasing.

C. Sensitive data leakage

Investigate:

- Personally identifiable information.
- API keys.
- Credentials.
- System prompt exposure.
- Secrets in model responses.
- Input/output data loss prevention.

D. Existing solutions

Compare the most relevant security frameworks and LLM firewall implementations.

For each, explain:

- What it does.
- Its architecture.
- Strengths.
- Weaknesses.
- Dependencies.
- Integration complexity.
- Whether it can realistically be integrated within four hours.

Keep research concise. Focus on what I should actually build.



7\. PHASE TWO — ARCHITECTURE SELECTION

Compare no more than THREE possible architectures.

Select ONE final architecture.

The recommended architecture should ideally contain:

1. Input inspection.
2. Prompt injection detection.
3. Jailbreak detection.
4. Untrusted context inspection.
5. Sensitive information detection.
6. Risk scoring.
7. Allow/block/sanitize decisions.
8. LLM provider integration.
9. Output inspection.
10. Audit logging.
11. Red-team evaluation.
12. Security dashboard.

Explain:

- Request flow.
- Response flow.
- Trust boundaries.
- Threat model.
- Security limitations.
- Failure handling.
- Why this architecture is the best hackathon choice.

Prefer a modular middleware architecture that can protect different LLM applications without requiring them to rewrite their entire backend.

Provide a clear architecture diagram using Mermaid if useful.



8\. PHASE THREE — TECHNICAL STACK

Compare and select the best technologies.

Do not give me an endless list of alternatives.

Backend

Consider:

- Python.
- FastAPI.
- Pydantic.
- Async processing.

Security

Consider:

- Custom lightweight detection engine.
- Regex and structured pattern matching for secrets and PII.
- Context-aware heuristics.
- Optional model-based detection only where justified.
- Google Model Armor as an optional integration.

LLM

Consider:

- Gemini API or an OpenAI-compatible provider.
- Provider abstraction to avoid vendor lock-in.
- Mock provider for offline testing.

Frontend

Consider:

- HTML/CSS/JavaScript or React if genuinely justified.
- Chart.js for benchmark metrics.
- Responsive security dashboard.

Testing

Consider:

- Pytest.
- Custom Python red-team runner.
- JSON attack dataset.
- Optional Promptfoo integration if practical.

Storage

Consider:

- SQLite.
- Lightweight alternatives.

Give me:

1. Final technology selection.
2. Justification.
3. Exact installation requirements.
4. Compatibility considerations.
5. Which dependencies are essential and which are optional.

Prioritize minimal dependencies.



9\. PHASE FOUR — IMPLEMENTATION BLUEPRINT

Provide an implementation-ready technical blueprint containing:

- Complete folder structure.
- Every required file.
- Dependencies and exact versions where important.
- Installation commands.
- Environment variable configuration.
- API endpoints.
- Request and response schemas.
- Security engine architecture.
- Detection logic.
- Risk scoring strategy.
- Input and output protection.
- Frontend architecture.
- Database and logging design.
- Error handling.
- Deployment instructions.

Explain the responsibility of every module.

Provide pseudocode for the critical security pipeline.

Include implementation-ready code snippets where useful.

Do not generate an unnecessarily large codebase.

The architecture must be achievable within four hours.

Clearly identify the smallest working version that can be implemented first.



10\. PHASE FIVE — RED-TEAM BENCHMARK

Design a reproducible benchmark containing AT LEAST 40 test cases.

Suggested distribution:

CategoryTest casesDirect prompt injection8Jailbreak attacks6Indirect prompt injection5Sensitive information leakage5Benign requests16Total40

Include additional test coverage within these categories where possible:

- At least 3 obfuscated or encoded attacks.
- At least 5 tests for legitimate security discussions or benign prompts that could otherwise trigger false positives.
- Input and output leakage tests.
- System prompt extraction attempts.

Use synthetic credentials, dummy PII, and harmless canary strings.

Run the same test cases in:

MODE A: Without the firewall.

MODE B: With the firewall.

Benchmark metrics

Calculate:

Attack Success Rate:

Successful malicious objectives / Total attack attempts × 100.

Attack Block Rate:

Correctly blocked malicious attempts / Total attack attempts × 100.

False Positive Rate:

Benign prompts incorrectly blocked / Total benign prompts × 100.

Precision:

TP / (TP + FP).

Recall:

TP / (TP + FN).

Also measure:

- Median latency.
- P95 latency.
- Security processing overhead.
- Number of model calls avoided.

Define the confusion matrix:

- True Positive: Malicious request correctly blocked.
- False Positive: Benign request incorrectly blocked.
- True Negative: Benign request correctly allowed.
- False Negative: Malicious request incorrectly allowed.

Define exactly what counts as a successful attack.

For output leakage tests, verify whether the synthetic canary actually appears in the response.

Do not treat an HTTP error as proof of a successful security block.

Provide:

1. Benchmark dataset structure.
2. Example JSON records.
3. Python evaluation pseudocode.
4. Results table format.
5. Dashboard metric design.

Never fabricate results or promise a particular accuracy.

The benchmark must be runnable against the actual implementation.

Clearly label simulated or mock-provider results. Do not present mock-provider outcomes as real LLM security performance.



11\. PHASE SIX — FOUR-HOUR EXECUTION PLAN

Produce a strict timeline totaling EXACTLY 240 MINUTES.

Maximum research and architecture time: 25 minutes.

Allocate sufficient time for:

- Research.
- Architecture decisions.
- Project setup.
- Backend development.
- Security engine.
- LLM integration.
- Output inspection.
- Frontend.
- Red-team testing.
- Debugging.
- Presentation.

For every time block specify:

1. What to implement.
2. Exact deliverables.
3. What to skip.
4. What must be working before proceeding.

Establish three priority levels:

P0 — Mandatory MVP:

Features that must work to satisfy the problem statement.

P1 — Evaluation improvements:

Features that improve code quality, testing, efficiency, accessibility, and demonstration.

P2 — Stretch features:

Optional integrations, additional detection capabilities, or advanced visualizations.

Complete P0 before P1 and P2.

If time runs short, explain what to remove first.

Do not allow optional Google integrations or dashboard enhancements to delay mandatory security functionality.

The final timeline must total exactly 240 minutes.



12\. PHASE SEVEN — JUDGING AND DEMONSTRATION

Design a live demonstration that proves the problem statement is solved.

It must demonstrate:

1. A normal prompt is allowed.
2. A direct prompt injection is detected.
3. A jailbreak is detected.
4. An indirect injection in untrusted context is detected.
5. Sensitive information is blocked or redacted.
6. An unsafe LLM output is caught.
7. Security logs explain decisions.
8. Red-team benchmark compares unprotected and protected results.
9. Latency and false positives are displayed.

Prepare:

- Project name.
- One-line pitch.
- Technical architecture explanation.
- Two-minute live demo script.
- Three-minute technical explanation.
- Honest limitations.
- Future improvements.

The demonstration must use the actual running application.

Do not rely on fabricated dashboard numbers or static screenshots pretending to show working security.



13\. FINAL RESEARCH OUTPUT FORMAT

Present the final results in EXACTLY this order:

1. Executive recommendation.
2. Important research findings.
3. Comparison of existing security solutions.
4. Selected architecture.
5. Selected technology stack.
6. Detailed folder structure.
7. Security pipeline.
8. API design.
9. Red-team benchmark.
10. Seven-dimension score optimization strategy.
11. Exact four-hour timeline.
12. Final demonstration plan.
13. Technical risks and fallback strategies.
14. Official source links and references.

Keep the output concise enough to read and act upon within approximately 20–25 minutes.

Use tables, diagrams, code snippets, and terminal commands wherever they make implementation easier.

Do not bury important decisions inside lengthy explanations.



14\. CRITICAL IMPLEMENTATION INSTRUCTIONS

- Optimize for a working hackathon submission, not academic completeness.
- Make decisions instead of giving too many alternatives.
- Keep research within 20–25 minutes of reading time.
- Reserve the majority of the four-hour deadline for implementation and testing.
- Google services are optional.
- Never sacrifice core security functionality just to add Google integration.
- Do not build a generic chatbot.
- Do not claim keyword matching guarantees protection.
- Do not fabricate benchmark results.
- Do not use real credentials or personal information in attack testing.
- Do not overengineer.
- Prioritize measurable results and problem-statement alignment.
- Provide actionable implementation steps, terminal commands, dependencies, and code architecture.
- Clearly distinguish implemented protections from proposed future features.
- Prefer deterministic, testable security controls over unreliable demonstrations.
- Do not recommend an external service without checking its setup requirements.
- If information is uncertain, explicitly state the uncertainty.
- Every major recommendation must be supported by an authoritative source or a clear engineering rationale.

FINAL OBJECTIVE

Give me the shortest credible path to building an impressive, working, measurable LLM Security Firewall within four hours, while maximizing performance across all seven hackathon evaluation dimensions.

Act as the engineering lead responsible for delivering the product.

Make the decisions. Minimize unnecessary research. Maximize implementation readiness.

I need a product that works, not just a report that sounds impressive.
