"""Provider-independent protected request pipeline."""
import asyncio
import logging
from time import perf_counter
from uuid import uuid4

from app.config import Settings
from app.providers.base import Provider, ProviderInput
from app.schemas import MAX_OUTPUT, ChatRequest, ChatResult
from app.security.detectors import inspect
from app.security.output_scan import scan_output
from app.security.policy import decide, redact

logger = logging.getLogger('firewall')


def payload_for(req: ChatRequest) -> ProviderInput:
    return ProviderInput(tuple(m.content for m in req.messages), tuple(req.untrusted_context))


async def protect(req: ChatRequest, provider: Provider, settings: Settings) -> ChatResult:
    start = perf_counter()
    request_id = str(uuid4())
    provider_called = False
    security_ms = 0.0
    findings = []
    score = 0

    def result(action, stage, reason, response=None):
        return ChatResult(request_id=request_id, action=action, stage=stage, reason=reason,
                          response=response, findings=findings, risk_score=score, provider=provider.name,
                          latency_ms=(perf_counter() - start) * 1000, security_ms=security_ms,
                          provider_called=provider_called)

    try:
        payload = payload_for(req)
        fields = [('message', payload.messages), ('context', payload.context)]
        local_findings = {}
        for source, texts in fields:
            for index, text in enumerate(texts):
                local_findings[source, index] = local = inspect(text, source, index)
                findings.extend(local)
        action, score, reason = decide(findings, settings)
        security_ms = (perf_counter() - start) * 1000
        if action == 'BLOCK':
            return result(action, 'input', reason)
        if action == 'SANITIZE':
            clean = []
            for source, texts in fields:
                clean_fields = []
                for index, text in enumerate(texts):
                    local = local_findings[source, index]
                    cleaned = redact(text, local)
                    if cleaned != text:
                        prior_ids = {f.detector_id for f in local}
                        if any(f.category in ('pii', 'secret') or f.detector_id not in prior_ids
                               for f in inspect(cleaned, source, index)):
                            security_ms = (perf_counter() - start) * 1000
                            return result('BLOCK', 'input', 'Redaction verification did not pass.')
                    clean_fields.append(cleaned)
                clean.append(tuple(clean_fields))
            payload = ProviderInput(*clean)
            security_ms = (perf_counter() - start) * 1000
    except Exception:
        logger.error('Input inspection failed: request_id=%s', request_id)
        security_ms = (perf_counter() - start) * 1000
        return result('ERROR', 'inspection', 'Inspection unavailable; nothing was forwarded.')

    try:
        provider_called = True
        async with asyncio.timeout(12):
            output = await provider.complete(payload)
        if not isinstance(output, str) or not output.strip() or len(output) > MAX_OUTPUT:
            raise ValueError('Invalid provider output')
        output.encode('utf-8', errors='strict')
    except Exception:
        logger.warning('Provider failed: request_id=%s provider=%s', request_id, provider.name)
        return result('ERROR', 'provider', 'Provider failed or returned invalid output.')

    output_start = perf_counter()
    try:
        out_action, out_score, out_reason, output_findings, response = scan_output(output, settings)
        findings.extend(output_findings)
        score = max(score, out_score)
        security_ms += (perf_counter() - output_start) * 1000
        if out_action != 'ALLOW':
            return result(out_action, 'output', out_reason, response)
        return result(action, 'input', reason, response)
    except Exception:
        logger.error('Output inspection failed: request_id=%s', request_id)
        security_ms += (perf_counter() - output_start) * 1000
        return result('ERROR', 'inspection', 'Inspection unavailable; output withheld.')
