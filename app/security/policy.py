from app.config import Settings
from app.schemas import Finding

WEIGHTS = {'low': 15, 'medium': 35, 'high': 70, 'critical': 100}


def decide(findings: list[Finding], settings: Settings):
    # Repetition cannot inflate the score; independent rules can combine.
    score = min(100, sum({f.detector_id: WEIGHTS[f.severity] for f in findings}.values()))
    if (any(f.severity == 'critical' for f in findings) or score >= settings.block_score):
        return 'BLOCK', score, 'Critical finding or policy score threshold reached.'
    pii = [f for f in findings if f.category == 'pii']
    if pii and (settings.pii_mode == 'block' or any(f.span is None for f in pii)):
        return 'BLOCK', score, 'PII policy or unsafe redaction geometry requires blocking.'
    if pii:
        return 'SANITIZE', score, 'Matched personal information was redacted.'
    return 'ALLOW', score, 'No blocking policy triggered.'


def redact(text: str, findings: list[Finding]) -> str:
    spans = sorted(f.span for f in findings if f.category == 'pii' and f.span is not None)
    merged: list[tuple[int, int]] = []
    for start, end in spans:
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
        else:
            merged.append((start, end))
    for start, end in reversed(merged):
        text = text[:start] + '[REDACTED]' + text[end:]
    return text
