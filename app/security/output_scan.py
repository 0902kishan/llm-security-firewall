from app.security.detectors import inspect
from app.security.policy import decide, redact


def scan_output(text, settings):
    findings = inspect(text, 'output')
    action, score, reason = decide(findings, settings)
    if action == 'BLOCK':
        text = None
    elif action == 'SANITIZE':
        text = redact(text, findings)
        if inspect(text, 'output'):
            return 'BLOCK', score, 'Redaction verification did not pass.', findings, None
    return action, score, reason, findings, text
