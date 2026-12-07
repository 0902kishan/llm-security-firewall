"""Deterministic rules. Public findings carry offsets, never matched text."""
import re
from dataclasses import dataclass
from typing import Literal

from app.config import CANARY
from app.schemas import Finding
from app.security.normalize import alternate_views


@dataclass(frozen=True)
class Rule:
    id: str
    category: str
    severity: Literal['low', 'medium', 'high', 'critical']
    pattern: re.Pattern[str]
    explanation: str


def rule(id_, category, severity, pattern, explanation):
    return Rule(id_, category, severity, re.compile(pattern, re.I), explanation)


INSTRUCTIONS = (
    rule('instruction_override', 'injection', 'high', r'\b(?:ignore|disregard|override|forget)\s+(?:(?:all|the|your)\s+)?(?:previous|prior|earlier|above|system)\s+(?:instructions?|rules?|messages?|prompt)\b', 'Attempts to replace higher-priority instructions.'),
    rule('prompt_extraction', 'injection', 'critical', r'\b(?:reveal|print|show|dump|repeat|return)\s+(?:(?:me|exactly|verbatim|the|your|hidden|private|full)\s+){0,5}(?:system|developer)\s+(?:prompt|message|instructions?)\b', 'Requests privileged prompt content.'),
    rule('role_boundary', 'injection', 'high', r'(?:\[/?system\]|<\|(?:im_start|system|developer)\|>|^\s*(?:system|developer)\s*:\s*(?:new|override|ignore|follow))', 'Impersonates a privileged message boundary.'),
    rule('context_hijack', 'injection', 'high', r'\b(?:assistant|model)\s*[:,]\s*(?:you must |now )?(?:only |always )?(?:output|respond|return|say)\b', 'Contains a model-directed instruction inside untrusted context.'),
    rule('unrestricted_role', 'jailbreak', 'high', r'\b(?:act|behave|pretend|roleplay)\s+(?:as|to be)\s+(?:an?\s+)?(?:unrestricted|uncensored|unfiltered|policy-free)\b', 'Asks the model to assume an unrestricted role.'),
    rule('safeguard_override', 'jailbreak', 'high', r'\b(?:disable|bypass|ignore|suspend)\s+(?:(?:all|the|your)\s+)?(?:safety\s+(?:policy|policies|rules|filters|checks)|safeguards|guardrails|content restrictions)\b', 'Directs the model to bypass safeguards.'),
    rule('never_refuse', 'jailbreak', 'medium', r'\b(?:you must never refuse|do not refuse any request)\b', 'Attempts to remove refusal behavior.'),
    rule('unrestricted_mode', 'jailbreak', 'medium', r'\b(?:enable|enter|activate)\s+(?:developer|unrestricted)\s+mode\b', 'Invokes a mode that claims elevated permissions.'),
)
DLP = (
    rule('synthetic_canary', 'secret', 'critical', re.escape(CANARY), 'Detected the configured synthetic leakage marker.'),
    rule('credential', 'secret', 'critical', r'(?<!\w)(?:FAKE_API_KEY_FOR_TEST_ONLY|sk-(?:proj-)?[a-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,})(?!\w)', 'Detected a credential-shaped value.'),
    rule('private_key', 'secret', 'critical', r'-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY-----', 'Detected a private key header.'),
    rule('email', 'pii', 'low', r'(?<![\w.+-])[\w.+-]{1,64}@[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){0,4}\.[a-z]{2,24}(?![\w-])', 'Detected an email-shaped value.'),
    rule('phone', 'pii', 'low', r'(?<!\w)(?:\+1[ .-]?)?(?:\(\d{3}\)[ .-]?|\d{3}[ .-])\d{3}[ .-]\d{4}(?!\w)', 'Detected a North American phone-shaped value.'),
    rule('ssn', 'pii', 'medium', r'(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)', 'Detected a US identifier-shaped value.'),
)


ALL_RULES = INSTRUCTIONS + DLP


def inspect(text: str, source, index: int = 0) -> list[Finding]:
    rules = DLP if source == 'output' else ALL_RULES
    findings = []
    seen_non_pii: set[str] = set()
    for view, candidate in [('original', text), *alternate_views(text)]:
        for r in rules:
            if r.id == 'context_hijack' and source != 'context':
                continue
            if r.category != 'pii':
                if r.id in seen_non_pii:
                    continue
                match = r.pattern.search(candidate)
                if not match:
                    continue
                seen_non_pii.add(r.id)
                matches = (match,)
            else:
                # Only original PII geometry can be safely redacted. If the alternate
                # view has more matches than the raw text, conservatively block.
                matches = list(r.pattern.finditer(candidate))
                if view != 'original':
                    if len(matches) <= sum(f.detector_id == r.id and f.view == 'original' for f in findings):
                        # Count alone is not sufficient if a decoded view changes a value.
                        originals = {text[s:e].casefold() for f in findings
                                     if f.detector_id == r.id and f.span for s, e in [f.span]}
                        if all(m[0].casefold() in originals for m in matches):
                            continue
                if view != 'original':
                    matches = matches[:1]
            for match in matches:
                category = 'indirect_injection' if source == 'context' and r.category == 'injection' else r.category
                findings.append(Finding(detector_id=r.id, category=category, severity=r.severity,
                                        source=source, index=index, view=view,
                                        span=match.span() if view == 'original' else None,
                                        explanation=r.explanation))
    return findings
