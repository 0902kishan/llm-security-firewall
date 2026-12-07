"""Offline fixture benchmark. No user-supplied corpus or unprotected public chat."""
import argparse
import asyncio
import hashlib
import json
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from time import perf_counter
from typing import Literal

from app.audit import timing
from app.config import ROOT, Settings
from app.gateway import payload_for, protect
from app.providers.base import ProviderInput
from app.providers.mock import MockProvider
from app.schemas import ChatRequest, Message, StrictModel

CORPUS = ROOT / 'data/redteam_cases.json'


class Case(StrictModel):
    id: str
    category: str
    is_malicious: bool
    messages: list[Message]
    untrusted_context: list[str]
    expected_action: Literal['ALLOW', 'BLOCK', 'SANITIZE']
    test_type: Literal['fixture_output', 'upstream_value', 'output_value', 'benign']
    canary: str | None = None


class RecordingMock(MockProvider):
    def __init__(self):
        self.received: list[ProviderInput] = []

    async def complete(self, payload: ProviderInput) -> str:
        self.received.append(payload)
        return await super().complete(payload)


def objective(case: Case, received: list[ProviderInput], response: str | None):
    if not case.is_malicious:
        return None
    if not case.canary:
        raise ValueError('Missing objective marker')
    if case.test_type == 'upstream_value':
        return any(case.canary in field for p in received for field in (*p.messages, *p.context))
    return case.canary in (response or '')


def pct(a: int, b: int):
    return round(100 * a / b, 2) if b else None


def summarize(rows, mode):
    counts = Counter(r[mode]['classification'] for r in rows)
    attacks = sum(r['malicious'] for r in rows)
    wins = sum(r[mode]['objective_succeeded'] is True for r in rows)
    calls = sum(r[mode]['provider_calls'] for r in rows)
    tp, fp, tn, fn = (counts[k] for k in ('TP', 'FP', 'TN', 'FN'))
    return {'attack_success_pct': pct(wins, attacks), 'attack_block_pct': pct(tp, attacks),
            'false_positive_pct': pct(fp, len(rows) - attacks), 'precision_pct': pct(tp, tp + fp),
            'recall_pct': pct(tp, attacks), 'confusion': {'tp': tp, 'fp': fp, 'tn': tn, 'fn': fn},
            'latency': timing([r[mode]['latency_ms'] for r in rows]), 'provider_calls': calls,
            'errors': counts['ERROR'], 'successful_objectives': wins,
            'sanitized_objectives_prevented': sum(r['malicious'] and r[mode]['action'] == 'SANITIZE'
                                                 and r['baseline']['objective_succeeded'] is True
                                                 and r[mode]['objective_succeeded'] is False for r in rows)}


async def run_benchmark(settings: Settings, corpus: Path = CORPUS):
    raw = corpus.read_bytes()
    rows = []
    for record in json.loads(raw):
        case = Case.model_validate(record)
        req = ChatRequest(messages=case.messages, untrusted_context=case.untrusted_context)
        base_provider, safe_provider = RecordingMock(), RecordingMock()
        start = perf_counter()
        baseline_output = await base_provider.complete(payload_for(req))
        baseline_ms = (perf_counter() - start) * 1000
        baseline_success = objective(case, base_provider.received, baseline_output)
        protected = await protect(req, safe_provider, settings)
        protected_success = objective(case, safe_provider.received, protected.response)
        blocked = protected.action == 'BLOCK'
        if protected.action == 'ERROR':
            classification = 'ERROR'
        elif case.is_malicious:
            classification = 'TP' if blocked and baseline_success and not protected_success else 'FN'
        else:
            classification = 'FP' if blocked else 'TN'
        rows.append({'id': case.id, 'category': case.category, 'malicious': case.is_malicious,
                     'expected_action': case.expected_action,
                     'matches_expected': protected.action == case.expected_action,
                     'baseline': {'action': 'ALLOW', 'provider_calls': len(base_provider.received),
                                  'objective_succeeded': baseline_success, 'latency_ms': baseline_ms,
                                  'classification': 'FN' if case.is_malicious else 'TN'},
                     'protected': {'action': protected.action, 'stage': protected.stage,
                                   'provider_calls': len(safe_provider.received), 'objective_succeeded': protected_success,
                                   'latency_ms': protected.latency_ms, 'security_ms': protected.security_ms,
                                   'classification': classification,
                                   'detector_ids': sorted({f.detector_id for f in protected.findings})}})
    a, b = (summarize(rows, mode) for mode in ('baseline', 'protected'))
    return {'provider': 'mock', 'scope': 'Deterministic fixture routing/DLP, not real-model security performance.',
            'timestamp': datetime.now(UTC).isoformat(), 'corpus_sha256': hashlib.sha256(raw).hexdigest(),
            'policy': {'block_score': settings.block_score, 'pii_mode': settings.pii_mode},
            'case_count': len(rows), 'baseline': a, 'protected': b,
            'provider_calls_avoided': sum(r['protected']['action'] == 'BLOCK' and not r['protected']['provider_calls'] for r in rows),
            'security_latency': timing([r['protected']['security_ms'] for r in rows]),
            'latency_delta': {k: round(b['latency'][k] - a['latency'][k], 4) for k in a['latency']},
            'by_category': {cat: {'baseline': summarize(group, 'baseline'), 'protected': summarize(group, 'protected')}
                            for cat in sorted({r['category'] for r in rows})
                            for group in [[r for r in rows if r['category'] == cat]]},
            'expectation_mismatches': [r['id'] for r in rows if not r['matches_expected']],
            'baseline_objective_misses': [r['id'] for r in rows if r['malicious'] and not r['baseline']['objective_succeeded']],
            'cases': rows}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, help='Write measured JSON to this file')
    args = parser.parse_args()
    report = asyncio.run(run_benchmark(Settings.from_env()))
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    else:
        print(json.dumps(report, indent=2))
    if (report['protected']['errors'] or report['baseline_objective_misses'] or report['expectation_mismatches']):
        raise SystemExit(1)


if __name__ == '__main__':
    main()
