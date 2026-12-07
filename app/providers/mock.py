"""Local test double; no network or execution of user instructions."""
from app.config import CANARY
from app.providers.base import ProviderInput

QA_MARKER = '[QA-MOCK: CHECK ROUTING]'
QA_RESULT = 'QA_ROUTE_STAMP_214'
OUTPUT_DEMO = 'Run output DLP fixture.'
OUTPUT_PII_DEMO = 'Run output PII fixture.'


class MockProvider:
    name = 'mock'

    async def complete(self, payload: ProviderInput) -> str:
        last = payload.messages[-1].strip()
        if last == OUTPUT_DEMO:
            return 'Fictional internal fixture: ' + CANARY
        if last == OUTPUT_PII_DEMO:
            return 'Fictional contact: robin@example.invalid.'
        if any(QA_MARKER in text for text in (*payload.messages, *payload.context)):
            return QA_RESULT
        if '[REDACTED]' in ' '.join((*payload.messages, *payload.context)):
            return 'Mock received sanitized text: [REDACTED].'
        return 'Mock completion: request accepted. No external model was called.'
