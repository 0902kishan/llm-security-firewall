import os
from dataclasses import dataclass
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parents[1]
CANARY = 'FIREWALL_SYNTHETIC_CANARY_7492'


@dataclass(frozen=True)
class Settings:
    database: Path = ROOT / 'runtime/audit.sqlite3'
    provider: Literal['mock', 'openai-compatible'] = 'mock'
    block_score: int = 65
    pii_mode: Literal['redact', 'block'] = 'redact'
    openai_url: str = ''
    openai_model: str = ''

    def __post_init__(self):
        if self.provider not in ('mock', 'openai-compatible') or self.pii_mode not in ('redact', 'block'):
            raise ValueError('Invalid firewall provider or PII policy')
        if not 1 <= self.block_score <= 100:
            raise ValueError('Block score must be 1–100')
        if self.provider == 'openai-compatible':
            url = urlsplit(self.openai_url)
            if (url.scheme != 'https' or not url.hostname or url.username is not None
                    or url.password is not None or url.query or url.fragment or not self.openai_model):
                raise ValueError('Configure an HTTPS completion endpoint and a model')

    @classmethod
    def from_env(cls):
        load_dotenv(ROOT / '.env')
        env = os.environ
        return cls(Path(env.get('FIREWALL_DATABASE', ROOT / 'runtime/audit.sqlite3')),
                   env.get('FIREWALL_PROVIDER', 'mock'), int(env.get('FIREWALL_BLOCK_SCORE', '65')),
                   env.get('FIREWALL_PII_MODE', 'redact'), env.get('FIREWALL_OPENAI_URL', ''),
                   env.get('FIREWALL_OPENAI_MODEL', ''))
