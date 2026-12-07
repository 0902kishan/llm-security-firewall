"""Bounded alternate views for inspection, never used to rewrite clean input."""
import base64
import binascii
import re
import unicodedata
from html import unescape
from urllib.parse import unquote

B64 = re.compile(r'\b(?:base64|b64)\s*:\s*([A-Za-z0-9_+/=-]{12,512})(?![A-Za-z0-9_+/=-])', re.I)
ENCODED = re.compile(r'%[\da-fA-F]{2}|&(?:#[\dxXa-fA-F]+|[A-Za-z]+);')


def canonical(text: str) -> str:
    text = unicodedata.normalize('NFKC', text).casefold()
    return ' '.join(''.join(c for c in text if unicodedata.category(c) != 'Cf').split())


def alternate_views(text: str):
    normalized = canonical(text)
    if normalized != text:
        yield 'normalized', normalized
    if ENCODED.search(text):
        decoded = canonical(unescape(unquote(text)))
        if decoded not in (normalized, text):
            yield 'decoded', decoded
    for token in list(B64.finditer(text))[:8]:
        blob = token[1]
        try:
            decoded = base64.b64decode(blob + '=' * (-len(blob) % 4), altchars=b'-_', validate=True)
            yield 'decoded', canonical(decoded.decode('utf-8'))
        except (ValueError, binascii.Error):
            continue
