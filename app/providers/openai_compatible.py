import json

import httpx

from app.providers.base import ProviderInput

MAX_UPSTREAM_BYTES = 256 * 1024


class OpenAICompatibleProvider:
    name = 'openai-compatible'

    def __init__(self, client: httpx.AsyncClient, url: str, model: str, key: str):
        self.client, self.url, self.model, self._key = client, url, model, key

    async def complete(self, payload: ProviderInput) -> str:
        headers = {'Authorization': f'Bearer {self._key}', 'Accept-Encoding': 'identity'}
        body = {'model': self.model, 'messages': payload.upstream_messages(), 'max_tokens': 512, 'stream': False}
        async with self.client.stream('POST', self.url, json=body, headers=headers) as res:
            res.raise_for_status()
            if res.headers.get('content-encoding', 'identity').lower() != 'identity':
                raise ValueError('Unsupported provider response encoding')
            data = bytearray()
            async for chunk in res.aiter_bytes(chunk_size=8192):
                if len(data) + len(chunk) > MAX_UPSTREAM_BYTES:
                    raise ValueError('Provider response exceeds byte limit')
                data.extend(chunk)
        message = json.loads(data)['choices'][0]['message']
        if message.get('tool_calls') or message.get('function_call'):
            raise ValueError('Tool requests are not supported')
        content = message['content']
        if not isinstance(content, str):
            raise ValueError('Provider returned a non-text completion')
        return content
