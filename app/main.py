import asyncio
import logging
import os
import sqlite3
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.datastructures import Headers
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app.api import router
from app.audit import Audit
from app.config import ROOT, Settings
from app.providers.mock import MockProvider
from app.providers.openai_compatible import OpenAICompatibleProvider
from app.schemas import MAX_BODY

STATIC = ROOT / 'app/static'
logger = logging.getLogger('firewall')


class RequestGuard:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope['type'] != 'http':
            return await self.app(scope, receive, send)

        async def secured_send(message):
            if message['type'] == 'http.response.start':
                headers = list(message.get('headers', []))
                headers.extend([(b'x-content-type-options', b'nosniff'),
                                (b'x-frame-options', b'DENY'), (b'referrer-policy', b'no-referrer')])
                if scope['path'] not in ('/docs', '/redoc', '/docs/oauth2-redirect'):
                    headers.append((b'content-security-policy', b"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"))
                if not scope['path'].startswith('/static/'):
                    headers.append((b'cache-control', b'no-store'))
                message = {**message, 'headers': headers}
            await send(message)

        async def reject(status, detail):
            await JSONResponse({'detail': detail}, status)(scope, receive, secured_send)

        if scope['method'] == 'POST' and scope['path'] in ('/api/chat', '/api/benchmark/run'):
            headers = Headers(scope=scope)
            if headers.get('sec-fetch-site') == 'cross-site':
                return await reject(403, 'Cross-site requests are not accepted.')
            if headers.get('content-type', '').split(';')[0].strip().lower() != 'application/json':
                return await reject(415, 'Use application/json.')
            claimed = headers.get('content-length', '')
            if claimed.isascii() and claimed.isdecimal() and (len(claimed) > 10 or int(claimed) > MAX_BODY):
                return await reject(413, 'Request body too large.')
            body = bytearray()
            try:
                async with asyncio.timeout(10):
                    while True:
                        msg = await receive()
                        if msg['type'] == 'http.disconnect':
                            return
                        chunk = msg.get('body', b'')
                        if len(body) + len(chunk) > MAX_BODY:
                            return await reject(413, 'Request body too large.')
                        body.extend(chunk)
                        if not msg.get('more_body', False):
                            break
            except TimeoutError:
                return await reject(408, 'Request body timed out.')
            delivered = False

            async def replay():
                nonlocal delivered
                if delivered:
                    return await receive()
                delivered = True
                return {'type': 'http.request', 'body': bytes(body), 'more_body': False}

            return await self.app(scope, replay, secured_send)
        return await self.app(scope, receive, secured_send)


def create_app(settings: Settings | None = None, provider_override=None):
    @asynccontextmanager
    async def lifespan(app):
        active = settings or Settings.from_env()
        if cloud_demo and active.provider != 'mock':
            raise RuntimeError('Cloud demo supports only the mock provider')
        app.state.settings = active
        app.state.audit = Audit(active.database)
        app.state.audit.initialize()
        app.state.benchmark_lock = asyncio.Lock()
        async with httpx.AsyncClient(timeout=8, follow_redirects=False, trust_env=False,
                                     limits=httpx.Limits(max_connections=12, max_keepalive_connections=6)) as client:
            if provider_override is not None:
                app.state.provider = provider_override
            elif active.provider == 'openai-compatible':
                key = os.environ.get('FIREWALL_OPENAI_KEY', '')
                if not key.strip():
                    raise RuntimeError('FIREWALL_OPENAI_KEY is required for the configured provider')
                app.state.provider = OpenAICompatibleProvider(client, active.openai_url, active.openai_model, key)
            else:
                app.state.provider = MockProvider()
            yield

    cloud_demo = os.getenv('FIREWALL_CLOUD_DEMO') == '1'
    app = FastAPI(title='LLM Security Firewall', version='1.0.0', lifespan=lifespan, redoc_url=None,
                  docs_url=None if cloud_demo else '/docs', openapi_url=None if cloud_demo else '/openapi.json',
                  description='Gateway with input/context inspection, output DLP and metadata-only audit.')
    # Cloud Run, Render, and SnapDeploy assign HTTPS hostnames on deployment.
    # Keep local hosts for container probes and reject unknown hosts.
    hosts = ['localhost', '127.0.0.1', '*.snapdeploy.app']
    if cloud_demo or os.getenv('RENDER') == 'true':
        hosts += ['*.run.app', '*.onrender.com']
    for extra in (os.getenv('RENDER_EXTERNAL_HOSTNAME', ''), *os.getenv('FIREWALL_ALLOWED_HOSTS', '').split(',')):
        host = extra.strip()
        if host and host not in hosts:
            hosts.append(host)
    if settings:
        hosts += ['testserver']
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=hosts)
    app.add_middleware(RequestGuard)

    @app.exception_handler(RequestValidationError)
    async def invalid_request(_request: Request, _exc: RequestValidationError):
        return JSONResponse({'detail': 'Invalid request. Check field, role and length requirements.'}, 422)

    @app.exception_handler(sqlite3.Error)
    async def unavailable(_request: Request, _exc: sqlite3.Error):
        logger.error('Audit storage operation failed')
        return JSONResponse({'detail': 'Audit storage unavailable.'}, 503)

    @app.get('/', include_in_schema=False)
    async def dashboard():
        return FileResponse(STATIC / 'index.html')

    app.include_router(router)
    app.mount('/static', StaticFiles(directory=STATIC), name='static')
    return app


app = create_app()
