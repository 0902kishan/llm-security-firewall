import asyncio
import logging
import sqlite3
from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, Request, Response
from starlette.concurrency import run_in_threadpool

from app.benchmark import run_benchmark
from app.gateway import protect
from app.schemas import ChatRequest, ChatResult

router = APIRouter()
logger = logging.getLogger('firewall')


@router.get('/health')
async def health(request: Request):
    return {'status': 'ok', 'provider': request.app.state.provider.name}


@router.post('/api/chat', response_model=ChatResult, responses={502: {'model': ChatResult}, 503: {'model': ChatResult}})
async def chat(payload: ChatRequest, request: Request, response: Response):
    state = request.app.state
    if payload.provider is not None and payload.provider != state.provider.name:
        raise HTTPException(400, 'Requested provider is not configured.')
    result = await protect(payload, state.provider, state.settings)
    try:
        await run_in_threadpool(state.audit.append, result)
    except sqlite3.Error:
        logger.error('Audit write failed: request_id=%s', result.request_id)
        response.status_code = 503
        return result.model_copy(update={'action': 'ERROR', 'stage': 'inspection', 'response': None,
                                         'reason': 'Audit storage unavailable; output withheld.'})
    if result.action == 'ERROR':
        response.status_code = 502 if result.stage == 'provider' else 503
    return result


@router.get('/api/logs')
def logs(request: Request, limit: Annotated[int, Query(ge=1, le=100)] = 25):
    return {'events': request.app.state.audit.logs(limit)}


@router.get('/api/metrics')
def metrics(request: Request):
    return request.app.state.audit.metrics()


def run_and_store(state):
    report = asyncio.run(run_benchmark(state.settings))
    state.audit.save_benchmark(report)
    return report


@router.post('/api/benchmark/run')
async def benchmark(request: Request):
    state = request.app.state
    if state.benchmark_lock.locked():
        raise HTTPException(409, 'A benchmark run is already in progress.')
    async with state.benchmark_lock:
        return await run_in_threadpool(run_and_store, state)
