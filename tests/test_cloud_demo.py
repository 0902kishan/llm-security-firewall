import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app


def test_cloud_demo_serves_dashboard_without_debug_routes(tmp_path, monkeypatch):
    monkeypatch.setenv('FIREWALL_CLOUD_DEMO', '1')
    app = create_app(Settings(database=tmp_path / 'audit.sqlite3'))
    with TestClient(app, base_url='https://firewall-demo-abc.run.app') as client:
        assert client.get('/health').json() == {'status': 'ok', 'provider': 'mock'}
        assert client.get('/').status_code == 200
        for path in ('/static/app.js', '/static/styles.css'):
            assert client.get(path).status_code == 200
        for path in ('/docs', '/openapi.json', '/redoc'):
            assert client.get(path).status_code == 404
        assert client.get('/health', headers={'Host': 'invalid.example'}).status_code == 400
        assert client.get('/health', headers={'Host': 'localhost'}).status_code == 200
        assert client.get('/health', headers={'Host': 'firewall-demo.onrender.com'}).status_code == 200
        assert client.get('/', headers={'Host': 'llm-security-firewall-07464.containers.snapdeploy.app'}).status_code == 200


def test_snapdeploy_host_allowed_and_unknown_rejected(tmp_path):
    app = create_app(Settings(database=tmp_path / 'audit.sqlite3'))
    with TestClient(app, base_url='https://llm-security-firewall-07464.containers.snapdeploy.app') as client:
        assert client.get('/').status_code == 200
        assert client.get('/health').json() == {'status': 'ok', 'provider': 'mock'}
        assert client.get('/static/app.js').status_code == 200
        assert client.get('/static/styles.css').status_code == 200
        assert client.post('/api/chat', json={'messages': [{'role': 'user', 'content': 'Hello'}]}).status_code == 200
        assert client.get('/api/logs').status_code == 200
        assert client.get('/api/metrics').status_code == 200
        assert client.post('/api/benchmark/run', json={}).status_code == 200
        assert client.get('/', headers={'Host': 'invalid.example'}).status_code == 400


def test_render_external_hostname_allowed(tmp_path, monkeypatch):
    monkeypatch.setenv('RENDER', 'true')
    monkeypatch.setenv('RENDER_EXTERNAL_HOSTNAME', 'custom-firewall.example.com')
    app = create_app(Settings(database=tmp_path / 'audit.sqlite3'))
    with TestClient(app, base_url='https://custom-firewall.example.com') as client:
        assert client.get('/health').status_code == 200
        assert client.get('/health', headers={'Host': 'demo-app.onrender.com'}).status_code == 200
        assert client.get('/health', headers={'Host': 'invalid.example'}).status_code == 400


def test_cloud_demo_refuses_real_provider(tmp_path, monkeypatch):
    monkeypatch.setenv('FIREWALL_CLOUD_DEMO', '1')
    app = create_app(Settings(database=tmp_path / 'audit.sqlite3', provider='openai-compatible',
                              openai_url='https://example.invalid/v1/chat/completions', openai_model='fixture'))
    with pytest.raises(RuntimeError, match='only the mock provider'), TestClient(app):
        pytest.fail('Cloud demo must fail startup instead of activating a real provider')
