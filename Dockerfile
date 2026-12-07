FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 \
    PORT=10000 FIREWALL_CLOUD_DEMO=1 FIREWALL_PROVIDER=mock \
    FIREWALL_BLOCK_SCORE=65 FIREWALL_PII_MODE=redact \
    FIREWALL_DATABASE=/tmp/firewall/audit.sqlite3

WORKDIR /srv/firewall
COPY requirements.txt ./
RUN sed '/^pytest/d' requirements.txt > /tmp/firewall-runtime-requirements.txt \
    && python -m pip install --disable-pip-version-check -r /tmp/firewall-runtime-requirements.txt \
    && rm /tmp/firewall-runtime-requirements.txt \
    && groupadd --gid 10001 firewall \
    && useradd --uid 10001 --gid 10001 --no-create-home firewall
COPY app/ ./app/
COPY data/redteam_cases.json ./data/redteam_cases.json
USER 10001:10001
EXPOSE 10000
CMD ["sh", "-c", "exec python -m uvicorn app.main:app --host 0.0.0.0 --port \"${PORT:-10000}\" --no-proxy-headers"]
