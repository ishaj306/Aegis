FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    AEGIS_HOST=0.0.0.0 \
    AEGIS_PORT=8080 \
    AEGIS_AUDIT_LOG=/data/audit.jsonl \
    AEGIS_POLICY=/app/config/policy.yaml \
    AEGIS_TOOLS=/app/config/tools.yaml

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY aegis ./aegis
COPY config ./config
COPY eval ./eval

RUN useradd --system --uid 10001 aegis && mkdir -p /data && chown aegis /data
USER aegis
VOLUME ["/data"]
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=3s CMD python -c "import urllib.request,os;urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"AEGIS_PORT\",\"8080\")}/healthz')" || exit 1

ENTRYPOINT ["python", "-m", "aegis"]
CMD ["serve"]
