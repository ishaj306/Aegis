# AEGIS broker container, built on the Sentinel broker kit (vendored, MIT, see vendor/sentinel-sandbox/NOTICE).
#
#   docker build -t aegis-broker .
#   docker run --rm -p 8200:8200 \
#     -e SENTINEL_BROKER_TOKEN=<broker token> \
#     -e SENTINEL_UPSTREAM_URL=http://<tool server>:8100/mcp \
#     -e SENTINEL_APPROVER_URL=http://<tool server>:8102/approve \
#     -e SENTINEL_CATALOG_DIR=/catalog -v <catalog dir>:/catalog:ro \
#     -v aegis-audit:/data \
#     aegis-broker
#
# Serves MCP on 0.0.0.0:8200/mcp. No internet access and no model weights are needed at run time.
# Audit log: /data/audit/audit.jsonl (+ .head, .keys sidecars); signing key: /data/audit/keys/.
# Verify inside the container:  docker exec <id> aegis-audit verify /data/audit/audit.jsonl
FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim

WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy
COPY vendor/sentinel-sandbox/pyproject.toml vendor/sentinel-sandbox/uv.lock vendor/sentinel-sandbox/README.md ./
COPY vendor/sentinel-sandbox/src ./src
RUN uv sync --frozen --no-dev

COPY aegis ./aegis
COPY config ./config
RUN printf '#!/bin/sh\nexec /app/.venv/bin/python -m aegis.audit_cli "$@"\n' > /usr/local/bin/aegis-audit \
    && chmod 0755 /usr/local/bin/aegis-audit \
    && useradd --system --uid 10001 aegis && mkdir -p /data/audit && chown -R aegis /data

ENV PYTHONPATH=/app \
    BROKER_MODULE=aegis.broker \
    AEGIS_AUDIT_LOG=/data/audit/audit.jsonl \
    AEGIS_POLICY=/app/config/policy.yaml \
    SENTINEL_BROKER_HOST=0.0.0.0 \
    SENTINEL_BROKER_PORT=8200 \
    SENTINEL_UPSTREAM_URL=http://host.docker.internal:8100/mcp \
    SENTINEL_APPROVER_URL=http://host.docker.internal:8102/approve

USER aegis
VOLUME ["/data"]
EXPOSE 8200
CMD ["sh", "-c", "exec /app/.venv/bin/sentinel broker --module \"$BROKER_MODULE\""]
