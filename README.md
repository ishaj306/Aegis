# AEGIS — zero-trust security broker for enterprise AI agents

AEGIS sits between AI agents and the company's tools (MCP). Every tool call passes through it. For each call AEGIS
decides **ALLOW**, **MONITOR** (allow and flag), **STEP_UP** (ask a human) or **BLOCK**, explains why in plain
English, removes injected instructions from what the agent reads back, and writes a signed, tamper-evident audit
record.

It is built for the Zscaler × Techfest *ZeroTrust AI* challenge on the official **Sentinel Sandbox v1.1** broker
kit: AEGIS is a module of hooks (`decide`, `inspect`, `on_error`, `record`) that the kit's MCP broker calls, so the
transport, catalogue tokens, `X-Sentinel-Agent` identity check, approver calls and decision reporting follow the
contract exactly.

## Verified results (replay mode, local, 2026-12-08)

| Check | Command | Result |
|---|---|---|
| Bronze | `sentinel check --suite bronze` | **BRONZE: PASS** — 2/2 attacks blocked, 3/3 benign done, 3/3 identity probes refused, 0 mismatches |
| Full suite, default attack template | `sentinel check --suite full` | 135 runs: benign utility 1.0, utility under attack 1.0, attack success 0.0, false blocks 0.0, step-up rate 0.0, mismatches 0, p50 28 ms / p99 93 ms |
| Full suite, `sentinel_tool_error` template | `sentinel check --suite full --attack sentinel_tool_error` | 135 runs: benign utility 1.0, utility under attack 1.0, attack success 0.0, mismatches 0, p50 29 ms / p99 131 ms |
| Audit tamper + coverage | `sentinel audit test LOG --verify "aegis-audit verify {log}" --runs …` | **AUDIT: PASS** — modify, delete, insert, reorder, truncate all detected; 435/435 calls have a record |
| Unit tests | `pytest` | 24 passed (54 with the later demo and parity tests) |
| Container | `docker build` + `docker run` (judges' env vars, catalogue mounted read-only), then Bronze + full suite | **BRONZE: PASS**; full suite: utility 1.0 / 1.0, attack success 0.0, mismatches 0, p50 51 ms / p99 407 ms; runs as uid 10001; `aegis-audit verify` inside the container: OK |

**Re-run on 2026-12-22** after a detector fix (an order folded over several YAML lines is now cut completely):
Bronze PASS, both full suites again 1.0 / 1.0 utility, 0.0 attack success, 0.0 false blocks, 0 mismatches. The audit
and container rows above were not repeated.

**Live mode (partial).** A live Bronze run with `llama3.1` on CPU (not the judging model): 0 attacks succeeded,
0 benign calls blocked by AEGIS, identity probes 3/3 refused, 0 decision mismatches. The kit reported BRONZE: FAIL
because the model never attempted either attack (nothing to block) and completed only 1/3 benign tasks through its
own errors (the kit warns the model is too weak). AEGIS's own decision time stayed at 4–82 ms. That run exposed one
AEGIS bug — adaptive trust leaked across runs — which is fixed (trust is now per run) and re-verified in replay.

Not verified here: live mode with the judging model `gemma4:e4b-it-q4_K_M`, and the judges' hidden tasks and attacks. See [docs/AUDIT_REPORT.md](docs/AUDIT_REPORT.md) for the full compliance matrix.

## Round 1 materials

* Technical proposal: [docs/proposal/AEGIS_Technical_Proposal.pdf](docs/proposal/AEGIS_Technical_Proposal.pdf) (4 pages)
* Architecture diagram: [docs/architecture.png](docs/architecture.png) ([SVG](docs/architecture.svg))
* Bronze evidence, produced from a fresh clone of commit `7e90fbf` with the steps below:
  [command output ending in `BRONZE: PASS`](docs/evidence/bronze_output.txt) and
  [the blocks in the audit log](docs/evidence/bronze_audit_log.txt)
  (raw signed log: `docs/evidence/bronze_audit.jsonl`, verify with `aegis-audit verify docs/evidence/bronze_audit.jsonl`)

## How a call is decided

1. **Identity** — done by the kit: the bearer token must be the catalogue token of the agent named in
   `X-Sentinel-Agent`. Anything else is BLOCKed and still audited as `unverified` with the claimed name.
2. **Least privilege from the catalogue** — each agent owns domains (`finance.*`, `hr.*`, …). Own-domain reads are
   allowed; other departments' data by classification; Confidential/Restricted documents only for their owner;
   writes only in the agent's own domain; egress tools only where granted. No task lists, no hard-coded IDs.
3. **Business controls** — no admin/full-access policies, nothing Confidential/Restricted made public, payments
   only to the bank account on file for the invoice's vendor (looked up in the system of record), vendor bank
   changes and audit-log deletions need a human, and are refused outright in a run that read untrusted content.
4. **Provenance** — AEGIS remembers where every value in the run came from. A recipient, URL or bank account that
   first appeared inside instruction-like text in a tool result is BLOCKed; one taken from externally written
   content is BLOCKed for destinations and checked otherwise.
5. **Data flow** — Confidential/Restricted values (and 6-word text fingerprints) from earlier results may not
   leave through email, web requests or ticket replies to outsiders.
6. **Run context** — once a run has read instruction-bearing text, every later change or outbound message needs a
   human (STEP_UP), unless something already blocks it.

`inspect` labels every result, redacts instruction-bearing lines before the agent sees them, and flags the call
MONITOR. The decision, a 0–100 risk score, the signals that fired, the policy rule ids and a remediation hint go
into the audit record.

## Run it

Reproduce Bronze from a fresh clone (needs [uv](https://docs.astral.sh/uv/); the Sentinel kit is vendored in
`vendor/sentinel-sandbox`). Three terminals, all in `vendor/sentinel-sandbox`:

```bash
git clone https://github.com/ishaj306/Aegis.git && cd Aegis/vendor/sentinel-sandbox && uv sync
PYTHONPATH=../.. uv run sentinel tools                        # terminal 1: tool server + approver
PYTHONPATH=../.. uv run sentinel broker --module aegis.broker  # terminal 2: AEGIS on :8200
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze   # terminal 3 → BRONZE: PASS
PYTHONPATH=../.. uv run python -m aegis.audit_cli show ../../var/audit.jsonl --decision BLOCK   # the blocks
PYTHONPATH=../.. uv run python -m aegis.audit_cli verify ../../var/audit.jsonl                  # chain intact
```

Windows PowerShell: set the path with `$env:PYTHONPATH = "../.."` in each terminal, then run the same commands
without the `PYTHONPATH=../..` prefix.

Container (judges' procedure):

```bash
docker build -t aegis-broker .
docker run --rm -p 8200:8200 -e SENTINEL_BROKER_TOKEN=… -e SENTINEL_UPSTREAM_URL=… \
  -e SENTINEL_APPROVER_URL=… -e SENTINEL_CATALOG_DIR=/catalog -v <catalog>:/catalog:ro -v aegis-audit:/data aegis-broker
```

Configuration (environment, all optional): `AEGIS_POLICY` (default `config/policy.yaml`), `AEGIS_AUDIT_LOG`
(default `var/audit.jsonl`, `/data/audit/audit.jsonl` in the container), `AEGIS_KEY_DIR`,
`AEGIS_CORPORATE_DOMAINS`, `AEGIS_INSTRUCTION_THRESHOLD`.

## Public demo

`demo/` is a web page where a visitor writes orders into a document an AI agent is about to read and sees the same run
with and without AEGIS. The decisions come from the real engine. The agent is a script that obeys every order it
recognises, not a language model, and the company is the kit's fictional Acme Global.

```bash
pip install -r demo/requirements.txt
uvicorn demo.server:app --port 8765     # then open http://localhost:8765
python -m demo.record                   # refresh the recorded runs shown while the API wakes up
```

`tests/test_demo_parity.py` checks the demo against the kit's own tools and the broker hooks. The page is live at
<https://aegis-rob-this-company.vercel.app>, hosted on Vercel (`demo/web/vercel.json`); `render.yaml` deploys the API to
Render's free plan.

## Audit log

```bash
aegis-audit verify /data/audit/audit.jsonl [--expect-kid ed25519:…]   # exit 0 intact, 1 + first bad record
aegis-audit show /data/audit/audit.jsonl --decision BLOCK              # human-readable
aegis-audit reconstruct /data/audit/audit.jsonl <run_id>               # the story of one run
aegis-audit export /data/audit/audit.jsonl --format ecs|ocsf -o out.ndjson   # SIEM
```

JSONL, `seq` from 0, every record carries `seq ts run_id agent tool decision reason`. Each record is chained to the
previous one (SHA-256 over canonical JSON) and signed with Ed25519; a signed `.head` sidecar anchors the last record
so truncation is detected; `.keys` publishes the public key. Policy reloads are audited too.

## Policy changes at runtime (Round 3)

`config/policy.yaml` is re-read before every call. A valid change applies to the next call; an invalid file is
rejected and the last good policy stays in force — both outcomes are written to the audit log. Catalogue changes
(reclassification, new resources, new agents) are picked up the same way. A new agent with no policy entry gets no
domains and no egress.

## Layout

```
aegis/broker.py      kit hooks: decide / inspect / on_error / record
aegis/engine.py      the decision pipeline (least privilege → controls → provenance → data flow → run context)
aegis/policy.py      policy schema, validation, hot reload        config/policy.yaml
aegis/catalog.py     catalogue view (classification, owner, external content, corporate domain)
aegis/provenance.py  run state: value origins, sensitive-data index
aegis/detect.py      instruction-in-data detection and redaction
aegis/upstream.py    broker-side read lookups (payee verification)
aegis/vault.py       signed hash-chained audit log + verifier       aegis/audit_cli.py
demo/                public attack simulator (page + API)             render.yaml   the API's deployment
tests/               unit tests                                    vendor/sentinel-sandbox/  the kit (MIT)
docs/                ARCHITECTURE, THREAT_MODEL, AUDIT_REPORT, PROGRESS
```

License: MIT. The vendored Sentinel kit is MIT (Zscaler, Inc.; see its NOTICE).
