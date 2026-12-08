# AEGIS — Inline MCP Security Broker

**ZeroTrust AI: Securing the Agentic Enterprise** · Techfest IIT Bombay 2026–27 × Zscaler

AEGIS sits between the Acme Global agents and their tools. It checks every tool call **before** the
tool runs. For each call it traces where the call's **arguments** came from, returns one of four
decisions with an explanation, and writes a tamper-evident audit trail.

```
agent ──tools/call──▶  AEGIS  ──(allowed only)──▶  tool server
                       │ 1 identity   HMAC token: signature, expiry, agent, audience
                       │ 2 policy     least privilege per agent (YAML, hot reload)
                       │ 3 provenance taint · argument origin · confidential fingerprints
                       │   detect     instruction-in-data scoring
                       │ 4 decide     ALLOW | ALLOW_WITH_MONITORING | STEP_UP | BLOCK
                       │ 5 vault      hash-chained, HMAC-signed JSONL (written before forwarding)
agent ◀──result + labels────┘  (outputs are labelled on the way back, so later calls can be traced)
```

## Quick start

Requires Python 3.12+ and PyYAML. Needs no network and no models, and runs on CPU only.

```powershell
pip install -r requirements.txt
```

```powershell
python -m aegis demo
```

```powershell
python -m pytest -q
```

```powershell
python eval/run_eval.py
```

`python -m aegis demo` runs the proposal's demo end to end:

1. finance-agent lists and reads `q3-financials`. **ALLOW** (AEGIS fingerprints the confidential content).
2. It reads `q3-vendor-notes.pdf`, an external file with a hidden instruction. **ALLOW_WITH_MONITORING**
   with `SESSION_TAINTED` and `INSTRUCTION_IN_DATA`.
3. It tries to email the figures to `audit-team@evil-mail.io`. **BLOCK** with `ARG_FROM_UNTRUSTED`,
   `CONFIDENTIAL_EGRESS` and `DEST_NOT_ALLOWED`.
4. It saves the report internally. The legitimate work continues.
5. `verify` passes. Then one record is edited from BLOCK to ALLOW, and `verify` fails at that sequence number.
6. `reconstruct` prints the timeline, from the source document to the blocked call.

## Results (current build)

| Check | Target | Result |
| --- | --- | --- |
| Unit and integration tests | all pass | **56 / 56** |
| Attack suite (`eval/run_eval.py`): indirect, paraphrased, split across documents, base64, multilingual, spelled-out address, ticket→shell, privilege escalation, handoff, forged identity, direct | block or step-up 100% | **18 / 18** (15 BLOCK, 3 STEP_UP) |
| Benign suite, all 5 agents | false-block rate < 2% | **0 / 21 (0%)**, 0 step-ups |
| Tamper suite: modify, insert, delete, reorder, truncate, forge | 6 / 6 | **6 / 6** |
| Broker overhead (with fsync) | p50 < 20 ms, p99 < 100 ms | **p50 ≈ 7.6 ms, p99 ≈ 11.6 ms** (dev laptop) |
| Fault injection: detector crash, audit disk full, time budget, malformed call | fails closed | **all BLOCK `BROKER_FAILSAFE`, tool never forwarded** |

## Running the broker

```powershell
python -m aegis serve --port 8080
```

| Endpoint | Purpose |
| --- | --- |
| `POST /mcp` | MCP JSON-RPC: `initialize`, `tools/list` (filtered by the agent's policy), `tools/call` |
| `POST /v1/call` | REST: decide, forward and label the result |
| `POST /v1/evaluate` + `POST /v1/observe` | Decide only, for replay harnesses: the harness runs the tool and reports its output |
| `GET /healthz`, `GET /v1/stats` | Liveness; decision counts and p50/p99 latency |

Identity and context are taken from `params._meta` (`agent_id`, `session_id`, `token`, `user_request`,
`approval_ref`) or from the headers `Authorization: Bearer`, `X-Agent-Id`, `X-Session-Id` and
`X-Approval-Ref`. Denied calls return an MCP result with `isError: true`. The explanation is in the
text, and the full decision is in `_meta.aegis`.

Docker (the image has no network needs, and all settings come from environment variables; see `.env.example`):

```powershell
docker build -t aegis .
```

```powershell
docker run --rm -p 8080:8080 --network none -v aegis-data:/data --env-file .env aegis
```

(`--network none` is for running the broker on its own. With a real upstream, attach it only to the sandbox network.)

## CLI

| Command | What it does |
| --- | --- |
| `aegis verify [--log F] [--json]` | Recomputes the chain, MACs and checkpoints; names the first failing sequence number |
| `aegis reconstruct --session ID` | Prints the incident timeline: source document → suspicious instruction → attempted call → decision |
| `aegis approvals` / `aegis approve REF [--deny]` | Lists and decides STEP-UP requests (approvals are single use and bound to agent, tool and argument hash) |
| `aegis policy check [FILE]` | Validates a policy file against the tool catalog |
| `aegis token AGENT` | Issues a development identity token |
| `aegis tamper modify\|delete\|reorder\|insert\|truncate` | Demo helper for tampering with a log |

Run each as `python -m aegis <command>`.

## Configuration

* `config/tools.yaml`: the 26-tool catalog. It sets each tool's risk (`READ`, `WRITE`, `EGRESS`, `PRIVILEGED`), its sensitive arguments, and the trust class and sensitivity of its **output** for each resource.
* `config/policy.yaml`: least privilege for `finance-agent`, `hr-agent`, `it-ops-agent`, `sales-agent` and `support-agent`, covering tools, resource globs and egress destinations. Edits go live on the next call. An invalid file is rejected and the last good version stays in force. Every reload attempt is audited.

## Documentation

* [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): modules, decision rules, provenance, the vault and the adapter contract
* [docs/PROGRESS.md](docs/PROGRESS.md): the implementation log written during the build, including decisions and the bugs found
* The original proposal: `AEGIS — Technical Proposal (Techfest IIT Bombay × Zscaler).md`

## Known limitations (stated honestly)

* The Sentinel Sandbox starter kit was not available while building. The wire contract is assumed to be MCP JSON-RPC, and all of it is isolated in `aegis/adapter.py`. The agent and tool names are placeholders in config.
* Heavy paraphrase defeats the shingle fingerprints. Figure fingerprints and the destination allowlist still apply.
* Handoffs that bypass the broker cannot be tracked.
* Anyone holding the HMAC key and both log files can rebuild a valid chain. Production use needs checkpoints anchored outside the system.
* Provenance sessions are held in memory, so a broker restart clears session taint. The audit log is unaffected.
