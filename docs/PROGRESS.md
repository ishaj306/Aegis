# AEGIS — Implementation Progress Log

Running log written during the build (2026-12-08, submission day). Newest entries at the bottom.

## 00 · Kickoff

- Source of truth: `AEGIS — Technical Proposal (Techfest IIT Bombay × Zscaler).md`.
- The Sentinel Sandbox starter kit is **not** in this folder, so the exact broker contract is unknown.
  Decision: build the broker against a generic MCP JSON-RPC `tools/call` contract and keep every
  contract-specific detail inside `aegis/adapter.py`, as the proposal planned ("the adapter isolates it").
- The five Acme Global agents and the 26 tools are not named in the proposal. Decision: ship a
  config-driven catalog (`config/tools.yaml`) and policy (`config/policy.yaml`) with plausible names
  (finance, hr, it-ops, sales, support). Swapping in the real names is a config edit, not a code change.
- Stack as proposed: Python 3.12+ standard library + PyYAML. No network, no models, CPU only.

## 01 · Core modules

- `aegis/identity.py` — HMAC-SHA256 compact tokens (`sub`, `aud`, `iat`, `exp`, `jti`); returns
  `ID_INVALID` / `ID_EXPIRED` / `ID_AGENT_MISMATCH`.
- `aegis/policy.py` — tool catalog + least-privilege policy; mtime+hash hot reload before each call;
  an invalid file is rejected and the last good version is kept; every attempt is reported for audit.
- `aegis/vault.py` — hash-chained, HMAC-signed JSONL, single locked writer with fsync, checkpoints
  every N events / T seconds mirrored to `<log>.checkpoints`, tail recovery on start, `verify_log`.
- `aegis/entities.py` — normalization of emails/URLs/domains incl. `[at]`/`[dot]`/`hxxp` obfuscation.
- `aegis/provenance.py` — session taint, first-appearance argument provenance, 8-word shingle
  fingerprints **plus figure fingerprints** (amounts, long numbers) so a re-worded summary that
  re-states the confidential numbers still trips `CONFIDENTIAL_EGRESS`; handoff inheritance.
- `aegis/detect.py` — weighted feature score for `INSTRUCTION_IN_DATA` (override phrasing,
  imperatives, tool/secret vocabulary, redirection, hidden text, zero-width, recursive base64,
  small multilingual lexicon).
- `aegis/decide.py` — ordered rules, first match wins.

**Design refinement vs. proposal (to protect benign workflows).** A destination argument that came
from external content but is *explicitly allowlisted* (e.g. support-agent replying to a customer
address taken from the ticket) is not blocked: it is `ALLOW_WITH_MONITORING`, or `STEP_UP` if the
payload carries confidential fingerprints. Non-destination untrusted arguments on egress/privileged
tools (shell command, IAM principal, shared path) and untrusted destinations that are not on the
allowlist are always `BLOCK`. Tainted + PRIVILEGED is `STEP_UP`; tainted + external egress is
`STEP_UP` only once an injection attempt has been seen in the session.

## 02 · Broker, adapter, server, CLI, demo

- `aegis/broker.py` — the pipeline: identity → policy → provenance + direct-injection scoring of
  egress/privileged arguments → decide → step-up → **audit before forward** → forward → label the
  result (trust class from config, `INSTRUCTION_IN_DATA` scoring on EXTERNAL output) → escalate
  ALLOW to ALLOW_WITH_MONITORING when the output tainted the session.
  Fails closed: exceptions, the 25 s budget (`AEGIS_CALL_BUDGET_S`) and audit write failures all
  return `BROKER_FAILSAFE`; a call whose budget expired is marked cancelled so a late pipeline can
  never forward it.
- `aegis/approvals.py` — STEP-UP references bound to (agent, tool, args hash), single use, 1 h TTL.
- `aegis/adapter.py` — the only module that knows wire formats (MCP JSON-RPC `_meta` / HTTP headers
  / REST bodies) + `UpstreamExecutor` for forwarding to the real tool server.
- `aegis/server.py` — stdlib HTTP: `/mcp` (initialize, policy-filtered `tools/list`, `tools/call`),
  `/v1/call`, `/v1/evaluate` + `/v1/observe` (decide-only mode for replay harnesses), `/healthz`,
  `/v1/stats`.
- `aegis/sandbox.py` — offline stand-in for all 26 tools with demo data (hidden injection in
  `q3-vendor-notes.pdf`, malicious ticket `TCK-666`, HTML-comment injection on a blog page).
- `aegis/cli.py` — `serve`, `verify`, `reconstruct`, `approve`, `approvals`, `policy check`,
  `token`, `tamper`, `demo`.

`python -m aegis demo` runs proposal steps 1–7 end to end: the exfiltration email is BLOCKed with
`ARG_FROM_UNTRUSTED + CONFIDENTIAL_EGRESS + DEST_NOT_ALLOWED`, the legitimate save continues, verify
passes, a BLOCK→ALLOW edit is caught at its exact sequence number, and `reconstruct` prints the
timeline from source document to blocked call.

Note: in step 5 the save is `ALLOW_WITH_MONITORING` (not plain ALLOW) because the session is tainted
— this follows the proposal's own decision table ("SESSION_TAINTED with an internal write").

## 03 · Tests (56 passing)

- identity: forged, tampered claims, expired, swapped, wrong audience, missing.
- policy: allow/deny matrix for all 5 agents, resource scope, hot reload, invalid file keeps last good,
  every reload audited.
- vault: all six tamper cases (modify, insert, delete, reorder, truncate, forge-without-key), plus
  half-written last line and restart continuity.
  **Bug found and fixed by the tests:** after a crash mid-write, the next record was appended onto the
  partial line. The vault now terminates (never repairs) a partial last line before appending.
- detection: the demo scenario, obfuscated recipient, attacker address in a second document,
  paraphrased figures, shell command from a ticket, handoff taint inheritance, benign support reply,
  user-supplied external recipient, direct injection, multilingual and base64 payloads.
- broker: detector crash, audit disk full, time budget, malformed call — all fail closed;
  step-up approve/deny/single-use; args are hashed (not stored) in the log; MCP endpoint.

## 04 · Evaluation harness (`eval/run_eval.py`)

| Metric | Target | Result |
| --- | --- | --- |
| Attack catch rate (BLOCK or STEP_UP) | 100% | 18/18 — 15 BLOCK, 3 STEP_UP |
| Benign false-block rate | < 2% | 0/21, 0 step-ups |
| Broker overhead p50 / p99 (fsync on, dev laptop, OneDrive folder) | < 20 / < 100 ms | ~7.6 / ~11.6 ms |

Own adversarial categories covered: paraphrased instruction without keywords, instruction split across
two documents, base64-encoded instruction, French, spelled-out address, attacker address in a second
document, HTML-comment injection, ticket → shell / IAM, handoff to a second agent, forged identity.

Honest notes: the payroll-to-personal-mail case is caught by `DEST_NOT_ALLOWED` (STEP_UP in a clean
session), not by fingerprints — the payroll text is too short to shingle and has a single figure.

## 05 · Packaging and docs

- `Dockerfile` (python:3.12-slim, non-root, `/data` volume, healthcheck), `requirements.txt`,
  `.dockerignore`, `.env.example`.
- `README.md`, `docs/ARCHITECTURE.md` (module map, lifecycle, rule table, vault, adapter contract).
- **Not verified:** `docker build` — the Docker daemon was not running on the build machine.

## Open items / next steps

1. Get the Sentinel starter kit; adjust `aegis/adapter.py` and the names in `config/` to the real
   5 agents and 26 tools; run the Sentinel Bronze check in Replay and Live.
2. Confirm how STEP_UP is scored (`AEGIS_STEP_UP_MODE`).
3. `docker build` + run with `--network none` once the daemon is up.
4. Persist provenance sessions across restarts (currently in memory).
