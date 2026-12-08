# AEGIS architecture

## Where AEGIS sits

```
agent (LLM) ──MCP──► Sentinel broker kit (:8200) ──MCP──► tool server (:8100)
                     │  verifies token + X-Sentinel-Agent        ▲
                     │  calls AEGIS hooks:                       │ extra READ lookups (payee check)
                     │    decide → [approver if STEP_UP] → call → inspect → record
                     ▼
                  AEGIS  ── audit log (JSONL, hash chain, Ed25519, signed head)
```

The kit owns transport and identity. AEGIS owns every decision and the audit trail. AEGIS never sees the user's
prompt — only tool calls and results — so "came from the user" is not observable; provenance treats unknown as
neutral, never as trusted.

## Lifecycle of one call

1. **Kit**: authenticates the agent. On failure the call is BLOCKed and `record()` still runs with
   `agent="unverified"` and the claimed name.
2. **`decide(call)`** (`broker.py`): fails closed if the audit log is unwritable; loads the current policy (hot
   reload); gets the run state (`call.session["aegis"]`); calls `engine.evaluate`.
3. **`engine.evaluate`** collects *signals* — each with a decision, a risk weight, a policy id and a sentence:
   1. least privilege (domain, classification, owner, read/write/egress)
   2. business controls from `tool_rules` (privilege escalation, public exposure, sensitive fields, payee
      verification, dual control)
   3. control-argument provenance (INSTRUCTION / UNTRUSTED / TRUSTED / UNKNOWN)
   4. data flow on egress (sensitive atoms and shingles leaving to outsiders, data in URLs, ticket replies)
   5. run context (injection seen in run, tainted run, low agent trust)

   The most severe signal wins (BLOCK > STEP_UP > MONITOR > ALLOW). Risk = top signal + 5 per extra signal (≤100).
   The reason reads "Blocked: finance -> send_email on egress.email (Public): …" with the top three causes.
4. **Kit**: STEP_UP goes to the approver; ALLOW/MONITOR/approved calls are forwarded.
5. **`inspect(call, output)`**: finds instruction-bearing spans (`detect.find_spans`), records the result's atoms
   with their provenance class and (for Confidential+) into the sensitive index, redacts the spans, and flags
   MONITOR when spans were found or the resource holds external content.
6. **`record(call, event)`**: writes one signed audit record with decision, reason, args, resource,
   classification, signals, policy ids, risk score, trust score, remediation, approval, executed, output hash,
   instruction spans. Updates the agent's trust score.
7. **`on_error`**: reads of Public/Internal data in the agent's own or shared domains fail **open** (MONITOR);
   everything else fails **closed** (BLOCK).

## Provenance and data lineage

Every relayed result is split into *atoms*: e-mail addresses and their domains, URLs and hosts, IBAN-like
accounts, long numbers, identifiers, short field values. Atoms inside instruction spans are INSTRUCTION; others are
UNTRUSTED (resource holds external content) or TRUSTED. INSTRUCTION always wins. When a write or egress call
arrives, each *control argument* (recipient, URL, bank account, invoice id, ticket id, …) is traced back:

| origin | redirecting value (recipient, URL, account, email/URL/IBAN-shaped) | other value |
|---|---|---|
| INSTRUCTION | BLOCK | STEP_UP |
| UNTRUSTED | BLOCK for destinations | MONITOR for record keys (INV-1043), STEP_UP otherwise |
| TRUSTED / UNKNOWN | — | — |

## Audit vault

* record = `{seq, ts, …fields, prev_hash, kid, hash, sig}`; `hash = sha256(prev_hash ‖ canonical(record − hash − sig))`
* `sig = Ed25519(hash)`; key in `<log dir>/keys/audit-signing.key` (0600, created once); public key in `<log>.keys`
* `<log>.head` = signed `{seq, hash}` of the last record, replaced atomically after each append → truncation
* writes are serialised by a lock, fsynced; on start the vault recovers `seq`/`prev_hash` from the tail and
  newline-terminates a torn last line (kept as evidence; verify reports it)
* `verify` reports MALFORMED, MISSING_FIELD, SEQ_GAP, SEQ_DUPLICATE, REORDERED, CHAIN_BROKEN, MODIFIED,
  BAD_SIGNATURE, UNKNOWN_KEY, TRUNCATED, with line and seq; first issue printed first.
