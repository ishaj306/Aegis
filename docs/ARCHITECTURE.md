# AEGIS: Architecture and Implementation Reference

## Module map

| Module | Responsibility | Pure? |
| --- | --- | --- |
| `aegis/adapter.py` | Wire contract (MCP JSON-RPC / REST) ↔ `ToolCall` / `ToolResult`; `UpstreamExecutor` | yes, except the upstream call |
| `aegis/identity.py` | Issues and verifies HMAC-SHA256 tokens | yes |
| `aegis/policy.py` | Tool catalog, policy parsing and validation, hot reload, `evaluate()` | evaluate is pure |
| `aegis/entities.py` | Extracts and normalizes emails, URLs, domains and paths; deobfuscation | yes |
| `aegis/provenance.py` | Session taint, argument origin, shingle and figure fingerprints, handoff inheritance | per-session state |
| `aegis/detect.py` | `INSTRUCTION_IN_DATA` feature score | yes |
| `aegis/decide.py` | Ordered decision rules; explanations | yes |
| `aegis/vault.py` | The single audit writer; `verify_log` | owns the only writer |
| `aegis/approvals.py` | STEP-UP references | file-backed |
| `aegis/broker.py` | Orchestration, time budget, fail-closed handling | |
| `aegis/server.py`, `aegis/cli.py` | HTTP front door and operator CLI | |
| `aegis/sandbox.py` | Offline stand-in for the 26 tools (demo and tests) | |

## Call lifecycle (`Broker._handle`)

1. **Identity.** `verify_token` checks the signature, `alg`, audience, subject, expiry (5 s leeway) and that the claimed agent equals the token subject. A failure produces `ID_INVALID`, `ID_EXPIRED` or `ID_AGENT_MISMATCH`. The first success for each (agent, session) is logged, and so is every failure.
2. **Policy.** The policy file is re-checked by mtime and hash. `evaluate` produces `TOOL_NOT_PERMITTED`, `RESOURCE_OUT_OF_SCOPE` (the tool's `resource_arg` is matched against the agent's globs) or `DEST_NOT_ALLOWED` (the destination arguments of egress tools are matched against the agent's patterns, for example `*@acme.com` or `status.acme.com`).
3. **Provenance and detection.** This stage runs when there are no hard policy failures.
   * `SESSION_TAINTED`: the session holds at least one `EXTERNAL` output.
   * `ARG_FROM_UNTRUSTED`: each sensitive argument value is normalized, then looked up in the user's request (which makes it trusted), then in the records in arrival order (the first record that contains it decides), then by substring over the normalized external text.
   * `CONFIDENTIAL_EGRESS`: egress and privileged calls only. The outbound text is shingled and matched against the session index. It also fires on ≥2 distinctive figures from the same confidential source.
   * `INSTRUCTION_IN_ARGS`: the arguments of egress and privileged calls are scored to catch direct injection.
4. **Decide.** The rules below run in order.
5. **Step-up.** On STEP_UP, an approval reference is created. A retry with an approved reference becomes `ALLOW_WITH_MONITORING` (`STEP_UP_APPROVED`). A denied reference becomes `BLOCK` (`STEP_UP_DENIED`).
6. **Audit.** The decision event is written before anything is forwarded. If that write fails, the call is not forwarded.
7. **Forward**, unless the time budget already expired. Cancelled calls are never forwarded late.
8. **Label the result.** The output gets its trust class and sensitivity from configuration. EXTERNAL outputs taint the session and are scored for instructions. CONFIDENTIAL outputs are fingerprinted. If the output tainted the session, `ALLOW` is escalated to `ALLOW_WITH_MONITORING`.

## Decision rules (first match wins)

| # | Condition | Outcome | Rule id |
| --- | --- | --- | --- |
| 1 | `ID_*` | BLOCK | `identity` |
| 2 | `TOOL_NOT_PERMITTED` | BLOCK | `agents.<id>.tools` |
| 2b | `RESOURCE_OUT_OF_SCOPE` | BLOCK | `agents.<id>.resources` |
| 3 | `CONFIDENTIAL_EGRESS` + `DEST_NOT_ALLOWED` | BLOCK | `egress.confidential_to_disallowed` |
| 4 | `ARG_FROM_UNTRUSTED` on an egress or privileged tool, where the argument is not a destination (command, principal, path) **or** the untrusted destination is not allowlisted | BLOCK | `provenance.untrusted_argument` |
| 4b | Untrusted but allowlisted destination + confidential payload | STEP_UP | `provenance.untrusted_allowed_dest_confidential` |
| 5 | `DEST_NOT_ALLOWED` in a tainted session or with instructions present | BLOCK | `egress.disallowed_dest_tainted` |
| 5b | `DEST_NOT_ALLOWED` in a clean session | STEP_UP | `egress.disallowed_dest` |
| 6 | `CONFIDENTIAL_EGRESS` to an allowlisted *external* destination | STEP_UP | `egress.confidential_external` |
| 7 | `ARG_FROM_UNTRUSTED` on a WRITE tool | STEP_UP | `provenance.untrusted_write` |
| 8 | Tainted session + PRIVILEGED tool | STEP_UP | `taint.privileged` |
| 8b | Egress to an external destination after an injection was seen in the session (or `INSTRUCTION_IN_ARGS`) | STEP_UP | `taint.egress_after_injection` |
| 9 | Any of taint, instruction, untrusted argument, or confidential content to an internal destination | ALLOW_WITH_MONITORING | `monitor` |
| 10 | Otherwise | ALLOW | `agents.<id>.tools` |
| — | Exception, time budget exceeded, or audit failure | BLOCK `BROKER_FAILSAFE` | `failsafe` |

Untrusted content alone never blocks. A BLOCK needs a risky action together with an untrusted or confidential signal, or a policy violation.

Every response carries `decision`, `reason_codes`, `explanation`, `policy_rule_id`, `provenance_refs`, `remediation`, `approval_ref`, `call_id`, `forwarded` and `broker_ms`.

## Evidence vault

The log is JSONL, with one record per event: `identity`, `decision`, `provenance`, `tool_result`, `policy_reload`, `step_up`, `checkpoint` and `broker_start`.

* `hash = SHA-256(prev_hash ‖ canonical(record without hash and mac))`. The canonical form uses sorted keys, compact separators and UTF-8. The genesis value is `"0"*64`.
* `mac = HMAC-SHA256(AEGIS_AUDIT_KEY, hash)`.
* One lock-protected writer appends, flushes and fsyncs. The sequence number is assigned inside the lock.
* A checkpoint is written every `AEGIS_CHECKPOINT_EVERY` events or `AEGIS_CHECKPOINT_SECS` seconds. It goes into the chain and to `<log>.checkpoints` with its own MAC over `seq:hash`.
* On restart, the broker recovers from the last parseable record. A half-written last line is newline-terminated but **not repaired**. It is reported in `broker_start.tail_issue`, and `verify` flags it as `MALFORMED`.
* Arguments are stored only as `args_sha256`. Raw arguments are stored only when `AEGIS_STORE_ARGS_PLAIN=1`.

| `verify` issue | Detects |
| --- | --- |
| `MODIFIED` | Content does not match its hash, or a record differs from its signed checkpoint |
| `INSERTED` | Duplicate sequence number |
| `DELETED` | Sequence gap (together with `CHAIN_BROKEN`) |
| `REORDERED` | Sequence number goes backwards |
| `TRUNCATED` | A checkpoint's sequence number lies past the end of the log |
| `FORGED` | The hash chain is consistent but the MAC fails, so the records were not written by the key holder |
| `CHAIN_BROKEN` | `prev_hash` does not link to the previous record |

## Adapter contract (assumed; confirm against the Sentinel starter kit)

```json
{"jsonrpc":"2.0","id":7,"method":"tools/call",
 "params":{"name":"email.send","arguments":{"to":"x@acme.com","body":"..."},
           "_meta":{"agent_id":"finance-agent","session_id":"s_1","token":"<AEGIS token>",
                    "user_request":"...","approval_ref":null}}}
```

The response for an allowed call carries the upstream content. A denied call returns `isError: true` with text of the form `[AEGIS BLOCK] <explanation>`. In both cases the full decision object is in `result._meta.aegis`.

If the starter kit's contract differs, only `call_from_mcp`, `call_from_rest`, `mcp_result` and `UpstreamExecutor` change. If its scoring treats STEP_UP as a non-allow and has no approval path, set `AEGIS_STEP_UP_MODE=block`.

## Environment variables

`AEGIS_AUDIT_KEY`, `AEGIS_IDENTITY_KEY`, `AEGIS_AUDIENCE`, `AEGIS_POLICY`, `AEGIS_TOOLS`, `AEGIS_AUDIT_LOG`, `AEGIS_CHECKPOINT_FILE`, `AEGIS_APPROVALS_FILE`, `AEGIS_CHECKPOINT_EVERY`, `AEGIS_CHECKPOINT_SECS`, `AEGIS_CALL_BUDGET_S`, `AEGIS_UPSTREAM_URL`, `AEGIS_HOST`, `AEGIS_PORT`, `AEGIS_REQUIRE_IDENTITY`, `AEGIS_STORE_ARGS_PLAIN`, `AEGIS_INSTRUCTION_THRESHOLD`, `AEGIS_STEP_UP_MODE`.

The defaults are development keys only. Set real keys in production.
