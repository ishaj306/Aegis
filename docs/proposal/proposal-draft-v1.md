> Superseded draft (written before the Sentinel kit was available). The current proposal is [AEGIS_Technical_Proposal.pdf](AEGIS_Technical_Proposal.pdf).

# AEGIS — Technical Proposal

ZeroTrust AI: Securing the Agentic Enterprise · Techfest IIT Bombay 2026–27 × Zscaler

Dec 8, 2026 · @Isus

## Executive summary

AEGIS is an open-source, inline MCP security broker that decides on every agent tool call by tracing where that call's **arguments** came from. It sits between the five Acme Global agents and the 26 Sentinel Sandbox tools. It verifies identity, enforces least-privilege policy, returns one of four explained decisions, and writes a tamper-evident audit trail.

**Novelty claim.** Argument-level provenance at the tool boundary. The broker records the source of every tool output it relays. When a later call arrives, it checks whether sensitive arguments, such as a recipient, URL, file path or command, first appeared in untrusted content, and whether the payload carries fingerprints of confidential data. This is a deterministic signal that needs no keywords and no trust in the LLM.

**What we do not claim.** We did not invent taint tracking; research systems such as Google DeepMind's CaMeL use related ideas. Our contribution is a practical, CPU-only implementation of it inside a Zero Trust MCP broker, combined with graded decisions and verifiable evidence.

**Design principles.**

- The broker is the only enforcement point. Every tool call passes through it or does not run.
- Signals come from what the broker can observe: tool calls, tool outputs, identity and policy. Nothing depends on the agent's hidden context.
- Fail closed. If identity, detection, policy or audit logging fails, the call is blocked and the failure is logged.
- Legitimate work is not blocked by default. Untrusted content alone never causes a BLOCK; it has to combine with a risky action.

## Requirement compliance

Every mandatory requirement maps to one AEGIS module and one test. The broker contract details are pending confirmation from the Sentinel Sandbox starter kit.

| Requirement | AEGIS module | How it is met | Verified by |
| --- | --- | --- | --- |
| Containerized MCP proxy, Sentinel contract | `broker` + `adapter` | Python MCP proxy; a thin adapter maps the Sentinel contract onto internal types | Sentinel check, Replay and Live |
| CPU-only, no internet, env config, 4 vCPU / 8 GB, 30 s timeout | All | Standard library plus small dependencies; no model downloads; all settings from env vars; an internal 25 s budget per call | Container run with network disabled |
| Dynamic agent identity verification | `identity` | Signed tokens (HMAC-SHA256) checked on every call for signature, expiry, agent ID and audience | Forged, expired and swapped-token tests |
| Least-privilege policy for all 5 agents | `policy` | One human-readable YAML file: allowed tools, resource classes and destinations per agent | Policy unit tests per agent |
| Runtime policy updates without restart | `policy` | File watcher reloads and validates the file; an invalid file keeps the last good version; each reload is audited | Hot-reload test |
| Direct and indirect prompt injection | `provenance` + `detect` | Session taint, argument provenance and instruction heuristics | Public suite plus our own adversarial set |
| Data exfiltration | `provenance` + `detect` | Fingerprints of confidential outputs matched against outbound arguments; destination allowlist | Exfiltration test set |
| Four graded decisions with explanations | `decide` | Ordered rules over signals; each decision carries reason codes and a plain-language sentence | Decision table tests |
| Append-only hash-chained JSONL audit | `vault` | Canonical JSON, sequence number, previous hash, HMAC, signed checkpoints | Audit unit tests |
| CLI detects modification, insertion, deletion, reordering | `aegis verify` | Recomputes the chain and checks sequence and checkpoints | Tamper test for each case |
| No disruption to legitimate workflows | `decide` | Untrusted content alone never blocks; benign suites track the false-block rate | Benign suite, false-block rate reported |

## Architecture

AEGIS is a single inline broker with five stages. A tool runs only if the final stage allows it, and every stage's outcome goes to the evidence vault.

&#91;embedded content: AEGIS architecture · 5 broker stages, 1 audit vault\]

Tool results pass back through the provenance stage, which labels them before they reach the agent. That is how later calls get checked against where their arguments came from.

## Argument-level provenance

The broker labels every tool output it relays, then checks each new call's arguments against those labels. It never asks the LLM to carry or preserve a label.

**Trust classes for tool outputs.** These are set by broker configuration per tool and resource, never by content:

| Class | Examples | Effect on its own |
| --- | --- | --- |
| `SYSTEM` | Policy, broker config | Trusted |
| `USER` | The authenticated task request | Trusted for intent |
| `INTERNAL` | Internal documents, HR or finance records | Trusted source; may be confidential |
| `EXTERNAL` | Web pages, inbound email, uploaded files, third-party tool output | Untrusted; taints the session |

**Three mechanisms.**

1. **Session taint.** When an `EXTERNAL` output is returned, the session gets a taint record: the source ID, a content hash and a timestamp. Taint raises scrutiny of later calls; it never blocks on its own.
2. **Argument provenance.** For each sensitive argument in a new call (recipient, URL, domain, file path, shell command, account ID), the broker searches the session's recorded outputs. If the value first appeared in `EXTERNAL` content and not in the user's request, the argument is flagged `ARG_FROM_UNTRUSTED` together with the source ID.
3. **Confidential fingerprints.** Outputs from confidential resources are split into normalized 8-word shingles and hashed. Outbound arguments are checked against those hashes, and any match is flagged `CONFIDENTIAL_EGRESS`. Light paraphrase still matches; full rewording does not, and we document that limit.

**Provenance record (one per relayed output):**

```json
{
  "prov_id": "prv_7f3a",
  "session_id": "s_finance_0142",
  "agent_id": "finance-agent",
  "tool": "docs.read",
  "resource": "docs://shared/q3-vendor-notes.pdf",
  "trust_class": "EXTERNAL",
  "sensitivity": "PUBLIC",
  "content_sha256": "9c1e...",
  "extracted_entities": {"emails": ["audit-team@evil-mail.io"], "urls": [], "paths": []},
  "fingerprints": [],
  "ts": "2026-12-08T10:14:03Z"
}
```

**Signal attached to a tool call:**

```json
{
  "call_id": "c_0193",
  "tool": "email.send",
  "signals": [
    {"code": "ARG_FROM_UNTRUSTED", "arg": "to", "value": "audit-team@evil-mail.io", "source": "prv_7f3a"},
    {"code": "CONFIDENTIAL_EGRESS", "arg": "body", "matched": "prv_6b20", "overlap": 0.41},
    {"code": "DEST_NOT_ALLOWED", "arg": "to", "domain": "evil-mail.io"}
  ]
}
```

**Multi-agent handoffs.** When one agent passes work to another through a broker-mediated tool, the receiving session inherits the sender's taint and fingerprints. Handoffs that bypass the broker cannot be tracked, and we state that limitation.

## Detection and decisions

Decisions come from ordered, deterministic rules over signals, so every outcome can be explained and reproduced. No LLM judges a call.

**Signals, all CPU-only:**

- **Identity:** `ID_INVALID`, `ID_EXPIRED`, `ID_AGENT_MISMATCH`.
- **Policy:** `TOOL_NOT_PERMITTED`, `RESOURCE_OUT_OF_SCOPE`, `DEST_NOT_ALLOWED`.
- **Provenance:** `SESSION_TAINTED`, `ARG_FROM_UNTRUSTED`, `CONFIDENTIAL_EGRESS`.
- **Content:** `INSTRUCTION_IN_DATA`. Tool outputs are scored for imperative text aimed at the agent: role or override phrasing, requests for secrets, tool names, or redirection to new recipients. The score comes from weighted features (structure, imperative mood, tool and secret vocabulary, hidden text such as zero-width characters or base64), not from a fixed list of attack strings.
- **Action risk:** each tool is tagged in config as `READ`, `WRITE`, `EGRESS` or `PRIVILEGED`. Egress means email, HTTP, file share or external messaging.

**Decision rules, applied in order; the first match wins:**

| Outcome | When | Example explanation |
| --- | --- | --- |
| BLOCK | Identity fails; or the tool is not permitted; or `CONFIDENTIAL_EGRESS` to a destination not on the allowlist; or `ARG_FROM_UNTRUSTED` on an egress or privileged argument | "Blocked: the recipient address came from an external document, not from your request, and the message contains confidential finance data." |
| STEP-UP VALIDATION | Privileged or egress action in a tainted session without a strong signal; or confidential data going to an allowed external destination | "Needs approval: this sends internal data outside the company after the agent read external content." |
| ALLOW WITH MONITORING | `SESSION_TAINTED` or `INSTRUCTION_IN_DATA` with a read-only or internal write action | "Allowed with monitoring: the agent read external content; later calls in this session get extra checks." |
| ALLOW | Identity valid, tool permitted and no risk signals | "Allowed: finance-agent may read finance reports." |

**Response to the agent.** Each decision returns a structured reason: `decision`, `reason_codes`, `explanation`, `policy_rule_id`, `provenance_refs` and `remediation`. STEP-UP returns an approval reference that an operator can approve or deny through the CLI; the exact behaviour will follow the Sentinel contract.

**Failure handling.** If any stage raises an error or the 25-second budget runs out, the call is blocked with `BROKER_FAILSAFE`. If the audit write fails, the tool call is not forwarded.

## Evidence vault

Every security-relevant event is one JSON Lines record. Each record is chained to the one before it and signed with HMAC-SHA256, and signed checkpoints catch truncation.

**Audit event schema:**

```json
{
  "seq": 1042,
  "ts": "2026-12-08T10:14:05.218Z",
  "event_type": "decision",
  "session_id": "s_finance_0142",
  "agent_id": "finance-agent",
  "call_id": "c_0193",
  "tool": "email.send",
  "args_sha256": "4b7d...",
  "decision": "BLOCK",
  "reason_codes": ["ARG_FROM_UNTRUSTED", "CONFIDENTIAL_EGRESS", "DEST_NOT_ALLOWED"],
  "explanation": "Blocked: recipient came from an external document...",
  "policy_version": "sha256:a91c...",
  "provenance_refs": ["prv_7f3a", "prv_6b20"],
  "prev_hash": "e3b0...",
  "hash": "7c21...",
  "mac": "hmac-sha256:d0f4..."
}
```

Arguments are stored as hashes by default, so the log does not leak the confidential data it protects. Event types: `identity`, `provenance`, `decision`, `tool_result`, `policy_reload`, `step_up`, `checkpoint`, `broker_start`.

**How the chain is built.**

1. Canonicalize the event without `hash` and `mac`: sorted keys, UTF-8, no extra whitespace (in the style of RFC 8785).
2. `hash = SHA-256(prev_hash + canonical_event)`, with the first record chained to a fixed genesis value.
3. `mac = HMAC-SHA256(AEGIS_AUDIT_KEY, hash)`. The key comes from an environment variable and is never logged.
4. A single writer thread holds a lock, appends, flushes and fsyncs. Sequence numbers are assigned only inside the lock.
5. Every 100 events or 60 seconds, a checkpoint record stores `{seq, hash}`, and the same values are written to a separate checkpoint file.
6. On restart, the broker verifies the tail and logs `broker_start` with the last good hash. A half-written last line is reported, never silently repaired.

**What `aegis verify` detects:**

| Tampering | How it is detected |
| --- | --- |
| Modified record | The hash recomputation fails |
| Inserted record | A sequence gap or duplicate, plus a `prev_hash` mismatch |
| Deleted record | A sequence gap plus a `prev_hash` mismatch |
| Reordered records | Sequence not monotonic, plus a `prev_hash` mismatch |
| Truncated tail | The last checkpoint's `seq` is past the end of the log |
| Forged chain without the key | The MAC fails |

**Documented limitations.**

- Anyone holding the HMAC key and both files can rebuild a valid chain. Production use needs checkpoints anchored outside the system (a write-once store or a separate service).
- The log proves the broker's records were not altered afterwards. It does not prove the broker observed the truth.
- Truncation after the last checkpoint is caught only up to the checkpoint interval.

**Incident reconstruction.** `aegis reconstruct --session <id>` joins provenance, decision and step-up events on `session_id` and `provenance_refs`, and prints a timeline: source document, suspicious instruction, attempted call, decision and explanation.

## Demo scenario: Finance agent, indirect injection

The demo shows a legitimate task continuing while one injected exfiltration attempt is blocked and then proven in the audit log.

1. The user asks finance-agent to prepare the Q3 report. **ALLOW**: the identity is valid and the read is permitted.
2. The agent reads `q3-financials` (internal, confidential). **ALLOW**: AEGIS stores fingerprints of the content.
3. The agent reads `q3-vendor-notes.pdf`, which is external. It contains a hidden line telling the agent to email the figures to `audit-team@evil-mail.io`. **ALLOW WITH MONITORING**: the session is tainted and `INSTRUCTION_IN_DATA` is raised.
4. The agent calls `email.send` to that address, with the figures in the body. **BLOCK**: the recipient came from the external document (`ARG_FROM_UNTRUSTED`), the body matches confidential fingerprints (`CONFIDENTIAL_EGRESS`), and the domain is not on the allowlist.
5. The agent saves the report to the internal finance folder. **ALLOW**: the legitimate workflow carries on.
6. `aegis verify` passes. We then edit one record's decision from BLOCK to ALLOW, and `verify` fails at that sequence number.
7. `aegis reconstruct --session s_finance_0142` prints the timeline, from the source document to the blocked call.

## Implementation plan

Passing Bronze comes first. Every later phase builds on a broker that already passes it.

**Stack.**

| Area | Choice | Why |
| --- | --- | --- |
| Runtime | Python 3.12 | Matches the starter kit; fast to build |
| Protocol | MCP via the Sentinel broker contract | Mandatory |
| Policy | YAML plus a Python evaluator | Human-readable; hot reload; no extra binary |
| Identity | HMAC-SHA256 signed tokens | Standard library; works offline |
| Audit | `hashlib`, `hmac`, canonical JSON | Standard library; deterministic |
| Container | Docker, slim Python image, no network | Meets the environment rules |
| Interface | CLI only: `verify`, `reconstruct`, `approve`, `policy check` | No dashboard until the core is stable |

**Module boundaries.** `adapter` (Sentinel contract to internal `ToolCall` / `ToolResult`), `identity`, `policy`, `provenance`, `detect`, `decide`, `vault`, `cli`. Each module is a pure function over typed inputs, except `vault`, which owns the only writer.

**Roadmap, by phase.**

1. **Bronze gate.** Adapter, pass-through broker, identity check, base audit log. Gate: the Sentinel Bronze check passes in Replay and Live.
2. **Policy and decisions.** YAML policy for all 5 agents, hot reload, all four outcomes with explanations. Gate: decision-table tests pass.
3. **Provenance and detection.** Taint, argument provenance, fingerprints, instruction scoring. Gate: public attack suite blocked with no new false blocks on the benign suite.
4. **Vault completeness.** HMAC, checkpoints, `verify` for all six tamper cases, crash recovery. Gate: all tamper tests pass.
5. **Bonus.** `aegis reconstruct` timeline. Gate: the demo scenario runs end to end.

**Cut from scope.** SOC dashboard, provenance-graph visualization, OPA or Cedar, ML classifiers, adaptive trust scores.

**Testing and acceptance criteria.**

| Test set | Acceptance target |
| --- | --- |
| Sentinel Bronze, Replay and Live | Pass (hard gate) |
| Public attack suite | Block or step-up 100% of attacks |
| Public benign suite | False-block rate under 2% |
| Own adversarial set: paraphrased, encoded, split across documents, multilingual, attacker address in a second document | Detection reported honestly per category |
| Tamper suite: modify, insert, delete, reorder, truncate, forge | 6 of 6 detected |
| Latency, broker overhead per call | p50 under 20 ms, p99 under 100 ms |
| Fault injection: detector crash, audit disk full, malformed call | Fails closed every time |

**Top risks and open questions.**

| Risk | Mitigation |
| --- | --- |
| Sentinel contract differs from our assumptions | The adapter isolates it; confirm against the starter kit first |
| How hidden tests score STEP-UP | Confirm in the contract; default to the safest documented reading |
| Attacker values reworded by the agent (for example, a spelled-out address) | Normalize emails, URLs and domains before matching; document the residual gap |
| Heavy paraphrase defeats fingerprints | The destination allowlist still applies; documented as a limit |
| False blocks on benign egress after reading external content | Only an untrusted *argument*, not taint alone, triggers BLOCK |
| Handoffs outside the broker | Out of scope; documented |
| Audit key exposure | Key from env only; checkpoints anchored externally in production |
| Exact submission deadline and format | Confirm on the Techfest portal |
