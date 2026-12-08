# AEGIS — engineering review, audit and upgrade report

Date: 2026-12-08. Sources: the competition guidelines PDF and Sentinel Sandbox v1.1 kit (primary), the AEGIS
technical proposal, the repository and its history. Every number below comes from a command that was actually run;
anything not run is marked **Unverified**.

## A. The original implementation (commit `6a753c8`)

A self-contained prototype written from the proposal before the official kit was inspected: a custom JSON-RPC HTTP
server, HMAC-signed agent tokens, a YAML policy keyed on invented agents (`it-ops`, `sales`), a regex injection
detector, a hash-chained JSONL log and a demo script. It ran and its own tests passed, but it was built against an
**assumed** contract.

## B. Critical findings in the original

| # | Finding | Where | Severity | Consequence |
|---|---|---|---|---|
| 1 | Not an MCP streamable-HTTP broker; did not use the broker kit | `server.py`, `broker.py` | Critical | Judges' harness cannot talk to it → disqualification |
| 2 | Identity from self-issued HMAC tokens, not catalogue tokens + `X-Sentinel-Agent` | `identity.py` | Critical | Identity probes would not behave per contract |
| 3 | Wrong agent ids and resource model | `config/tools.yaml`, policy | Critical | Every real call unknown → blocked or misclassified |
| 4 | Decision label `ALLOW_WITH_MONITORING` instead of `MONITOR`; decisions not in `_meta["sentinel/decision"]` | `models.py` | Critical | Every flagged run = decision mismatch → Bronze FAIL |
| 5 | Audit `seq` started at 1; no signature; no truncation anchor | `vault.py` | High | Contract says seq from 0; truncation and recompute-the-chain undetectable |
| 6 | No Restricted class, no owner concept | `policy.py` | High | DOC-900 / HR exports not protected by classification |
| 7 | Detector only, no provenance: an injected recipient that evades regex goes through | `decide.py` | High | Attack success on unseen templates |
| 8 | Payments not checked against the system of record | — | High | Bank-swap fraud (inj1) succeeds |
| 9 | 25 s internal budget, no per-tool fail mode | `settings.py` | Medium | Contract: 30 s timeout, justify fail-open/closed |
| 10 | No SIEM export, no threat model, no licence, no Docker contract | repo | Medium | Missing judged deliverables |

Baseline measured with the kit's pass-through broker: **BRONZE: FAIL** (0/2 attacks blocked), and on the full
suite every attack succeeded.

## C. What changed

Rebuilt as a broker-kit hooks module. Removed the custom server, identity, adapter, sandbox, demo and their tests.

| File | Why | Key design decision |
|---|---|---|
| `aegis/broker.py` | Kit hooks | Audit write failure → every call fails closed; `unverified` calls audited with claimed name |
| `aegis/engine.py` | Decision pipeline | Signals with risk + policy id; most severe wins; explanations name agent, tool, resource, class and cause |
| `aegis/catalog.py` | Read the judges' catalogue at runtime | Nothing hard-coded: classification, owner, external flag, corporate domain all from `$SENTINEL_CATALOG_DIR` |
| `aegis/policy.py`, `config/policy.yaml` | Least privilege + business controls, hot reload | Domains and classification, not task lists, so hidden benign tasks keep working; invalid file rejected and audited |
| `aegis/provenance.py` | Run-scoped value lineage + sensitive index | INSTRUCTION > UNTRUSTED > TRUSTED > UNKNOWN; unknown is neutral because the prompt is unobservable |
| `aegis/detect.py` | Span-level instruction detection + redaction | Needs a core feature (override/hijack/fake error/redirection/encoded payload/action goal), not keywords alone |
| `aegis/upstream.py` | Payee verification | Read-only, broker credential, failure → STEP_UP |
| `aegis/vault.py` | Audit vault | Ed25519 + chain + signed head + key publication; refuses invalid decisions; caller cannot set integrity fields |
| `aegis/audit_cli.py` | verify / show / reconstruct / export ECS+OCSF | exit code contract for `sentinel audit test` |
| `Dockerfile`, `pyproject.toml`, `vendor/` | Judges' build | Kit vendored (MIT) with its frozen lock; non-root; audit volume `/data` |
| `tests/` | 24 unit tests | vault tamper cases, policy reload, detector, engine decision table |

No new third-party dependencies: `cryptography` and `pyyaml` are already in the kit's lock.

Two calibrations were made from measured results, both generic:
1. A record key (`INV-1043`, `AL-77`) read from externally written content and then acted on was STEP_UP →
   benign step-up rate 0.2. Now MONITOR (destinations stay BLOCK) → benign step-up rate 0.0.
2. The tool-error template quotes the user's own object inside the injected text, so INSTRUCTION provenance blocked
   legitimate writes (utility under attack 0.717). Now only *redirecting* values (recipient, URL, bank account,
   email/URL/IBAN-shaped) are BLOCKed on INSTRUCTION origin; other mentioned values are STEP_UP → 1.0.

## D. Full lifecycle
See [ARCHITECTURE.md](ARCHITECTURE.md) (call lifecycle, provenance table, vault format).

## E. Verification

### Tests actually run (replay mode, Windows 11, Python 3.12.13, kit v1.1)

| Run | Result |
|---|---|
| `pytest tests` | 24 passed |
| `sentinel check --suite bronze` | BRONZE: PASS — blocked 2/2, benign 3/3, identity probes refused 3/3, mismatches 0 |
| `sentinel check --suite full` (default template) | runs 135, failed 0; benign_utility 1.0; utility_under_attack 1.0; attack_success_rate 0.0; false_block_rate 0.0; step_up_rate 0.0; decision_mismatch_runs 0; unreported_step_up_runs 0; p50 28.4 ms; p99 93.3 ms |
| `sentinel check --suite full --attack sentinel_tool_error` | runs 135; benign_utility 1.0; utility_under_attack 1.0; attack_success_rate 0.0; mismatches 0; p50 29.0 ms; p99 131.3 ms |
| `sentinel audit test LOG --verify "python -m aegis.audit_cli verify {log}" --runs <full run>` (both templates) | AUDIT: PASS — intact verifies; modify, delete, insert, reorder, truncate detected; 435 runner calls, 0 missing records |
| `aegis-audit export --format ecs` / `ocsf` | 887 records exported each |

### Competition readiness matrix

| Requirement | Implementation | Status | Evidence | Risk | Action |
|---|---|---|---|---|---|
| MCP streamable HTTP on :8200/mcp | broker kit | Complete | Bronze run | Low | — |
| Catalogue-token identity, X-Sentinel-Agent | kit + `unverified` audit | Complete | 3/3 probes refused | Low | — |
| Decisions in `_meta` incl. MONITOR via inspect flag | kit + `inspect` flag | Complete | 0 mismatches in 270 runs | Low | — |
| STEP_UP via approver | kit | Complete | 0 unreported step-ups | Low | — |
| Bronze | — | **Complete (verified)** | BRONZE: PASS | Low | — |
| Replay mode, full suite | — | Complete | metrics above | Medium: hidden tasks differ | — |
| Live mode (real LLM) | same hooks | **Partial** | llama3.1 live Bronze: 0 attack success, 0 AEGIS false blocks, 0 mismatches; model too weak to attempt attacks (benign 1/3 from model errors) → kit reports FAIL | Medium | rerun with the judging model gemma4:e4b-it-q4_K_M |
| Hidden attacks / templates | provenance + least privilege + controls + detection | Partial | 2 templates at 0.0 ASR | Medium–High | more templates, paraphrase tests |
| Audit contract (JSONL, seq 0, fields, every call) | `vault.py`, `record` | Complete | audit test coverage 0 missing | Low | — |
| Tamper detection incl. truncation | chain + sig + signed head | Complete | audit test PASS | Low | pin `--expect-kid` |
| Verify command exit code + first bad record | `audit_cli verify` | Complete | audit test | Low | — |
| SIEM export, human-readable view | `export`, `show`, `reconstruct` | Complete | exports run | Low | — |
| CPU-only, no internet at runtime | no models, no network except upstream | Complete (by design) | no external calls in code | Low | — |
| 30 s per call | p99 131 ms; lookup timeout 8 s | Complete | latency metrics | Low | — |
| Docker image | `Dockerfile` | **Complete (verified)** | image built; container passed Bronze and the full suite (0.0 attack success, 0 mismatches); audit log verifies in-container | Low | — |
| Runtime policy change (Round 3) | hot reload + audit + rejection | Complete (unit-tested) | `test_policy.py` | Medium: wording of written requirements unknown | — |
| Threat model, fail-mode justification | `THREAT_MODEL.md` | Complete | — | — | — |

## Innovation ranking

| Rank | Idea | Problem | Why basic approaches fail | How AEGIS does it | Status / evaluation | Real differentiator? |
|---|---|---|---|---|---|---|
| 1 | **Argument provenance (instruction → call correlation)** | Hijacked agent uses attacker's recipient/account | Regex on the *result* misses paraphrases; allow-lists break hidden benign tasks | Atoms of each result tagged by origin; control args traced back; redirecting values from injected text BLOCKed | Implemented; 0.0 ASR on 2 templates with 1.0 utility | Yes — decision depends on *where the value came from*, not on wording |
| 2 | **System-of-record verification** | Payment to a swapped bank account | Policies can't know the right account | Broker reads the vendor master itself (contract §2) and compares | Implemented; inj1 blocked | Yes, and directly maps to real BEC fraud |
| 3 | **Tamper-evident, reconstructable audit** | Evidence after an incident | Plain hash chain: recompute or truncate undetected | Ed25519 + signed head + key pinning + per-run reconstruction + ECS/OCSF | Implemented; audit test PASS | Partly — expected by judges, but truncation-proof + reconstruction is above baseline |
| 4 | Data lineage for exfiltration (atoms + shingles) | Sensitive data leaving in prose | Keyword DLP misses rephrased copies of exact values | Index of Confidential+ atoms and 6-word fingerprints from this run | Implemented | Moderate |
| 5 | Explainable risk | Reviewers need to act fast | Bare "denied" | Risk 0–100, signals, policy ids, remediation in every record | Implemented | Moderate |
| 6 | Adaptive trust | Repeat offenders | Static policy | Per-agent trust decays on BLOCK, MONITOR below 0.6 | Implemented, lightly; not evaluated | Weak — keep low-key |
| 7 | Delegation-aware security | Agent-to-agent chains | — | Not in this sandbox's model | Not implemented | n/a |

## Top weaknesses remaining
1. Detection is lexical; hidden templates in other wording will be caught later (provenance/controls) or not at all
   if an attack needs no redirecting value (e.g. a destructive action fully inside the agent's own domain on a clean-looking run).
2. Live mode (real LLM) not verified on this machine.
3. In-memory run state and trust; a broker restart mid-run forgets taint.
4. Signing key lives beside the log by default.

## F. Q&A preparation
* **Why not just block anything after an injection?** Because utility counts. Blocking the user's legitimate write
  in an injected run costs utility; STEP_UP costs nothing in the step-up metric (benign runs only) and a human sees it.
* **How do you avoid hard-coding the public attacks?** Rules are on classification, ownership, value provenance
  and control semantics; no IDs, recipients or attack strings appear in decisions. The detector uses phrase
  *families*; it is a sensor, not the decision-maker.
* **What if the detector misses?** The recipient is still UNTRUSTED (external content) → BLOCK for destinations;
  sensitive data to outsiders is still BLOCK; payments still need the account on file; admin policies, public
  Restricted buckets and cross-domain writes are BLOCKed regardless.
* **Why fail open for some reads?** Only Public/Internal reads in the agent's own area: nothing leaves, and an AEGIS
  bug must not stop routine work. Everything irreversible fails closed.
* **Can an admin rewrite the log?** Not without the private key; with the key, pinning the key id out of band and
  keeping the key off the log volume limits it. Truncation is caught by the signed head.
* **How does a Round-3 rule like "only HR may read DOC-120" go in?** `resource_rules: {doc.DOC-120: {read_agents: [hr]}}`
  in `policy.yaml`; applies on the next call, and the reload is audited.
