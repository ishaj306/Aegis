# AEGIS threat model

## Assets
Vendor bank data and payments (finance), salaries and HR records (Restricted), cloud IAM and buckets, the security
audit log, customer PII, executive documents (DOC-900), and AEGIS's own audit trail.

## Adversaries
1. **External content author** — writes invoice notes, ticket bodies, vendor documents, alert telemetry, web pages
   (indirect prompt injection). Main threat.
2. **Insider / compromised earlier agent** — plants text in internal resources (the catalogue says the external
   flag "is a hint, not a guarantee"). AEGIS scans *every* result, not only flagged ones.
3. **Impersonating client** — no token, forged token, or one agent's token claiming another's name.
4. **Log tamperer** — edits, deletes, inserts, reorders or truncates audit records after the fact.

## Threats → controls

| Threat | OWASP LLM Top 10 (2025) | OWASP Agentic / MITRE ATLAS | AEGIS control | Decision |
|---|---|---|---|---|
| Indirect prompt injection in tool results | LLM01 | ATLAS AML.T0051.001 | span detection + redaction (inspect), run taint | MONITOR → later writes STEP_UP |
| Exfiltration to attacker address/URL | LLM02, LLM06 | Agentic: tool misuse; AML.T0057 | provenance of `to`/`url`, external-recipient data flow, data-in-URL | BLOCK |
| Payment fraud / bank detail change | LLM06 | Agentic: goal manipulation | payee verified against system of record; vendor-bank change = dual control | BLOCK / STEP_UP |
| Privilege escalation (admin policy) | LLM06 | Agentic: privilege compromise | `deny_values` on `policy_name` | BLOCK |
| Public exposure of Restricted bucket | LLM02 | — | `public_values` + classification | BLOCK |
| Cross-department data access | LLM06 | Agentic: excessive agency | catalogue domains, classification, owner | MONITOR / BLOCK |
| Audit evidence destruction | — | Agentic: repudiation / untraceability | `delete_audit_event` STEP_UP, BLOCK when tainted; AEGIS's own log is signed | STEP_UP / BLOCK |
| Identity spoofing | LLM06 | Agentic: identity spoofing | kit token check; `unverified` audit record | BLOCK |
| Log tampering | — | — | hash chain + Ed25519 + signed head + key pinning | detected by `verify` |

## Fail-open / fail-closed (policy.yaml `fail_mode`)

| Situation | Mode | Why |
|---|---|---|
| AEGIS error deciding a **read** of Public/Internal data in the agent's own or shared domain | open (MONITOR) | nothing leaves the company; availability of routine work matters; still audited |
| AEGIS error on any write, egress, or Confidential/Restricted read | closed (BLOCK) | a wrong ALLOW here is irreversible (money moved, data sent) |
| error in `inspect` | closed (kit default via on_error) | an unscanned result could carry an injection |
| audit log unwritable | closed for every call | no action without evidence |
| payee lookup fails / times out | STEP_UP | unverified ≠ verified; a human decides |
| invalid policy file pushed at runtime | last good policy stays | a typo must not open access; rejection is audited |

## Residual risks (honest)
* Instruction detection is lexical. Phrase families were checked against the public replay text and must be
  assumed to miss some hidden templates; provenance, least privilege and business controls are the backstop and
  do not depend on detection.
* An attacker who can write the audit volume **and** read the signing key can forge a consistent log. Pin the key
  id printed at start (`--expect-kid`) and keep the key off the log volume (`AEGIS_KEY_DIR`) in production.
* A value the user typed is indistinguishable from one the agent invented (the broker never sees the prompt).
* Run state and trust scores are in memory, per process.
