# Progress log

## 2026-12-08 — rebuild on the official Sentinel broker kit
- Audited the first prototype against the guidelines and kit v1.1: it targeted an assumed contract (custom server,
  own tokens, wrong agents, wrong decision label). Findings in [AUDIT_REPORT.md](AUDIT_REPORT.md) §B.
- Measured the kit's pass-through baseline: BRONZE FAIL, every attack succeeds.
- Rebuilt AEGIS as broker-kit hooks: catalogue-driven least privilege, business controls, argument provenance,
  data-flow checks, span redaction, payee verification, signed audit vault + CLI, hot-reloaded policy.
- Verified: BRONZE PASS; full suite (2 attack templates) 0.0 attack success, 1.0 benign utility, 1.0 utility under
  attack, 0 mismatches; `sentinel audit test` PASS; 24 unit tests pass.
- Calibrated two generic rules from measurements (record keys from external content; object names quoted by
  injected text) — see AUDIT_REPORT §C.

- Container verified: image built, `docker run` with the judges' variables passed Bronze and the full suite
  (0.0 attack success, 1.0 utility, 0 mismatches); audit log verifies inside the container.

- Live mode with llama3.1 (CPU): no attack succeeded and AEGIS blocked no benign call; the model did not attempt
  the attacks and failed 2/3 benign tasks on its own, so the kit reported BRONZE FAIL for the model run. Found
  and fixed adaptive trust leaking across runs; replay suites and audit test re-verified.

## Next
- Live-mode run with a local model.
- Paraphrased / new injection templates to measure detector recall honestly.
