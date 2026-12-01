# kryptosbot/ - runner doctrine

Loaded when working under `kryptosbot/`. Moved here from the root `CLAUDE.md` on 2026-11-30; the root file stays authoritative for repo-wide rules (branch policy, sealed answers, transparency doctrine, truth taxonomy).

## Multi-Agent Mode - Solve K4

- **Live entry point:** `PYTHONPATH=src python3 -u kryptosbot/run_controller.py`. See `kryptosbot/ORIENT.md` (one-page) + `kryptosbot/ARCHITECTURE.md` (full). Legacy `solve.py`/`campaign_v2.py` quarantined; `kryptosbot/RUNBOOK.md` redirects to `ORIENT.md`.
- **Post-R3 control flow (2026-04-21):** Worker path dispatches through `job_dispatcher.execute()`; Category-A workers no longer call Claude directly; kernel overrule preserved across DSL handoff. R3-0.5 extended DSL to 9 kinds. **`docs/maturation/round3/K4_RUN_PROTOCOL_R3.md` supersedes R2** — don't follow R2.
- **Pantheon:** persona-routed theorists + sibling red-team-disprover + statistical-audit gate + lead-pursuit evaluator. Live state in `MEMORY.md`. **Two cycle loops exist** (`controller.run` and `run_controller.do_run`); any phase addition must patch BOTH.
- **Yield-feedback loop (Phase 1+2, landed 2026-05-16/17):** ledger family-yield stats feed the critic's `REJECT_EMPIRICALLY_DEAD` gate (Phase 1) and the theorist's `escape_candidates` block (Phase 2, status-conditional caps). Crib-paste detector inside `_verify_against_kernel` is fail-closed; cipher-discovery KB injection on empirical-dead families is fail-open. Controller chokepoint: `_write_cycle_escape_summary`. See `kryptosbot/ARCHITECTURE.md` §"Family-Yield Feedback Loop" and `docs/specs/2026-05-16-yield-feedback-{design,phase2-design}.md`.
- **`AGENTS.md` (repo root)** — Codex operating instructions. Codex audits independently. Hard constraints: free text never drives control flow, worker scores never trusted, timeout = inconclusive. Treats prior Claude conclusions as hypotheses, not facts.

## Subsystems

**CT-perturbation harness (`kryptosbot/ct_perturbation.py`; Stage A 2026-05-01, Stage B preregistered 2026-05-02)** — Hamming-1 (Stage A) + Hamming-2 archive-anchored (Stage B) CT-perturbation campaigns. **Design contract:** every CT-dependent computation accepts CT as an explicit argument; Bean equality / inequality / linear sets are **re-derived** from perturbed CT against the canonical crib dictionary, never read from frozen `kernel.constants`. No global mutation, no `KRYPTOS_CT_OVERRIDE` for real-K4 paths (override is K4Bench-only — see Gotchas). Pre-reg, coverage audit, triage reports under `docs/campaigns/ct_perturbation_stage_{a,b}_*.md`. Runner: `scripts/campaigns/ct_perturbation_stage_a.py`. When extending, follow the same explicit-CT contract.

**K4Bench mode (`bench/k4bench/` + `kryptosbot/bench_loader.py` + `bench_attempts.py`)** — Synthetic calibration suite of 25 K4-shaped challenges. `--bench-challenge <path>` on `run_controller.py` installs kernel overrides **before** any `kryptos.kernel` import, swaps ledger to `db/k4bench/`, suppresses real-K4 prompt surfaces, emits attempts in `k4bench.attempts.v1` schema. `bench_loader` rejects answer-like keys at load; sealed answers must never reach controller paths.

## Gotchas

- **Pool-worker per-task timeout enforced (since 2026-05-07)**: `job_dispatcher` dispatches workers via `apply_async` + per-future timeout (default 60s), NOT bare `imap_unordered`. A hung worker yields a synthetic `{"error": "per_task_timeout"}` result instead of blocking the cycle. The prior `imap_unordered` path silently deadlocked the entire controller for hours on a single hung worker (Quagmire III BEARING, cycle 245). If you see `per_task_timeout` in results, treat as inconclusive (worker exceeded budget), not as a disproof. Don't reintroduce a no-timeout pool. See `project_pool_worker_timeout_fix_2026_05_07.md`.
- **key_tape variant strings match `CipherVariant` enum values verbatim**: DSL strings are `"vigenere"`, `"beaufort"`, `"var_beaufort"` (note: `var_beaufort`, not `variant_beaufort`). Mismatched casing or the `variant_beaufort` form is rejected at validation. See `kryptosbot/hypothesis_dsl.py::_VALID_KEY_TAPE_VARIANTS`.
