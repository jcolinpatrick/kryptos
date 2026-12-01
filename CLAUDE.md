# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

This repo has one purpose: determine the **true plaintext** and the **full encryption method** of **Kryptos K4**.

CLAUDE.md is **operational doctrine only** — how to work, where truth lives, how to classify claims, how to avoid re-testing dead hypotheses. It does not describe the current favorite theory or what the project is "close" to. For research state see `MEMORY.md` (repo root; NOT auto-loaded, read it), `docs/README_current_state.md` (entry index), `docs/claims_registry.json` (live/disputed/retired claims), `docs/methodological_audits.md` (open audits). Historical snapshots: `docs/history/`, `reports/final_synthesis.md` (banner-labelled). Retired notes: `memory/retired/`. Do not cite either as current doctrine.

**Posture as of 2026-05-19:** Real-K4 attack work is **active**. Per Colin's directive, pursue any path with non-zero chance of solve, including infinitesimally-small-probability swings. Evidence-gap closure (`docs/REAL_K4_EVIDENCE_GAP_REGISTER.md`) and synthetic K4Bench calibration are parallel, not gates.

---

## Pre-flight (every task that runs, proposes, or evaluates an attack or a research claim — do NOT skip)

Not required for housekeeping that touches no research state (tooling config, doc formatting, site copy that states no result) or for questions answerable without running anything. When unsure, run it.

**Always:**

1. Read this entire CLAUDE.md (operational doctrine only).
2. **Run the session briefing** — authoritative derived state:
   ```bash
   PYTHONPATH=src python3 scripts/_infra/session_briefing.py
   ```
   Reads `exhaustion_log.json`, `results/*.json`, and `docs/elimination_tiers.md` to produce a current elimination landscape, anomalies, open attack surface, and DO NOT TEST list. Replaces all hand-maintained elimination ledgers. If it errors or is unusably slow, fall back to `MEMORY.md` §1–5 + `docs/elimination_tiers.md` and tell the user the briefing failed.
3. Read **`MEMORY.md`** (repo root; NOT auto-loaded, and last committed 2026-05-16, so also weigh the Claude Code auto-memory index, which is loaded each session and is fresher) — live control document: current state, hard blockers, active bins, open audits, do-not-revive list. Short by design.
4. Read **`docs/README_current_state.md`** — canonical entry index for the live path (claim registry, methodological audits, historical/retired quarantines).
5. Check **`docs/methodological_audits.md`** for any open audit that touches your task. Disputed claims block new compute until their audit closes.
6. If the task matches anything in the briefing's TIER 1 / DO NOT TEST sections or the `MEMORY.md` do-not-revive list → **STOP, tell the user, do NOT re-run**.
7. `run_attack.py --list --verbose | grep KEYWORD` — search before writing new code.
7b. **Sub-over-transposition campaign?** Run `PYTHONPATH=src python3 scripts/_infra/attainable_crib_ceiling.py` first. It proves deductively whether ANY key can reach the crib target at a given period, before compute is spent. Several campaigns were provably impossible in advance.

**Conditional (only if the task involves the named area):**

8. **CPU-bound work**: `bash scripts/vm_capability_report.sh` — establish runtime capabilities (see [Compute Environment](#compute-environment--high-power-vm)).
9. **kryptosbot loop**: read `kryptosbot/ORIENT.md` (~5 min) — one-page operator onboarding.
10. **Modifying kernel scoring or transforms**: `PYTHONPATH=src python3 kryptosbot/self_test.py --panel all --mode dry-run` — ~1s falsification test that K1/K2 are still rediscoverable. Project's standing fitness check.

Skipping these and re-testing an eliminated hypothesis wastes 28 CPU cores and burns API tokens for zero value.

---

## The K4 Problem

**Kryptos** is a sculpture at CIA headquarters with four encrypted messages. K1–K3 solved 1998–1999. **K4 (97 characters) has been unsolved since 1990.** Two encryption systems are reported by the creator; treat such statements as Tier-3 community hearsay unless independently corroborated (see `feedback_sanborn_epistemic_weight.md`).

---

## Development Setup & Commands

**Python 3.11+** required (uses stdlib `tomllib`; dev runs 3.12.3). **No external runtime dependencies** — stdlib only. `pytest` is the only dev dep. No `pyproject.toml` or `setup.py` for the core project — `pip install -e .` will not work. **All commands require `PYTHONPATH=src`.** (`kryptosbot/` has its own `pyproject.toml` for the Agent SDK — separate.) Repo: `github.com/jcolinpatrick/kryptos`. A gitignored `venv/` exists for non-core work pinned in root `requirements.txt`. No linter or formatter configured.

Common kernel symbols (`CT`, `CRIB_POSITIONS`, `BEAN_EQ`/`BEAN_INEQ`, `KA`, `score_candidate`, `decrypt_vigenere`/`decrypt_beaufort`) live under `kryptos.kernel.{constants,alphabet,scoring.aggregate,transforms.vigenere}`. Grep there before assuming a name.

```bash
# Run all tests (~2 minutes, ~2600 tests in tests/, plus ~3100 in kryptosbot/tests/, no expected failures).
# Exact count drifts; authoritative: `PYTHONPATH=src pytest tests/ --collect-only -q | tail -1`
PYTHONPATH=src pytest tests/
# Parallel (pytest-xdist is installed; 22 is the worker cap)
PYTHONPATH=src pytest kryptosbot/tests/ -q -n 22

# Run a single test file or test
PYTHONPATH=src pytest tests/test_transforms.py
PYTHONPATH=src pytest tests/test_transforms.py::TestVigenereFamily::test_text_roundtrip_vig -v

# Run an experiment script (always use -u for unbuffered output)
PYTHONPATH=src python3 -u scripts/_uncategorized/e_nsa_01_interval7.py

# Environment health check
PYTHONPATH=src python3 -m kryptos doctor

# CLI: sweep, reproduce, novelty, report
PYTHONPATH=src python3 -m kryptos sweep <config.toml> --workers 8
PYTHONPATH=src python3 -m kryptos reproduce <manifest.json>
PYTHONPATH=src python3 -m kryptos novelty generate
PYTHONPATH=src python3 -m kryptos novelty triage --limit 50
PYTHONPATH=src python3 -m kryptos report <db.sqlite> top --limit 20 --min-score 10

# Verify a hypothesis hasn't already been tested (check BEFORE running anything new)
PYTHONPATH=src python3 run_attack.py --exhaustion-summary | grep -i FAMILY
PYTHONPATH=src python3 run_attack.py --list --verbose | grep -i KEYWORD

# Benchmark: PYTHONPATH=src python3 bench/cli.py run --suite bench/suites/tier0_smoke.jsonl

# K4Bench (synthetic calibration mode — see kryptosbot/CLAUDE.md for what it overrides)
PYTHONPATH=src python3 -u kryptosbot/run_controller.py --bench-challenge bench/k4bench/challenges/K4B-001.json [--bench-attempts-out <out.json>]
```

For site builder, API server, and deployment commands, see [`docs/operations.md`](docs/operations.md).
**Infrastructure moved to AWS/CloudFront on 2026-08-24 and `operations.md` predates it**: for anything touching hosting, DNS, deploys, or SSO, read [`docs/aws_migration.md`](docs/aws_migration.md) and [`docs/AGENT_HANDOFF.md`](docs/AGENT_HANDOFF.md) first.

---

## Architecture

Four layers with strict dependency direction: **kernel → pipeline → novelty → cli**

### Source layout (`src/kryptos/`)

- **kernel/** — Pure computation, zero external dependencies, **all positions 0-indexed**.
  - `constants.py` — **SINGLE source of truth**: CT, cribs, Bean constraints, keystream values, scoring thresholds. Runs `_verify()` at import time. **Never define CT or cribs elsewhere.**
  - `alphabet.py` — `AZ`/`KA` singletons, `keyword_mixed_alphabet()`. See "Key Gotchas" for KA ordering.
  - `transforms/` — Cipher implementations + composable pipeline builder (`compose.py`: `TransformConfig` → `PipelineConfig` → `build_pipeline()`).
  - `scoring/` — Under `kernel/`, NOT a top-level module. Paths and thresholds: see Interpreting Scores.
  - `constraints/` — Bean equality/inequality (`bean.py`), crib scoring, self-encrypting position checks.
  - `persistence/` — WAL-mode SQLite + JSONL artifacts.
- **pipeline/** — `evaluate_candidate()` is the primary entry point; `SweepRunner` handles parallel execution with checkpointing/resume. Data flow: hypothesis → triage → NoveltyLedger → SweepRunner → kernel transforms+constraints → `pipeline/evaluation.py` → kernel/persistence.
- **novelty/** — Hypothesis-driven search wired to RQ-1..RQ-13. Add hypotheses in `generators.py`.
- **campaigns/** — Multi-layer campaign runners (`two_layer/`, `w_delimiter/`). `manifest.py` + `historical_eliminations.py` track what's been tested.
- **admissibility/, composition/, detectors/, language/, cipher_discovery/, corpus/, cli/** — Specialized subsystems; one-line summaries are misleading — read the directory.

**`kryptosbot/` (separate subproject, NOT under `src/kryptos/`)** — Multi-agent runner on Claude Agent SDK. Own `pyproject.toml`, `.env` (no checked-in template; required keys listed in the gotcha below), depends on `claude-agent-sdk`. **Don't confuse with core `kryptos`** — independent deps, different API key env vars. Core kryptos stays stdlib-only; kryptosbot may use anything in its own venv.

**Runner doctrine** (entry point, the two cycle loops, pool-worker timeout, K4Bench mode, CT-perturbation explicit-CT contract, key_tape variant strings) lives in `kryptosbot/CLAUDE.md`, loaded when you work under `kryptosbot/`.

**`external/` (repo root)** — Third-party reference material:
- `external/bean_k4testing/` — Bean's C/SageMath reference (`k4-bean3.c`, `k4-perm-test.c`, `kryptos-k4-sage.txt`, `k4testing.py`). **Authoritative cross-check** for `kernel/constants.py` Bean values; diff against this when verifying Bean-derived claims.
- `external/claude-plugins-official/` — Reference only.

(`copy/`, a flattened kryptosbot review snapshot, was deleted 2026-06-11 — it contained agent definitions, which stay private.)

### Experiment scripts (`scripts/`)

Several hundred attack scripts across ~40 subdirectories — run `ls scripts/` for the current list. For counts and exhaustion state, run `PYTHONPATH=src python3 run_attack.py --exhaustion-summary` — **do not cite hardcoded numbers**, they drift. Each script has a metadata header; tracked in root `exhaustion_log.json` (authoritative — ignore `scripts/EXHAUSTION.json`). Some scripts (e.g. `blitz_*.py`) live at `scripts/` root rather than in subdirectories.

`scripts/lib/` — Shared infrastructure (`header.py`, `exhaustion.py`, `discover.py`) used by `run_attack.py`.

Naming, the `attack()` contract, `run_lean.py`, and how to add a script: `scripts/CLAUDE.md` (loaded when you work under `scripts/`). Flags: `run_attack.py --help`.

### Data persistence & symlinks

- `db/` → `/data/db` — SQLite (novelty ledger, results)
- `artifacts/` → `/data/artifacts` — JSONL logs
- `checkpoints/` — Resumable campaign state
- `exhaustion_log.json` — **Authoritative** experiment log (root level — ignore `scripts/EXHAUSTION.json`)

Supporting systems (site builder, API, campaigns, deployment) live in [`docs/operations.md`](docs/operations.md), which predates the AWS move; read `docs/aws_migration.md` first for hosting and deploys.

---

## Key Gotchas

These are non-obvious pitfalls discovered through prior sessions. Check these first when debugging unexpected results.

- **Every command needs `PYTHONPATH=src`**: There is no `setup.py` or `pyproject.toml`. Forgetting `PYTHONPATH=src` is the most common `ModuleNotFoundError`.
- **`scoring/` is at `kernel/scoring/`**: NOT a top-level package. Import from `kryptos.kernel.scoring.aggregate`.
- **0-indexed positions everywhere**: Cribs are at 21–33 and 63–73 (0-indexed). Legacy code and some public sources use 1-indexed (22–34, 64–74). Mixing conventions is the #1 source of bugs.
- **KA alphabet has non-standard ordering**: `KRYPTOSABCDEFGHIJLMNQUVWXZ` — all 26 letters present but reordered (keyword "KRYPTOS" first). The `KA` singleton uses this ordering; standard `AZ` uses alphabetical. Both contain all 26 letters. (The "KA has no J" claim in prior versions was **wrong**.)
- **Vigenère vs Beaufort sign conventions**: `K = (CT - PT) mod 26` for Vigenère, `K = (CT + PT) mod 26` for Beaufort, `K = (PT - CT) mod 26` for Variant Beaufort. Mixing these silently produces wrong keystream.
- **Bean constraint is variant-independent**: CT[27]=CT[65]=P, PT[27]=PT[65]=R, so k[27]=k[65] holds regardless of variant. 242 inequalities (from C(24,2)=276 crib pairs, 242 distinct under all 3 variants) and 101 linear constraints (`BEAN_LINEAR`) are likewise variant-independent. All checked by `verify_bean()` / `verify_bean_simple()`. Admit exactly **624 valid keystreams** at the 24 crib positions. **But the frozen sets are ALPHABET-bound (found 2026-09-28):** they, and the 624 count, are AZ-index facts. Under KA tableaus (K1/K2's Quagmire III alphabet) 9-10 `BEAN_INEQ` pairs are EQUAL and 96/101 `BEAN_LINEAR` fail on the TRUE keystream, so a frozen-set gate on any KA/keyword-mixed model is a false rejection. Use `derive_bean_constraints(ct, crib_dict, alphabet=...)` (KA: 254 ineq / 92 linear). See `docs/audits/bean_alphabet_audit_2026_09_28.md`.
- **Bean sets are frame-bound (systemic defect, found 2026-08-24)**: `BEAN_EQ` / `BEAN_INEQ` / `BEAN_LINEAR` are derived from the canonical `ct[p]` to `crib_dict[p]` pairing, so they are a property of THAT pairing. Any model placing a crib-MOVING layer (transposition, route, grille, renumbering mask) between the carved CT and the additive step invalidates them: every resulting "Bean failure" is a FALSE REJECTION, and any elimination built on one is false. Confirmed in 21 scripts; retired SBP-009 and the E-FRAC-35 universal period theorem. Guard before trusting any Bean-gated elimination: `PYTHONPATH=src python3 scripts/audit/audit_bean_frame_static.py`.
- **Transposition permutation convention**: `output[i] = input[perm[i]]` — this is the "gather" convention. `invert_perm()` gives the "scatter" direction.
- **IC below random**: K4's IC ≈ 0.0361 is below the random expectation of 0.0385. [INTERNAL RESULT] FRAC agent (E-FRAC-04) showed this deviation is NOT statistically significant for a 97-char text. Do not use IC alone as a discriminator.
- **constants.py self-verifies at import**: If you modify CT, cribs, or Bean values incorrectly, the import itself will raise an assertion error.
- **Unbuffered output for background tasks**: Always use `python3 -u` when running scripts in background. Without `-u`, Python buffers stdout and you see no output until the process ends.
- **Bifid 5×5 impossible for K4**: All 26 letters appear in K4 CT; any cipher requiring a 25-letter alphabet (I/J merged) is eliminated.
- **High scores are almost always false signals**: See `MEMORY.md` §5 "Do-Not-Revive List" and `docs/README_current_state.md` §4. `BREAKTHROUGH` (`crib_score == 24 && bean_passed`) is an **input to validation, not an output** — historically dominated by post-hoc overfits. Treat as a candidate for investigation, not a solution. See `docs/methodological_audits.md` AUDIT-3.
- **Beaufort A=0 is the confirmed default**: Use A=0 indexing for all Beaufort operations unless explicitly testing A=1. Both conventions must be tested in positional experiments.
- **Always import constants, never hardcode**: For CT/cribs/Bean values, import from `kryptos.kernel.constants`. A prior session fabricated null positions sharing only 3/17 values with consensus — silently invalid. **Caveat on `CONSENSUS_NULL_POSITIONS`**: the 17-position null mask is pending retraction (derived from retired palette hypothesis, no independent verification). Don't cite as established fact. See `memory/project_consensus_nulls_epistemic_status_2026_04_14.md`.
- **`doctor` Bean checks are authoritative**: `python3 -m kryptos doctor` now verifies the current Bean constants (`bean_eq_count == 1`, `bean_ineq_count == 242`, `bean_linear_count == 101`). Any Bean-related `doctor` failure is a real pre-flight failure to diagnose before trusting downstream scoring.
- **Exhaustion log — one authoritative source**: Root `exhaustion_log.json` is the single source of truth. The former second log at `scripts/EXHAUSTION.json` was retired and renamed to `scripts/EXHAUSTION.json.RETIRED` (see `scripts/EXHAUSTION.json.RETIRED.README` for the retirement note). If any script or doc still references `scripts/EXHAUSTION.json`, that's a stale pointer — fix it to read the root log.
- **Two `.env` files — don't mix them up**: `.env` (root) = `ANTHROPIC_API_KEY` + `KBOT_CLASSIFY_API_KEY` + `NTFY_TOPIC`. `kryptosbot/.env` = Agent SDK API key (`ANTHROPIC_API_KEY` for the SDK; no template file is checked in — copy the existing `.env` from a working machine or set the var directly). Loading the wrong one gives silent auth failures.
- **K4Bench sealed answers must not enter prompt context**: any `bench/k4bench/answers/*` (when present) and any answer-keyed JSON are off-limits to controller paths. `bench_loader.load_k4bench_challenge()` rejects answer-like keys at load time — that's the boundary. Don't add helpers that bypass it; sealed answer leakage invalidates the calibration run.
- **`KRYPTOS_CRIB_DICT_OVERRIDE` is K4Bench-only**: env var that swaps the crib dictionary for synthetic challenges. Must be installed *before* `kryptos.kernel.constants` imports (handled by `bench_loader`). Setting it manually for real-K4 work is a correctness violation — real cribs come from disclosure, not env. The K4Bench loader is the only legitimate caller.
- **Quagmire III requires explicit convention args**: `quagmire_encrypt`/`quagmire_decrypt` in `transforms/quagmire.py` only reproduce K1/K2 convention with `pt_alphabet_keyword=..., ct_alphabet_keyword='KRYPTOS', indicator='K'`. Wrong shape does NOT raise — silently fails K1/K2 regression. `scripts/campaigns/f_w10_quagmire_iii_v1.py` was historically misconfigured; K1/K2 regression tests (landed 2026-04-21) are the standing guard. Verify regression passes before trusting new Quagmire results.
- **Transparency doctrine (2026-06-11) — repo is a public gift, push directly**: the repo INCLUDING `kryptosbot/` and `docs/maturation/` is pushed straight to GitHub (`git push origin main`); all git actions including push are authorized. Exactly four classes stay private, enforced by `.gitignore` + `.githooks/pre-push` (`core.hooksPath=.githooks`): (1) `.claude/` and any `SKILL.md` — the precise construction of agents/skills (that a team-of-rivals exists is fine to be deducible from code); (2) `.env` secrets; (3) `reference/`, `archive/`, `analysis_runs/` — local-only source material, bulk archives, photo corpora (shared photos live on kryptosbot.com only); (4) truly personal files (correspondence) are DELETED outright, not just ignored. `ops/publish/publish_to_github.sh` is a retired stub; the content scanner (`ops/publish/scan_content.sh`) still runs from the hook. Never propose removing the hook or publishing the private classes.
- **Image-analysis output goes under `analysis_runs/`**: chart-scan comparisons are registered-document workflows; physical-surface (sculpture) imagery is a separate workflow — don't conflate them. Use repo-relative paths in prompts, scripts, and reports. Stable confirmed findings belong in project records (claims registry / docs), not only in agent memory.
- **Recalibrate null baselines after EVERY commit**: the cron auto-commit re-stales its own null cache, the Phase 6 p-value gate then fails, and the site build blocks. This was the root cause of a 24-day site outage. Rebuild with `PYTHONPATH=src python3 -u scripts/_infra/calibrate_null_baselines.py` (~18s).

---

## Interpreting Scores

Two scoring paths in `kernel/scoring/aggregate.py`: `score_candidate()` (anchored cribs at fixed positions) and `score_candidate_free()` (cribs searched anywhere — for scrambled-CT work). Both return a breakdown with `crib_score` (0–24), `bean_passed`, `ic_value`, `ngram_score`, and `crib_classification`.

| Score | Classification | Stored? | Meaning |
|-------|---------------|---------|---------|
| 0–9   | noise         | No (≤9) | Expected random performance |
| 10–17 | interesting   | Yes     | Worth logging, likely noise |
| 18–23 | signal        | Yes     | Statistically significant, investigate |
| 24    | breakthrough  | Yes     | All cribs match — potential solution (requires Bean PASS AND ngram floor AND p-value gate) |

**Phase 6 p-value gate (2026-04-21):** Alerts gate on `p_value_vs_null <= 1e-6` in addition to crib_score. Under the random_text null, crib_score >= 18 gives `p ≈ 3.7e-21` — 15 orders of magnitude below the gate, so the gate is effectively a no-op on real signal but suppresses false SIGNAL alerts at lower crib scores under tighter nulls (shuffled_ct, matched_variant_family). When the null cache is missing, the gate fails open to legacy crib-only gating with a WARNING — the framework never goes silent on a high score. Rebuild cache: `PYTHONPATH=src python3 -u scripts/_infra/calibrate_null_baselines.py` (~18 seconds).

**False positive warning**: `period_consistency()` is underdetermined when `period >= (num_crib_positions / constraints_per_residue)`. At period 24, random configs score ~19.2/24; at period 17, ~17.3/24. Only period ≤7 gives meaningful discrimination (~8.2/24 expected). **All high scores at large periods are false positives.** With the full 242 Bean inequality set, ALL periods 1–26 are eliminated for periodic substitution on the raw 97-char carved text.

---

## Short Layered Ciphertext Search Policy

On short (<=120 char), masked, or multi-layer ciphertexts: surface statistics (IC, Kasiski, autocorrelation) are **advisory only** — they may be artifacts of an unseen layer. Never hard-prune branches based on weak/absent statistical signals. Test both peel orders for two-layer hypotheses. Separate structural search from keyword search.

**Full policy:** [`docs/search_policy.md`](docs/search_policy.md)

---

## Compute Environment — High-Power VM

This project runs on a **dedicated high-capability VM**. Plan computational work accordingly. Do NOT write single-threaded scripts for parallelizable workloads.

Measure, don't assume: `bash scripts/vm_capability_report.sh` (28 vCPU, no SMT, 2 NUMA nodes, ~62 GB RAM when last measured 2026-08-04).

**Session-start capability check** (CPU-bound work): `bash scripts/vm_capability_report.sh [--json]` writes `results/vm_capability.txt` and (with `--json`) `results/vm_capability.json`. Authoritative session runtime state. Parse `vCPUs:` for worker pool sizing, `Avail:` from MEMORY for per-worker footprint budgeting, DISK section for checkpoint/SQLite space. Prefer `--json` when scripting downstream sizing logic.

### Multi-core execution policy

**[POLICY] For CPU-bound, safely parallelizable workloads, aggressive multi-core execution is the DEFAULT, not an optional enhancement.**

- Use `multiprocessing.Pool` (or equivalent) for independent SA restarts, parameter sweeps, candidate evaluations, Monte Carlo trials, corpus scans.
- Worker count: `min(22, cpu_count() - 2)` is the standard default. **Hard cap 22 workers** (Colin, 2026-10-04: don't saturate the shared box); this applies to pools and to `pytest -n`. Deviate only for documented reasons (memory pressure, I/O contention, algorithmic dependencies).
- **Single-threaded execution of parallelizable work requires explicit justification.** "I forgot" or "it's simpler" are not justifications.

### Compute planning (before heavy scripts)

Document: workload type (CPU/IO/mixed); parallelization plan + worker count + rationale for deviation; checkpointing (required for jobs >10 min); per-worker memory × worker count vs. available RAM; output format and SQLite WAL mode if applicable.

**Caveats:** the policy doesn't mean "always 28 workers" (memory, I/O, and algorithmic structure can justify fewer); doesn't apply to <30s smoke tests; never overrides correctness — a buggy parallel impl is worse than a correct serial one.

---

## Truth Taxonomy (MANDATORY)

Every nontrivial statement must be classified as one of:

- **[PUBLIC FACT]** Verified by reputable public reporting or primary-source statements.
- **[DERIVED FACT]** Deterministic consequence of PUBLIC FACTS, reproducible by a provided command/script.
- **[INTERNAL RESULT]** Empirical result produced by this repo; must include **artifact pointers** and a **repro command**.
- **[HYPOTHESIS]** Plausible claim not yet proven; must include a test plan.
- **[POLICY]** Operating rule for how we work (not a claim about Kryptos reality).

**Hard rule:** Nothing may appear as "ground truth" unless it is **[PUBLIC FACT]** or **[DERIVED FACT]** with a reproducible check.

### Code skepticism

[POLICY] Never assume existing code is correct. When results look "impossible" or "breakthrough", suspect: indexing (0 vs 1), permutation direction, alphabet ordering/merges, Beaufort/Vigenère sign conventions, boundary inclusivity, unintended mutation/caching.

### Validation gates

Results are not trusted until they pass: (1) unit tests pass; (2) minimal reference implementation reproduces outcome; (3) invariant checks (bijection, reversibility, crib alignment); (4) reproduce from a clean process (fresh interpreter).

---

## Reference Documents

**Live state (cite these, not the long catalogue):** `MEMORY.md` (repo root; NOT auto-loaded, read it), `docs/README_current_state.md` (canonical entry index), `docs/claims_registry.json` (live/disputed/retired claims), `docs/methodological_audits.md` (open audits). All other doc paths flow from these.

**Doctrine-bearing documents (read before the named activity):**
- `docs/elimination_tiers.md` — Tier 1/2/4 framework. **All Tier 1/2 eliminations assume direct positional CT[i]→PT[i].** Tier 1 "SOURCE-INDEPENDENT" wording on columnar was scope-corrected under AUDIT-1 (CLOSED 2026-04-09; see `docs/methodological_audits.md`): read as running-key-source-independent within the analyzed class, not universal.
- `docs/REAL_K4_CURRENT_POSITION.md` — Authoritative real-K4 status; non-claim statement. Read before any progress claim.
- `docs/REAL_K4_PSEUDO_CLUE_PACK_ADMISSION.md` — Eleven-rule admission gate (incl. Sanborn public-comment doctrine, rule 11). Read before admitting any clue.
- `docs/maturation/round3/K4_RUN_PROTOCOL_R3.md` — supersedes R2; do not follow R2.

**Everything else is under `docs/`** and is not all linked from the entry index, so look there directly: `audits/` (dossiers paired with `scripts/audit/` runners), `campaigns/` (pre-registration, coverage, triage), `REAL_K4_EVIDENCE_GAP_REGISTER.md`, `kryptos_ground_truth.md`, `invariants.md`, `research_questions.md`, `two_ground_truths.md`, `anomaly_registry.md`, `maturation/SUMMARY.md`.

**External primary references:**
- [Bean 2021](https://ecp.ep.liu.se/index.php/histocrypt/article/view/153) — Source of Bean equality/inequality constraints.
- [Elonka Dunin's Kryptos page](https://elonka.com/kryptos/) — Authoritative CT transcription.
- `reference/` is **gitignored / local-only** (transparency doctrine, private class 3); the notes below may be absent on a fresh checkout. When present:
  - `reference/cia_1996_memo.md` — **Tier-3 hearsay**; three of four cipher diagnoses known-wrong; "K4 = OTP" claim carries no evidentiary weight. Cite with Tier-3 banner.
  - `reference/ed_scheidt_dossier.md`, `reference/sanborn_open_letter_aug2025.md`.

**Historical / retired (do NOT cite as current):** `docs/history/`, `reports/final_synthesis.md`, `memory/retired/`, `docs/retired_claims/`, `docs/superpowers/` (all carry banners).

---

## Persistent Memory

Two `memory/` directories — don't confuse them:
- **`.claude/projects/.../memory/`** — Claude Code's session-persistent memory (read via Claude Code's memory system, not filesystem paths).
- **`memory/`** (repo root) — Checked-in research notes. Live at `memory/*.md`; **retired under `memory/retired/`** (each banner-labelled). See `memory/retired/README.md`.

CLAUDE.md is durable doctrine; research state lives elsewhere. **Precedence on research state, freshest first:** (1) the Claude Code auto-memory index, loaded every session on this machine; (2) `docs/claims_registry.json` and `docs/methodological_audits.md`; (3) repo-root `MEMORY.md`, a snapshot last committed 2026-05-16. On a checkout without the auto-memory (a fresh clone, Codex), (2) then (3) are all there is. Check dates before trusting any of them: `git log -1 --format=%cd -- <file>`.

---

*Last updated: 2026-11-30. CLAUDE.md = **operational doctrine only**; live research state in MEMORY.md, structured claims in `docs/claims_registry.json`, audits in `docs/methodological_audits.md`, entry index in `docs/README_current_state.md`. Conflict rule on research state: see Persistent Memory (freshest source wins; repo `MEMORY.md` is a 2026-05-16 snapshot). Operational doctrine in CLAUDE.md is always authoritative regardless of date.*
