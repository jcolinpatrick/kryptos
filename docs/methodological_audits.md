---
status: live
type: open_audits
owner_doc: MEMORY.md
---

# Methodological Audits — Open

This document surfaces **unresolved methodological disputes** that could
silently invalidate claims made elsewhere in the repo. Each audit item is a
claim, a concrete worry, and the condition that would close the audit.

Audits here are **not** research hypotheses. They are epistemic integrity
issues. They take precedence over new compute.

If you are about to act on a claim that appears in this file, **read the
relevant audit item first** and treat the claim as `disputed` until the audit
is closed.

---

## AUDIT-1 — "Source-independent Tier 1" wording for Bean-based column eliminations

**Status:** CLOSED 2026-04-09 (wording scope-corrected; see Closed section below)
**Raised:** 2026-04-09 (epistemic control-plane refactor)
**Affected claims:**

- `docs/elimination_tiers.md` Tier 1, rows for columnar w4 and w6/8/9
  ("Columnar (wN) + ANY additive key — SOURCE-INDEPENDENT")
- `docs/exhaustion_certificate_2026_04_08.md` §4–5
- `MEMORY.md` last-updated footer ("strengthened to source-independent Tier 1")
- Any downstream citation of "no source text of any length can produce a
  solution at widths {4,6,8,9}"

**The worry (in plain terms):**

The Tier 1 elimination says: under the full 242-inequality Bean constraint,
zero of the enumerated (column-ordering × {Vig,Beau,VarBeau}) pairs admit a
Bean-consistent keystream at widths 4, 6, 8, and 9. That is a correct
arithmetic statement about the 97-character carved ciphertext under the
direct-positional crib mapping.

The word **"SOURCE-INDEPENDENT"** is being used to mean *"no running-key
source text matters."* That is true within the tested cipher shape. It is
**not** a proof that no composed cipher of shape
`outer_transposition ∘ columnar ∘ additive` can solve K4, because:

1. The 242 Bean inequalities are derived from the 24 crib pairs under the
   assumption that `CT[i]` corresponds directly to the plaintext letter at
   crib position `i`. Any outer operation that rearranges the visible CT
   before the columnar step breaks that direct correspondence and the Bean
   inequalities no longer apply as derived.
2. "Columnar + any additive key" is a two-layer cipher. The Tier 1 claim
   eliminates that two-layer family under the carved-CT direct-positional
   mapping. It does **not** eliminate the three-layer family
   `outer ∘ columnar ∘ additive` under a non-direct mapping, even though
   the columnar + additive substructure is identical.
3. The word "source-independent" in current docs blurs (1) "independent of
   the choice of running-key source text" with (2) "independent of any
   assumption about how the crib positions map into the cipher." Only (1)
   is proven. (2) is not.

**Concrete risk:**

A fresh agent reading `elimination_tiers.md` may conclude that the entire
`columnar + additive` pattern is dead at widths {4,6,8,9} and skip composed
hypotheses that still nominally contain a columnar + additive substructure.
That is the exact kind of silent over-elimination this audit is meant to
prevent.

**What would close this audit:**

- Rewrite the relevant Tier 1 rows to state the assumption explicitly:
  *"under the direct-positional crib mapping `CT[i] → PT[i]`, no additive
  running key at widths {4,6,8,9} × columnar can produce a Bean-consistent
  keystream on the carved CT."*
- Replace "SOURCE-INDEPENDENT" with "running-key-source-independent
  (under direct-positional crib mapping)" or similar precise language.
- Add an explicit carve-out noting that the elimination does not cover
  composed ciphers where an outer layer precedes columnar on the CT.
- Update the claim registry entry `C-BEAN-01` below to `status: live` once
  the rewrite lands.

**Pointer into the claim registry:** `C-BEAN-01` (see
`docs/claims_registry.json`).

---

## AUDIT-2 — Retired palette material still cited by live artifacts

**Status:** CLOSED 2026-04-09 (downstream artifacts banner-demoted or tagged retired; see Closed section)
**Raised:** 2026-04-09 (epistemic control-plane refactor)

**The worry:**

The palette family was retired 2026-04-01 via the score-conditioned null
test (`docs/a1_score_conditioned_null_report.md`). However, several live
artifacts still reference it as if it were evidence:

- `docs/superpowers/specs/2026-03-23-stego-backward-propagation-design.md`
- `docs/superpowers/specs/2026-03-23-stego-layer-research-plan.md`
- `docs/superpowers/plans/2026-03-23-stego-backward-propagation.md`
- `docs/public_surface_map.md` rows for the palette docs
- `reports/audit_remediation_2026_04_01.md` (this one is correct — it
  *documents* the remediation — but downstream readers may misread it)
- `scripts/_infra/session_briefing.py` (search for `bcl_palette_keystream`)

**What would close this audit:**

- Each downstream file should either (a) drop the palette citation, (b) add
  an inline `[RETIRED 2026-04-01]` tag, or (c) link into `memory/retired/`
  with explicit retired framing.
- The session briefing script should either stop surfacing palette claims
  or mark them retired in its output.

---

## AUDIT-3 — `BREAKTHROUGH` / `bean_ok` label semantics

**Status:** CLOSED 2026-04-17

**Raised:** 2026-04-09 (this refactor)

Moved to Closed section below.

---

## AUDIT-4 — Matched-family alert gate unreachable under R2-4 calibration

**Status:** CLOSED 2026-04-22

**Raised:** 2026-04-22 (Campaign A §7.2 finding + synthetic-signal harness commit `b20b100`)

**Affected claims:**

- `kryptosbot/alerts.py` `ALERT_P_VALUE_GATE = 1e-6` (Phase 6)
- `null_baselines/manifest.json` matched-family entries at `n_samples=50_000` (R2-4)
- `docs/maturation/round3/K4_CAMPAIGN_A_POSTMORTEM.md` §7.2 ("matched-null alert path untested under load")
- `kryptosbot/null_baselines.py` `p_value_for_alert` (matched-family branch)

**The worry (in plain terms):**

Empirical null distributions have no information below `1/n_samples` in their tail. With `n_samples = 50_000` for each of the R2-4 matched-family nulls (`beaufort`, `variant_beaufort`, `columnar_single`, `columnar_double`), the smallest p-value the tail can return is ~2e-5. The `ALERT_P_VALUE_GATE` is `1e-6`, tighter than that floor by more than an order of magnitude.

Consequence: any real matched-family alert (crib_score ≥ 18) produces `p ≈ 2e-5`, which fails the `p <= 1e-6` gate, which routes the alert into `matched_family_ungated` (suppressed). **Any signal-level matched-family alert was structurally suppressed regardless of crib score.** No K4 run had fired such an alert historically, so the defect was latent; a run that did fire would have had its alert silently sorted into non-signal.

The synthetic-signal harness (`kryptosbot/tests/test_r3_synthetic_alert_path.py`, commit `b20b100`) surfaced this on first run by fabricating SIGNAL-level contracts on each calibrated family and observing the structural suppression.

**Concrete risk:**

A future K4 run that produces a real matched-family signal would have its alert silently suppressed. The halt-condition counter (BREAKTHROUGH + matched_null_miss) would never fire, and the operator would learn about the finding via the postmortem rather than live. This defeats the purpose of the R2-4 matched-null infrastructure.

**What closed this audit:**

Two-part fix, landed as commits `<recalibration-sha>` + `<gate-param-sha>` (2026-04-22):

1. **Raise `n_samples` to 10M** for the four R2-4 matched-family nulls (`beaufort`, `variant_beaufort`, `columnar_single`, `columnar_double`). Empirical floor `10 / n_samples = 1e-6` now matches the configured gate.
2. **Parameterize the alert gate against each null's empirical support** via `null_baselines.effective_gate(null, configured_gate)`. When the configured gate is tighter than the null's `10 / n_samples` floor, the function widens the gate to the floor and logs a warning exactly once per `(family, pid)` tuple. This makes the "gate becomes unreachable" failure mode **loud** rather than silent — a future recalibration that undershoots will surface in logs on first alert. Parametric nulls (Phase 6 `random_text` with its exact Binomial tail) are intentionally exempt: the empirical floor is irrelevant to them, and the brief explicitly scoped random_text out of this change.

The invariant the code now enforces: **for empirical nulls, alert gate ≥ 10 / n_samples.** Verified by `TestGateParameterization::test_gate_parameterization_logs_warning_below_floor` and the renamed production-behaviour test `test_production_matched_family_alert_clearable_post_fix` in `kryptosbot/tests/test_r3_synthetic_alert_path.py`.

**Options not taken:**

- **Adding a parametric tail to matched-family `NullDistribution`** (e.g., fitted normal on crib_score). Deferred because the empirical distribution is already skewed/zero-inflated (most samples score 0) and fitting a tail without more structural reasoning would be harder to defend than conservative empirical + wider n_samples. Revisit if p-values below 1e-7 ever become load-bearing (multi-testing correction, larger search spaces).
- **Relaxing `ALERT_P_VALUE_GATE` from 1e-6.** Rejected. The configured gate reflects the project's stated alert-fire threshold; moving it to accommodate a calibration gap would invert cause and effect.

**Forward reference:**

Future recalibration of any matched-family null should target `n_samples ≥ 10 / ALERT_P_VALUE_GATE` (currently 10M). If the configured gate tightens below 1e-6, recalibrate to match before landing the gate change. The `effective_gate` function's warning is the canary that fires when this invariant is about to drift.

---

## AUDIT-5 — `post_transposition` Bean computed in the wrong keystream frame

**Status:** CLOSED 2026-06-07 (bug fixed + contamination audited; no historical
real-K4 closure verdict was affected — see resolution).
**Raised:** 2026-06-07 (`/goal` non-direct running-key frontier session).

**Affected claims / surfaces:**

- `kryptosbot/job_dispatcher.py::_score_real_k4_candidate` (the `post_transposition`
  branch) and `_evaluate_one` worker scoring.
- Any pre-fix statement that "`crib_alignment="free"/"post_transposition"` is not
  honored by the real-K4 scorer" (e.g. `results/final_k4_goal/FINAL_REPORT.md` §6.1,
  the `alignment-model` skill's toolchain-gap note). **This wording is now STALE.**
- Any pre-fix `bean_passed` recorded for a NON-DIRECT (reordering-bearing)
  real-K4 candidate.

**The worry (plain terms):**

`_candidate_bean_status(ct, pt)` derives the keystream as `derive(ct[i], pt[i])`,
so the CT frame is load-bearing. Under `post_transposition` an outer route reorders
the carved CT before the inner additive decrypt; the additive (and therefore Bean)
is defined against the **route-undone** intermediate `route_undo(CT)`, not the
carved CT. The dispatcher derived Bean off the **carved** CT — a direct-positional
Bean evaluation silently applied under a non-direct alignment (the same class of
error AUDIT-1 guards against). Crib-scoring itself was already correct
(`route → transposition_full(undo)` lands cribs at canonical positions); only the
Bean verdict was mis-framed.

**What closed this audit (2026-06-07):**

1. **Fix.** New `_keystream_frame_ct(ct, steps)` returns the PT-frame intermediate
   (leading run of reordering transforms applied to the carved CT), or `None` when
   undefined (no leading reorder, or no trailing additive) → Bean reported N/A
   (`scoring_mode="post_transposition_bean_unavailable"`), never a guessed carved-CT
   PASS. `_score_real_k4_candidate(..., bean_frame_ct=...)` re-derives Bean against
   that frame for `post_transposition`; `direct_positional` unchanged (carved CT IS
   the correct frame); `free` Bean stays N/A. 13 known-answer tests in
   `kryptosbot/tests/test_post_transposition_bean_frame.py`, incl. the crux
   invariant (ONE candidate PT → opposite Bean verdicts purely by frame).
2. **Contamination audit (`results/bean_frame_fix_audit/`).** Recursive scan of all
   result artifacts: **real-K4 non-direct records = 4,358, max crib_score = 6,
   `bean_passed=True` count = 0, crib≥18 count = 0.** Bean is only load-bearing at
   the crib≥18 (SIGNAL/BREAKTHROUGH) gate; no real-K4 non-direct candidate ever
   reached it, so the mis-framed Bean (always False for these crib-noise candidates)
   **never flipped a closure verdict.** The only crib≥18 non-direct records are 4
   K4Bench synthetic challenges (Bean N/A by construction). Standalone non-direct
   closures did not gate on the dispatcher Bean: Carter Vol.1 2026-06-05 gates on
   `score_candidate(...).crib_score` only; the C6 sweep declared
   `bean_inapplicable_by_construction`. The C6 specs (384 configs) were re-dispatched
   under the corrected frame (`results/bean_frame_fix_audit/c6_replay.json`):
   verdict unchanged (crib 4/5, Bean False correctly-framed, no kill change).

**Precise current state (replaces the stale "not honored" wording):**

> Crib alignment **is** honored where implemented: `free` →
> `score_candidate_free`; `post_transposition` crib-scoring is anchored after the
> route is physically undone. The `post_transposition` **Bean-frame bug is fixed**
> (Bean re-derived against `route_undo(CT)`). **Pre-2026-06-07 `bean_passed` values
> for non-direct additive candidates were computed in the carved-CT frame and must
> not be trusted** unless produced after the fix or independently recomputed with
> `bean_frame_ct`; in practice none were load-bearing (all real-K4 non-direct
> candidates are crib-noise ≤6). The repo is safe for future non-direct additive
> campaigns: a future candidate reaching crib≥18 will now receive a correctly-framed
> Bean verdict.

**Forward reference:** any new non-direct (reordering-bearing) additive campaign
must rely on the dispatcher's `post_transposition` path (or recompute Bean with
`bean_frame_ct`); never read Bean off the carved CT for a reordered candidate.

---

## AUDIT-6 — Invented K1-K3 texts in scripts; mislabelled K3 method; unsupported Gromark and Quagmire IV claims

**Status:** CLOSED 2026-11-30 (evidence imported; every affected claim cites it or is withdrawn; guard passes with an explicit allowlist. See Closed section below.)
**Raised:** 2026-09-29 (clean-room "do not trust prior work" session).
**Dossier:** `docs/audits/kryptos_text_integrity_audit_2026_09_29.md`.

**Affected claims / surfaces:**

- Any running-key, crib-drag or keystream result from the 57 scripts that embed
  invented K1-K3 texts (listed in the dossier; guard
  `scripts/audit/audit_kryptos_text_integrity.py` reports 113 divergent literals).
- `docs/elimination_tiers.md` Gromark / Vimark and "Additive mask + Vimark p=5"
  rows, and the E-TABLEAU-20 "K3-method" citations.
- `docs/invariants.md` Gromark row and K1-K3 running-key row.
- `docs/research_questions.md` RQ-8 "K3 method" line.
- `scripts/crib_analysis/e_crib_71_quagmire_iv_exact.py` and
  `e_crib_72_quagmire_iv_exact.py` "Q4 consistent at every period" note.
- `scripts/campaigns/f_columnar_periodic_rederived_v1.py` variant labels.

**The worry (plain terms):**

Several recorded results rest on text that is not the real K1-K3 text, on a
wrong description of K3's method, or on reasoning that does not hold (a
retracted proof, "Vimark is periodic", an unknowns-versus-equations count that
ignores injectivity). Each correction is checked in the dossier; the
re-derivations that replace the evidence were run in a session scratchpad and
are not yet repo artifacts.

**Close condition:** the 2026-09-29 re-derivations (running key on verified
texts; Gromark over keyed alphabets; Quagmire IV any-alphabet periods) are
imported as scripts with results, AND every affected claim above cites either
those artifacts or a derived fact, AND the text-integrity guard passes or each
remaining divergent literal is explicitly allowlisted with a reason.

## Rules for this file

- An audit closes only when **every affected claim** listed under it has
  been explicitly rewritten, retired, or promoted.
- Closed audits move to an `## Closed` section at the bottom with a date
  and the commits that closed them, so the history is auditable.
- New audits must specify: raised-date, affected claims, concrete worry,
  and close condition. No vague audits.

---

## Closed

### AUDIT-1 — CLOSED 2026-04-09

**Resolution:** scope-corrected the "SOURCE-INDEPENDENT" wording in every load-bearing doc that carried it. The claim is preserved in its exact justified form ("running-key-source-independent within the analyzed cipher class: columnar w∈{4,6,8,9} × Vig/Beau/VarBeau on the carved CT under direct positional crib mapping") and rejected in its overclaimed form ("universal impossibility across all composed ciphers").

**Edits that closed the audit:**

- `docs/elimination_tiers.md` — Tier 1 assumptions section gained a new assumption 3 ("direct positional crib mapping") and a dedicated "Scope of 'source-independent' wording" paragraph. The three affected rows (w6/8/9 Bean, w4 Bean, Tier 2 running-key row) were rewritten to use "running-key-source-independent within the analyzed class" and to list what is **not** eliminated (composed ciphers with outer layers preceding columnar, non-additive keystreams, cipher classes that break direct positional crib mapping).
- `docs/exhaustion_certificate_2026_04_08.md` — §4 block quote, §9.1, and §11 bullet 1 all rewritten with the narrower scope.
- `docs/admissibility_architecture.md` — "Empirical status at revocation" block rewritten.
- `docs/c1_downgrade_basis_note_2026_04_08.md` — three passages rewritten.
- `docs/claims_registry.json` — `C-BEAN-01` flipped from `disputed` to `live` with narrower `scope` and corrected `statement`.
- `MEMORY.md` — "Hard Blocker 3" language adjusted.
- `docs/README_current_state.md` — removed the "currently being audited" stub reference.

**Residue:** None in the load-bearing docs. If a future reader finds any remaining instance of unscoped "SOURCE-INDEPENDENT" in a live doc under `docs/` or `MEMORY.md`, treat it as a bug and open a new audit item.

### AUDIT-2 — CLOSED 2026-04-09

**Resolution:** the downstream live artifacts that still referenced retired palette material have been either (a) banner-demoted as pre-retirement historical research plans, or (b) explicitly tagged "retired" in-place where the citation was in an audit-tracking table.

**Edits that closed the audit:**

- `docs/superpowers/README.md` — new README marking the entire directory as historical research planning material authored in March 2026, before the 2026-04-01 palette retirement. Any palette-dependent stego plan in the directory is historical-only.
- `docs/superpowers/specs/2026-03-23-stego-backward-propagation-design.md` — HISTORICAL/PALETTE-DEPENDENT banner prepended.
- `docs/superpowers/specs/2026-03-23-stego-layer-research-plan.md` — same.
- `docs/superpowers/plans/2026-03-23-stego-backward-propagation.md` — same.
- `docs/public_surface_map.md` — Tier 4 rows updated to point at the retired paths under `memory/retired/` and labelled retired.
- `scripts/_infra/session_briefing.py` — NULL_PALETTE line in §"CRITICAL CONSTANTS" tagged retired; new §"DISPUTED & RETIRED CLAIMS" pulled from `docs/claims_registry.json`; existing "RETIRED ANOMALIES" section left in place (it was already correctly bucketed).

**Residue:** several other March-2026 palette-dependent files under `docs/superpowers/` are covered by the directory README but do not carry per-file banners. This is intentional — the directory README is sufficient for the remaining files because none of them are cited from current live docs as evidence. If any of them is later promoted back toward live status, it needs its own banner or rewrite first.

### AUDIT-6 — CLOSED 2026-11-30

**Resolution:** the three re-derivations that were sitting uncommitted in a 2026-09-29 session scratchpad are now repo scripts with results, and each reproduces that session exactly. Every claim listed under the audit now either cites one of them, cites a derived fact, or is marked withdrawn. The text-integrity guard exits 0, with each of the 113 remaining invented literals allowlisted individually and with a reason.

**Close condition, item by item:**

1. *Re-derivations imported as scripts with results.*
   - Quagmire IV any-alphabet periods: `scripts/crib_analysis/e_crib_73_anyalphabet_cpsat_closures.py`, `docs/audits/anyalphabet_cpsat_closures_2026_11_30.md` (commit `cc77b4b4`). Quagmire IV is contradicted at 18 of 26 periods.
   - Gromark over keyed alphabets: `scripts/crib_analysis/e_crib_74_gromark_generalized_exact.py`, `docs/audits/gromark_generalized_exact_2026_11_30.md` (commit `bb34340b`).
   - Running key on verified texts: `scripts/crib_analysis/e_crib_75_sculpture_running_key_verified.py`, `docs/audits/sculpture_running_key_verified_2026_11_30.md` (commit `d8800151`).
2. *Every affected claim cites those artifacts or a derived fact.*
   - `docs/elimination_tiers.md`: the Gromark / Vimark correction row cites `e_crib_74` with its scope; the "Additive mask + Vimark p=5" row stands on the JTS linear algebra alone, with the retracted Bean support struck (2026-09-29); the E-TABLEAU-20 row is marked mislabelled with the correct K3 method as a derived fact (2026-09-29); the running-key row cites `e_crib_75`.
   - `docs/invariants.md`: the Gromark row cites `e_crib_74`; the K1-K3 running-key row cites `e_crib_75`.
   - `docs/research_questions.md` RQ-8: K3 method corrected to the unkeyed double rotation, `PT[i] = CT[(191 + 192*i) mod 337]`, a derived fact the guard re-checks on every run (2026-09-29).
   - `e_crib_71` / `e_crib_72`: the "consistent at every period" note carries an erratum and cites `e_crib_73`.
   - `scripts/campaigns/f_columnar_periodic_rederived_v1.py`: erratum on the swapped Beaufort / Variant Beaufort labels (2026-09-29). Both arithmetic forms were run, so the clean null does not depend on the labels.
   - The 57 scripts with invented K1-K3 text: 55 have an entry in `exhaustion_log.json`, and each now carries a `text_integrity_note` stating which text is invented, after how many letters, and that any result computed from it is withdrawn as evidence about the real text. The other two (`scripts/analysis/e_ct80_cipher_attack.py`, `scripts/analysis/e_gko_running_key_search.py`) were never logged, so they carry no claim to withdraw.
3. *Guard passes or each divergent literal is allowlisted with a reason.*
   - `scripts/audit/kryptos_text_integrity_allowlist.json` lists all 113 literals, one entry each, keyed on file, reference text, offset, correct-prefix length and literal length, each with its reason. The scripts are left unedited on purpose: their recorded output was produced with the text as it stands.
   - `scripts/audit/audit_kryptos_text_integrity.py` reads the allowlist, reports those literals as allowlisted, and still exits 1 on any divergent literal that is not listed. Checked on 2026-11-30 by adding a probe file with a new invented K1 text (exit 1) and removing it (exit 0). `--no-allowlist` shows the full 113.

**Correction 2026-12-01 (clean-checkout check).** The 2026-11-30 guard run was made in a working tree that carries uncommitted 2026-08-24 corrections to two scripts, so it did not see their committed text. On a clean checkout the guard exited 1. Fixed as follows:

- `scripts/campaigns/e_marathon_01_final_assault.py` (3 literals) and `scripts/encoding/e_audit_08_delimiter_x_extraction.py` (1 literal) are added to the allowlist, and both log entries carry a `text_integrity_note`. Counts for the committed tree: 117 literals in 59 scripts, 57 of them logged. `e_audit_08_delimiter_x_extraction` is marked `exhausted`, so twelve of the 59 are.
- On `main` only, `scripts/running_key/e_chart_01_running_key.py` is still its older version with 2 more literals (the development branch replaced that file). `main` therefore has 119 allowlisted literals in 60 scripts (118 entries, since those two identical copies share one), 58 of them logged. `e_marathon_01_final_assault` is still marked `exhausted` on `main`, so thirteen of the 60 are.
- The guard was re-run on a clean checkout of each branch after the fix: exit 0, no divergent literal. Where the item list above says 113, 57, 55 or eleven, read these figures.

**Residue (not blocking, stated so it is not lost):**

- No status in `exhaustion_log.json` was changed. Eleven of the 57 scripts are marked `exhausted`; their notes say the status covers only the parts that did not use the embedded text. Three lean on it most: `e_audit_07_k3_running_key` (its whole purpose; conclusion now carried by `e_crib_75` for the direct frame only), `blitz_grille_mask` and `blitz_tableau_structural` (their K3 plaintext copy is right for only the first 25 letters). Whether to downgrade those three to `active` is a research call left to the operator.
- `e_crib_75` covers sculpture texts as running keys in the direct frame under AZ and KA. Legacy scripts that used K1-K3 text inside other models (with a transposition, a mask, or a different alphabet) have no verified replacement; their results are withdrawn, not replaced.
- The 2026-09-29 session also re-ran the columnar + periodic search under three more layer-order conventions, the KA alphabet and widths 10-13. That was not part of this audit's close condition and is still unimported.
- The same session's free-alphabet annealing runs are not imported: they are search-power limited and are not eliminations.
- If a new script needs K1-K3 text, import it from `kryptosbot/panel_cribs.py`. Do not add allowlist entries for new code.
