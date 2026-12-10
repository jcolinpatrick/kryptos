# Bean ALPHABET audit (2026-09-28)

Status: audit complete (read-only). No code changed by this audit. Workflow run `wf_e22821de-76d` (6 triage readers over 150 files, 3 adversarial verifiers); verifier scratch reproductions under the session scratchpad `bean_alpha/` (not retained in the repo).

## The defect

The frozen kernel Bean sets (`BEAN_EQ`, the 242-pair `BEAN_INEQ`, the 101 `BEAN_LINEAR`, and `verify_bean*`, which use them) are derived with **standard A-Z index arithmetic**. They are a property of the AZ tableau as well as of the direct `CT[p] <-> crib[p]` frame. The companion frame defect is audited in `scripts/audit/audit_bean_frame_static.py` (2026-08-24).

[DERIVED FACT, kernel-checked]:
- Computing the direct-frame crib keystream in **KA** index space (`KRYPTOSABCDEFGHIJLMNQUVWXZ`, the K1/K2 Quagmire III alphabet) makes BEAN_INEQ pairs EQUAL: 9 under KA-Vigenere, KA-variant-Beaufort and Quagmire III KA/KA at any indicator; 10 under KA-Beaufort. The KA-Vigenere pairs are (21,25), (26,67), (27,30), (27,33), (29,66), (30,33), (30,65), (33,65), (63,68).
- The same true keystream fails 96 of the 101 frozen `BEAN_LINEAR` constraints.
- `BEAN_EQ` (27,65) holds in every alphabet.
- `derive_bean_constraints(CT, CRIB_DICT, alphabet=KA)` (kernel, commit 1d4d0f30) gives the correct KA sets: 1 eq, 254 ineq, 92 linear. The true KA keystream passes them.
- Consequences for any KA or keyword-mixed-alphabet model:
  - the frozen gate rejects the TRUE keystream, so every rejection it makes there is false;
  - the "624 Bean-valid keystreams" count is an AZ-only fact.

**Defect criteria.** A script is defective only when all three hold:
- (a) its key values live in a non-AZ index space;
- (b) it applies the frozen sets to them;
- (c) it uses the result eliminatively.

## Method

1. Candidate selection: files using `BEAN_*`/`verify_bean*`/`check_bean`/`bean_passed` AND referencing KA, a keyword-mixed alphabet or Quagmire (150 files; 20 of them already use the alphabet-aware path).
2. Triage of all 150.
3. Adversarial verification of the 8 escalated files. Each verifier assumed a false alarm, then reproduced the effect on a single core.

## Findings

Triage: 136 CLEAR, 6 FRAME_DEFECT_ONLY (already covered by the 2026-08-24 audit, not re-audited), 7 DEFECT_CANDIDATE, 1 UNCLEAR.

| File | Verdict | Severity | What it affects |
|---|---|---|---|
| `kryptosbot/swing_k1_recovery.py` (+ `swing_k1_runner.py:75-76`) | CONFIRMED | **elimination-weakened** | Live claim **C-KEYTAPE-M2M5-01**: all 14,325 KA CT97 configs fail the frozen gate before the S1-S4 structure suite, so the KA CT97 half was never tested. It collapses to 3 distinct keystreams, one per variant. The claim's note attributing the ~50% admit rate to "KA fails - structurally expected" is an artifact. |
| `scripts/polyalphabetic/e_poly_02_ka_tableau_and_new_keywords.py` | CONFIRMED | elimination-weakened | Prints "CONFIRMS ELIMINATION" for (PA,CA) pairs via the frozen set and asserts the proof is "alphabet-INDEPENDENT" (false). The conclusion (direct-frame periodic KA dead) survives independently: e_crib_70 free-alphabet Quagmire III exact sweep and E-KEYDISC-01 G6. The false doctrine propagates to `e_poly_01:375-376` and `e_poly_03:40, :582-583`. |
| `src/kryptos/pipeline/experiments.py` (`block_transposition_worker`) | CONFIRMED | **latent** | With KA/Quagmire alphabet pairs a true 24/24 direct solution scores 24/24 but gets ALERT=False, suppressed by the frozen gate (reproduced at periods 27-29). No callers except `tests/test_qa_pipeline_novelty.py`, so no recorded conclusion depends on it; any future KA sweep through it would be affected. It also carries the known frame defect. |
| `scripts/substitution/e_analytical_eliminator.py` | CONFIRMED | no recorded conclusion | KA PT-autokey check 4 falsely rejects 183 configs; alphabet-aware, 141 survive, all at primer length >= 27 (underdetermined). The CT-autokey result cited in docs/history uses no Bean. |
| `scripts/grille/e_bean_keystream_construct.py` | CONFIRMED | no recorded conclusion | DEPRECATED; 34 KA rows in `results/bean_keystream/` carry a false "bean=fail". |
| `scripts/exploration/e_compose_01_novel_pipelines.py`, `e_compose_02_extended.py` | DEFECT, harmless | harmless | Crib consistency kills everything first; e_compose_02 is already RETRACTED for the frame defect. |
| `scripts/polyalphabetic/e_poly_01_polyalphabetic_analysis.py` | NOT a defect (report-only) | - | Its "VIOLATION" printouts under KA are artifacts, and its "alphabet-independent" premise is false; its conclusion holds by an alphabet-correct route. |

**Net:** no recorded K4 elimination is overturned. One live claim's scope is overstated (C-KEYTAPE-M2M5-01, KA CT97 half). One exhausted script carries a false elimination rationale (e_poly_02). One latent pipeline defect would silently suppress a true KA solution.

## Side findings (not alphabet; recorded, not yet verified)

- `scripts/campaigns/e_solve_09_null_masking.py` (exhaustion_log: exhausted) gates periods with `if r27 % period != r65 % period: continue`. That assumes Bean EQ forces 27 and 65 into the same residue; equal key VALUES in different residues are allowed. If confirmed, it over-eliminates periods before the crib-consistency check.
- `swing_k1_recovery.py` M3/CT73 path: frozen CT97-position sets checked against CT73-re-keyed values. This is a frame defect, marked only.

## Recommended actions (not executed by this audit)

1. **C-KEYTAPE-M2M5-01:** re-run the KA CT97 arm through S1-S4 with `derive_bean_constraints(..., alphabet=KA)`; it is 3 distinct keystreams, so cheap. Until then the claim's KA scope is untested. An audit caveat was added to the claim's notes on 2026-09-28.
2. **`pipeline/experiments.py`:** gate with alphabet-aware constraints built from the worker's (PA, CA) pair, and add a KA positive-control test (a true KA direct keystream must reach ALERT).
3. **e_poly_02 / e_poly_01 / e_poly_03:** correct the "alphabet-independent" statements; the elimination stands on e_crib_70 and KEYDISC G6.
4. **Static guard:** extend `audit_bean_frame_static.py` (or add a sibling) to flag frozen-set use in files that build KA or keyword-mixed alphabets without the alphabet-aware call.
5. **Verify the e_solve_09 EQ-residue gate.**

## Follow-ups executed (2026-09-28, late; workflow `wf_2b7d0a7c-92a`, implementer + independent reviewer + verifier)

1. **Swing K-1 Bean gate fixed** (commit 2ff14ddd).
   - `bean_filter(implied, alphabet)` now uses `derive_bean_constraints(..., alphabet=AZ|KA)` via kernel `check_bean`; the alphabet argument is required, with no silent default.
   - AZ derived sets are tuple-identical to the frozen sets, and 0 mismatches were found on all 15,348 AZ rows.
   - 108 tests pass. Reviewer approved, with no Critical findings.
2. **KA-arm correction run** (`/data/kryptos/analysis_runs/key_tape_m2_m5_ka_correction_2026_09_29/`), pinned universe hash e6c61157...
   - 14,745 of 15,348 KA configs admitted; all 603 rejections are M3 CT73-frame artifacts.
   - 3 distinct full keystreams; S1/S2/S3 0 hits; NULL_LEVEL.
   - Corrected universe admission: 29,593 of 30,696.
   - Gaps (reviewer, Important): the run's `manifest.json` and `verdict.md` do not record the KA-only arm filter or the partial Tier A corpus (27 of 30 entries, effective hash 91aa28a0...).
3. **Structure-suite POWER defect** (new; implementer PC1-PC4, reviewer probes). Every S-channel runs on the gap-collapsed 24-value sequence and ignores the 33->63 gap.
   - S1 missed a real direct-frame AZ running key at 3 of 3 offsets.
   - S3 detected crib-sampled periodic keys in only 0-2 of 50 trials.
   - S1/S2/S4 are AZ-indexed.
   - As a result, C-KEYTAPE-M2M5-01 carries little evidential weight in either arm. Its status was lowered live -> **provisional**; whether to mark it disputed and open a methodological audit is left to Colin.
4. **e_solve_09 EQ-residue gate:** CONFIRMED logic defect, harmless on real K4; the gate-free rerun gives 0 consistent. The sibling `e_solve_10_null_proof` has the same gate, and its "impossible at p 2-26" is overstated at p 24-26 (vacuous cells). Exhaustion-log notes were added to e_poly_02, e_solve_09 and e_solve_10.

Still open: fix `pipeline/experiments.py` (latent); correct the e_poly_01/02/03 doc strings; add a static alphabet guard; make the structure suite gap-aware and alphabet-aware (a prerequisite for any running-key null to carry weight).
