# E-KTR-01 — a periodic key read through a transposition: pre-registration

**Campaign id:** `E-KTR-01`
**Status:** COMPLETE (2026-10-03, §13): 0 promoted. Frozen before the real-K4 run at commit `cd4d6996`.
**Date authored:** 2026-10-03
**Authorized by:** Colin, 2026-10-03 ("preregister it and run both directions").
**Code:** `scripts/transposition/e_ktr_01_keystream_transposition.py`
**Tests:** `tests/test_ktr_keystream_transposition.py`
**Frozen constants:** the `PREREG` block at the top of the module, mirrored below. Changing any of them after
the first real-K4 run needs a new campaign id.
**Universe hash:** `d772868bf8e59c41d2e0841c0344e47aac3bb1b498c9cb6162f898c4ca7ca75c`
(`--plan`; it covers the PREREG block and every real-K4 task id).

---

## 1. Hypothesis

[HYPOTHESIS] H-KTR. K4 was enciphered as **PT -> T -> periodic additive key of period p -> T^-1 -> CT**,
where T is a transposition from the families of §3.3. Every plaintext letter keeps its carved slot, so the
released cribs keep their direct-frame key values. The cipher is

`ca_idx(CT[i]) = sign · pa_idx(PT[i]) + key[g[i] mod p]  (mod 26)`

where g is the position map of T. The searched families are closed under inversion, so both directions are
covered:

- "columnar on the plaintext, encrypt, undo the columnar" (never tested before), and
- "undo a columnar on the plaintext, encrypt, redo the columnar" (E-SOLVE-12's direction).

Source of the reading: `docs/sanborn_crib_disclosures_2026_09_28.md` §E.2 (a 2014 commenter's remark that
transpositions on both sides of the substitution preserve co-linearity). It is a [HYPOTHESIS] from a public
comment. The admission evidence under rule 11 is the cribs [PUBLIC FACT] and the distinct-value bound
[DERIVED FACT], not the comment.

## 2. Delta vs prior work

- **E-SOLVE-12** (periods 2-13, widths 3-12, AZ Vigenère and Beaufort; 9,818,640 configurations, 0 consistent)
  and **E-SOLVE-05 H21** (periods 2-7). Below the distinct-value bound a zero is forced, so only E-SOLVE-12's AZ
  Beaufort periods 12-13 tested anything. Both read the key through the columnar *encryption* map only.
- **`scripts/audit/audit_ktr_prior_art_2026_10_02.py`** proves the direction gap. E-SOLVE-12's own check rejects
  400 of 400 synthetic natural-direction configurations, and the two permutation families are disjoint at
  widths 3-8.
- **E-TYPO-MATRIX-01** searched `trans_then_key`, in which the crib letters move with the transposition
  (key from `C*[g[q]]`). This campaign keeps each crib on its own carved letter (key from `C[q]`). It reuses that
  campaign's exact branch-and-bound, route family, shuffle null and language gate, with a new evaluator.
- **2026-09-28 red-team** (auto-memory `project_colinear_crib_evidence_and_keyword_impossibility_2026_09_28`)
  scoped the survivor as "random-letter key of length D-18 on columnar/K3 routes" and left it to Colin. This
  campaign runs that slice and extends it to widths 2-20, periods to 26, KA and mixed alphabets, and E-TYPO's
  route family.

## 3. Exact universe

### 3.1 Arithmetic

Eight cells (as E-TYPO-MATRIX-01): ca, pa ∈ {AZ, KA}, sign ∈ {+1, −1}. KA = `kryptos.kernel.alphabet.KA`.

- [DERIVED FACT] Variant Beaufort is absorbed: it is sign +1 with the key negated, and the key is free per class.
- KA/KA/+ is the K1/K2 tableau (Vigenère on the KRYPTOS alphabet). The consistency test depends only on which
  cribs share a key value, so it holds for every Quagmire III indicator.
- The required key at crib q is `t_q = (ca_idx(C[q]) − sign · pa_idx(crib[q])) mod 26`. It does not depend on T.

### 3.2 Periods and the distinct-value bound

Periods p = 1..26.

[DERIVED FACT] A period-p key supplies at most p distinct values, so p ≥ D, the number of distinct t_q. For the
carved CT:

| Cell | AZ/AZ/+ | AZ/AZ/− | AZ/KA/+ | AZ/KA/− | KA/AZ/+ | KA/AZ/− | KA/KA/+ | KA/KA/− |
|---|---|---|---|---|---|---|---|---|
| D | 14 | 12 | 16 | 13 | 16 | 14 | 16 | 14 |

Cells with p < D are **BELOW_BOUND**: an exact zero for every ordering. They are still searched, and the engine
must report 0 there; a survivor below the bound aborts the run as an engine bug.

### 3.3 Families

- **F1 keyed columnar**, widths w = 2..20, every column order (exact branch-and-bound), four geometries:
  `read_cols_down`, `read_cols_up`, `fill_cols_down`, `fill_cols_up` (E-TYPO-MATRIX-01 §3.3 conventions).
  - [DERIVED FACT, tested] `read_cols_down` is the inverse of `fill_cols_down`, and `read_cols_up` of
    `fill_cols_up`. So F1 contains both directions of every keyed columnar.
- **F2 E-TYPO routes**: `route_perms(97)` of E-TYPO-MATRIX-01: every grid with 2..96 columns; row/column-major,
  serpentine, spiral, diagonal routes under four flips; rail fence depths 2-24; identity. Both g and g^-1 are
  included. 6,019 distinct gathers.
- **F3 K3-style double rotation**: two unkeyed columnar passes, each in identity or reversed column order, at
  widths 2..48 each, in both directions. This is the repo's K3 decomposition, columnar(14, reversed) then
  columnar(42, reversed) (`kryptosbot/self_test.py`), generalised to 97 letters. 17,486 distinct gathers.
  [INTERNAL RESULT, tested] At length 336 the family contains the gather that maps K3's plaintext to its
  ciphertext.

### 3.4 Cells and counts

A cell is (family, width or route family, geometry, arithmetic cell, period). [INTERNAL RESULT] `--plan`:
744 real-K4 tasks covering 19,344 task-periods, which aggregate to 15,808 columnar cells and 416 route cells.

## 4. Derived facts the engine relies on (tested)

`tests/test_ktr_keystream_transposition.py`:

1. The branch-and-bound survivor sets equal brute force over every column order for w = 2, 3, 5, 7, in all
   four geometries. This is checked on shuffles with a reduced 6-crib set and on a shuffle with all 24 cribs,
   for two arithmetic cells.
2. A planted order is found, and the planted cell equals brute force.
3. Performing the operations (T, key on the transposed text, T^-1) equals the class formula with g = T^-1,
   for every geometry and all eight arithmetic cells.
4. The geometry pairs are mutual inverses, and both route families are closed under inversion.
5. The K3-style family contains K3.
6. No survivor appears below the distinct-value bound.
7. Mutation check (run 2026-10-03): taking the key from the transposed letter instead of the crib's own letter
   makes the engine disagree with brute force in 6 of 12 cells, so test 1 detects the frame error.

## 5. Search method, caps and statuses

- F1 uses the E-TYPO-MATRIX-01 exact branch-and-bound with a no-typo co-linear evaluator. Each full order maps
  to one canonical leaf, and survivors are distinct full orders. F2 and F3 are checked per permutation.
- Caps (as E-TYPO-MATRIX-01): node cap 2,000,000 per cell (CAPPED_INCONCLUSIVE, never an elimination);
  saturation at 1,000,000 surviving orders (SATURATED); 2,000 survivors scored per cell in phase 1; 50 displayed
  examples.
- Every K4 survivor is re-verified from scratch (`verify_config`). Up to 3 per null cell are re-verified too.
- **Statuses:**

  | Status | Meaning |
  |---|---|
  | BELOW_BOUND | p < D; exact zero by the bound. |
  | ELIMINATED | complete search, zero K4 survivors; exact and null-invariant. |
  | DISCRIMINATING | complete, ≥ 1 K4 survivor, and all 20 nulls complete with zero survivors. |
  | UNDERDETERMINED | complete, ≥ 1 K4 survivor, and some null has a survivor. |
  | NULL_INCOMPLETE | a null run is missing or capped. |
  | CAPPED_INCONCLUSIVE | node cap reached. |
  | SATURATED | saturation reached; the survivor count is a lower bound. |

## 6. Matched null

- [POLICY] N = 20 letter-preserving shuffles of the carved CT: seeds 0..19, E-TYPO-MATRIX-01 `ct_variant`.
- [POLICY] **Scope:** the null runs only for K4 cells that completed with at least one survivor, at p ≥ D.
  A complete K4 zero is an exact elimination whatever the null shows, so this scope cannot change any status.
- **DISCRIMINATING** iff all 20 null runs of the cell complete uncapped with zero survivors. The label has a
  resolution of 1/20, and zero of 20 is compatible with a per-shuffle survivor rate up to 13.9%. It is a gate,
  not evidence on its own.
- [INTERNAL RESULT] Shuffle benchmark (`bench:101`, AZ/AZ/+, single process): every sampled cell at
  p ≤ 20 had zero survivors at widths 2-24. Survivors and saturation begin at p ≈ 22-24. Read geometries are
  capped from w = 14 at p ≥ 16, and from w = 17 at every sampled period. Fill geometries complete at every
  width through p = 20.

## 7. Pre-registered promotion rule

A K4 survivor is **PROMOTED** iff:

0. the run has no PREREG deviation;
1. its cell is DISCRIMINATING;
2. its partial plaintext passes the E-TYPO-MATRIX-01 language gate. The gate needs a mean quadgram log10
   ≥ **−5.40** over ≥ **20** determined non-crib letters, taken in maximal runs of ≥ **4**. A position is
   determined iff its key class holds a crib.

- **Phase 3:** before promotion, every DISCRIMINATING cell whose survivors were not all scored in phase 1 is
  re-run with full expansion, up to the saturation bound. Every survivor is then scored.
- Survivors with the same partial plaintext are observationally equivalent, typically orders that differ only
  in crib-free columns. They are grouped and counted.
- **Every K4 survivor in a DISCRIMINATING cell is listed** in `results.json`, whether or not it passes the gate.
  Gate power is limited when few positions are determined.
- [INTERNAL RESULT] Gate calibration in this frame (`language_calibration(2000, 12345)`): random letters seen
  through random columnar determination patterns (widths 2-20, periods 12-26). 0 of 2,000 pass; max −5.50,
  mean −6.43, sd 0.14. The same patterns over English (K3 plaintext) pass 245 of 300. Every failure had fewer
  than 20 determined letters; the English means were all ≥ −4.90.

**PROMOTED means "hand to red-team", never "solved".**

## 8. Stop rule

- The campaign is complete when every real-K4 task, every selected null task and every phase-3 task is
  checkpointed under the universe hash.
- No adaptive widening: no width, period, family or alphabet is added in response to a result.
- Capped cells are not re-run with larger caps under this id. A resolution pass would be E-KTR-01b, named and
  pre-registered first.

## 9. What a negative would and would not mean

- **An ELIMINATED or BELOW_BOUND cell** [DERIVED FACT once run]: no key of that period, read through any
  transposition in that cell, maps the carved CT to the 24 cribs at their canonical positions under that
  arithmetic.
- **Conditional on:** the co-linear crib reading (`sanborn_crib_disclosures_2026_09_28.md` §E.1; KEYDISC E3(iv)),
  canonical CT97, the canonical 0-indexed cribs, and additive arithmetic on AZ or KA.
- **Not covered:**
  - other keyed alphabets;
  - non-periodic keys;
  - nulls or a changed length;
  - transpositions outside §3.3;
  - capped or saturated cells;
  - periods above 26.

## 10. Verification status, cost and parallelism

- Tests: `tests/test_ktr_keystream_transposition.py` and `tests/audit/test_ktr_prior_art.py`, 27 passed
  (2026-10-03), including checkpoint, resume and partial-line truncation.
- Self-test (`--self-test`): see §12.
- Cost: K4 phase ≈ 80,000 CPU-s (widths 14-20 dominate at ≈ 10-15 s per cell, which is the node cap). Nulls run
  only on survivor cells. Phase 3 is bounded by the saturation cap.
- Parallelism: ProcessPoolExecutor (forkserver) over compact task descriptors; no threads; OMP/BLAS forced to 1 in
  workers. `--workers`, `--batch-size`, `--affinity {auto,none,pin}`, `--benchmark [--bench-workers]`,
  `--profile`. Checkpoint and resume use `checkpoint.jsonl` under the universe hash. A partial last line is
  truncated on resume. Ctrl-C leaves a resumable checkpoint.
- [INTERNAL RESULT] Worker benchmark (`--benchmark --bench-workers`, 64 shuffled-CT tasks at widths 14-15,
  periods 14 and 16, all 8 cells and 4 geometries; Python 3.12.3, stdlib only, Xeon Gold 6132 guest with avx512,
  28 vCPU with no SMT, 2 NUMA nodes):

  | Workers | Affinity | Seconds | Tasks/s |
  |---|---|---|---|
  | 14 | none | 49.2 | 1.30 |
  | 20 | none | 36.1 | 1.77 |
  | 26 | none | 28.2 | 2.27 |
  | 26 | pin | 28.0 | 2.28 |

  Scaling is near-linear and pinning makes no difference, so the run uses **26 workers, affinity none** (the
  repo cap). The benchmark also caught an executor defect, which was fixed before freezing: the affinity slot
  counter was created in the default multiprocessing context and could not cross into the forkserver pool.

## 11. Outputs and repro

A run writes `results/e_ktr_01_keystream_transposition/<run_id>/` (gitignored): `checkpoint.jsonl`,
`results.json`, `coverage_ledger.csv` and `summary.md`, including the environment report.

```bash
PYTHONPATH=src pytest tests/test_ktr_keystream_transposition.py -q
PYTHONPATH=src python3 -u scripts/transposition/e_ktr_01_keystream_transposition.py --plan
PYTHONPATH=src python3 -u scripts/transposition/e_ktr_01_keystream_transposition.py --self-test
PYTHONPATH=src python3 -u scripts/transposition/e_ktr_01_keystream_transposition.py --benchmark --bench-workers 14,20,26
PYTHONPATH=src python3 -u scripts/transposition/e_ktr_01_keystream_transposition.py --run --workers 26 --affinity none
```

## 12. Controls (filled before the real-K4 run)

**Self-test** (`--self-test`, seed 20261003, 2026-10-03): **PASS**. 16 planted configurations: public English
(K3's plaintext) with the 24 cribs pasted in, enciphered under a random key in a random family member. Each went
through the full pipeline, including its own 20-shuffle null and phase 3.

- **Gate 1:** every plant whose search completed is found. **14 of 14.**
- **Gate 2:** every plant in a DISCRIMINATING cell whose true partial plaintext passes the language gate on its own
  is PROMOTED. **11 of 11.**
- **Not promoted, by design:**
  - 2 plants at width 13 sit in a capped or saturated cell (coverage limits, reported as such).
  - 3 plants reveal fewer than 20 letters in runs of four or more, so the gate cannot score them (gate power).
    Such a survivor would still be listed as a DISCRIMINATING survivor (§7).
- An earlier self-test round exposed two harness defects, both fixed before freezing:
  - phase-1 scoring stopped at 2,000 survivors, so phase 3 now scores every survivor of a DISCRIMINATING cell;
  - success was judged on the order rather than on the plaintext, but 2,160 equivalent orders share one partial
    plaintext.

| Family | Member | Cell | p | Survivors | Cell status | Found | Gate-able | Promoted |
|---|---|---|---|---|---|---|---|---|
| columnar | w5 read_cols_down | AZ/AZ/+ | 16 | 1 | DISCRIMINATING | yes | yes | yes |
| columnar | w13 read_cols_up | AZ/AZ/- | 19 | 1,849 | CAPPED_INCONCLUSIVE | no | no | no |
| columnar | w7 fill_cols_down | AZ/KA/+ | 14 | 2,160 | DISCRIMINATING | yes | yes | yes |
| columnar | w9 fill_cols_up | AZ/KA/- | 18 | 60,480 | DISCRIMINATING | yes | no | no |
| columnar | w9 read_cols_down | KA/AZ/+ | 18 | 4 | DISCRIMINATING | yes | yes | yes |
| columnar | w7 read_cols_up | KA/AZ/- | 18 | 1 | DISCRIMINATING | yes | yes | yes |
| columnar | w7 fill_cols_down | KA/KA/+ | 20 | 96 | DISCRIMINATING | yes | yes | yes |
| columnar | w13 fill_cols_up | KA/KA/- | 16 | 1,003,680 | SATURATED | no | no | no |
| e_typo_routes | diagonal_main_forward_left_then_top_alternate | AZ/AZ/- | 15 | 911 | DISCRIMINATING | yes | yes | yes |
| e_typo_routes | diagonal_main_forward_top_then_left_forward | KA/AZ/- | 14 | 77 | DISCRIMINATING | yes | yes | yes |
| e_typo_routes | diagonal_main_forward_top_then_left_alternate | AZ/KA/- | 17 | 920 | DISCRIMINATING | yes | yes | yes |
| e_typo_routes | spiral_cw_top_left | KA/KA/+ | 15 | 1 | DISCRIMINATING | yes | yes | yes |
| k3_double_rotation | k3|w18id*w37rev | KA/KA/- | 20 | 1 | DISCRIMINATING | yes | no | no |
| k3_double_rotation | k3|w45id*w23id | AZ/AZ/- | 16 | 1 | DISCRIMINATING | yes | yes | yes |
| k3_double_rotation | k3|w3id*w43id | KA/KA/+ | 18 | 1 | DISCRIMINATING | yes | no | no |
| k3_double_rotation | k3|w8rev*w9rev | AZ/KA/+ | 19 | 1 | DISCRIMINATING | yes | yes | yes |

## 13. Result (2026-10-03)

[INTERNAL RESULT] Run `full_prereg_2026_10_03` (universe hash `d772868b…`), no PREREG deviation, 26 workers,
affinity none, frozen at commit `cd4d6996`. Started 10:28 EDT.
- **Phase 1:** 744 real-K4 tasks in 1,273 s.
- **Phase 2:** 7,320 null tasks (20 shuffles of the 366 tasks holding a complete survivor cell) in 42 s.
- **Phase 3:** 0 tasks. Every survivor of every DISCRIMINATING cell was already scored.

Artifacts (local; `results/` is gitignored): `results/e_ktr_01_keystream_transposition/full_prereg_2026_10_03/`
holds `summary.md`, `coverage_ledger.csv`, `results.json`, `checkpoint.jsonl` and `run.log`.

**Promoted: 0.**

| Status | Cells |
|---|---|
| BELOW_BOUND (exact, by the distinct-value bound) | 8,346 |
| ELIMINATED (exact, complete search, zero survivors) | 5,220 |
| DISCRIMINATING (K4 survivors, zero null survivors) | 8 |
| UNDERDETERMINED (K4 and null survivors) | 488 |
| NULL_INCOMPLETE | 20 |
| CAPPED_INCONCLUSIVE | 1,502 |
| SATURATED | 640 |
| **Total** | **16,224** |

**What the survivors are.**

- **The 8 DISCRIMINATING cells:** columnar w11 read geometries (AZ/AZ/+ at p = 19 and 23; KA/KA/− at p = 21) and w7
  fill geometries (KA/AZ/− at p = 22). Their 2-28 surviving orders decrypt to random-level text: mean quadgram
  −6.26 to −6.48, against a random-text mean of −6.43 (sd 0.14) and the −5.40 gate. The two p = 19 cells determine
  all 73 non-crib letters, which are gibberish. Eight chance DISCRIMINATING cells among 516 survivor cells is within
  the 1/20 resolution of §6.
- **The UNDERDETERMINED cells:** all 488 are at p ≥ 21 except 2. None of their scored survivors passes the gate.
- **The whole run:** 2,497,320 K4 survivors were scored; 5 passed the gate. All 5 are in two CAPPED cells
  (`columnar|18|read_cols_up|AZ/AZ/-|p=24` and `columnar|15|read_cols_up|AZ/AZ/-|p=26`) holding 14,328 and 43,238
  survivors. They are short fragments (e.g. `PRONGED`, `NAPEST`) over 20-32 determined letters, at −5.25 to −5.40.
  That is the chance tail expected from 2.5 million scored partial texts. Capped cells are not promotable (§7).

**Coverage by direction, periods 1-20** (each row is 320 cells: 8 arithmetic cells × 2 geometries × 20 periods).
"Exact zero" = BELOW_BOUND + ELIMINATED.

| Direction | Widths | Exact zero | Not closed |
|---|---|---|---|
| Natural ("columnar on PT, encrypt, undo"; read geometries) | 2-10, 12 | 320 of 320 each | none |
| Natural | 11 | 318 | 2 survivor cells at p = 19 (gibberish, above) |
| Natural | 13 | 302 | 16 capped (p = 20) + 2 survivor cells |
| Natural | 14-20 | 214-232 each | 88-106 capped each, from p = 12-15 upward (w20 also 1 saturated) |
| Reverse (E-SOLVE-12's direction; fill geometries) | 2-16, 20 | 320 of 320 each | none |
| Reverse | 17-19 | 310-314 | 6-10 saturated |
| Routes (F2) and K3-style double rotations (F3) | all | 160 of 160 each | none |

**Band-level eliminations** [DERIVED FACT, conditional on §9]. Every cell in each band is BELOW_BOUND or
ELIMINATED:

1. **Natural direction, keyed columnar widths 2-10 and 12:** periods 1-20, all 8 arithmetic cells, both read
   geometries. This direction had never been tested.
2. **Reverse direction, keyed columnar widths 2-16 and 20:** periods 1-20, all 8 cells, both fill geometries.
   This supersedes E-SOLVE-12's AZ-only range.
3. **The E-TYPO route family and the K3-style double rotations:** periods 1-20, all 8 cells.
4. Natural width 11 and 13 and reverse widths 17-19, except the cells listed above.

**Not closed.**

- The natural direction at widths 13-20 above about p = 12-15. The node cap was hit, as for E-TYPO-MATRIX-01's
  wide read geometries.
- Every family at p = 21-26, where the shuffles survive too (no discrimination).

A resolution pass for the capped natural-direction cells would be E-KTR-01b, with a larger node cap,
pre-registered first (§8).
