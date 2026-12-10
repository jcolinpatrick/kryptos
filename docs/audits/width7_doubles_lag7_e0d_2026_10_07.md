# Width-7 Doubles, Lag-7 Coincidences, and Bean's E0d: Look-Elsewhere Audit

**Date:** 2026-10-07
**Trigger:** a Telegram post relayed by Colin, making three claims about carved K4
under a "letters of K4 shuffled" null (10M trials each).
**Runner:** `PYTHONPATH=src python3 -u scripts/audit/audit_width7_doubles_lag7_e0d.py`
(~2 min at 22 workers; seed 20261007; 10,000,000 calibration + 2,000,000 evaluation
permutations; `--benchmark` times 14/20/22 workers)
**Artifact:** `results/audit/width7_doubles_lag7_e0d.json` (gitignored; regenerate with the runner)

## Verdict

| Claim | Post's p | Reproduced (fixed cell) | Family-wise p | Verdict (pre-registered rule) |
|---|---:|---:|---:|---|
| C1: 5 of 6 doubles start in one width-7 column | 6e-4 | 5.77e-4 | 3.7e-3 (w2-20), 5.8e-3 (w2-48) | exploratory only |
| C2: 9 pairs CT[i] = CT[i+7] | 5e-3 | 4.84e-3 | 0.051 (lags 2-20), 0.118 (lags 2-48) | not supported |
| C1+C2 jointly | 2.4e-6 | 1.8e-6 (18 / 10M) | 1.1e-4 (w2-20), 2.0e-4 (w2-48) | supported under stated null |
| C3: 13 / 24 crib values ≡ 0 mod 5 | 7e-4 | 6.78e-4 | 5.0e-3 to 0.031 (see below) | exploratory only |

The arithmetic in the post is correct. C3 is Bean 2021 E0d restated, not a new
observation. C2 is the long-known lag-7 excess, which already fails a lag search
(E-FRAC-14). The joint width-7 pattern is the one piece that survives a search
over widths under the shuffle null, but it shares letters with the width-21
anomaly (E0e), the choice of the two statistics is only partly charged, and the
obvious mechanism for it is ruled out by the cribs.

## Null and families [POLICY]

Null: uniform random permutation of the 97 carved letters. For C3 the plaintext
cribs stay at their positions, so the 24 CT letters at crib positions are a
without-replacement draw from K4's letter multiset (same null as Bean's
`external/bean_k4testing/k4-five.c`).

Families were written into the runner's docstring before the first run:

- **Widths** (C1, C2, C1+C2): w in 2..20 and 2..48. Per width,
  A_w = most doubles starting in one column (start position mod w),
  L_w = #{i : CT[i] = CT[i+w]}, joint tail P(A_w ≥ a, L_w ≥ l).
- **E0d** (C3): CT alphabet × PT alphabet in {AZ, AZrev, KA, KArev}², operation in
  {c−p, p−c, c+p}, modulus 2..13. `mod5_any_alphabet` = 48 cells at m=5, r=0;
  `narrow` = 576 cells, r=0; `broad` = 4,320 cells, every residue.
- Family-wise p = P_null(family minimum of per-cell tail p ≤ observed minimum),
  with per-cell tails from an independent calibration sample.
- Verdict rule: > 0.05 not supported; 0.001 to 0.05 exploratory only;
  < 0.001 supported under the stated null.

**Post-hoc sensitivity (added after the first smoke run):** a third per-width
statistic V_w = repeated vertical bigrams (the E0e statistic), with the family
minimum taken over six per-width tails (A, L, V, A&L, A&V, L&V) at widths 2-48.
Result: family-wise p = **6.5e-4**. The width-7 joint is still the best cell.

## Deterministic facts [DERIVED FACT]

Reproduce with the runner (`deterministic` block of the JSON).

- The post's grid is the canonical carved K4 at width 7 (last row `UEKCAR`).
- Doubles start at 18 (BB), 25 (QQ), 32 (SS), 42 (SS), 46 (ZZ), 67 (TT). All
  except 42 have start position ≡ 4 (mod 7).
- Lag-7 pairs: (0,7) O, (7,14) O, (12,19) B, (15,22) L, (32,39) S, (45,52) K,
  (65,72) P, (76,83) D, (86,93) K.
- **No period-7 substitution with arbitrary alphabets fits the cribs at their
  carved positions.** Each column of a period-7 polyalphabetic cipher is one
  monoalphabetic map, but three crib pairs share a residue mod 7 and break
  injectivity: (24, 66) T→V and L→V; (31, 73) A→K and K→K; (65, 72) R→P and C→P.
  Among periods 2-26 only 8, 11, 12, 13, 16, 18, 19, 20, 22, 23, 24, 26 are free of
  such conflicts. A period-7 cipher over English is the textbook source of both
  width-7 effects, so the claimed pattern has no simple mechanism on the carved
  positions.
- **C1 overlaps E0e.** Doubles d apart create a repeated vertical bigram at
  width d. QQ (25), ZZ (46) and TT (67) are 21 apart, giving 2 of the 11 width-21
  pairs: QZ at (25, 26) and ZT at (46, 47). The width-7 alignment and the
  width-21 anomaly are therefore not independent evidence.
- **E0d is a Beaufort-type sum.** KArev(x) = 25 − KA(x), so
  (KArev(C) − AZ(P)) mod 26 ∈ {0,5,...,25} exactly when (KA(C) + AZ(P)) mod 26 does.
  Both forms flag the same 13 positions.
- Positions 27 and 65 are the Bean equality pair (both R→P) and both count toward
  the 13. Counting that pair once leaves 12 of 23, with fixed-cell p = 1.83e-3.

## Measurements [INTERNAL RESULT]

Simulator checks against exact permutation-null means: E[D] 3.4643 vs 3.4639,
E[L_7] 3.2471 vs 3.2474, E[E0d count] 5.3800 vs 5.3814. Independent oracle for
C3: Bean's C program, recompiled with 2×10⁸ trials, gave 136,543 hits
(p = 6.83e-4, 1 in 1,464) against this runner's 6.78e-4.

Decomposition of C1 at w = 7: P(D ≥ 6 doubles) = 0.132; P(A_7 ≥ 5 | D = 6) =
1.21e-3. Most of C1's weight is the bunching, not the number of doubles.

E0d family detail: 12 of the 4,320 cells are at least as extreme as Bean's cell.
The best cell is (KA, AZ, c+p) ≡ 0 mod 10, at 10 of 24 (p = 1.0e-4), which is a
subset of Bean's condition rather than a separate pattern. Family-wise p:
mod5_any_alphabet 5.0e-3, narrow 0.012, broad 0.031.

Lag-7 alone is the best lag in 2-48 for K4. Its family-wise p of 0.118 matches
E-FRAC-14 (fixed-lag p = 0.0077, fails Bonferroni over 48 lags).

Monte Carlo precision: family-wise counts are 391 (C1+C2, w2-48), 1,302 (sensitivity),
62,825 (E0d broad) null hits out of 2M, so relative standard errors are about 5%, 3%
and 0.4%.

## Limitations

- **Statistic choice is only partly charged.** The families cover widths and
  three common grid features. The post's author may have looked at more features
  (diagonals, triples, column IC, specific letters) or other texts before
  reporting this pair. Each extra feature dilutes the 2e-4.
- **Width 7 has a prior** (KRYPTOS has seven letters). Readers who accept 7 as
  pre-specified can use the fixed-width numbers. They still face the
  statistic-choice burden.
- **The shuffle null treats letters as exchangeable.** It does not model any
  local structure a real cipher process would add. The D = 6 conditioning
  separates "many doubles" from "aligned doubles"; other conditionings are untested.
- **Not independent of E0e** (shared pairs above), so it cannot be multiplied
  with the width-21 anomaly as separate evidence.

## Status for the project

- C3 / E0d: exploratory curiosity; registry entry updated with the calibrated
  family-wise range. No mechanism has been proposed (Bean's own conjugated-matrix
  bifid idea found nothing).
- C2: unchanged from E-FRAC-14 (not significant after lag search).
- C1+C2: record as an exploratory-to-suggestive anomaly. Do not cite "1 in 400,000".
  Under the shuffle null and the width search the honest figure is about 1 in 5,000
  (2.0e-4), or about 1 in 1,500 (6.5e-4) with the broader grid-feature family. The
  natural period-7 mechanism is excluded on the carved positions (above). The
  next obvious variant, a periodic shift substitution applied after a columnar
  transposition, has a crib ceiling of at most 18/24 at periods 3-15 for every
  length 74-96 and all 359 dictionary columnar keywords measured (24/24 first
  reachable at period 25; `scripts/_infra/attainable_crib_ceiling.py`, memory
  `project_released_length_q3_columnar_cleannull_2026_08_23`). No new campaign
  is justified by this audit alone.
