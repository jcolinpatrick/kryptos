# E-CRIB-77: K4 read from behind the copper, pre-registration

**Campaign id:** `E-CRIB-77`
**Status:** FROZEN 2026-12-02, before any real-K4 statistic was computed. Self-test, benchmark and
a T2 power pilot (separate seeds 990000-990300, synthetic data only) ran first.
**Code:** `scripts/crib_analysis/e_crib_77_from_behind_reading.py`; engine reused unchanged from
`scripts/crib_analysis/e_crib_76_tableau_neighbour_slips.py` (sha256 `a7ac4623…`, commit
`cf9c599f`). Script and prereg hashes: `results/e_crib_77/FROZEN_SHA256SUMS`, recorded in every
output.
**CT:** `kryptos.kernel.constants.CT` (sha256 prefix `eea813570c7f1fd3`), cribs 21-33
EASTNORTHEAST, 63-73 BERLINCLOCK (0-indexed).
**Reproduce:** `PYTHONPATH=src python3 -u scripts/crib_analysis/e_crib_77_from_behind_reading.py --all`

---

## 1. Origin and the frozen reading

[POLICY] The owner's idea: Я (YA) looks like a mirrored R, so "read from the other side". The
Morse RQ → YA reversal is automatic and the misspellings are mostly production errors (see the
2026-12-02 discussion), so neither is used. What survives is physical:

[PUBLIC FACT] The cipher panel is cut through the copper. [DERIVED FACT] Seen from behind, every
carved row reads right to left, rows top to bottom, and R appears as Я.

**Frozen reading, n = 1, 0 menu bits.** K4's carved letters in from-behind order: RKBO (the OBKR
fragment that ends the row holding K3's tail), then each 31-letter row reversed. Carved row starts
within K4: 0, 4, 35, 66 (CIA transcription, corroborated by the row-end letters on IMG_1095;
`docs/campaigns/k4_instruction_artifact_inventory_2026_12_02.md`, row 13). Gather g, X[q] =
C[g[q]]; g is an involution, so the direction of the layer does not matter.

Alternatives considered and **not** selected: whole-text reversal (already tested repo-wide);
bottom-to-top row order (not what a viewer behind the panel sees); Latin-to-Cyrillic glyph
substitution (not a 26-letter cipher).

## 2. Hypotheses

[HYPOTHESIS] K4 = additive substitution applied to the from-behind reading, with:

- **T1:** a periodic key (8 cells: ca, pa ∈ {AZ, KA} × sign, variant Beaufort absorbed; layer
  orders `key_then_trans` class q mod p and `trans_then_key` class g[q] mod p). Primary: exact
  crib consistency, periods 1-11. Secondary: ≤ 2 tableau-neighbour slips (E-CRIB-76 model),
  periods 1-8.
- **T2:** a running key from ordinary English. The 24 crib-derived key letters (key letter in the
  ca alphabet), under 12 cells (AZ/KA × AZ/KA × Vigenère / Beaufort / variant Beaufort) and two key
  orders (indexed by plaintext position q, or by ciphertext position g[q]), are split into runs of
  consecutive key indices. Runs of ≥ 4 are scored by mean English quadgram log10 (kernel
  `NgramScorer`, `data/english_quadgrams.json`). Statistic = max over the 24 configurations.

## 3. Identification (T1)

Budget 0.5 × 24 × log2 26 = 56.41 bits. Menu: layer (1) + cell (3) + p·log2 26, plus log2 1153
for slips. Exact: p ≤ 11 (55.7 bits). Slips: p ≤ 8 (51.8 bits). The reading itself is 0 bits.

## 4. Gates and phases (script order)

1. **Self-test** (stop on failure): g is a valid involution starting RKBO and agrees with the
   IMG_1095 row ends; T1 slip counter equals E-CRIB-76's brute-force enumerator on 500 cases
   (seed 779999); the T2 keystream extraction round-trips a known running key.
2. **Null:** 1,000 letter-preserving shuffles of the carved CT (seeds 770001-771000), same
   reading. Recorded: T1 exact and slip survivor counts, T2 statistic.
3. **Controls:** T1, 200 plants (seed 770000): 110 exact (periods 1-11, 10 each), 90 with 1 or 2
   slips (periods 1-8). Pass = every plant found, with the brute-force slip count. **Stop before
   the real run if T1 fails.** T2: 200 English running-key plants (K1-K3 plaintext as the key
   source, random offset, cell and key order, seed 770001). Power = share of plants with empirical
   p ≤ 0.01 against the null.
4. **Real run, last.**

## 5. Decision rule

- **Replication:** the same T1 engine on the direct frame (identity gather) must give 0 exact
  survivors at p 1-11 and 0 slip survivors at p 1-8 (E-CRIB-76 F1 found none). Otherwise status
  `error`.
- **T1:** no survivors → disproved. Survivors whose every repair fails the E-TYPO-MATRIX-01
  language gate (≥ 20 determined non-crib letters in runs ≥ 4, mean quadgram log10 ≥ -5.40) →
  disproved. Any repair passing → inconclusive, flagged for review.
- **T2:** empirical p = (1 + #null ≥ real) / 1001. p ≤ 0.01 → inconclusive, flagged for review.
  Otherwise disproved if power ≥ 0.80, inconclusive (underpowered) if not.
- **Overall:** `disproved` only if T1 and T2 are both disproved; otherwise `inconclusive`.
- No result here is a solution claim. A flag means independent review.

Multiplicity: T1 by the bit budget; T2 by taking the max over all 24 configurations inside both
the real and the null statistic.

## 6. Scope

**Tested:** the single from-behind reading with periodic keys (T1) and English-like running keys
(T2), under the stated cells and layer orders, standard crib frame.

**Not tested:** other readings; keyword-mixed alphabets beyond AZ/KA; running keys that are not
English-like (keyword-mixed or numeric sources, or a key read backwards); periodic keys above the
identifiable periods; further transposition layers on top of this reading; nulls or masks; errors
beyond 2 tableau slips. T2 only detects English-like key fragments; a genuine running key whose
crib-aligned fragments happen to score poorly would be missed (measured power applies to K1-K3-
style English).

## 7. Compute

[INTERNAL RESULT] Benchmark: 100 null worlds in 2.19 s single-process (Python 3.12.3, numpy
2.4.3). Whole run under a minute, so no worker pool (the policy's worker flags apply to
substantial CPU work). T2 power pilot (300 pilot nulls, 100 plants, non-frozen seeds): pilot
null max mean -5.96 (sd 0.19, max -5.10), plants mean -4.39 (min -4.98), power 1.00, all 100
plants recovered under their own configuration.

---

## 8. Result (appended 2026-12-02 after the run; §1-7 above are unchanged)

Frozen §1-7 sha256 `f0060547cc37560e451da8bac863ddc38516c0b40d9cd0d1711fd6a08539cba7`; script
`7934ab33…`; engine `a7ac4623…` (`results/e_crib_77/FROZEN_SHA256SUMS`, recorded in every output,
universe hash `4f79a06f050c…`).

**Status: `disproved` within the §6 scope.** No deviation. Run 2026-12-02 13:41-13:42 EST, exit 0,
single process, about 30 s. Artifacts (local, `results/` is gitignored):
`results/e_crib_77/{self_test,null,controls,real}.json`, `run.log`. Compact copy:
`docs/audits/from_behind_reading_2026_12_02.json`.

| Item | Result |
|---|---|
| Self-test | passed (involution, RKBO start, IMG_1095 row ends, 500/500 slip oracle, T2 round-trip) |
| Null (1,000) | T1: 0 exact and 0 slip survivors in every world; T2 max mean -5.986 (sd 0.181, max -5.285) |
| Controls | T1 200/200; T2 power 1.000 (English plants min -4.987) |
| Replication (direct frame) | 0 exact, 0 slip survivors |
| **Real T1** | **0** survivors: all 176 configurations need more than 2 slips |
| **Real T2** | -5.973 (AZ/AZ/Vigenère, key by ciphertext position; runs VFOCABUNFVTIB, CSS, KYGTIPSG); empirical p 0.419, at the null mean |

**What it means.** Read from behind, K4 is not a periodic additive cipher over AZ/KA at periods
up to 11 (8 with up to 2 tableau slips), and its crib-aligned key letters look like chance, not
like an English running key. The idea is closed in the form tested; §6 lists what stays open.
