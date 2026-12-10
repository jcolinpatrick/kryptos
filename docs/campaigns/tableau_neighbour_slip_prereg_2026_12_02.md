# E-CRIB-76: tableau-neighbour lookup slips, pre-registration

**Campaign id:** `E-CRIB-76`
**Status:** FROZEN 2026-12-02, before any real-K4 compute. Self-test, a 12-plant pilot and the
benchmarks ran on K2, random texts and shuffles only.
**Code:** `scripts/crib_analysis/e_crib_76_tableau_neighbour_slips.py`, sha256
`a7ac46238dcf4a2e4004c117a231ecee0c9ce3475a3b55b8665c530cf04e92f8`. Any code change after the
real run means a new campaign id.
**Universe hash:** `01fb3ca5f0db90238a7062236830608cee22dd90fbaa3c1dbe6e31773dfb61ed`
(`universe_spec()` in the script; recorded in every output).
**CT:** `kryptos.kernel.constants.CT`, sha256 prefix `eea813570c7f1fd3`. Cribs 21-33
EASTNORTHEAST, 63-73 BERLINCLOCK (0-indexed).
**Outputs:** `results/e_crib_76/{self_test,controls,null,real}.json`.
**Reproduce:**
`PYTHONPATH=src python3 -u scripts/crib_analysis/e_crib_76_tableau_neighbour_slips.py --all --workers 20 --batch-size 2048 --affinity none`

---

## 1. Motivation and status of the model

[POLICY] This is an **error model, not new evidence**. It came from a thought experiment about
which hand errors a non-specialist under deadline pressure would make while enciphering on a
tableau. Running it costs identification bits, charged in §4. A negative result removes one
error class; it does not move K4 forward on its own.

[DERIVED FACT] On a tableau whose body rows are successive rotations of one alphabet B, cell
(r, c) holds B[(r + c + const) mod 26]. A one-row or one-column lookup slip therefore outputs the
B-neighbour of the correct letter (index +1 or -1 in B). A slip along the anti-diagonal outputs
the same letter and is harmless. This holds for the handwritten KA tableau (cell (r,c) =
KA[(r+c-2) mod 26]) and for a standard AZ tableau.

[DERIVED FACT] For Vigenère-style lookups (row by key, column by plaintext, read the body) the
ciphertext letter is read from B, so B is the cell's ciphertext alphabet `ca`. For Beaufort-style
lookups (find the key letter in the plaintext column, read the row label) the row labels are B's
first column, again B. In both cases a slip moves the carved letter by ±1 in `ca`.

## 2. Hypothesis

[HYPOTHESIS] K4 is a periodic additive substitution over a tableau, optionally composed with a
keyed columnar transposition. The intended ciphertext C\* differs from the carved CT at
**at most K_MAX = 2 positions**, each by ±1 in the cell's ciphertext alphabet, caused by
tableau lookup slips.

## 3. Universe

### 3.1 Arithmetic (inherited from E-TYPO-MATRIX-01)

`ca_idx(X[q]) = sign * pa_idx(P[q]) + key[class(q)] (mod 26)`, with X[q] = C\*[g[q]] for the
decryption gather g (kernel convention `output[i] = input[perm[i]]`).

- 8 cells: ca, pa ∈ {AZ, KA} × sign ∈ {+1, -1}. KA = `KRYPTOSABCDEFGHIJLMNQUVWXZ`.
- Variant Beaufort is absorbed by the free per-class key, exactly as in E-TYPO-MATRIX-01 §3.2.
  The slip set {+1, -1} is symmetric, so the absorption still holds with slips.
- A slip at carved position g[q] shifts the required key t_q = ca_idx(C[g[q]]) - sign *
  pa_idx(crib[q]) by ±1.
- Slips at non-crib positions cannot change crib consistency. They are unidentifiable by design:
  each would corrupt one plaintext letter and is not searched.

### 3.2 Families

| Family | Gather | Layer orders | Periods evaluated |
|---|---|---|---|
| F1 direct positional | identity | (one; class = q mod p) | 1-26 |
| F2 keyed columnar | widths 2-9, **every** column order (exhaustive), geometries `read_cols_down`, `read_cols_up`, `fill_cols_down`, `fill_cols_up` (definitions: E-TYPO-MATRIX-01 §3.3) | `key_then_trans` (class = q mod p), `trans_then_key` (class = g[q] mod p) | the identifiable periods of each width (§4) |

F2 configurations evaluated: 81,896,960 (order × geometry × cell × layer × period). Each is
tested against all 1,153 crib-relevant slip patterns (1 + 2·24 + 4·C(24,2)).

### 3.3 Statistic

For each configuration, the exact minimum number of ±1 slips that makes every key class constant
(`slip_deficit`). Per class and per target value v: cost = (class size - count(v)) if every member
is within ±1 of v, else infeasible. Sum of the per-class minima. A **survivor** is a configuration
with minimum slips ≤ 2.

## 4. Identification budget and region

[POLICY] Budget: the arbiter's crib-only budget, 0.5 × 24 × log2(26) = **56.41 bits**.

Menu bits charged per configuration:

- F1: 1 (family) + log2 8 (cell) + log2 1153 (slip pattern) + p·log2 26 (key).
- F2: 1 (family) + log2 2 (layer) + log2 4 (geometry) + log2 8 (width) + log2(w!) (order) +
  log2 8 (cell) + log2 1153 + p·log2 26.

**Identifiable region** (menu bits ≤ 56.41): 51 cells.

| Family | Width | Periods |
|---|---|---|
| F1 | - | 1-8 |
| F2 | 2, 3 | 1-7 |
| F2 | 4, 5 | 1-6 |
| F2 | 6, 7 | 1-5 |
| F2 | 8 | 1-4 |
| F2 | 9 | 1-3 |

Rough chance expectation: survivors per null world in this region are of order 1e-18. The
region is far inside the discriminating regime, and the null (§6) measures it.

## 5. Gates before any real-K4 compute (the script enforces the order)

1. **Self-test** (must pass, else stop):
   - vectorised crib gathers equal `columnar_gather` on 3,808 sampled orders (0 mismatches);
   - `slip_deficit` equals an independent brute-force enumerator (all ≤ 2-subsets × signs, via
     E-TYPO-MATRIX-01's `required_key`/`deficit_of`) on 3,000 cases, seed 769999 (0 mismatches);
   - K2 known answer: the first 97 letters of K2 under ABSCISSA, cell KA/KA/+, need 0 slips at
     p = 8 and 16 and more than 2 at p = 7; with 2 planted slips at p = 8 they need exactly 2.
   Status at freeze: passed (`results/e_crib_76/self_test.json` will be regenerated by `--all`).
2. **Planted controls** (must pass, else stop): 306 synthetic texts, seed 760000. Plant i uses
   region cell i mod 51 and k = (i div 51) mod 3 planted slips (6 passes, so every (cell, k)
   pair twice). Each plant is a random plaintext carrying the K4 cribs, encrypted under a random
   configuration of that cell, then slipped at k crib sources. Each plant world gets the full F1
   + F2 search. Pass = all 306 planted configurations found, and the reported slip count equals
   the brute-force minimum for every plant.

## 6. Null

100 letter-preserving shuffles of the carved CT, seeds 760001-760100, full F1 + F2 search.
Recorded per world: survivor counts by deficit for every evaluated F1 period and F2 (w, p).

## 7. Real run and decision rule

Run last, only after §5 passes and the null file exists. In order:

1. **Replication check.** E-TYPO-MATRIX-01's S class (one arbitrary substitution anywhere, a
   superset of a single slip) returned ZERO_SURVIVORS_EXACT on K4 in all 3,584 columnar S cells
   with w ≤ 9, p ≤ 7 and all 128 identity S cells with p ≤ 8
   (`results/e_typo_matrix_transposition_01/full_prereg_2026_09_27/coverage_ledger.csv`). Every
   identifiable cell here lies inside that coverage. If any identifiable survivor needs ≤ 1 slip,
   status = `error` (engine disagreement), and nothing else is read until audited.
2. **No identifiable survivors** → `disproved`.
3. **Identifiable survivors, none passing the language gate** → `disproved`. Each survivor is
   reported with every repair, its key, its plaintext and its gate score.
4. **Any repair passing the language gate** → `inconclusive`, flagged for independent review.
   This is not a solution claim.

Language gate (inherited unchanged from E-TYPO-MATRIX-01's frozen PREREG): maximal runs of ≥ 4
determined non-crib letters must hold ≥ 20 characters with mean quadgram log10 ≥ -5.40.

Also reported: the empirical p of the real identifiable-survivor count against the null,
(1 + #{null ≥ real}) / 101.

**Tier 2 (secondary, descriptive exclusion, not acceptance-eligible).** For F1 periods 9-26: a
period is excluded iff the real text has 0 survivors there **and** at most 5% of null worlds have
any survivor there. A real survivor in tier 2 is reported, never promoted.

Multiplicity: carried by the bit budget, which charges the whole menu including the slip pattern.
The null is the empirical check. No further p-value thresholds.

Stop rule: exhaustive within the stated universe. All four phases complete, or the campaign is
reported `inconclusive` / `error` at the phase that failed.

## 8. Scope

**Tested:** ≤ 2 tableau-neighbour slips at crib positions, under F1 at periods 1-8 (tier 1) and
9-26 (tier 2), and F2 keyed columnar widths 2-9 with every column order, four geometries and both
layer orders at the identifiable periods. 8 arithmetic cells over AZ/KA, cribs at the standard
0-indexed positions.

**Not tested:**

- ≥ 3 slips; slips of two or more cells; slips at non-crib positions (unidentifiable by design).
- Widths 10-12, which are identifiable at p ≤ 3, 2 and 1 respectively but too costly to enumerate
  exactly here. E-TYPO-MATRIX-01's branch-and-bound covered single typos there.
- F2 at periods above each width's identifiable limit (k ≤ 1 is covered there by
  E-TYPO-MATRIX-01).
- Other transposition families (routes, rail fence, double columnar, Myszkowski), non-periodic
  keys (running key, autokey, progressive), keyword-mixed alphabets other than AZ and KA, null
  masks, errors in the transposition stage, insertions and deletions, and shifted crib
  alignments.
- Carving errors that are not tableau slips. Single arbitrary substitutions are covered by
  CT-perturbation Stage A (keyword lists) and E-TYPO-MATRIX-01 (S class).

## 9. Compute

[INTERNAL RESULT] Benchmarks on one shuffled world (Python 3.12.3, numpy 2.4.3, native threads
pinned to 1, outer parallelism = processes), after replacing an int64 `bincount`/`roll` kernel
that was memory-bandwidth-bound (16-17 s per world at any worker count):

| Workers | Affinity | Batch | s/world |
|---|---|---|---|
| 14 | none | 2048 | 6.49 |
| 14 | pin (alternating NUMA nodes) | 2048 | 6.48 |
| 20 | none | 2048 | 4.75 |
| 22 | none | 2048 | 4.29 |
| 20 | none | 8192 | 4.95 |

Chosen: 20 workers, batch 2048, no pinning. 22 is about 10% faster but takes the whole shared
cap; pinning gave no gain (no SMT). Expected wall time: 407 worlds × about 4.75 s ≈ 32 min.
**Declared budget: 900 CPU-minutes.** Phase-level resume: `--resume` skips a phase whose output
was produced by this exact script and pre-registration.

---

## 10. Result (appended 2026-12-02 after the run; §1-9 above are unchanged)

The frozen §1-9 had sha256 `fc1936f9499a2c760f2bca6d47c025c882a253791e5c5f1ab684cf7ab1ada012`
(`results/e_crib_76/FROZEN_SHA256SUMS`; every output records it). This section changes the file
hash, not the frozen text.

**Status: `disproved` within the §8 scope.** No PREREG deviation.

[INTERNAL RESULT] Run 2026-12-02 12:14-12:44 EST, `--all --workers 20 --batch-size 2048
--affinity none`, exit 0, about 600 CPU-minutes (declared 900). All four outputs carry script
sha256 `a7ac4623...`, this prereg's frozen sha256 and universe hash `01fb3ca5...`. Artifacts
(local, `results/` is gitignored): `results/e_crib_76/{self_test,controls,null,real}.json`,
`run.log`. Compact copy: `docs/audits/tableau_neighbour_slip_2026_12_02.json`.

| Phase | Rule | Result |
|---|---|---|
| Self-test | all oracles exact | passed (3,808 gathers, 3,000 deficits, K2 known answer) |
| Planted controls | 306/306 found, slip count = brute force | 306/306, 306/306 (102 each at k = 0, 1, 2) |
| Null | recorded | 0 identifiable survivors in all 100 worlds |
| Replication vs E-TYPO-MATRIX-01 | 0 survivors with ≤ 1 slip | 0 |
| Real K4, tier 1 | 0 identifiable survivors → disproved | **0** in all 51 cells; empirical p = 1.0 |

**Tier 2 (F1 periods 9-26, descriptive).** Excluded: periods 9-25. Not excluded: period 26,
where K4 has 2 survivors needing 1 slip and 88% of null worlds have survivors. At p = 26 only
crib positions 21 and 73 share a key class, so the test cannot discriminate there.

**Note on the planted controls (post-run diagnostic, not a gate).** 179 of 306 plant worlds had
identifiable survivors besides the plant; no null world had any. Re-running those 179 worlds:
717 extras are the plant's own configuration at a multiple of its period; the other 797 fall into
95 distinct crib mappings (many column orders agree at the crib-bearing slots). The independent
brute-force enumerator confirms the slip count for all 95, and each shares 20-23 of its 24 crib
sources with the plant's mapping. They are near-copies of planted structure, not engine errors
and not chance hits in unstructured text.

**What the negative means.** Under the stated models (periodic additive key over AZ/KA, direct or
behind keyed columnar w ≤ 9 at the identifiable periods, standard crib frame), K4's failure to
fit the cribs is not explained by one or two one-cell tableau lookup slips. With
E-TYPO-MATRIX-01, single errors of any letter were already excluded in the same cells. Section 8
lists what is not covered; ≥ 3 errors, widths 10-12, other transpositions and non-periodic keys
stay open.
