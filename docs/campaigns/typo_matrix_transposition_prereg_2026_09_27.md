# E-TYPO-MATRIX-01 — typo-tolerant matrix transpositions: pre-registration

**Campaign id:** `E-TYPO-MATRIX-01`
**Status:** ARMED. Engine, tests and self-test are green. **The full real-K4 search has NOT been run.**
**Date authored:** 2026-09-27
**Code:** `scripts/transposition/e_typo_matrix_transposition_01.py`
**Tests:** `tests/test_typo_matrix_transposition.py`
**Frozen constants:** the `PREREG` block at the top of the module (mirrored in §5 to §8 below).
Changing any of them after the first real-K4 run means a new campaign id. The CLI enforces the
freeze (§6.2).
**Revision:** 2026-09-27, fixer round 1, still before any real-K4 run. Survivor counting, the
T load-bearing rule, the DISCRIMINATING rule (N = 20, survivors of any kind), promotion of
no-typo survivors and PREREG enforcement were corrected after review. See §5, §6 and §9.

---

## 1. Hypothesis

[HYPOTHESIS] K4 is a matrix transposition, optionally combined with a
periodic additive key, of an intended ciphertext C\* that differs from the
carved 97-letter CT by **exactly one** human typo.

Test plan: an exact search over a fixed, enumerated universe (§3). Every
surviving configuration is re-verified from scratch, compared with a
matched letter-preserving shuffle null (§6), and passed through a
pre-registered language gate (§7). The campaign ends when every task in §3
is checkpointed (§8).

[POLICY] All earlier repo conclusions cited here are UNVERIFIED claims made
by earlier agents. Several such claims have been retracted. This campaign
treats them as things to cross-check, not as premises.

## 2. Delta vs prior work

| Prior work | What it covered (as documented, UNVERIFIED) | What this campaign adds |
|---|---|---|
| CT-perturbation Stage A (`docs/campaigns/ct_perturbation_stage_a_prereg.md`) | [INTERNAL RESULT, unverified] One-letter substitutions (2,425) of the carved CT. **No transposition.** Vigenère / Beaufort / Variant Beaufort over {AZ, KA} with a curated **keyword** pool (`wordlists/thematic_keywords_v2.txt`); the period is the keyword length. | Keys are **free per residue class** for periods 1–13. That is a superset of every keyword key of length ≤ 13 only: [DERIVED FACT] the pool has 720 distinct keywords, 705 of length ≤ 13 and **15 of length 14–19** (e.g. WONDERFULTHINGS, COUNTERINTELLIGENCE, TEARDOWNTHISWALL), whose periods lie outside this campaign. Those 15 are **not** re-covered. Repro: count the A–Z-normalised lines of the wordlist by length. Transpositions are included. O/X/T typo classes are added. The **identity permutation** is a named control: Mode B, identity, S typos is an independent cross-check of Stage A's no-transposition claim for keywords of length ≤ 13. |
| Width-21 error target v6 (`docs/campaigns/k4_width21_error_target_v6_2026_09_08.md`, design in `..._design_2026_09_08.md`) | [INTERNAL RESULT, unverified] Width 21 only. Periodic addition, then column fill (down or up); every column order; free keys. Periods 1–13, sign ±1, AZ/KA alphabets (208 cells). Repairs: no error, one substitution, or an omission+extra pair that resynchronises at one row end. **Length is held at 97.** Reported `NO_EXACT_SOLUTION_IN_TESTED_ERROR_SCOPE`. | Width 21 is **re-covered independently**. Its v6 sub-space is `w=21`, `fill_cols_down/up`, `key_then_trans`, typo class S plus NO_TYPO_NEEDED. This engine and code are separate, so that sub-space is a cross-check. New here: widths 2–30, the read-columns geometries, the opposite layer order (`trans_then_key`), length-changing O (98) and X (96) repairs, and adjacent swaps T. **Not** re-covered: v6's two-error omission+extra pair (this campaign never composes typos). |
| Columnar + periodic re-derivations (e.g. `project_columnar_periodic_rederived`) | [INTERNAL RESULT, unverified] No typo. | Every S and T cell also counts **no-typo survivors**: orders that fit every crib on the carved text itself. They are survivors of the cell, get the verdict NO_TYPO_SURVIVORS_EXACT, feed the null and go through promotion (§5, §7). So every S and T cell independently re-checks the no-typo case. |

[DERIVED FACT] No Bean equality, inequality or linear set is used anywhere.
The frozen Bean sets are frame-bound (the documented systemic defect) and
invalid across a transposition. Consistency is enforced only through the
cribs in the intended-plaintext frame.

## 3. Exact universe

### 3.1 Error model

The observed text is C = CT (97 letters, imported from `kryptos.kernel.constants`).
Exactly one typo, never composed:

| Class | Repair | Positions | len(C\*) | Labelled repairs on K4 |
|---|---|---|---|---|
| S substitution | one letter of C is wrong | any | 97 | 97 × 25 = **2,425** |
| O omission | C\* = C[:t] + `?` + C[t:], `?` = wildcard (unknown letter) | t ∈ 0..97 | 98 | **98** |
| X extra letter | C\* = C[:t] + C[t+1:] | t ∈ 0..96 | 96 | **97** |
| T adjacent swap | swap t, t+1 | t ∈ 0..95 | 97 | 96 − 6 no-ops = **90** |

[DERIVED FACT] K4 has 6 equal-letter adjacent pairs, at t = 18, 25, 32, 42,
46 and 67. Swapping them leaves C\* = C, so they are recorded as no-ops and
excluded from T. Repro: `E.noop_swaps(CT)`.

[DERIVED FACT] Deleting either letter of a doubled pair gives the same X
string. Both labels are kept and counted, so X multiplicities count
labelled repairs, not distinct strings.

[POLICY] ASSUMPTION: the cribs sit at the canonical `CRIB_DICT` positions
(0-indexed 21–33 `EASTNORTHEAST`, 63–73 `BERLINCLOCK`) in the **intended**
plaintext frame, for every intended length L ∈ {96, 97, 98}.

### 3.2 Transposition convention

The gather permutation g has length L (decryption direction):
X[q] = C\*[g[q]], where X is the intermediate text. This is the kernel
convention `output[i] = input[perm[i]]`.

**Mode A** (pure transposition, P = X). Crib q is satisfied iff
C\*[g[q]] = crib[q] or C\*[g[q]] = `?`.

- S: survives iff mismatches ≤ 1 on C\* = C. The typo is then forced: position g[q], letter crib[q].
- O: survives iff there are 0 mismatches, counting the wildcard as a match.
- X, T: STRUCTURALLY_EMPTY (§4).

**Mode B** (transposition + periodic additive key, key value free per residue class).

- 8 arithmetic cells: `ca_idx(X) = sign·pa_idx(P) + key[class] (mod 26)`, with ca, pa ∈ {AZ, KA} and sign ∈ {+1, −1}. KA = `kryptos.kernel.alphabet.KA`.
- [DERIVED FACT] Variant Beaufort (X = P − k) is absorbed. It is `ca_idx(X) = pa_idx(P) + (−k)`. Every class key is a free unknown, so −k ranges over the same 26 values, and each Variant-Beaufort configuration is a sign = +1 configuration with a relabelled key. The same argument absorbs the direction flip P = X + k.
- Layer orders: `key_then_trans` (key indexed by plaintext position, then transpose) has class(q) = q mod p. `trans_then_key` (transpose, then key indexed by intended-CT position) has class(q) = g[q] mod p.
- Periods p = 1..13.
- The required key for crib q is t_q = (ca_idx(C\*[g[q]]) − sign·pa_idx(crib[q])) mod 26. A wildcard gives no constraint.
- deficit = Σ over classes of (class size − max multiplicity of t).
- S: survives iff deficit ≤ 1. Deficit 0 is **NO_TYPO_NEEDED**: a no-typo survivor, counted separately but still a survivor of the cell (§5). Deficit 1 enumerates every forced typo option; a size-2 tied class gives two options.
- O, X, T: survive iff deficit = 0 on the repaired C\*.
- T load-bearing rule: a surviving swap is **load-bearing iff the configuration fails on the unswapped carved text**. If the configuration already fits every crib with no swap, all of its surviving swaps are *not load-bearing* and the configuration is a no-typo survivor. This is the same test S uses for NO_TYPO_NEEDED. [DERIVED FACT] If the unswapped configuration fails, every surviving swap must touch a crib source (a swap that moves no crib letter leaves the failure in place). The engine asserts this at every T leaf.
  - An earlier draft used "the swap touches a crib source" as the criterion. That mislabelled swaps touching a crib alone in its key class (e.g. residues 9 and 10 at p = 13, `key_then_trans`) as load-bearing on configurations that need no typo. It is corrected and oracle-tested (§5).

### 3.3 Families

**F1 keyed columnar**, widths w = 2..30. The first L cells of the width-w
grid are occupied row-major (ragged last row); the long columns are
c < L mod w. start(c) is the total length of the columns before c in key
order. There are four geometries, stated as gathers:

| Geometry | Gather |
|---|---|
| `read_cols_down` | q = (r, c) ← C\*[start(c) + r] |
| `read_cols_up` | q = (r, c) ← C\*[start(c) + len(c) − 1 − r] |
| `fill_cols_down` (width-21 v6 direction) | i = start(c) + r ← C\*[r·w + c] |
| `fill_cols_up` | i = start(c) + k ← C\*[(len(c) − 1 − k)·w + c] |

[DERIVED FACT] Tested in `test_read_cols_down_is_inverse_of_kernel_columnar_perm`:
with ranks = rank per column, `fill_cols_down` = `columnar_perm(w, ranks, L)`
and `read_cols_down` = `invert_perm(columnar_perm(w, ranks, L))`.

All w! column orders are covered by exact branch-and-bound (§5). No order
is sampled.

**F2 routes**, evaluated directly per permutation, with no search:

- Every grid with C = 2..L−1 columns, R = ⌈L/C⌉ rows, the first L cells occupied.
- Routes: column-major, serpentine by rows, serpentine by columns, spiral cw and ccw from each corner, and 24 `diagonal_perm` variants. Each is taken under the 4 rectangle flips (none, rows, cols, both). Row-major enters only through its 3 non-trivial flips.
- Rail fence, depths 2..24 (`rail_fence_perm`).
- The identity permutation, as a named control.
- Kernel perms are reused and every perm passes `validate_perm`. Both directions (g = perm and g = invert_perm(perm)) are evaluated, and identical gathers are deduplicated, first name wins.
- [INTERNAL RESULT] Distinct gathers: 5,897 (L=96), 6,019 (L=97), 6,064 (L=98), from 26,932 / 27,218 / 27,504 generated, with 0 invalid. Repro: `E.route_perms(L)`.

### 3.4 Cells and counts

A **cell** is (family, width or route family, geometry, mode, arithmetic
cell, layer, period, typo class). Route cells aggregate every grid, flip
and direction of one route family.

[INTERNAL RESULT] The default universe (`--plan`, universe hash
`2d03309a77cafb8a…`; `--plan` also prints `"prereg_deviations": {}`) has:

- **96,798 K4 tasks** and **103,416 searched cells**:
  - 96,512 Mode B columnar (29 widths × 4 geometries × 8 arithmetic cells × 2 layers × 13 periods × 4 classes)
  - 232 Mode A columnar
  - 6,656 Mode B route
  - 16 Mode A route
- **248 STRUCTURALLY_EMPTY** Mode A X/T cells, which are ledger entries, not tasks.
- Up to 1,935,960 null tasks (20 shuffles).

## 4. Derived facts the engine relies on (asserted in code, tested)

- [DERIVED FACT] The cribs need three E's (positions 21, 30, 64). The carved CT supplies two (positions 44, 92), and every other crib letter is supplied at least as often as needed. Repro: `E.letter_shortfall(CT, CRIB_DICT) == {'E': 1}`, computed from the kernel constants, never hardcoded.
- Consequences for Mode A:
  - Zero mismatches is impossible, so an S survivor's single mismatch must fall on an E crib.
  - An O survivor's wildcard must land on an E crib.
  - X and T cannot add letters and leave no budget, so they are STRUCTURALLY_EMPTY for every repair (tested over all 97 X and 96 T repairs).
  - The engine asserts all of this at every leaf. A violation is a bug and aborts the task.
- [DERIVED FACT] Deficit never decreases as cribs are added: adding one element raises a class size by 1 and its maximum multiplicity by 0 or 1. It is therefore a sound pruning bound. The property is tested on 3,000 random sequences, and the incremental deficit is checked against recomputation.
- [DERIVED FACT] Letter-count pigeonhole bound (Mode A S): remaining crib cells needing letter x can use at most the copies of x among the still-unassigned carved cells.

## 5. Search method, caps and statuses

- **Exact branch-and-bound over column orders.**
  - A full order is decomposed into groups: (a long + b short token columns whose identity cannot touch a crib), then one specific column.
  - `read_cols`: the specific columns are the crib columns (q mod w = c). `fill_cols`: a slot is specific iff its segment [S, S+len) contains a crib position. A token run is valid iff its union stays below the next crib, so every arrangement of the run is valid.
  - The search stops once every crib position is determined and multiplies by the number of completions.
  - Leaf multiplicity = Π C(a+b, a) · C(r₀+r₁, r₀) · |pool_long|! · |pool_short|!. Each full order maps to exactly one leaf.
- **Proof obligations, discharged by tests:**
  - Survivor multisets (order, typo) equal brute force over every order for w = 2..8 in all four geometries, Mode A and Mode B. This holds on K4, two shuffles, reduced-crib sets (to guarantee non-empty comparisons) and planted texts.
  - The per-cell counts equal the oracle's: (order, typo) pairs, distinct typo orders and distinct no-typo orders. For T the oracle independently computes which orders fit the unswapped text, and the load-bearing / not-load-bearing split must match it pair for pair.
  - Leaf multiplicities sum to exactly w! for w up to 30.
  - Each fix below is guarded by a test that fails when the old behaviour is re-injected (mutation-checked).
- **Typo sweeps (O/X/T)** carry a bitmask of surviving typo positions. Exactness: for a fixed t, deficit = 0 iff every same-class pair of non-wildcard cribs agrees, so a branch is pruned only when no t survives.
- **Survivors and counts** [POLICY, pre-registered in `PREREG["survivor_count"]`]:
  - A full order (route: perm) **survives** a cell when it fits every crib after one typo of the cell's class, **or with no typo at all**.
  - `orders`: distinct full orders with at least one load-bearing typo survivor.
  - `no_typo_orders`: distinct full orders that fit every crib on the carved text (S at objective 0; T configurations whose unswapped text fits). Disjoint from `orders`.
  - **survivor orders = orders + no_typo_orders.** This is the per-cell multiplicity, the "count of full column orders" of the task spec. SATURATED, the matched null, DISCRIMINATING and the K4 verdict all use it.
  - (order, typo) **pair** counts (`k4_typo_pairs`, `k4_no_typo_pairs`) are reported alongside and never drive a status. One order can survive under up to 98 typo positions, so pairs can exceed orders by that factor. [INTERNAL RESULT] Example on a shuffle with a 6-crib stress subset (w = 7, `read_cols_up`, AZ/AZ/−, `trans_then_key`, p = 13, O): 211,008 pairs but 4,128 distinct orders. Under the earlier pair-based rule the cell saturated at a 100,000 cap. It now completes with 4,128 orders. Repro: `E.columnar_search(E.ct_variant("shuf:0"), 7, "read_cols_up", "B", "O", arith=("AZ", "AZ", -1), layer="trans_then_key", period=13, cribs={q: CRIB_DICT[q] for q in (21, 25, 30, 64, 67, 72)}, saturation=100_000)` then read `.status`, `.multiplicity`, `.orders`. Guarded by `test_saturation_counts_distinct_orders_not_pairs`.
- **Outputs per cell:**
  - survivor orders, typo orders, no-typo orders, and the pair counts
  - distinct canonical survivors, meaning (leaf, typo) pairs
  - the node count
  - up to 50 explicit typo examples and 50 no-typo examples (from ≤ 2,000 expanded survivors each), each **re-verified from scratch** by `verify_survivor`, which applies the typo, the gather and the key and checks all 24 cribs. No-typo survivors are expanded once per order with no typo applied.
  - Examples are kept by (passes the language gate of §7, then quadgram mean), so short high-scoring runs cannot push promotable survivors out of the cap.
  - Null variants are counted, not scored, but the first 3 typo and 3 no-typo survivors of every null cell are re-verified from scratch, so an engine false positive cannot silently inflate the null.
- **Caps** (PREREG):
  - node cap 2,000,000 per cell; hitting it gives **CAPPED_INCONCLUSIVE**, never an elimination.
  - survivor orders ≥ 1,000,000 gives **SATURATED** (the search may stop early; the count is then a lower bound).
  - example cap 50; score cap 2,000.
  - Every cap is logged in the cell record. Nothing is truncated silently.
- **Coverage-ledger statuses:** DISCRIMINATING, UNDERDETERMINED, SATURATED, CAPPED_INCONCLUSIVE, STRUCTURALLY_EMPTY.
- **K4 verdict per cell:**
  - ZERO_SURVIVORS_EXACT: no survivor of any kind, typo or no-typo.
  - SURVIVORS_EXACT: only load-bearing typo survivors.
  - NO_TYPO_SURVIVORS_EXACT: at least one order fits every crib with **no** typo. Typo survivors may also exist; see the counts.
  - CAPPED_LOWER_BOUND or SATURATED_LOWER_BOUND.
  - An earlier draft computed the verdict from typo survivors only. A cell whose only survivors needed no typo was then labelled ZERO_SURVIVORS_EXACT, i.e. an elimination, and a clean solution in it was never promoted. Corrected; guarded by `test_planted_no_typo_solution_is_reported_discriminated_and_promoted`.

## 6. Matched null

- [POLICY] The identical search (same typo classes, cells and caps) is run on N = 20 letter-preserving shuffles of the carved CT: seeds 0..19, `random.Random(seed).shuffle(list(CT))`. Shuffles keep the letter multiset, so the E shortfall and the X/T emptiness carry over exactly.
- Per cell, the ledger reports the K4 survivor orders, the null mean and max (survivor orders), the fraction of shuffles with at least one survivor, and the no-typo null max and fraction.
- **PRE-REGISTERED:** a cell is **DISCRIMINATING** iff **all N = 20** null runs are present and completed uncapped, and **zero** of them produced a survivor **of any kind**: a typo survivor or a no-typo survivor. A deficit-0 fit on a shuffle is a stronger chance match than a deficit-1 fit, so it counts. With fewer than 20 null runs no cell can be DISCRIMINATING. K4 survivors in non-discriminating cells are recorded as UNDERDETERMINED and never promoted.
  - An earlier draft accepted any N ≥ 1 and ignored no-typo survivors on the shuffles. Both weakened the gate and are corrected (`test_classify_cell_rules`).
- [POLICY] **Null scope (a deviation from a literal every-cell null, and status-invariant).** The default `--null-scope complete` runs the shuffles only for cells whose K4 run completed. Under the rule above, a capped K4 cell is CAPPED_INCONCLUSIVE or SATURATED, and a saturated one SATURATED, whatever the null shows, so shuffles there cannot change any status. The ledger marks such cells `null not run`. `--null-scope all` restores the literal behaviour.

### 6.1 What DISCRIMINATING does and does not mean

- [DERIVED FACT] The label has a resolution of 1/20. If a cell's per-shuffle survivor rate is p, it is labelled DISCRIMINATING by chance with probability (1 − p)^20: 0.82 at p = 0.01, 0.36 at p = 0.05, 0.12 at p = 0.10, 0.01 at p = 0.20. Zero of 20 is compatible with p up to 13.9% (one-sided 95%: 1 − 0.05^(1/20)).
- [DERIVED FACT] Look-elsewhere: the universe has 103,416 searched cells. Even if K4 is not in the family, K4-survivor cells labelled DISCRIMINATING are therefore expected, in a number set by the unknown per-cell survivor rates.
- [POLICY] So **DISCRIMINATING is not evidence on its own.** It is a necessary gate. The operative filter against chance survivors is the language gate of §7.
- [INTERNAL RESULT] Language-gate calibration on crib-pasted random plaintexts, 2,000 each, seed 12345. CT permutations: mean −6.409, sd 0.084, max −5.956. Uniform letters: mean −6.431, sd 0.095, max −6.025. None reaches the −5.40 floor. Repro: `PYTHONPATH=src python3 scripts/transposition/e_typo_matrix_transposition_01.py --calibrate-language 2000` (deterministic; prints the JSON).

### 6.2 Enforcement of the frozen constants

- [POLICY] A real-K4 run whose configuration deviates from the PREREG block is **refused**. Deviations are: `--null-shuffles` ≠ 20, `--node-cap` ≠ 2,000,000, `--score-cap` ≠ 2,000, a changed saturation or example cap, widths outside 2..30, and periods outside 1..13.
- With `--allow-prereg-deviation` the run proceeds as **EXPLORATORY**. It is stamped `PREREG_DEVIATION` in the checkpoint header, `results.json` meta, every ledger row and the summary title. Promotion is disabled.
- A scope **subset** (fewer widths, periods or cells) is a partial run, not a deviation. Its universe hash differs and it does not complete the campaign (§8).

## 7. Pre-registered promotion rule

`promote_survivor(survivor, cell_stats) -> (bool, reason)`. It applies to
typo survivors **and** no-typo survivors. A survivor is promoted only if all
of these hold:

0. the run has no PREREG_DEVIATION (§6.2);
1. the cell is DISCRIMINATING (§6);
2. the non-crib plaintext has a mean quadgram log10 probability per quadgram ≥ **−5.40**, using `data/english_quadgrams.json` through the kernel `NgramScorer`, with its floor for unseen quadgrams;
3. that mean is taken over ≥ **20** determined non-crib characters.

Only maximal runs of ≥ **4** determined non-crib positions are scored.
Mode A plaintext is fully known once the typo is applied. In Mode B a
position is determined iff its residue class holds at least one
non-wildcard crib.

[INTERNAL RESULT] Calibration context from this repo's data: English
filler scores about −4.5, shuffled English about −5.9 and the carved CT
about −6.4. Repro: `NgramScorer.from_file('data/english_quadgrams.json').score_per_char(...)`.

Items 2 and 3 form the *language gate* (`language_gate`). It is evaluated on
every scored survivor, and the count of passes is kept per cell.

**PROMOTED means "hand to red-team", never "solved".** In a DISCRIMINATING
cell the ledger flags `PROMOTION_INCOMPLETE` when either of these holds:

- not every survivor was expanded and scored (score cap or leaf cap hit);
- more survivors passed the language gate than were kept as examples.

Nothing is dropped silently. A flagged cell needs a larger score cap under a
new campaign id (§8).

## 8. Stop rule

[POLICY]

- The campaign is complete when every K4 task and every selected null task in the universe hash is checkpointed.
- No adaptive widening. No period, width, geometry or alphabet is added in response to a result.
- Capped cells are **not** re-run with larger caps inside this campaign id. A resolution pass must be pre-registered as `E-TYPO-MATRIX-01b`, naming its cells and cap before it runs. The CLI refuses changed caps on a real-K4 run unless it is stamped exploratory (§6.2), and exploratory runs never promote.
- Promoted survivors go to red-team review. Nothing is announced as a solution.

## 9. What a negative would and would NOT mean

**A ZERO_SURVIVORS_EXACT cell would mean** [DERIVED FACT once run]: no
configuration in that cell fits all 24 cribs at their canonical
intended-frame positions, **either** after any single typo of that class
of the carved CT **or** with no typo at all. "Configuration" means any
column order (or any route perm of that family), with any key values of
that period, arithmetic cell and layer. A zero at period p also covers
every divisor of p, because a period-d key is a period-p key. This holds
whether or not the cell is DISCRIMINATING: the search is exact.

**A NO_TYPO_SURVIVORS_EXACT cell is never an elimination.** Some
configuration fits every crib on the carved text as it stands, so within
that cell the cribs are explained without any typo.

**A DISCRIMINATING cell with K4 survivors is not evidence by itself**
(§6.1). Only a survivor that also passes the language gate is promoted,
and promotion means red-team review.

**It would NOT mean:**

- **Carving and copying errors:**
  - that K4 has no carving errors;
  - that two or more errors are impossible (typos are never composed; v6's omission+extra pair is excluded);
  - that errors in the plaintext or key schedule are excluded, since only C\*-level typos are modelled.
- **Crib placement:** that the cribs could not sit at shifted positions. The fixed-intended-frame assumption (§3.1) is load-bearing.
- **Other transpositions:**
  - double or compound transpositions, Myszkowski, irregular fills, nulls or masks, grilles;
  - column widths above 30;
  - routes outside §3.3.
- **Other keys and alphabets:** non-periodic keys (running key, autokey, progressive), periods above 13, and substitution alphabets other than AZ/KA, such as other keyword-mixed alphabets or Quagmire tableaux beyond these 8 cells.
- **Capped cells:** anything at all about CAPPED_INCONCLUSIVE cells.
- **Scope of the conclusion:** any statement about K4 outside the stated universe. Eliminations are scoped to cells; the campaign as a whole is not a family-level elimination unless every cell of the family is ZERO_SURVIVORS_EXACT.

A **survivor** in an UNDERDETERMINED or SATURATED cell carries no evidential
weight. The shuffles do just as well there.

## 10. Verification status and cost

### 10.1 Tests and self-test

- [INTERNAL RESULT] `PYTHONPATH=src pytest tests/test_typo_matrix_transposition.py -q` passes 103 tests in about 71 s serially (about 18 s with `-n 8`). The tests cover:
  1. B&B = brute force (numpy oracle written independently from the geometry definitions) for w = 2..8, all four geometries, Mode A and B, on K4, two shuffles and reduced-crib non-vacuity cases, including the distinct-order counts and the T load-bearing split;
  2. planted recovery of S/O/X/T in columnar (Mode A and B) and route cases, with PYTHONHASHSEED-independent seeds;
  3. the E-crib premise and X/T emptiness from kernel constants, and the per-leaf E-crib assertions on shuffles with E-short crib subsets (non-empty: survivors exist and every one repairs an E crib);
  4. deficit monotonicity;
  5. the kernel `columnar_perm` relation;
  6. a planted **no-typo** solution: NO_TYPO_SURVIVORS_EXACT, DISCRIMINATING against 20 shuffles, promoted;
  7. the promotion rule and example ranking, PREREG enforcement, null scheduling and null verification, checkpoint tail repair and resume, parallel = serial, and SIGTERM / SIGKILL of the parent leaving no worker processes.
- [INTERNAL RESULT] Each correction of fixer round 1 was mutation-checked: re-injecting the old behaviour makes its guard test fail.
- [POLICY] **Real-K4 exposure of the test suite (disclosed).** The tests execute these real-K4 cells, all with the full 24 cribs unless noted. None of their outcomes is reported or claimed; they are engine-equivalence checks.
  - Mode A S and O, w = 2..8, all four geometries (brute-force equality).
  - Mode B S/O/X/T, w = 2..8, all four geometries, for (AZ/AZ/+, `key_then_trans`, p = 3), (KA/AZ/−, `trans_then_key`, p = 7) and (AZ/KA/+, `trans_then_key`, p = 13). At w = 7, 8 one rotating combo per geometry; for w ≥ 6 the O/X/T typo positions are restricted to t = 40..44.
  - `w = 12`, `read_cols_down`, Mode B S, AZ/AZ/+, `key_then_trans`, p = 13, stopped at 500 nodes (a cap test).
  - The CLI test: w = 2, 3, `read_cols_down`; Mode A S; Mode B S and X with AZ/AZ/+, `key_then_trans`, p = 2; identity and rail-fence routes. It is stamped PREREG_DEVIATION (2 shuffles), so it never promotes.
  - Reduced-crib or unbounded-budget K4 calls (2 cribs, budget 24) that test only bookkeeping.
- [INTERNAL RESULT] `--self-test` passes in about 4 s. It runs automatically before any campaign or benchmark, and a failure refuses the run.
  - Its brute force builds every gather from an **explicit grid simulation** (`grid_encrypt` / `grid_gather`), independent of `columnar_gather` and of the branch-and-bound.
  - All 16 of its B&B = brute comparisons are **non-empty** (6 to 5,910 survivors; asserted > 0). They use reduced crib sets on seeded shuffles at w = 5.
  - It also checks `columnar_gather` against the grid simulation for all four geometries, recovers a planted S typo, and finds a planted no-typo Mode B solution in both the S and T cells.
  - An earlier draft's 16 comparisons were all empty and its brute force reused `columnar_gather`.

### 10.2 Cost

- [INTERNAL RESULT, provisional: stdout not archived] Earlier benchmark on a **seeded shuffled CT only** (`bench:1000003`), shared machine, 14 workers:
  - Command: `PYTHONPATH=src python3 -u scripts/transposition/e_typo_matrix_transposition_01.py --benchmark --widths 2,8,14,21,30 --periods 1,7,13 --arith 0 --workers 14`
  - Reported: 754 cells in 516 s wall; 3,794 CPU-s over 204 M nodes (about 53,900 nodes per CPU-second); 88 CAPPED cells, all Mode B columnar at w ≥ 14; 2 SATURATED cells at w = 30. Mean Mode B cell cost ≤ 0.006 s at w ≤ 8, about 2–2.7 s at w = 14, 9–14 s at w = 21, 16–32 s at w = 30.
  - Projection printed by that run: about 971 CPU-h for the default columnar universe (K4 about 215 CPU-h, null about 755 CPU-h), about 69 h wall at 14 workers.
  - **This is a loose lower bound.** Unmeasured widths reuse the nearest measured width's cost, and the capped band is wider than those widths suggest (next bullet). The stdout was not saved under `results/`. `--benchmark` now archives `benchmark.json` and `benchmark.txt` (with the repro line) in `--out-dir`, default `results/e_typo_matrix_transposition_01/benchmarks/<id>/`. Re-running the command above produces the artifact to cite; that re-run is owed before the full run.
- [INTERNAL RESULT, provisional: stdout not archived] **CAPPED_INCONCLUSIVE band, measured on shuffles.** Mode B S, AZ/AZ/+:
  - p = 13, `read_cols_down`, `key_then_trans` hits the 2,000,000-node cap at w = 14 and w = 16 on both `shuf:0` and `shuf:1` (about 11–13 s each).
  - At w = 14 on `shuf:0`, all four read-geometry × layer cells at p = 13 cap. On `bench:1000003` (p ∈ {7, 13}, 16 cells per width), 4 cells capped at w = 14 and 4 at w = 16.
  - Under the same settings the fill geometries complete in under 400 nodes at w = 14 (under 7,000 at w = 16).
  - At w = 14, p = 7, all eight geometry × layer cells complete.
  - At w = 12, `read_cols_down`, p = 13 completes in about 300,000 nodes.
  - Repro: `--benchmark --modes B --families columnar --widths 12,13,14,16 --periods 7,13 --arith 0 --typo-classes S --workers 8` (8 of 64 cells capped), or `E.columnar_search(E.ct_variant("shuf:0"), 14, geo, "B", "S", arith=("AZ", "AZ", 1), layer=layer, period=13)` per cell.
  - Expected scope consequence [HYPOTHESIS; test: the full run's ledger]: in the read geometries a large share of Mode B cells at w ≥ 14 and high periods will be CAPPED_INCONCLUSIVE, i.e. not eliminated. The campaign's negative scope there will be correspondingly thin.
- [INTERNAL RESULT] Cost behaviour: Mode A is trivially cheap (tens of nodes per cell). Mode B cost grows steeply with width and period, fastest in the read geometries. Node rate is about 50–165 k nodes/s per core, in pure Python. Resolving the capped band needs either a larger pre-registered cap (cost is linear in the cap) or a stronger engine (CSP ordering or forward checking); both are out of scope here.

### 10.3 Parallelism and process hygiene

- [POLICY] Worker count is a benchmarked parameter. The VM has 28 vCPUs, 2 NUMA nodes and no SMT.
- `--workers` defaults to max(1, usable CPUs − 2), per repo doctrine, from `os.sched_getaffinity` at runtime (26 here). This is **not** a benchmarked optimum. The org-policy comparison (14 / 20 / 28 workers, pinned and unpinned) is still owed. Until then the recommended launch sets `--workers 14`, the policy's first candidate, which fits one NUMA node.
- `--affinity pin` fills NUMA node 0 first, so 14 workers stay inside one node. `auto` resolves to `none` and logs that it did so.
- SIGTERM to the parent runs the Ctrl-C path: the pool is terminated, completed tasks stay checkpointed, and the exit code is 143. Workers also arm `PR_SET_PDEATHSIG` on Linux, so they exit even if the parent is SIGKILLed. Tested.

## 11. Outputs and repro

A run writes to `results/e_typo_matrix_transposition_01/<run_id>/`:

- `checkpoint.jsonl`: a header with the universe hash (and any PREREG deviation), then one line per task. `--resume --out-dir DIR` continues it. On resume, a partial last line left by an interrupted write is truncated before anything is appended. A missing or undecodable header is a hard error.
- `results.json`: meta, status counts, survivors (typo and NO_TYPO) with verified examples, and promoted items.
- `coverage_ledger.csv`: every cell with its status, K4 verdict, survivor / typo / no-typo orders, pair counts and null statistics.
- `summary.md`: includes the environment report (Python, CPU flags, workers, native-thread settings, affinity, topology).

```bash
PYTHONPATH=src pytest tests/test_typo_matrix_transposition.py -q
PYTHONPATH=src python3 -u scripts/transposition/e_typo_matrix_transposition_01.py --self-test
PYTHONPATH=src python3 -u scripts/transposition/e_typo_matrix_transposition_01.py --plan
PYTHONPATH=src python3 -u scripts/transposition/e_typo_matrix_transposition_01.py --calibrate-language 2000
# benchmark on a shuffled CT (archives benchmark.json / benchmark.txt):
PYTHONPATH=src python3 -u scripts/transposition/e_typo_matrix_transposition_01.py --benchmark --widths 2,8,14,21,30 --periods 1,7,13 --arith 0 --workers 14
# full campaign (NOT yet run; needs an explicit go-ahead; checkpointed, resumable):
PYTHONPATH=src python3 -u scripts/transposition/e_typo_matrix_transposition_01.py --workers 14 --affinity none
```

## 12. Result (2026-09-28)

[INTERNAL RESULT] Run `20260927T183637Z_2d03309a` (universe hash `2d03309a…`), no PREREG deviation, 26 workers, affinity none.
- **Phase 1:** 96,798 K4 tasks, from 2026-09-27 14:36 to 23:44.
- **Phase 2:** 1,528,880 null tasks (20 shuffles), finished 2026-09-28 19:06. It skipped 407,080 tasks where K4 was capped or saturated, because there the null cannot change the status.
- **Artifacts** (local; `results/` is gitignored): `results/e_typo_matrix_transposition_01/full_prereg_2026_09_27/` holds `summary.md`, `coverage_ledger.csv`, `results.json` and `checkpoint.jsonl`. The repro command is in `summary.md`.

**Verdicts:**
- ZERO_SURVIVORS_EXACT: 83,062 cells (82,606 DISCRIMINATING plus 456 UNDERDETERMINED);
- CAPPED_INCONCLUSIVE: 20,337;
- SATURATED: 17;
- STRUCTURALLY_EMPTY: 248.

**Promoted: 0.** No completed cell has a K4 survivor. Every K4 survivor sits in a capped or saturated cell at width 28-30 and a long period, where the shuffles do as well (§9).

| Band | Cells | ZERO_SURVIVORS_EXACT | Capped / saturated |
|---|---|---|---|
| Mode A (transposition + one typo), columnar w2-30, all geometries | 464 (232 structurally empty) | **232 / 232** | 0 |
| Mode A and B, routes (§3.3), periods 1-13 | 6,688 (16 structurally empty) | **6,672 / 6,672** | 0 |
| Mode B columnar w2-13, p1-13, 8 arithmetic cells, both layer orders, S/O/X/T | 39,936 | **39,936 / 39,936** (all DISCRIMINATING) | 0 |
| Mode B columnar w14-20 | 23,296 | 18,514 | 4,782 |
| Mode B columnar w21-25 | 16,640 | 10,191 | 6,449 |
| Mode B columnar w26-30 | 16,640 | 7,517 | 9,106 + 17 saturated |

**Band-level eliminations** (§9: every cell of the band is ZERO_SURVIVORS_EXACT):
1. Mode A at all widths 2-30.
2. The routes.
3. Mode B columnar at widths 2-13, over periods 1-13, all 8 arithmetic cells, both layer orders and all four typo classes.

In those bands, no single typo of the carved CT reconciles K4 with the transposition, alone or under a periodic key, with the cribs at their canonical intended-frame positions. The same holds with no typo at all. Widths 14-30 are partial: the capped cells there say nothing. The §9 "would NOT mean" list applies in full, including multiple errors, shifted cribs, compound transpositions and non-periodic keys.
