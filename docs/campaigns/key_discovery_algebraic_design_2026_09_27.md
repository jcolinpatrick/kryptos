# Key discovery by crib algebra under Sanborn's K1-K3 machinery (design v2, 2026-09-27)

**Status:** DESIGN v2. The design direction was approved by Colin on 2026-09-27. v1 was then revised after a three-lens adversarial review (mathematics, statistics, feasibility; one critical and about fifteen major findings, all adopted; see section 14). Nothing has been run on real K4. This v2 awaits Colin's review.

- Campaign id: E-KEYDISC-01.
- Script, to be built: `scripts/campaigns/f_key_discovery_algebraic_v1.py`.
- After review this document is the pre-registration. Its frozen constants (section 12) are copied into the script's `PREREG` block, and both are committed before the first real-K4 run.

## 1. Question and why it is decisive

[HYPOTHESIS] K4 uses the components Sanborn used for K1-K3: a Quagmire III keyword substitution over the KRYPTOS alphabet (K1, K2) and a grid-route transposition (K3), with one or two dictionary-word keys. Then, for any fixed transposition, the 24 cribs are linear equations mod 26 in the key letters. We solve them, read off the keys, and check them against a dictionary.

[DERIVED FACT] The false-survivor identity. Take a uniformly random ciphertext and one configuration (a transposition, placements and periods). The expected number of dictionary key tuples that match all 24 cribs is:

- one layer: `W_p / 26^23`;
- two layers: `W_p1 * W_p2 / 26^23`;

where W_p is the number of dictionary words of length p, multiplied by p1 (and p2) when all key rotations are screened (section 5, item 4). The value does not depend on how the cribs fall on the key residues. The reason:

- consistency has probability `26^-(24 - rank)`;
- a word tuple matches the determined letters with probability `26^-(rank + 1)`, net of the free shifts (one per connected component plus one global indicator offset).

Evidence:

- An exact algebraic derivation.
- Monte Carlo on random ciphertexts with reduced crib sets: observed/expected 0.99-1.01.
- Under the pre-registered letter-shuffle null, 0.56-1.58x the identity over 30 configurations.
- Junk dictionary subclasses: 0.53-3.2x.
- Scripts: `analysis_runs/key_discovery_map_2026_09_27/spec_review/` (local-only).

Consequences:

- Significance against the random-ciphertext null comes from the whole-search expectation E_total (section 7.3), not from assumptions A1-A3.
- A1-A3 govern POWER: whether the true model is inside the searched universe at all.
- They also govern INTERPRETATION: what a survivor or a zero means.

## 2. Provenance of the priors

- [PUBLIC FACT] K1 is Quagmire III over KRYPTOS with keyword PALIMPSEST; K2 is Quagmire III over KRYPTOS with ABSCISSA. Under the convention of section 4.1 both reproduce exactly: 63/63 and 369/369, via the kernel's quagmire functions and via the Code Room cylinder known-answer gate.
- [DERIVED FACT, kernel-checked] K3 is two unkeyed route reads. The plaintext is written in 8 rows of 42 and the columns are read bottom to top, left to right. The result is rewritten in 24 rows of 14 and read the same way. See `docs/k3_chart_layout_and_route_2026_09_19.md`. Re-verified 2026-09-27: 336/336.
- [POLICY] The Paradigm CTF gives NO prior, per Colin's directive reinstated 2026-09-27. No CTF structure and no CTF keyword register is weighted.
- [POLICY] Sanborn's reported "two systems" remark is Tier-3 hearsay. It motivates allowing two layers; it does not weight them.

## 3. Prior art (from code, 2026-09-27 map; re-verified during review)

These results are RE-COMPUTED here as independent cross-checks (gate G6), not skipped:

- [INTERNAL RESULT] Direct frame, one layer, the `KA/KA/+` sign: inconsistent on K4 at every period 1-26. The all-alphabet sweep `results/quagmire3_exact_sweep.json` (`scripts/crib_analysis/e_crib_70_quagmire3_exact_sweep.py`) contradicts p 1-22, 24 and 25 for any shared alphabet. The sign-specific p 1-26 statement was recomputed in review (`analysis_runs/key_discovery_map_2026_09_27/spec_review/specreview_math/`). Not registered in `exhaustion_log.json`.
- [INTERNAL RESULT] One `KA/KA/+` layer over a single columnar transposition, widths 2-10, every column order, 4 geometries: zero K4 consistent configurations at before p <= 24 and after p <= 22. The first non-zero counts are before p = 25: 34 and after p = 23: 566. These are consistency-only and were never word-screened. Source: `results/e_seethrough_beaufort_ka_columnar_01/arith_control_ledger.csv` (sha256 in section 12). Every one of its 1,872 `KA/KA/+` cells was recomputed in review with an independent gather, with 0 mismatches.
- [INTERNAL RESULT] Widths 11-13, periods 1-13, zero no-typo orders: `results/e_typo_matrix_transposition_01/modeB_stage*`.

Earlier K3-method-on-K4 scripts are partial or unreliable:

- `e_audit_06_k3_method_k4`: deprecated.
- `e_s_106_k3_outer_layer`: deprecated; models K3 as columnar + Vigenere, which does not match the verified route.
- `e_s_119_k3_grid_k4`: deprecated; K3-derived grid rotations on a padded 98-letter frame.
- `e_tableau_20_k3method_keywords`: pruned by the retracted "Bean-surviving periods" doctrine.
- `e_cfm_07_k3_rotational`: pure transposition on padded lengths.

None recovered keys algebraically or screened them against a dictionary.

The June and August Quagmire-over-columnar campaigns used a 366-word thematic key pool. They excluded same-alphabet stacks and non-coprime period pairs on arguments the map showed to be wrong. Their results are not reused.

## 4. Model

### 4.1 Alphabet and substitution

- KA = `KRYPTOSABCDEFGHIJLMNQUVWXZ`, and a letter's value is its KA index.
- Quagmire III under the K1/K2 convention (plaintext and ciphertext alphabets both KA): `c = p + KA(key letter) - KA(indicator) (mod 26)`. K1/K2 use indicator K, whose KA index is 0.
- A keyword k of length p is used periodically: `s(x) = KA(k[(x + phase) mod p])`, where x is the layer's key-index position (section 4.3). Phase 0 is the primary reading; rotations are screened as a labelled extension (section 5, item 4).
- Two layers: `c = p + s1(x1) + s2(x2) - T`, where `T = KA(ind1) + KA(ind2)`. Only the sum of the indicators is identifiable.
- Only the Vigenere-type sign is in scope.

### 4.2 Transposition families

A transposition is the map q -> j(q), from plaintext position q to ciphertext position j. Stages are built with the typo engine's `columnar_gather(seq, w, L, geometry)`: a read_cols stage j = columnar_gather(...) is used as the scatter map. That composition reproduces K3 (gate G3).

- **F0, identity (the direct frame).** Swept on K4, as a real cell and a control. Before and after placements coincide.
- **F1s, single-stage K3-style route.** Write row-major at width w (ragged last row), then read whole columns in identity (left to right) or reversed (right to left) order, each column read down or up. w in 2..96, 4 variants each: 380 distinct maps at L = 97.
- **F1u, two-stage unkeyed.** Stages as in F1s, with widths w1 and w2 in 2..96: 95^2 x 16 = 144,400 tuples, of which 143,038 composites are distinct at L = 97. K3 is (w1 = 42, up, identity) then (w2 = 14, up, identity).
- **F1k, two-stage keyed.** w1 and w2 in 2..7, every column order in each stage, direction in {down, up} per stage: 5,912^2 x 4 = 139,806,976 tuples.
- **F2, single keyed columnar.** The 4 typo-engine geometries (read_cols_down/up, fill_cols_down/up).
  - Widths 2-10: every column order (4,037,912 per geometry).
  - Widths 11-20: orders from dictionary D words of length w, with `seq = invert_perm(keyword_to_order(word, w))` (ties broken left to right, as in `keyword_to_order`). Deduplicated per (w, geometry).
- **Frame:** L = 97, cribs at the canonical CRIB_DICT positions 21-33 and 63-73, 0-indexed (A1).
- **Deduplication:** keyed per placement combination on the tuple of key-index maps and j, restricted to the crib positions. For "between" that tuple is (stage-1 map, j), never j alone, so distinct "between" models are never merged.

### 4.3 Placements

- **before:** the key index is q.
- **between:** F1u/F1k only; the key index is q's position after stage 1.
- **after:** the key index is j(q).

Layers are canonicalized: layer 1 is the earlier placement in the pipeline. For equal placements, p1 <= p2, and p1 = p2 counts once. Split placements are enumerated as unordered placement pairs, so no model is counted twice.

### 4.4 Periods

- One layer: p in 3..25.
- Two layers: p1, p2 in 3..15.
  - Same placement: p1 <= p2, INCLUDING p1 = p2 and p1 | p2. Their consistency equals one-layer consistency at p2, but two stacked words make a key that is generally not a word, so the two-word screen is still a distinct test.
  - Split placements: every (p1, p2).

No cell is skipped. Previously closed cells are recomputed and compared (G6).

### 4.5 Crib equations

For a crib (q, pt_q), let `d_q = KA(C[j(q)]) - KA(pt_q) (mod 26)`. The model requires, for some T in Z26:

- one layer: `KA(w[(x(q) + phase) mod p]) = d_q + T`;
- two layers: `KA(w1[(x1(q) + phase1) mod p1]) + KA(w2[(x2(q) + phase2) mod p2]) = d_q + T`.

## 5. Engine

1. **Entry point.** `run_sweep(ct, cribs, L, universe)` is the only code path used for K4, for the null, and for gates G1-G5 and G7.
2. **Consistency.** Solve the 24 equations exactly by union-find with Z/26 potentials. Reuse `bipartite_feasible` (`scripts/crib_analysis/f_stacked_and_nonperiodic_ceiling.py:148`, algebra verified in review: 400/400 against exhaustive search), extended with the KRYPTOS/KRYPTOS cell. One layer reduces to agreement within each residue. For every configuration record rank r, checks = 24 - r, and the component count C.
3. **Key extraction.** The screen's freedom is exactly:
   - one coupled shift per connected component (+u on layer 1, -u on layer 2);
   - one global offset T.
   Residues that no crib touches are wildcards. Word tuples are deduplicated over indicator splits. Review simulation confirmed this freedom equals the exact direct count (0 mismatches over 9,000 trials, C = 1..5). Both wrong readings fail: component shifts only (drops true keys whenever T != 0), and independent per-layer shifts (over-accepts by about 26^(C-1)).
4. **Screen.** A configuration SURVIVES iff it is consistent and some word tuple from D (item 5), at some rotation, satisfies section 4.5 for all 24 cribs. There is NO minimum-constrained-letters rule. Every matching tuple is counted, and up to 200 examples per cell are stored. The rotation and tier labels are in section 6.2.
5. **Dictionary D.** Frozen by the assembly rule and hashes in section 12:
   - english.txt, plus the thematic lists, plus the 16 LORE words, plus {KRYPTOS, PALIMPSEST, ABSCISSA};
   - 1,018,674 words, of which 125 motivated words are not in english.txt. KRYPTOS is one of them.
   The motivated sub-list M (847 words) defines the PRIMARY tier.
6. **Verification.** Every survivor is decrypted with a path independent of `columnar_gather`: the kernel's `columnar_perm`, composed with an explicit per-column reversal for "up" and with the inverse for "fill", unit-tested equal to `columnar_gather` and to the K3 route (gate G8). Then assert 24/24 cribs, and score with `e_typo_matrix_transposition_01.language_gate` (the quadgram table's sha256 is in section 12).
7. **Screen implementation.** It must be an indexed exact screen, for example a pair-difference or bitset prefilter shared read-only via fork or shared_memory, and never a per-subset index. Memory budget: at most 4 GB shared plus at most 300 MB private per worker. It must equal the naive screen (gate G5). No search caps exist, so no cell can be CAPPED; wall-time is handled only by checkpoint/resume.

## 6. Cells, statuses and labels

### 6.1 Cells

A cell is (family, width or width-pair, geometry or direction set, placement combination, period tuple). Coverage ledger fields:

- K4 configuration count;
- n_consistent;
- the expected consistent count under a random ciphertext: the sum of 26^-checks;
- n_survivors;
- n_word_tuples;
- the null status (section 7.1);
- the cell's analytic false-survivor expectation.

A zero K4 survivor count in a completed cell is an exact negative within D, A1-A3, and the stated rotation handling.

### 6.2 Per-survivor labels (not survival criteria)

- **Tier:** PRIMARY if every word is in M, otherwise EXPLORATORY (english.txt-only word).
- **Phase:** PHASE0, or ROTATED(phase).
- **Key identification:** with r_i the constrained letters of layer i, compute E_spur, the expected number of spurious D matches:
  - one layer: `E_spur = W_p * rot * 26^-(r - 1)`;
  - two layers, joint: `E_spur = W_p1 * rot1 * W_p2 * rot2 * 26^-(n1 + n2 - C - 1)`, where n_i is layer i's constrained letters and C the number of components;
  - two layers, per layer: `E_spur_i = W_p_i * rot_i * 26^-(sum over components c of max(a_ic - 1, 0))`, where a_ic is the number of layer-i residues in component c.
  The survivor is KEY_IDENTIFIED iff the joint E_spur <= 0.01, otherwise CONFIG_CONSISTENT_KEY_UNDERDETERMINED. Each layer is also labelled individually identified iff E_spur_i <= 0.01. For key lengths <= 5 the dictionary gives almost no identification, and the evidence is consistency alone.

### 6.3 Consistency-excess channel

A second discovery channel, independent of D.

- A configuration is CONSISTENCY_SIGNIFICANT when it is consistent with `n_cell_configs x 26^-checks <= 1e-3`. The whole such configuration is stored.
- A cell is flagged CONSISTENCY_EXCESS when n_consistent exceeds the Poisson 99.9% upper bound of its expected consistent count.
- Both flags go to red-team review, even with no dictionary key.

## 7. Statistics (pre-registered)

### 7.1 The null is a bug detector, not a significance test

The analytic false-survivor rate is below 1e-12 per cell. A shuffle null therefore cannot discriminate; it can only expose engine bugs. It is run as such.

- **Null.** 20 letter-preserving shuffles (seeds 0-19, `random.Random(seed).shuffle`), through `run_sweep` with an identical universe.
- **Statuses:**
  - NULL_CLEAN: all 20 runs are present and completed, with zero survivors and zero verification failures.
  - NULL_SURVIVOR: any null survivor or null verification failure. This is BUG_SUSPECT and halts the phase for audit; it is never absorbed as "underdetermined".
  - NULL_NOT_RUN.
- **Scope:**
  - A full null for F0, F1s and F1u.
  - For F2 and F1k, the null runs on every cell with a K4 survivor or a CONSISTENCY_EXCESS flag, plus a canary subsample: `random.Random(20260927).sample(sorted(cell_ids), math.ceil(0.05 * n_cells))`.
  - F2 is in the subsample group because its full null alone is about 1e11 solves.

### 7.2 Promotion to red-team

All of:

- a verified survivor (24/24 through the independent path);
- the survivor's cell is NULL_CLEAN; its full null is run if it was not already;
- `language_gate` passes: mean quadgram >= -5.40 over the non-crib maximal runs, with no crib-paste exposure (verified in review).

PRIMARY and EXPLORATORY tiers are reported on separate verdict lines. A promoted candidate is never called "solved". A submission to the Paradigm oracle comes only after red-team review.

### 7.3 Whole-search multiplicity

The script computes, from its own task list and the frozen W table:

- `E_total = sum over enumerated configurations of prod_i (W_{p_i} x rot_i) x 26^-23`;
- the analogous `E_cons_total` for the consistency channel.

Both are reported per phase and for the campaign. Pre-declared reading: a survivor is not attributable to chance under the random-ciphertext null iff `E_total <= 1e-6`.

## 8. Validation gates (all must pass before real-K4 contact; all run through `run_sweep`)

- **G1 (K1).** F0, one layer, ct = K1 ciphertext, L = 63, cribs = K1 plaintext at positions 21-33 and 40-50 (frozen; 24 positions). The engine must return PALIMPSEST, PHASE0, KEY_IDENTIFIED.
- **G2 (K2).** F0, one layer, ct = K2 ciphertext, L = 369, cribs = K2 plaintext at positions 21-33 and 63-73. The engine must return ABSCISSA, PHASE0, KEY_IDENTIFIED.
- **G3 (K3).** F1u (42, up, identity) then (14, up, identity) maps K3's plaintext to K3's ciphertext exactly (336). Plus ragged-L unit tests at L = 97: each F1 stage equals the independent path of G8 for every width 2..96 and variant.
- **G4 (planted).** A frozen seed list of plants, each recovered by sweeping its planted cell or a declared slice containing it. The plants cover:
  - every family and every placement kind;
  - periods 3 and 4, and a two-layer pair containing 3 or 4;
  - two-layer systems with C >= 2 components and with untouched (wildcard) residues;
  - non-K indicators on both layers, with T != 0;
  - a rotated-phase key;
  - an F1 route whose cribs touch fewer than 5 residues.
- **G5 (screen correctness and the identity).**
  - Run on planted ciphertexts, and on reduced-crib subsets of k cribs where k is chosen so that the per-configuration expectation `W1 (x W2) x 26^-(k - 1)` is between 1 and 100.
  - Use a frozen sub-dictionary: 2,000 words per length, plus the planted words.
  - The frozen sample list spans one and two layers, every placement kind, C = 1 to >= 4, and wildcard cells.
  - Required: indexed screen == naive screen on every input, and observed/expected inside the Poisson 99.9% interval. Otherwise halt.
- **G6 (cross-check).** For F2 widths 2-10, one layer, every (width, geometry, placement, p in 3..25), the consistency counts (column orders, no deduplication) must exactly equal the H-A `KA/KA/+` ledger, INCLUDING the non-zero cells (before p = 25; after p >= 23). Also: F0 one layer is inconsistent at every p 3..25, and the typo-engine zero at widths 11-13, p 3-13.
- **G7 (determinism).** Null seeds reproduce, and checkpoint/resume gives identical results.
- **G8 (conventions).**
  - The dictionary-order inversion matches the kernel's `columnar_perm` for fill_cols_down.
  - The independent verification path equals `columnar_gather` in all 4 geometries and on ragged L.
  - The K1/K2 sign reproduces through the kernel quagmire functions.

## 9. Compute and phasing

- **Phase order:**
  1. F0 + F1s + F1u (cheap; full null);
  2. F2 at widths 2-10 (includes the G6 cells);
  3. F2 dictionary orders at widths 11-20;
  4. F1k.
- **Benchmark before each phase.** Each phase is first benchmarked on a shuffled ciphertext (never real K4). The benchmark reports projected SOLVES and SCREEN CALLS separately, lists the rank-24 cells (consistent for every transposition, so the screen runs on all of them), and states the phase's E_total.
- **No staging for cost.** [POLICY] The phases are an ordering, not a trim: compute is not treated as an expense. The review estimated F1k at about 1.09e11 solves on K4. If a benchmark projects a phase at more than 30 days of wall time, the decision returns to Colin with the numbers. Scope is never cut silently.
- **Parallelism.** A ProcessPoolExecutor over blocks, where a block is (family, w1, w2, stage-1 order range, direction pair) sized to at least about 1 s of work. There is no per-candidate scheduling. Checkpoint/resume with a JSONL keyed by block id; clean SIGINT/SIGTERM handling; the org-policy flags.
- **Worker count.** Benchmarked for this workload at 14 (NUMA-pinned), 20 and 28 before phase 2.

## 10. What results mean, and what is not covered

- **A zero:** no configuration in the enumerated universe has D-word keys, at the phase 0 or rotated reading, consistent with the cribs. It is scoped to D, A1-A3, L = 97, and the listed families, placements and periods. The consistency channel separately reports whether any configuration is consistent at high check counts.
- **A survivor or flag:** red-team first. Nothing is claimed before kernel verification, the null, the language gate and review.
- **Not covered:**
  - keys outside D (phrases, non-words, foreign or proper words absent from D);
  - padded frames, null masks, and plaintext lengths other than 97;
  - non-periodic or running keys;
  - Hill ciphers, three or more layers, AZ alphabets and Beaufort-type signs;
  - route families beyond F1 (rail fence, spirals, Myszkowski);
  - keyed F1 stages wider than 7;
  - F2 widths above 20, and F2 widths 11-20 in orders not derived from a D word.

## 11. Stop rule, deviations and outputs

- **Completion.** The campaign is complete when every block in the universe hash is checkpointed. A promoted survivor does not stop the enumeration.
- **Halts.** A NULL_SURVIVOR, any verification failure, or any G5 band violation halts the phase for audit.
- **Deviations.** A PREREG mismatch refuses a real-K4 run unless `--allow-prereg-deviation` is given, which stamps the run EXPLORATORY and disables promotion. Every amendment is dated in this document and committed before the affected cells run.
- **Universe hash.** SHA-256 over the PREREG block plus the ordered block list, recorded in every output.
- **Outputs:** `results/e_keydisc_01/<run_id>/`:
  - `results.json`: prereg, universe_hash, E_total and E_cons_total per phase, gate results, survivors with labels, consistency-significant configurations, null statuses;
  - `coverage_ledger.csv`: section 6.1 fields;
  - `summary.md`;
  - `checkpoint.jsonl`.
- **Registration debt**, cleared in the same change; each item is verified before editing:
  - register `f_quagmire_iii_outer_columnar_inner_2026_06_17`, the `e_crib_70` exact sweep, and the `f_stacked_and_nonperiodic_ceiling` run;
  - update the typo engine entry's `last_run`;
  - rescope the `attainable_crib_ceiling.py` stacked reading so that 'escapes / 24 is common' applies only to pairs whose exact rank is below 24.

## 12. Frozen constants

| Constant | Value |
|---|---|
| Alphabet / convention | KA; Quagmire III, `c = p + KA(key) - KA(ind)`; Vigenere-type sign; free global offset T |
| Length / cribs | L = 97; CRIB_DICT 21-33, 63-73 (A1) |
| Periods | one layer 3..25; two layers 3..15, same placement p1 <= p2 (divisors and equal included), split all pairs |
| Placements | before, between (F1u/F1k), after; canonical layer order; unordered split pairs |
| Families | F0; F1s w 2..96 (380 maps); F1u w 2..96 (144,400 tuples); F1k w 2..7 (139,806,976 tuples); F2 4 geometries, all orders w 2..10, D-word orders w 11..20 |
| Rotations | all p rotations screened; PHASE0 primary, ROTATED labelled |
| Dictionary D | rule: for each source, strip text after '#' (thematic lists only), split on whitespace and commas, uppercase, keep ^[A-Z]{3,25}$; union of english.txt, thematic v1, thematic v2, the 16 LORE words, and {KRYPTOS, PALIMPSEST, ABSCISSA}; serialize as sorted unique words joined by newline |
| D | 1,018,674 words; sha256 `281af278ca1d71f3ce9500426b26c19d152a14852ad17649c540f0df26e6872e` |
| M (PRIMARY tier) | 847 words; sha256 `8504d88c01e0696011374070fb2e4d11acab0df7d75df1b62e497aaf3cfb7591` |
| Component hashes | english.txt `6e21129efbbfce674fa68e463d92765c3b4ddff5cd2d8bd015fbfc0b8784a30b`; thematic_keywords.txt `9530a475b5497dfe68931a7be4d4f1a1865267050778327fe1dad8a998e6305a`; thematic_keywords_v2.txt `8a31fbd5a484a681f87d048fa6cbbcd3afb6b7d02aa85eaf5400db216ef03b9b` |
| LORE words | LODESTONE MERIDIAN LATITUDE LONGITUDE MAGNETIC COMPASS SHADOW LUCID NUANCE IQLUSION UNDERGROUND PALIMPSEST ABSCISSA GIRASOL INVISIBLE ILLUSION (source: `scripts/_infra/released_length_q3_universe.py:29`) |
| W table (D) | 3:7825 4:21446 5:41309 6:74209 7:106586 8:128736 9:135880 10:127664 11:106971 12:83888 13:62310 14:44551 15:30469 16:19678 17:12445 18:7450 19:4419 20:2545 21:168 22:74 23:31 24:12 25:8 |
| G6 reference ledger | `results/e_seethrough_beaufort_ka_columnar_01/arith_control_ledger.csv` sha256 `258af3b1d2f57989c298a48008ee32c3867181d32d85a63cd7a7d1b5b886fbcc` |
| Language gate | `e_typo_matrix_transposition_01.language_gate`, floor -5.40; `data/english_quadgrams.json` sha256 `fcd82bc26db56042fa1f69899030d99431f33509892f166f37f11d0061ed5372` |
| Null | 20 shuffles, seeds 0-19; full for F0/F1s/F1u; survivor/flag cells + 5% canary for F2/F1k (seed 20260927, sorted cell ids) |
| Key identification | KEY_IDENTIFIED iff E_spur <= 0.01 |
| Consistency channel | configuration flag at `n_cell_configs x 26^-checks <= 1e-3`; cell flag above the Poisson 99.9% bound |
| Multiplicity reading | not chance iff E_total <= 1e-6 |
| Examples per cell | 200 stored; all counts exact |
| K1/K2 gate cribs | K1: positions 21-33 and 40-50 (L = 63); K2: 21-33 and 63-73 (L = 369) |

**Assumptions:**
- **A1.** The crib positions lie in the intended-plaintext frame, and the plaintext length is 97.
- **A2.** Each key is a single D word used periodically (phase 0 primary, rotations labelled).
- **A3.** Each substitution layer uses the K1/K2 Quagmire III convention.

## 13. Deliverables

- The script and tests (G1-G8 as pytest where feasible), with G4/G5 frozen seed and sample lists in the test data.
- The results directory and an `exhaustion_log.json` entry.
- The committed pre-registration: this document plus the PREREG block.
- The registration-debt fixes of section 11.

## 14. Review record (v1 to v2)

Adversarial review on 2026-09-27, three lenses. Evidence: `analysis_runs/key_discovery_map_2026_09_27/spec_review/`. Every finding was adopted:

- **v1's minimum of 5 constrained letters (critical).** It made periods 3-4 unfindable and discarded the most over-determined configurations. Removed; replaced by the E_spur label and the consistency channel.
- **Equal or dividing same-placement periods.** They had been excluded as "collapsing to one layer", which is wrong for dictionary keys. Now included.
- **G1's crib positions.** They lay outside K1's 63 letters. Now frozen.
- **The screen's freedom.** Now pinned: coupled component shifts plus a global T.
- **Gates that could not fail.** G5 and G6 had been vacuous (empty-set equality); they now use planted and reduced-crib inputs and exact ledger equality including non-zero cells.
- **Single-stage routes.** They were uncovered at most widths 11-48. Added as F1s.
- **The keyword-order inversion.** A convention trap between `keyword_to_order` and `columnar_gather`. Now pinned, and tested in G8.
- **Verification independence.** The verification path was not independent of the sweep. Now specified.
- **Key phase.** The phase-0 assumption was implicit. Now stated, and rotations screened.
- **The null.** Reframed as a bug detector.
- **Pre-registration completeness.** Added the whole-search E_total, the stop and deviation rules, and frozen hashes for every input.
- **The skip rule.** Dropped: G6 recomputes those cells exactly anyway, which also removes the dependence on an untracked CSV at run time.
- **Prior-art wording.** Corrected: e_crib_70's scope, e_s_119, and the provenance of the H-A reproduction.

## 15. Amendments

- **A1 (2026-09-27, before any K4 contact).** Cell granularity for F1s and F1u aggregates over widths. The cell is (family, order/direction variant tuple, placement combination, period tuple), and widths are recorded in every survivor and flag. Reason: per-width F1u cells would give about 3e7 ledger rows. All other families keep the section 6.1 granularity. E_total and counts are unaffected; the only effect is on per-cell Poisson flags and canary units.
- **A2 (2026-09-27, before any K4 contact).** Deduplication (section 4.2) is exact within each block and not across blocks. E_total therefore counts, conservatively, any cross-block duplicate systems.
- **A3 (2026-09-27, before any K4 contact).** Gate G5's statistical check is split. The Poisson 99.9% band is applied to trials whose crib residues are sampled without replacement, using sub-dictionaries that are seeded random samples of aperiodic words (seed 20261001+p), where matches are near-independent. Structure-independence (with-replacement residues, C = 1..>=4, rank collapse) is tested as a mean identity: |mean - mu| <= 4 s/sqrt(n). Reason: rank collapse and sorted-prefix word lists both make per-trial counts overdispersed, so a Poisson band is the wrong test there. The identity's mean, on which the significance claim rests, is unchanged.
- **Disclosure (2026-09-27).** Before the pre-registration commit, two unit tests inadvertently ran `run_sweep`/`run_phase` on the real K4 CT: Task 8's original dedupe test, and Task 11's runner tests (tiny universe, 30-word dictionary, outputs in pytest temp dirs, never inspected). Both now use shuffled text. The PREREG constants and spec v2 had already been committed, so no threshold or design choice was informed by this contact.
- **Erratum (2026-09-28, final review; appended, frozen text above unchanged; no value changes).**
  - *Labels.* The amendments above are renamed **Am1, Am2 and Am3**. The labels A1-A3 in sections 6.1 and 10 ("an exact negative within D, A1-A3") mean the section 12 **Assumptions**, never these amendments.
  - *Stamps.* The words "before any K4 contact" are corrected as follows. They stay in the entries above only because the frozen text is not rewritten.
    - Am1 and Am2: their text was fixed in the plan commit 33c215e1 (2026-09-27 20:36 -0400), before any K4 contact. It was written into this document at 94740d00 (2026-09-28 00:12 -0400), after the contact the Disclosure describes.
    - Am3: its stamp is false. It comes from controller ruling R-G5, made during Task 10. That was after Task 8's inadvertent real-K4 test contact at 527eb9f3 (2026-09-27 22:12 -0400).
    - Am3 concerns only gate G5, which runs on planted and shuffled inputs. The contact's outputs were never inspected, so the contact did not inform it.
- **E2 (2026-09-28, after phase 1; documentation and reporting only, no rule or threshold change).**
  - (i) Section 1 prose: the word-tuple match probability is 26^-(rank - 1), not 26^-(rank + 1); the code was always correct.
  - (ii) G5 as implemented is a pytest gate on synthetic equations at the screen level, with 40-word sub-dictionaries and no placement kinds. Placements and build_equations are covered through run_sweep by G4.
  - (iii) FR-12: Poisson quantiles are now computed via the regularized incomplete gamma function. They are exact up to float64 rounding: they equal a 50-digit mpmath reference at 12 pinned phase-4-scale points (mu 1e7 to 2.5e7), and they equal the old loop wherever the old loop is a usable oracle (mu <= 1e4). The residual float64 error is about 5e-11 in the CDF at mu ~ 2.5e7, so a bound can differ by one count only when the true CDF lies within about 1e-10 of the quantile. Every phase-1 bound is unchanged: all 15,286 were recomputed, and the 62 excess cells are identical.
  - (iv) Null records now keep per-cell n_consistent, so each phase reports excess_null_calibration: K4's CONSISTENCY_EXCESS count against its null. This is reporting only. Phase 1's null predates this; its 62 excess cells are calibrated by an EXPLORATORY 5-shuffle run (/data/kryptos/results/e_keydisc_01/phase1_excess_null).
- **E3 (2026-09-28, after phase 1 and an adversarial comparison with prior campaigns; documentation only, no rule, threshold or universe change).**
  - (i) Phase-1 flag review (section 6.3). The single CONSISTENCY_SIGNIFICANT configuration is F1u (w 73, identity, up) then (w 89, identity, down), after:7 + after:13, rank 19, 5 checks. It is chance-level: E_cons_total = 0.646 gives P(at least 1) = 0.48, and 2 of the 5 exploratory shuffles (seeds 2003, 2004) also flagged one. Its geometry is two 2-row grids, not a hand-plausible K3 analogue. No action.
  - (ii) A result that holds for any key. Over F0/F1s/F1u, the phase-1 ledger has zero configurations consistent for ANY key letters at one-layer p <= 20 (first consistent at p = 21: 2 raw) and at two-layer p1 + p2 <= 18 (60,719,869 raw; first consistent at p1 + p2 = 20: 1 raw). This covers every {8, 10} pair, the lengths of ABSCISSA and PALIMPSEST. It does not depend on D.
  - (iii) Where D can discriminate. Only 3,122,677 of phase 1's 122,746,574 raw configurations (2.54%) were consistent and reached the dictionary screen. D has 293 words of length 21-25, all technical terms; M has none (its longest word has 19 letters). 8.2% of ordered M x M pairs with both lengths 3-15 reach p1 + p2 >= 21. From phase 2 on, each phase report states the dictionary-dependent fraction per band.
  - (iv) Risk statement for A1. A1 anchors the cribs in the intended-plaintext frame and lets their carved positions move under the transposition. The public clues name carved letters at carved positions (for example NYPVTT at 64-69 decoding to BERLIN). Read literally, full decryption must leave those 24 positions in place. The key at them then equals the direct-frame values, which rule out this campaign's key model at every period 1-26 (G6 for F0 at p 3-25; e_crib_70). So the literal reading and every F1/F2 model of this campaign cannot both hold. The verbatim clue wording is not stored in this repo. Every negative of this campaign is conditional on A1.
  - (v) Record corrections.
    - The pre-registration commit 50f60caf says "no K4 contact before this commit". The Disclosure above contradicts that (Task 8's contact at 527eb9f3); the Disclosure is the accurate record.
    - Gate G4 plants go through run_sweep with hand-picked transpositions, and the CLI plant uses F0. No test recovers a plant end to end through run_phase / iter_block for F1s, F1u, F2 or F1k; the iter_block tests check counts only. Phase 2's G6 equality with the independent H-A ledger covers its one-layer consistency end to end. An end-to-end planted-recovery test for every family is owed before phase 4.
