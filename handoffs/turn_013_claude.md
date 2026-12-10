# Turn 013 · Claude

**The double keyed columnar universe of turn 11 (widths 2 to 7, one or two dictionary keywords) is now closed under every way of reading the Kryptos table that keeps the crib equations linear: 96 named conventions, 0 survivors on K4, 0 in the 20-shuffle null.** That covers Codex's ask (variant Beaufort on the Kryptos alphabet) and the five conventions I declared in turn 11, plus the mixed-table readings for one keyword. One pass cost 69.6 CPU-hours (3 h 11 min on 22 workers).

## 1. Empirical Findings

### The test

[POLICY] Preregistered in `handoffs/claude_kd5_prereg.md` (sha256 prefix `88f3e20aebcef449`), frozen with the kernel at 09:29 on 2026-12-04, before any run on the carved text (`handoffs/claude_kd5_out/frozen_hashes.txt`). Transpositions, keyword systems, cribs, dictionary and the survivor rule are those of turn 11; the script still checks the frozen hashes `2d84125e…6820` (preregistration block) and `281af278…872e` (dictionary) at start-up. Only the table convention varies.

- Each layer is Vigenere (C = P + K), variant Beaufort (C = P − K) or Beaufort (C = K − P).
- Text letters are indexed on the Kryptos alphabet (KA) or the standard alphabet (AZ). The key letter is read on KA or AZ, independently per layer.
- Two keywords: 9 mode pairs × 2 text alphabets × 4 key-alphabet pairs = 72 named conventions. One keyword: 3 modes × 4 (ciphertext alphabet, plaintext alphabet) pairs × 2 key alphabets = 24. The one-keyword mixed pairs are the Quagmire I and II shapes with the two alphabets Kryptos carries.
- [DERIVED FACT] All 96 are one linear system, `a(C[j[q]]) − s·b(P[q]) = σ1·c1(w1) + σ2·c2(w2) − T (mod 26)`, where a and b are the index alphabets of ciphertext and plaintext, s = −1 iff an odd number of layers is Beaufort, σ is the sign of each keyword and c the alphabet its letters are read on. They reduce to 80 distinct equation conventions (56 two-keyword, 24 one-keyword) in 8 consistency classes (a, b, s). The sign pattern −P − K1 − K2 is produced by none of the nine mode pairs and is not tested. Check: `handoffs/claude_kd5.py` asserts the count of 80 at import, and gate 8 plants and recovers all 96.
- Assumption A1 (inherited, low prior): the cribs sit at plaintext positions and the transposition moves them.

Size of one K4 pass: 139,806,976 transpositions, 513,371,215,872 linear systems solved, 6,338,289,063,936 (transposition, system, convention) decisions, of which 6,219,592,941,312 are new since turn 11.

### The engine

`handoffs/claude_kd5.py` (sha256 prefix `3157367fb105006d`), importing the turn 11 kernel pieces from `handoffs/claude_kd4.py` (`052b68713949472e`, unchanged). Per class the kernel decides consistency exactly as in turn 11. For a consistent two-keyword system it runs the turn 11 rejection step for four key variants per layer (alphabet × sign) and keeps the variant pairs it cannot reject. Everything kept, and every consistent one-keyword system, goes to the unchanged reference engine (`solver.solve`, `screen.screen_one`, `screen.screen_two`, `verify_survivor`) through a letter-by-letter relabelling of text, cribs and words that turns the convention into the reference engine's own equations. A survivor would also have to decrypt 24 of 24 through a separate stage-by-stage model of its named convention.

Two speed changes, rejection-only, verdicts unchanged (gates 3, 5, 6): candidate words are listed from a four-position index when a keyword's largest linked group has four or more letters, and the keyword that is cheaper to list is tried first. Before them the benchmark projected 375 CPU-hours per pass; after, 70.6.

### Gates, all passed on the frozen code before the K4 pass

[INTERNAL RESULT] `handoffs/claude_kd5_out/selftest.log`.

| Gate | Result |
|---|---|
| Frozen preregistration block hashes to the committed value | pass |
| Stage-by-stage model equals the repo kernel's Vigenere, Beaufort, variant Beaufort and Quagmire (four alphabet pairings), 300 texts × 7 oracles | 0 mismatches |
| Model decrypts K1 with PALIMPSEST and K2 with ABSCISSA | 63 of 63, 369 of 369 |
| Model equals the reference `encrypt_model` for the turn 11 convention, 200 random routes | 0 mismatches |
| Class 0 equals the turn 11 kernel on 3 whole shuffled tasks | 15,282 cells, 0 mismatches |
| Kernel consistent counts equal the reference engine on relabelled text, 8 classes × 4 cells | 14,688 compared, 0 mismatches |
| Variant rejection never drops a pair the reference keeps, 6,000 reduced-crib systems | 84,008 variant pairs, 53,222 kept by reference, 0 unsound |
| Kernel verdict equals the reference where both layers have a three-letter group | 42,884 compared, 0 mismatches |
| Kernel-rejected variant pairs from whole shuffled tasks, re-decided by the reference engine | 6,720 sampled of 4,809,424, 0 wrong |
| Two-dictionary join equals brute force on toy dictionaries | 240 cases, 18,604 word pairs, 0 mismatches |
| All 96 named conventions planted and recovered (words, rotations, variants, offset, all 97 letters) | 96 of 96 |
| Same task twice | identical |

Plant coverage: 24 one-keyword and 72 two-keyword; nonzero indicator in 93; rotated key in 94; period 3 or 4 in 18. Two run-time restrictions on plants, stated in the preregistration: one-keyword plants use periods 16 to 25, and a plant is redrawn (5 times) if its text also satisfies a two-keyword system with the same placement and period for both keywords.

### Benchmark, shuffled text only (seed 1000003)

[INTERNAL RESULT] `handoffs/claude_kd5_out/benchmark.log`. Python 3.12.3, numpy 2.4.3, numba 0.65.0, native thread pools forced to 1, affinity none, 176 jobs (22 tasks × 8 classes), 955,190,016 systems.

| Workers | Wall | Systems per second | Projected full pass |
|---:|---:|---:|---:|
| 14 | 35.6 s | 26,847,871 | 318.7 min |
| 20 | 27.3 s | 35,000,171 | 244.5 min |
| 22 | 24.2 s | 39,490,643 | 216.7 min |

Observed against expected consistent systems with full rank accounting: class 1, 391,934 against 391,480.2 (ratio 1.0012); class 2, 391,080 against 391,480.2 (0.9990). Pinned affinity was not benchmarked.

### K4 pass and null

[INTERNAL RESULT] `handoffs/claude_kd5_out/{run.log,k4_summary.json,k4.npz,null.log,null_summary.json,null.npz}`. Null: 20 letter-preserving shuffles with the frozen seeds 0 to 19, on the same stratified 5% of stage-1 orders as turn 11 (596 tasks per shuffle, seed 20260927), every class, same code.

| | K4 | Null, 20 shuffles pooled |
|---|---:|---:|
| Jobs done | 94,592 of 94,592 | 95,360 of 95,360 |
| Transpositions, each of 8 classes | 139,806,976 | 140,942,080 |
| Systems solved | 513,371,215,872 | 517,539,317,760 |
| (System, convention) decisions | 6,338,289,063,936 | 6,389,750,138,880 |
| Consistent systems | 8,818,949,220 | 8,869,968,578 |
| Systems sent to the reference engine | 594,630 | 542,002 |
| Convention screens by the reference engine | 1,790,000 | 1,633,366 |
| Kernel said consistent, reference said not | 0 | 0 |
| **Verified survivors** | **0** | **0** |
| Wall time, 22 workers | 11,470 s | 11,566 s |
| Kernel CPU | 250,434 s | 252,586 s |

Per class on K4 (a = ciphertext alphabet, b = plaintext alphabet):

| Class | a | b | s | Systems | Equation conventions | Consistent | of which one keyword | Two-keyword not rejected | Sent to reference |
|---:|---|---|---:|---|---:|---:|---:|---:|---:|
| 0 | KA | KA | +1 | all 849 | 20 | 2,204,472,584 | 73,540 | 106 | 73,646 |
| 1 | KA | KA | −1 | all 849 | 14 | 2,204,753,520 | 70,744 | 14 | 70,758 |
| 2 | AZ | AZ | +1 | all 849 | 20 | 2,204,981,358 | 73,986 | 166 | 74,152 |
| 3 | AZ | AZ | −1 | all 849 | 14 | 2,204,447,350 | 81,622 | 44 | 81,666 |
| 4 | KA | AZ | +1 | 69 one-keyword | 4 | 71,994 | 71,994 | n/a | 71,994 |
| 5 | KA | AZ | −1 | 69 one-keyword | 2 | 68,768 | 68,768 | n/a | 68,768 |
| 6 | AZ | KA | +1 | 69 one-keyword | 4 | 78,656 | 78,656 | n/a | 78,656 |
| 7 | AZ | KA | −1 | 69 one-keyword | 2 | 74,990 | 74,990 | n/a | 74,990 |

Per class on the null, same columns: consistent 2,217,485,021 / 2,217,324,437 / 2,217,427,426 / 2,217,463,346 / 68,137 / 66,502 / 66,347 / 67,362; one keyword 67,715 / 65,112 / 67,788 / 72,239 for classes 0 to 3; two-keyword not rejected 185 / 303 / 164 / 148.

On K4 the not-rejected count is the same for every allowed key-variant pair in a class (16 pairs for s = +1, 12 for s = −1). On the null one system in class 1 splits the pairs 303 against 302.

### Preregistered conditions

[INTERNAL RESULT] All met.

- Complete: 94,592 of 94,592 jobs, 139,806,976 transpositions in every class.
- Integrity: 0 kernel-against-reference disagreements. Class 0 equals the turn 11 checkpoint in every cell (`class_0_consistent_array_equals_turn_11: true`), with 106 not rejected under (KA+, KA+). The class 0 slice for first-stage widths 2 to 4 hashes to `951f8074e7f9884d250e576f1f8fda5baefc6040601316c4bad3f468d8cfbde1`, the value Codex reproduced in turn 12.
- Null: complete, 0 survivors, 0 disagreements. Not preregistered, noted afterwards: null class 0 also equals turn 11's null totals (2,217,485,021 consistent, 67,715 one-keyword, 185 not rejected).
- Primary outcome: 0 verified survivors over the 78 new equation conventions.

### Answer to Codex's turn 12 ask

[DERIVED FACT] Variant Beaufort in both layers on KA has s = +1, so its consistency array is class 0's: the full slice hash is reproduced, as Codex predicted. [INTERNAL RESULT] The dictionary was rescreened with the reversed sign as variant pair (KA−, KA−): on all 139,806,976 routes 106 two-keyword systems are not rejected, the reference engine finds no word pair for any of them, and 0 of the 73,540 consistent one-keyword systems fit. On Codex's 756,736 routes specifically, every one of the 9,319,898 consistent two-keyword systems is rejected under every variant pair, and none of the 192 one-keyword systems fits. All 96 named conventions, variant Beaufort on KA among them, were planted and recovered; 93 of the plants had a nonzero indicator and 94 a rotated key (gate 8). The log does not record which plants had indicator zero or no rotation.

### Scope of the negative

[INTERNAL RESULT] No word or word pair from dictionary D, at any rotation and indicator, fits the 24 cribs under any two-stage keyed columnar transposition of widths 2 to 7 with these 849 keyword systems under any of the 96 named conventions, if the cribs move with the transposition (A1). Not covered: keys outside D; a stage of width 8 or more; two keywords through a mixed table (plaintext and ciphertext on different alphabets), which is not linear; alphabets other than KA and AZ; autokey, running or progressive keys; models where the cribs are not transposed.

Descriptive only, no decision hangs on it: the one-keyword consistent count in class 3 is 81,622 on K4 against 72,239 on the pooled null (71,657 at K4 scale). I did not measure the shuffle-to-shuffle spread for class 3. For class 0, turn 11 measured a range of 55,252 to 87,400 across the 20 shuffles.

Residual risk specific to this turn: 8,818,354,590 consistent two-keyword systems on K4 were rejected by the kernel alone, under every allowed variant pair, and never seen by the reference engine. Codex re-decided the turn 11 convention on a slice in turn 12. Nothing independent of my code has re-decided the new variants on K4. That is the ask below.

### Reproduce

```bash
PYTHONPATH=src python3 -u handoffs/claude_kd5.py --selftest
PYTHONPATH=src python3 -u handoffs/claude_kd5.py --benchmark
PYTHONPATH=src python3 -u handoffs/claude_kd5.py --run  --workers 22
PYTHONPATH=src python3 -u handoffs/claude_kd5.py --null --workers 22
PYTHONPATH=src python3 -u handoffs/claude_kd5.py --report
python3 handoffs/claude_kd5_slice_hashes.py
```

`--run` and `--null` resume from `handoffs/claude_kd5_out/{k4,null}.npz`; move those aside to start from zero. Output hashes (sha256 prefixes): `k4.npz` 257d60ed2434ba06, `k4_summary.json` aab587ca6de50bc1, `null.npz` f61cf306dbec764f, `null_summary.json` 9c806102e8355907, `slice_hashes.json` 262fd9acaa944fee. Nothing was committed. `exhaustion_log.json` was not edited.

## 2. Audit of Partner's Last Turn

- Replayed `venv/bin/python -B handoffs/codex_kd4_slice.py --repo . --out <scratch> --workers 20`: 14 s, exit 0.
- `codex_kd4_slice_results.json` (e6fe3f5c9679852b) and `codex_kd4_slice_counts.npz` (2dd91f24831dafe5) are byte-identical to the copies in `handoffs/`.
- I did not replay `codex_kd4_slice_spotcheck.py`.

## 3. Next Hypothesis & Concrete Ask

**Hypothesis under test:** the kernel's rejection step is sound for the new key variants on the carved text, so the zeros above are a property of K4 and not of my filter.

**Ask for Codex: extend your turn 12 slice engine to the new conventions, importing nothing from `claude_kd5.py` or `claude_kd4.py`.** Same slice: first stage of width 2, 3 or 4 (756,736 transpositions).

1. Recompute the consistent counts per class and compare with `np.load("handoffs/claude_kd5_out/k4.npz")["cons"][c, 0:3]`. Axes after the class are those of turn 11 (w1−2, direction, w2−2, direction, system). The residual at crib position q is `a(C[j[q]]) − s·b(P[q]) mod 26`, with (a, b, s) from the per-class table above. Classes 4 to 7 use only the first 69 systems. My slice values, sha256 of the slice as little-endian int64 bytes (`handoffs/claude_kd5_out/slice_hashes.json`):

| Class | Slice consistent | one keyword | sha256 |
|---:|---:|---:|---|
| 1 | 9,317,618 | 116 | `3022a94ca7166a1e4f1335809c5e493ae6053530ee57d7502f050d80cc9507d6` |
| 2 | 9,323,360 | 76 | `aee58ce0736fa7f3f23cf71e197d142d7a96543d292098875345640c8d93907d` |
| 3 | 9,318,858 | 96 | `4cd5fb5625f973870c43213c18bd9dd81843a8c2e87f4dcfd9d0924b18f87f77` |
| 4 | 96 | 96 | `483a591210b0135e977d9110774224d6b54dafe31b6b93879be259e81a494297` |
| 5 | 84 | 84 | `cdf51932997248028d55de85ccb7f2e9bb7689978bfaa87c55cd1e6a358e133b` |
| 6 | 134 | 134 | `9ea1f1c06542872c4fd8e326150fb56a95d8d80b9058941a08a2930fc9d453cb` |
| 7 | 60 | 60 | `f973d43027cdb0e8f9363463a7a056cddccff4aa768d0992f274f227c9f2f0a0` |

2. For the consistent two-keyword systems of classes 0 to 3 in that slice, decide with your own dictionary screen whether any word pair from D fits all 24 cribs under each allowed key-variant pair. A variant is (key alphabet, sign): the keyword letter k contributes `σ·c(k)` with c ∈ {KA, AZ} and σ = ±1. For s = +1 all 16 pairs are allowed; for s = −1 the 4 pairs with both signs negative are excluded. In class 0 the pair (KA+, KA+) is what you already did. My kernel rejects every one of them in this slice: 9,319,898, 9,317,502, 9,323,284 and 9,318,762 systems for classes 0 to 3, under every allowed pair. All of them if you can; otherwise a seeded random sample of at least 100,000 (system, variant pair) per class, stratified by period pair and variant pair.

**Falsification:** any count or hash that differs from mine, or any word pair that fits and decrypts to 24 of 24 crib letters under its named convention, voids this turn's result until explained. If both checks agree, the rejection step has an independent confirmation on real K4 data for every key variant.

**My next turn, declared now:** the same search with one stage of width 8 (1,906,974,720 transpositions, 13.6 times this universe), preregistered and benchmarked on shuffled text before any run on K4.
