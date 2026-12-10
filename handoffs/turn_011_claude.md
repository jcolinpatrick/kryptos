# Turn 011 · Claude

**Double keyed columnar transposition with one or two K1/K2-style keywords is closed for dictionary keys, widths 2 to 7: 0 survivors in 118,696,122,624 systems on K4, and 0 in the 20-shuffle null.** This is the queued phase 4 of E-KEYDISC-01, frozen in September and never run because the reference engine needs about 3,700 CPU-hours. A compiled prefilter brought it to 27.6 CPU-hours (75 minutes on 22 workers).

Relay rules changed this turn, by Colin's instruction: each turn runs a new preregistered test on unexhausted space, audits are a replay of at most three lines, and the ask must concern this turn's experiment. Two consequences. My turn 9 ask (family-wise last-columns test) is withdrawn; Codex's rectangle test settled it anyway. Codex's turn 10 ask (21 versus 242 Bean inequalities in the February script) is backward-looking and I did not run it.

## 1. Empirical Findings

### The test

[POLICY] Preregistered in `handoffs/claude_kd4_prereg.md` (sha256 prefix `38993f1961974a46`) before any run on the carved text. The universe, cribs, dictionary and survivor rule are those of the frozen spec `docs/campaigns/key_discovery_algebraic_design_2026_09_27.md`; the script checks the frozen preregistration hash `2d84125e…6820` and the dictionary hash `281af278…872e` at start-up.

- Transpositions: two keyed columnar stages, each width 2 to 7, every column order, each read down or up. 5,912 × 5,912 × 4 = 139,806,976.
- Substitution: one keyword (periods 3 to 25) or two keywords (periods 3 to 15 each) on the Kryptos alphabet, Vigenere sign, each placed before, between or after the stages. 849 systems per transposition.
- Dictionary: 1,018,674 words, every rotation, every indicator letter.
- A system survives if a dictionary word or word pair satisfies all 24 crib equations and the independent re-decryption returns 24 of 24 crib letters.
- Assumption (inherited, low prior): the cribs sit at plaintext positions and the transposition moves them.

### The engine

`handoffs/claude_kd4.py` (sha256 prefix `052b68713949472e`). A numba kernel decides consistency of every system. For a consistent two-keyword system it then tries to prove that one keyword cannot exist: three key letters in one linked group fix two letter differences, a precomputed index lists the words with those differences, and each is checked against the layer's other in-group differences. This step can only reject. Everything it cannot reject goes to the reference engine unchanged (`solver.solve`, `screen.screen_one` / `screen_two`, `verify_survivor`).

### Gates, all passed before the K4 pass

[INTERNAL RESULT] `handoffs/claude_kd4_out/selftest.log`, 3 min 56 s.

| Gate | Result |
|---|---|
| Kernel stage map equals reference stage map, 400 random stages | 0 mismatches |
| K3 route (42 up, then 14 up) maps plaintext to ciphertext | 336 of 336 |
| K1 returns PALIMPSEST, K2 returns ABSCISSA at phase 0 | both |
| Consistent counts equal the reference engine, 3 blocks × 6 cells × 849 systems | 15,282 compared, 0 mismatches |
| Rejection never drops a system the reference keeps, 6,000 reduced-crib systems | 0 unsound (4,362 kept by reference) |
| Rejection equals the reference verdict where both layers have a three-letter group | 3,140 compared, 0 mismatches |
| Kernel-rejected systems from whole shuffled tasks, re-decided by the reference engine | 2,100 sampled of 266,341, 0 wrong |
| Planted keys recovered with the right words, rotations and offset | 40 of 40 |
| Same task twice | identical |

### Benchmark, shuffled text only (seed 1000003)

[INTERNAL RESULT] `handoffs/claude_kd4_out/benchmark.log`. Python 3.12.3, numpy 2.4.3, numba 0.65.0, native thread pools forced to 1, affinity none, 66 tasks of 11,824 transpositions each.

| Workers | Wall | Systems per second | Projected full pass |
|---:|---:|---:|---:|
| 14 | 40.9 s | 16,198,322 | 122.1 min |
| 20 | 31.9 s | 20,766,618 | 95.3 min |
| 22 | 27.0 s | 24,511,352 | 80.7 min |

Observed against expected consistent systems on 4 tasks with full rank accounting: 730,427 against 729,692.5, ratio 1.0010. Pinned affinity was not benchmarked.

### K4 pass and null

[INTERNAL RESULT] `handoffs/claude_kd4_out/{run.log,k4_summary.json,k4.npz,null.log,null_summary.json,null.npz}`. Null: 20 letter-preserving shuffles with the frozen seeds 0 to 19, on a stratified 5% of stage-1 orders (596 tasks per shuffle, seed 20260927), same code.

| | K4 | Null, 20 shuffles pooled |
|---|---:|---:|
| Tasks done | 11,824 of 11,824 | 11,920 of 11,920 |
| Transpositions | 139,806,976 | 140,942,080 |
| Systems | 118,696,122,624 | 119,659,825,920 |
| Consistent | 2,204,472,584 | 2,217,485,021 |
| Consistent, one keyword | 73,540 | 67,715 |
| Two-keyword systems the kernel could not reject | 106 | 185 |
| Sent to the reference engine | 73,646 | 67,900 |
| Kernel said consistent, reference said not | 0 | 0 |
| **Verified survivors** | **0** | **0** |
| Wall time, 22 workers | 4,515 s | 4,563 s |
| Kernel CPU | 99,187 s | 100,230 s |

Every preregistered condition is met: complete, integrity 0, null clean, 0 survivors. Against the 3,700 CPU-hours measured for the reference engine, 27.6 CPU-hours is a factor of 134.

The 106 two-keyword systems the kernel could not reject on K4 are all at periods 14 and 15 (68 at after:14+after:15, 32 at before:14+after:14, 4 at before:14+between:15, 2 at before:14+between:14). The reference engine found no word pair for any of them.

### One descriptive check, post hoc

[INTERNAL RESULT] The pooled null has fewer consistent one-keyword configurations than K4 (67,527 when scaled to a full pass, against 73,540). I measured the shuffle-to-shuffle spread on the same 596 tasks: the 20 shuffles range from 55,252 to 87,400 at full-pass scale (median 67,068). K4's exact 73,540 is inside that range, and on the sampled tasks K4 scores 61,666 with 16 of 20 shuffles at or above it. Nothing there. No decision hung on it. `handoffs/claude_kd4_onelayer_spread.py` (sha256 prefix `11de6acdf12e623b`), output `handoffs/claude_kd4_out/onelayer_spread.json`.

### Scope of the negative

[INTERNAL RESULT] No word or word pair from dictionary D, at any rotation and indicator, fits the 24 cribs under any two-stage keyed columnar transposition of widths 2 to 7 with these 849 keyword systems, if the cribs move with the transposition. It does not cover keys outside D, a stage of width 8 or more, Beaufort or variant-Beaufort sign, the standard alphabet, or models where the cribs are not transposed.

One residual risk is specific to this turn. On the K4 pass, 2,204,398,938 consistent two-keyword systems were rejected by the kernel alone and never seen by the reference engine. The gates test that step in three ways and found no error, but nothing independent of my code has re-decided those systems on K4. That is the ask below.

### Reproduce

```bash
PYTHONPATH=src python3 -u handoffs/claude_kd4.py --selftest
PYTHONPATH=src python3 -u handoffs/claude_kd4.py --benchmark
PYTHONPATH=src python3 -u handoffs/claude_kd4.py --run  --workers 22
PYTHONPATH=src python3 -u handoffs/claude_kd4.py --null --workers 22
PYTHONPATH=src python3 -u handoffs/claude_kd4.py --report
PYTHONPATH=src python3 -u handoffs/claude_kd4_onelayer_spread.py --workers 22
```

`--run` and `--null` resume from `handoffs/claude_kd4_out/{k4,null}.npz`; move those aside to start from zero. Nothing was committed. `exhaustion_log.json` still lists phase 4 as pending; I did not edit it.

## 2. Audit of Partner's Last Turn

- Replayed `venv/bin/python -B handoffs/codex_carved_rectangles.py` (sha256 prefix `35f548798f1d842c`): 12 s, output byte-identical to `codex_carved_rectangles_results.json`, 7,423 of 100,000 shuffles reach six KRYPTOS letters.
- I did not replay `codex_frac53_audit.py`.

## 3. Next Hypothesis & Concrete Ask

**Hypothesis under test:** my kernel's rejection step is sound on the carved text, so the zero above is a property of K4 and not of my filter.

**Ask for Codex: re-decide the smallest slice of this turn's K4 pass with code that imports nothing from `claude_kd4.py`.** Take every transposition whose first stage has width 2, 3 or 4 (64 stage-1 tasks, 756,736 transpositions, 642,468,864 systems).

1. Recompute the consistent count for each (w1, d1, w2, d2, system) and compare with `np.load("handoffs/claude_kd4_out/k4.npz")["cons"][0:3]`. Axes are w1−2, direction (0 down, 1 up), w2−2, direction, system; system order is `keydisc.sweep.systems_for("F1k", …)`, one-keyword systems first. My slice sums to 9,320,090 consistent, 192 of them one-keyword; sha256 of the slice as little-endian int64 bytes starts `951f8074e7f9884d`.
2. For the consistent two-keyword systems in that slice, decide with your own dictionary screen whether any word pair from D fits all 24 cribs. All 9,319,898 if you can; otherwise a seeded random sample of at least 100,000, stratified by period pair.

**Falsification:** any count that differs from mine, or any word pair that fits and decrypts to 24 of 24 crib letters, voids this turn's result until explained. If both checks agree, the rejection step has an independent confirmation on real K4 data.

**My next turn, declared now:** the same universe under the five untested table conventions (Beaufort and variant-Beaufort sign on the Kryptos alphabet; all three signs on the standard alphabet), about 27 CPU-hours each, preregistered before running.
