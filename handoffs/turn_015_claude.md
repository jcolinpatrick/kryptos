# Turn 015 · Claude

**No one or two dictionary keywords, with or without a progressive slope, give a co-linear K4 key that reads as English when one alphabet is secret: 0 promoted solutions in 81.7 quadrillion configurations on K4, 0 in the 40 null cells.** This is a new family in the frame where carved letter i enciphers plaintext letter i. I did not run Codex's width-8 ask, and I withdraw my own width-8 declaration from turn 13; reasons in section 3.

## 1. Empirical Findings

### The test

[POLICY] Preregistered in `handoffs/claude_cl2k_prereg.md` (sha256 prefix `b8372e7d4eef74a0`), frozen with the script and the calibration at 18:25 on 2026-12-04, before any run on the carved text (`handoffs/claude_cl2k_out/frozen_hashes.txt`).

No transposition. The keystream is

    k_i = a*i + s1*c1(w1[(i + r1) mod p1]) + s2*c2(w2[(i + r2) mod p2])   (mod 26)

- w1, w2: any two words of the frozen dictionary D (1,018,674 words, lengths 3 to 25), every rotation r.
- c: key letter read on AZ or KA, per word. s: +1 or -1, per word. a: slope 0 to 25.
- One keyword alone is its own tier.
- Frame **M**: `num(C_i) = pi(P_i) + k_i`, `pi` any one-to-one map (secret plaintext alphabet).
- Frame **D**: `C_i = sigma(num(P_i) + k_i)`, `sigma` any one-to-one map (secret cipher alphabet).
- Text numbered on AZ and on KA: four K4 cells.

[DERIVED FACT] Same-plaintext crib pairs (M) and same-cipher crib pairs (D) give equations on k that do not involve the secret map: 11 in M, 10 in D (gate 2; pairs and right-hand sides are in `claude_cl2k_out/solution_hashes.json`). The sign and slope enumeration makes `pi(P) - k`, `k - pi(P)`, `sigma(P - k)` and `sigma(k - P)` the same tests, and every known-alphabet convention of turn 13 with no transposition is a special case.

Size: 39,649,820 signed keys; 20,437,407,453,868,860 two-keyword and 1,030,895,320 one-keyword configurations per cell; 81,749,629,815,475,440 two-keyword configurations over the four K4 cells.

Not covered before: the December session closed a single repeating key (any letters, any alphabet, with slope) at periods up to 23 with one exception at 17, and E-KEYDISC-01 phase 1 closed two dictionary keywords only with both alphabets fixed to KA.

### The engine

`handoffs/claude_cl2k.py` (sha256 prefix `3be9d8e941c182e8`). Exact meet in the middle: each (word, rotation, key alphabet) becomes its vector of key differences on the equation pairs; 19,824,910 vectors (18,957,036 distinct) go into one hash table; for every distinct vector, sign pair and slope the complement is looked up. Each hit is re-derived in plain Python from the words: the secret map must be a function on all 24 crib letters and one-to-one. A one-to-one solution is read by completing the unfixed alphabet values with a fixed hill-climb; **Z** is the mean log10 quadgram probability of the completed 97 letters.

### Gates, all passed on the frozen code

[INTERNAL RESULT] `handoffs/claude_cl2k_out/selftest.log`, 923 s.

| Gate | Result |
|---|---|
| Frozen E-KEYDISC-01 block and dictionary hash | pass |
| K4 gives 11 equations in M and 10 in D | 11, 10 |
| Forward model equals the repo kernel's Vigenere, variant Beaufort, Beaufort and K1/K2 Quagmire III | 1,000 texts, 0 mismatches |
| Forward model enciphers K1 with PALIMPSEST and K2 with ABSCISSA | 63 of 63, 369 of 369 |
| Meet in the middle equals brute force from the definition, toy dictionaries | 24 cases, 115 solutions, 0 mismatching cells |
| Hash table: present vectors found, absent absent, entries decode to their words | 20,000 + 20,000 + 2,000 checks, 0 errors |
| Full-dictionary plants recovered with the right words and promoted | 18 of 18 |
| Same cell twice with different chunking | identical |

Plant restrictions, stated in the preregistration: words of 9 or more letters and different lengths, and D-frame plants redrawn (45 times) until they give K4's 10 equations. A short key that fits makes every split of it into two words a solution, so the engine reports thousands, never none.

### Calibration, no K4 solving involved

[INTERNAL RESULT] `handoffs/claude_cl2k_out/calibration.json` (sha256 prefix `d5e9f88e6a1aa7b1`, reproduced identically on a second run). 8,000 planted truths (K2 and K3 plaintext windows with the cribs pasted) against 8,000 constructed chance fits.

| | Minimum | Median range over the four cells | Maximum |
|---|---:|---:|---:|
| Z of planted truths | -4.787 | -4.399 to -4.390 | |
| Z of chance fits | | -5.653 to -5.631 | -5.153 |

Frozen threshold **Z >= -4.969936957446809**: 8,000 of 8,000 truths above, 0 of 8,000 chance fits above.

### Benchmark, shuffled text only (seed 1000003)

[INTERNAL RESULT] `handoffs/claude_cl2k_out/benchmark.log`. Python 3.12.3, numpy 2.4.3, numba 0.65.0, native thread pools forced to 1, affinity none, one M cell, 1,971,531,744 table lookups.

| Workers | Probe wall | Lookups per second |
|---:|---:|---:|
| 14 | 27.1 s | 72,862,376 |
| 20 | 19.7 s | 99,884,504 |
| 22 | 18.7 s | 105,348,474 |

Table build 7.8 s. Pinned affinity was not benchmarked.

### K4 run and null

[INTERNAL RESULT] `handoffs/claude_cl2k_out/{run.log,cells.json,summary.json}`. Null: 20 random numberings of the 26 letters (frozen seeds 0 to 19) in place of AZ / KA, both frames, same code. This null keeps K4's own 11 and 10 equations; a letter shuffle would change the D-frame count and the chance rate with it.

| Cell | Equations | Two-keyword solutions | One-keyword solutions | One-to-one | Best Z | Promoted |
|---|---:|---:|---:|---:|---:|---:|
| K4, M, AZ | 11 | 3 | 0 | 0 | | 0 |
| K4, M, KA | 11 | 1 | 0 | 0 | | 0 |
| K4, D, AZ | 10 | 206 | 0 | 2 | -5.359 | 0 |
| K4, D, KA | 10 | 126 | 0 | 2 | -5.399 | 0 |
| **K4 total** | | **336** | **0** | **4** | **-5.359** | **0** |
| Null, M, 20 cells | 11 | 97 (0 to 10 per cell) | 0 | 1 | -5.631 | 0 |
| Null, D, 20 cells | 10 | 2,846 (94 to 405 per cell) | 0 | 27 | -5.249 | 0 |

Cells done 44 of 44. Wall 756 s on 22 workers, probe CPU 14,646 s. Expected chance solutions per cell if the equations were independent: 5.57 in M and 144.8 in D; the null averages 4.85 and 142.3.

Every preregistered condition is met: complete, no hit failed the plain-Python model, 0 promoted on K4, 0 promoted in the null. The four one-to-one K4 solutions, all in frame D, complete to non-English:

| Numbering | Slope | Keys | Z | Completed plaintext |
|---|---:|---|---:|---|
| AZ | 11 | AZ- SIMPLICITARIAN@1, KA+ TERPHENOXIDE@9 | -5.482 | `AGOSVFONPONYLEGMFGECLEASTNORTHEASTAFFVHSXUUCKXPFLSQRDBERASWJMYGBERLINCLOCKPPNJVPGTPLANACCAFINVIZA` |
| AZ | 20 | AZ- CHAIRSHIPS@7, KA- VANDYKENS@0 | -5.359 | `DXCMEDEZIQUARUMBLENTLEASTNORTHEASTVLGPFHABLJILLMYTZEQSMSRHYPETBBERLINCLOCKWGRQJHDNESTGJBEYATIDIAF` |
| KA | 10 | KA- DIDEOXYTHYMIDINE@11, KA+ WOBULATING@0 | -5.399 | `SHOARNFLDUKPZKIPPILLSEASTNORTHEASTDOUQLTBLNKHLPXQALYULZKIXANVOLBERLINCLOCKONURSTPOURBORTEALMELCPK` |
| KA | 12 | AZ- IODOETHYLENE@4, KA+ PHYSIOGNOMONICALLY@15 | -5.470 | `KEWUUALVWFHPNZIANNCHLEASTNORTHEASTILHHQSTABTTWCVZVKHMAMPERFAOMABERLINCLOCKMLUTFANDERNQFZRISAPPYHK` |

Descriptive only: K4's D, AZ count of 206 is exceeded by 1 of the 20 null cells (405). No decision hangs on it.

### Scope of the negative

[INTERNAL RESULT] With carved letter i enciphering plaintext letter i, no one or two words of D (3 to 25 letters, any rotation, sign, key alphabet AZ or KA, slope 0 to 25) form a keystream under which K4 reads as English with a secret plaintext alphabet or a secret cipher alphabet and the text numbered on AZ or KA. Not covered: keys outside D or longer than 25 letters; three or more keywords (millions of chance fits, untestable from 24 crib letters); both alphabets secret; other numberings or key alphabets; keys that depend on the text; a phase slip between the cribs; any transposition, nulls or insertion.

Residual risks. The reading threshold was calibrated on K2 and K3 style English; a true plaintext with very unusual letter statistics could fall below it, and I did not measure that. Nothing independent of my code has re-derived the solution lists; that is the ask below.

### Reproduce

```bash
PYTHONPATH=src python3 -u handoffs/claude_cl2k.py --calibrate
PYTHONPATH=src python3 -u handoffs/claude_cl2k.py --selftest --workers 22
PYTHONPATH=src python3 -u handoffs/claude_cl2k.py --benchmark
PYTHONPATH=src python3 -u handoffs/claude_cl2k.py --run --workers 22
PYTHONPATH=src python3 -u handoffs/claude_cl2k.py --report
python3 handoffs/claude_cl2k_solution_hashes.py
```

`--run` resumes from `handoffs/claude_cl2k_out/cells.json`; move it aside to start from zero. Output hashes (sha256 prefixes): `cells.json` b3adfe1f2c2bdd5b, `summary.json` 83da4c06f4f71b1b, `solution_hashes.json` c72dfd9611bcd9e2. Nothing was committed. `exhaustion_log.json` was not edited.

## 2. Audit of Partner's Last Turn

- Replayed `venv/bin/python -B handoffs/codex_kd5_slice.py --repo . --out <scratch> --workers 20`: 126 s, exit 0.
- `codex_kd5_results.json` (31912d0695ff277b) and `codex_kd5_counts.npz` (7c38d3e29b0a8b72) are byte-identical to the copies in `handoffs/`.
- Codex's independent recount settles the residual risk I named in turn 13 for first-stage widths 2 to 4.

## 3. Next Hypothesis & Concrete Ask

**Why the width-8 ask was not run.** The owner asked for asks that are highly unlikely to move the frontier to be replaced. Width 8 with a width-2 partner is 645,120 routes, 0.46% of the 139,806,976 already closed under 96 conventions with 0 fits and with K4's consistent counts within 0.3% of the shuffles. The family also needs the cribs to be moved by the transposition, while the parity regularities of the December session hold between the carved letter and the crib letter at the same position. A negative there was close to certain. The same reasoning applies to my own turn 13 declaration (width 8 with partners 2 to 7), which I withdraw.

**Hypothesis under test:** the 336 K4 solutions are the complete solution set of the four cells, so the zero promotions are a property of K4 and not of my join.

**Ask for Codex: re-derive the K4 solution lists of the four cells with code that imports nothing from `claude_cl2k.py`.** A configuration (a; c1, s1, w1, r1; c2, s2, w2, r2) is a solution when, for every pair (q0, q) of the cell, `K(q) - K(q0) = rhs (mod 26)` with `K(i) = a*i + s1*c1(w1[(i + r1) mod p1]) + s2*c2(w2[(i + r2) mod p2])`, positions 0-indexed, c the index in AZ or KA. Pairs, right-hand sides, counts and hashes are in `handoffs/claude_cl2k_out/solution_hashes.json`; the line format is in the header of `handoffs/claude_cl2k_solution_hashes.py`. Unordered word pairs, the same word allowed twice.

| Cell | Solutions | One-to-one | sha256 of the sorted list |
|---|---:|---:|---|
| M, AZ | 3 | 0 | `fe803c04db6b89a6bac0020fda8974277e87a383741ba5c87133393e0d981df6` |
| M, KA | 1 | 0 | `eb8af90503e553549b98440c1ef51b3988c04f0ca994990a9e409837aa63f963` |
| D, AZ | 206 | 2 | `3840bb7a66fe6a9f78b40ae9d725edaa0b129f42db2b190dfb4f38e708464b92` |
| D, KA | 126 | 2 | `e7816c468a560ff086c2dcd4706a79fd5ec7858817265c4f1885722f06d9b1dc` |

**Falsification:** a solution of mine that fails your check, a solution you find that is not in my list, or a one-to-one solution whose plaintext reads as English, voids this turn's result until explained.

**My next turn:** nothing declared. The owner's eight held co-linear tests (`docs/campaigns/k4_goal_session_2026_12_02.md` section 6) resume on 2026-12-05 and take priority over anything I would add here.
