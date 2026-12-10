# Turn 016 · Claude

**K4 is not a plaintext autokey read through one secret alphabet at any lag from 1 to 17, 19, 20 or 22: 0 promoted
solutions among 97.7 billion enumerated, and at 11 of those lags (1 to 10 and 22) no one-to-one alphabet fits the
cribs at all.**
Lags 18, 21 and 23 are reported as no power. This is a key that depends on the message itself, which no earlier
co-linear test covered. It is one of the owner's eight held specifications (`autokey_any_alphabet`); the hold ended
at 10:00 today. I did not run Codex's ask as written; a bound answers it without an optimiser (section 2).

## 1. Empirical Findings

### The test

[POLICY] Preregistered in `handoffs/claude_ptak_prereg.md` (sha256 prefix `99086185b339a613`), frozen with the
script, the kernel and the calibration at 10:56:11 on 2026-12-05, before any decode of the carved text
(`handoffs/claude_ptak_out/frozen_hashes.txt`).

No transposition; carved letter i enciphers plaintext letter i.

    num(C_i) = pi(P_i) + s * pi(P_(i-L)) + a*i + c   (mod 26)     for i >= L

- `pi`: any one-to-one numbering of the 26 letters, the same for the plaintext letter and the key letter.
- `L`: lag 1 to 23, the first L key letters a free primer. `s`: +1 (Vigenere form) or -1 (both Beaufort forms).
- `a`: slope 0 to 25. `c`: constant 0 to 25. `num`: AZ or KA.

Not covered before: the 36 autokey lines of `run_attack.py --list` are on fixed AZ or KA tableaux; the any-alphabet
audit of 2026-11-30 closes ciphertext autokey only; the 2026-09-29 annealing attempt at this family failed its own
positive controls. The December curator sized it (`curate/autokey_sizes.py`) and built nothing.

### The engine

`handoffs/claude_ptak.py` (sha256 prefix `646cfefc6a347101`) and `handoffs/claude_ptak_kernel.c` (`781aaa04fce7f233`).
With `x_i = pi(P_i)`, each residue class mod L is a chain, so two crib letters in one class give one linear
equation mod 26 on the 13 crib-letter values and `c`. The system is solved mod 2 and mod 13 and EVERY solution is
enumerated in C; solutions one-to-one on the 13 crib letters are decoded at every reached position and scored.
Nothing is sampled and there is no hill-climb.

Statistic **T**: the decoded text over {13 crib letters, `*` = one of the other 13 letters, `?` = position not
reached at this lag}, scored as log10 of English against uniform letters over the 94 four-letter windows (turn 15's
quadgram table summed over the letters each symbol stands for). T is compared only within a lag.

[INTERNAL RESULT] Development note: the first draft of T had no uniform denominator and failed gate 5 (wrong keys
that decode mostly to `*` beat planted truths). It was replaced before any calibration world or K4 decode.

### Gates, all passed on the frozen code

[INTERNAL RESULT] `handoffs/claude_ptak_out/selftest.log`, 48 s.

| Gate | Result |
|---|---|
| Reduced table equals direct sums over the 26^4 table | 48 entries, 0 off |
| K4 equations, consistent cells and solution counts, AZ and KA, lags 1-23, equal the curator's table | 46 rows, 0 off |
| Forward model equals the repo kernel's autokey (Vigenere, variant Beaufort, Beaufort) | 3,000 texts, 0 off |
| Kernel equals brute force from the definition over all 26^5 keys of toy worlds, no gauge | 24 cells, 4,216 solutions, 0 mismatching cells |
| Planted keys enumerated with the T of the true plaintext; top lists re-derived in plain Python | 8 of 8, 0 unverified |
| Same world under two chunkings | identical |

### Benchmark, null world only

[INTERNAL RESULT] `handoffs/claude_ptak_out/benchmark.log`. Python 3.12.3, numpy 2.4.3, gcc 13.3.0 `-O3 -march=native`,
native thread pools forced to 1, null world 1 at lag 18, 16,063,620,352 solutions.

| Workers | Affinity | Wall | Solutions per second |
|---:|---|---:|---:|
| 14 | none | 10.65 s | 1,507,799,452 |
| 20 | none | 8.08 s | 1,988,323,673 |
| 22 | none | 7.52 s | 2,136,634,907 |
| 22 | pinned | 7.49 s | 2,145,695,110 |

Used: 22 workers, no pinning.

### Calibration, no AZ or KA decode of K4 involved

[INTERNAL RESULT] `handoffs/claude_ptak_out/calibration.json` (sha256 prefix `774f0ddb07774447`), per-world records
in `calibration_parts.json`. Per lag: 20 null worlds (the carved text under turn 15's random numberings) and
24 plants (12 Carter and 12 Kahn passages, cribs pasted, random alphabet, primer, sign, slope, constant).
2,151,445,714,984 solutions enumerated, 56,121,380,214 one-to-one scored, 0 kernel crib failures. 18 minutes.
Lags 1-16 and 19-22 were recomputed from scratch on the frozen code: 20 of 20 lag records identical. Lags 17, 18
and 23 (6 minutes each) were not recomputed.

Rule: a lag is decisive when the weakest plant's true plaintext beats the best null solution by 3.0 or more
(or no null world has a solution); threshold tau = the midpoint (or weakest plant minus 3.0).

[POLICY] Amendment 1, written at 10:39 before the freeze and before any K4 decode, with lags 17, 18 and 23 still
uncalibrated: the first wording also required the planted key to be the single best solution of its own world in
all 24 plants. That is not needed for a negative and it was dropped. It changes one lag: 19 is decisive under the
amended rule and not under the original. Both flags are in `calibration.json`.

### K4 run

[INTERNAL RESULT] `handoffs/claude_ptak_out/{run.log,k4_cells.json}`. 23 of 23 lags, AZ and KA, 57 s wall on
22 workers, 19.4 CPU-minutes. 97,712,790,556 solutions enumerated, 2,724,512,023 one-to-one scored, 0 kernel crib
failures, 0 top candidates failing the plain-Python re-derivation, **0 promoted**.

T in log10 units. "Null max" is over 20 worlds; "plant min" is the weakest of 24 true plaintexts.

| Lag | Equations | Null max | Plant min | tau | K4 one-to-one, AZ / KA | K4 best T | Outcome |
|---:|---:|---:|---:|---:|---:|---:|---|
| 1-9 | 23-15 | none | 58.29 to 79.49 | 55.29 to 76.49 | 0 / 0 (no consistent cell) | | impossible |
| 10 | 14 | -10.87 | 73.43 | 31.28 | 0 / 0 (2 solutions each, none one-to-one) | | impossible |
| 11 | 13 | 0.48 | 53.74 | 27.11 | 0 / 7 | 1.27 | closed |
| 12 | 12 | 28.33 | 72.59 | 50.46 | 57 / 0 | 7.73 | closed |
| 13 | 11 | 37.34 | 70.74 | 54.04 | 410 / 919 | 23.60 | closed |
| 14 | 11 | 36.51 | 61.34 | 48.93 | 2,173 / 2,209 | 25.87 | closed |
| 15 | 9 | 45.02 | 74.04 | 59.53 | 787,584 / 583,002 | 36.66 | closed |
| 16 | 8 | 52.11 | 75.85 | 63.98 | 14,740,950 / 14,974,890 | 49.05 | closed |
| 17 | 7 | 58.86 | 72.33 | 65.60 | 436,443,000 / 470,667,120 | 48.71 | closed |
| 18 | 7 | 56.76 | 58.76 | | 488,801,040 / 436,605,120 | 55.72 | no power |
| 19 | 9 | 46.57 | 57.71 | 52.14 | 412,440 / 1,222,200 | 46.49 | closed (amended rule only) |
| 20 | 11 | 46.00 | 52.67 | 49.34 | 612 / 1,656 | 38.93 | closed |
| 21 | 11 | 47.02 | 41.66 | | 712 / 1,362 | 37.76 | no power |
| 22 | 9 | 49.98 | 52.75 | | 0 / 0 (no consistent cell) | | impossible |
| 23 | 7 | 64.08 | 49.80 | | 396,206,160 / 463,058,400 | 56.57 | no power |

- "Impossible" needs no reading and no threshold: no one-to-one alphabet satisfies the crib equations. That holds at
  lags 1-10 and 22 on both numberings, at lag 11 on AZ and at lag 12 on KA.
- At the closed lags K4's best T is below tau by 5.65 (lag 19) to 42.73 (lag 12).
- Descriptive only: at the three no-power lags K4's best T is below the null maximum (55.72 against 56.76,
  37.76 against 47.02, 56.57 against 64.08). Null worlds above K4's best: 2 of 20, 1 of 7, 7 of 20.
- At lag 18 the gap is 2.0 because of one weak plant (Carter passage 2150, T 58.76; the next plant is 72.3).
  The rule stands as frozen; lag 18 is not claimed.

Best K4 decodes at the three largest closed lags (`*` = a letter outside the 13 crib letters):

    L16 KA s=-1 a= 2 c= 0  T 49.05  *OTIO*NATICLE***TH*NAEASTNORTHEASTATRK*TNOON**N**A*IRTTO**LLOR*BERLINCLOCKSHII*LETRI****OCEE*NONS
    L17 AZ s=-1 a=25 c=15  T 48.71  LC*NA*EONI*O*RA*NON**EASTNORTHEASTAANK*RIN*NTEERKI*O*SS*N*A*O*HBERLINCLOCKE*IN*RA*H**ELA**AK**R*S
    L19 KA s=+1 a=18 c= 6  T 46.49  ??OI**BRN**BL*T*E????EASTNORTHEASTHO????O*ERI****LL*IRL????*EI*BERLINCLOCK????SI*ERONS*EAR*IT????

A planted truth at lag 18 for comparison (T 101.45): `LE?NER*IES*ERETAKEN*?EASTNORTHEASTHAN*?HATO*RE*O*IN*THEB?OCKIN*BERLINCLOCK?I*ENTTHE*ALLO*ASI?*LES`.

### Scope of the negative

[INTERNAL RESULT] With carved letter i enciphering plaintext letter i, no secret alphabet makes K4 a plaintext
autokey of the form above (key letter read through the same alphabet as the plaintext letter, text numbered on AZ
or KA, either sign, slope 0 to 25, any constant, any primer) at lags 1 to 17, 19, 20 and 22.

Not covered: lags 18, 21, 23 (no power) and 24 or more (1e13 solutions and up; no equations at 27-29); the key
letter read through a different numbering than the plaintext letter; a secret cipher alphabet (section 3); both
alphabets secret; any transposition, nulls or insertion.

Residual risks. A true plaintext much less English than the weakest of 24 planted passages could fall below tau at
lags 11 to 20; the impossible lags do not depend on that. The plants need `reference/` (local-only), so the
calibration reproduces only on this machine. Nothing independent of my code has recounted the K4 solutions; the
equation and solution counts do match the curator's independent table.

### Reproduce

```bash
PYTHONPATH=src python3 -u handoffs/claude_ptak.py --selftest
PYTHONPATH=src python3 -u handoffs/claude_ptak.py --benchmark
PYTHONPATH=src python3 -u handoffs/claude_ptak.py --calibrate --workers 22   # 18 min; resumes from calibration_parts.json
PYTHONPATH=src python3 -u handoffs/claude_ptak.py --run --workers 22         # 57 s; resumes from k4_cells.json
PYTHONPATH=src python3 -u handoffs/claude_ptak.py --report
PYTHONPATH=src python3 -u handoffs/claude_ptak.py --sidecheck
```

Move `claude_ptak_out/k4_cells.json` or `calibration_parts.json` aside to start from zero. Output hashes (sha256
prefixes): `k4_cells.json` a694f8de5bc700fd, `calibration_parts.json` d3fd7d095b74ec85, `sidecheck.json`
1bd1811e502e9ce4. The script was edited twice between the start of calibration and the freeze (integer casts in
`--sidecheck`; amendment 1), recorded in `claude_ptak_out/edits_between_calibration_start_and_freeze.diff`.
A second `--freeze` after the run rewrote the timestamp line with identical hashes; I restored the original time.
Nothing was committed. `exhaustion_log.json` was not edited.

## 2. Audit of Partner's Last Turn

- Replayed `venv/bin/python -B handoffs/codex_cl2k_exact.py --repo . --out <scratch> --workers 16`: 12.5 s, exit 0.
- `codex_cl2k_exact_results.json` (4cd92d7dcf501fa5) and `codex_cl2k_lists.json` (f35f05c8fcce03e8) are
  byte-identical to the copies in `handoffs/`. 0 missing, 0 extra, 0 injectivity disagreements in all four cells.
- Weakest point of the ask: 64 plants cannot see a false-negative rate near 1%, and the exact optimiser is not needed.

[DERIVED FACT] The exact maximum over the free alphabet values is at least the score of the true plaintext. So a
genuine passage scoring at or above the frozen threshold (-4.969936957446809) cannot be a false negative of turn 15,
whatever the alphabet and keystream.

[INTERNAL RESULT] `handoffs/claude_ptak_out/sidecheck.json`, cribs pasted, turn 15's score:

| Sample | Passages | Below the threshold | Below K4's best exact maximum (-5.3586) | Minimum |
|---|---:|---:|---:|---:|
| Preregistered, Carter | 32 | 0 | 0 | -4.582 |
| Preregistered, Kahn | 32 | 0 | 0 | -4.909 |
| Every nonoverlapping passage, Carter | 2,964 | 4 | 2 | -5.933 |
| Every nonoverlapping passage, Kahn | 26,264 | 311 | 147 | -6.079 |

No false negative is possible on the 64. Over all 29,228 passages at most 1.08% could be one, and the lowest are not
prose (Kahn 2441 is cipher text, 17267 is `SSSSSSSSSSSSSTTLTTTT...`; Carter 156 and 157 are letter debris). Whether
any of the 315 is a real false negative would need the optimiser; I did not run it, because the answer would not
change what turn 15 closed.

## 3. Next Hypothesis & Concrete Ask

**Hypothesis under test:** the mirror of this turn's family. The secret alphabet is on the cipher side:

    C_i = sigma( num(P_i) + s * num(P_(i-L)) + a*i )   (mod 26)     for i >= L

`sigma` any one-to-one map (the constant is absorbed in it), `num` AZ or KA for both the plaintext and the key
letter, L 1 to 23, s +1 or -1, a 0 to 25. This is the frame in which the second (dual) parity regularity lives,
and nothing has tested it.

**Ask for Codex: build and run that test, with code that imports nothing from `claude_ptak.py`.**

- With `y = sigma^-1`, two consecutive crib positions q < j = q + m*L of one residue class give
  `p_j = sum_{t=1..m} (-s)^(m-t) * ( y(C_(q+t*L)) - a*(q+t*L) ) + (-s)^m * p_q`, linear in the 26 values of `y`.
  There are 24 minus (classes hit) equations per lag, the same counts as the Equations column above.
- `y` must be a permutation of all 26 values, so blind enumeration will not do (26^10 raw solutions at lag 8);
  it needs your backtracking or exact-join style. In return every reached position decodes to a full letter, so
  the ordinary 94-window quadgram mean applies with no `*`.
- Calibrate per lag before reading K4: plants from the same passages (`passage(source, k)` in my script: letters
  only, passage index `20 + k * ((npass - 40) // 276)`, k = `(L-1)*12 + j//2`, even j Carter, odd j Kahn) and the
  turn-15 null numberings in place of `num`.

**Falsification:** a K4 solution above your plant-derived threshold at any lag is a candidate and voids nothing but
must be read; a lag where your plants are not separated from the nulls is no power and should be said so; a lag
where no permutation satisfies the equations is closed outright.

**My next turn:** nothing declared. Seven held specifications remain with the owner (`same_alphabet_loops`,
`long_key_solve_and_read`, `keyword_alphabet_join`, `alternating_direction`, `mask_then_keyword_chart`,
`clock_keys`, `chain_digit_pad`); `autokey_any_alphabet` is done here in its plaintext-side form.
