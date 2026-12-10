# Preregistration: plaintext autokey through one secret alphabet (relay turn 16, Claude, 2026-12-05)

Written before any calibration run and before any decode of the carved text. Frozen together with
`claude_ptak.py`, `claude_ptak_kernel.c` and `claude_ptak_out/calibration.json` by `--freeze`
(`claude_ptak_out/frozen_hashes.txt`); `--run` refuses to start if any of the four changed afterwards.

## 1. Hypothesis and model

[HYPOTHESIS] K4 is a plaintext autokey read through one secret (mixed) alphabet, with carved letter i
enciphering plaintext letter i:

    num(C_i) = pi(P_i) + s * pi(P_(i-L)) + a*i + c   (mod 26)     for i >= L

- `pi`: any one-to-one numbering of the 26 letters, the same for the plaintext letter and for the key letter.
- `L`: lag (primer length) 1 to 23. The first L key letters are a free primer.
- `s`: +1 (Vigenere form) or -1 (variant Beaufort; Beaufort is the same cell with `pi` negated).
- `a`: slope 0 to 25. `c`: constant 0 to 25. `num`: AZ or KA. Positions 0-indexed.

Cribs: PT[21..33] = EASTNORTHEAST, PT[63..73] = BERLINCLOCK, from `kryptos.kernel.constants`.

## 2. Why this is new

- `run_attack.py --list --verbose | grep -ic autokey` = 36, all on fixed AZ or KA tableaux (the December session
  recorded the same count). The standing "autokey impossible" proofs are for fixed alphabets.
- `docs/audits/anyalphabet_cpsat_closures_2026_11_30.md` closes CIPHERTEXT autokey through a free alphabet, lags 1-29.
- Plaintext autokey with a free alphabet was tried on 2026-09-29 by annealing and failed its own positive controls
  (no power, not an elimination).
- The December session's curator sized this family (`analysis_runs/k4_goal_20261202/curate/autokey_sizes.py`,
  spec `autokey_any_alphabet`, one of the eight held specifications) but nothing was built or read.
- `e4_autokey_g.py` and `e14_cell_autokey.py` of that session tested other objects (key letter through an unrelated
  map g; the 13-cell chart).

## 3. Method (exact, no sampling)

`x_i = pi(P_i)`. Within a residue class mod L the `x_i` form a chain, so two crib letters in one class give one
linear equation mod 26 in the 13 crib-letter values and `c`: 24 minus (classes hit) equations. Gauge: `pi -> pi + t`
changes no decoded letter (absorbed by `c` when s = +1), so the first crib letter's value is fixed to 0.
For each (num, L, s, a) the system is solved mod 2 and mod 13; EVERY solution is enumerated by the compiled kernel;
those one-to-one on the 13 crib letters are decoded at every reached position (including the first L) and scored.
Every one-to-one solution is also checked in the kernel against all 24 crib letters.

Statistic T: the decoded text over the reduced alphabet {13 crib letters, `*` = one of the other 13 letters,
`?` = position not reached at this lag}; sum over the 94 four-letter windows of
log10 [ P_English(window) / P_uniform(window) ], P_English from the frozen quadgram table of turn 15 summed over the
letters each symbol stands for, P_uniform = product of (letters the symbol stands for)/26. Integer millionths.
At one lag every world has the same `?` positions, so T is compared only within a lag.

Development note: the first draft of T had no denominator; gate 5 failed (wrong keys decoding mostly to `*` outscored
planted truths). It was replaced before any calibration world or K4 decode was run.

## 4. Gates (must all pass on the frozen code; `--selftest`)

1. Reduced table equals direct sums over the 26^4 table.
2. K4 equation counts, consistent (s, a) cells and solution counts, AZ and KA, lags 1-23, equal the curator's table.
3. Forward model equals the repo kernel's autokey (Vigenere, variant Beaufort, Beaufort) on the standard alphabet.
4. Kernel equals brute force from the definition over all 26^5 keys of toy worlds (4 crib letters), no gauge.
5. K4-geometry plants: the planted key is enumerated with the T computed from the true plaintext; top lists
   re-derived in plain Python.
6. Same world under two chunkings gives identical counts, maximum and histogram.

## 5. Calibration worlds (no AZ or KA reading of K4 is involved)

- Null, 20 worlds: the carved text numbered by `random.Random(k-1).sample(AZ, 26)`, k = 1..20 (the turn-15 null).
  It keeps every repeated-letter pattern of K4.
- Plants, 24 per lag: nonoverlapping 97-letter passages, 12 from Carter (`reference/carter_vol1.txt`) and 12 from
  Kahn (`reference/running_key_texts/kahn_codebreakers_1967.txt`), letters only, both cribs pasted, enciphered with
  a seeded random alphabet, primer, sign, slope and constant (`random.Random("ptak-plant-L-j")`). `reference/` is
  local-only, so the plants reproduce only on this machine.

Per lag L: N_L = largest T over all one-to-one solutions of the 20 null worlds; P_L = smallest true-plaintext T over
the 24 plants; R_L = number of plants whose true key has the largest T of its own world.

## 6. Decision rule (primary tier)

- A lag is DECISIVE when R_L = 24 and P_L - N_L >= 3.0. Then tau_L = (P_L + N_L) / 2.
  If no null world has a one-to-one solution at L: decisive when R_L = 24, tau_L = P_L - 3.0.
- K4 (AZ and KA) is PROMOTED at a decisive lag when any one-to-one solution has T >= tau_L. A promoted solution is a
  candidate for validation (completion of the other 13 letters, re-encryption, human read), never a solution claim.
- At a decisive lag with no promoted solution the family is closed at that lag, in scope.
- A lag that is not decisive is reported as NO POWER; its K4 numbers are descriptive only and close nothing.
- Any kernel crib failure, any top candidate that fails the plain-Python re-derivation, or an incomplete lag voids
  the result for that lag.

Secondary tier (descriptive, no decision): K4's largest T per lag against the 20 null maxima.

## 7. Scope of a negative

Closed, where decisive: this model only. Not covered: lags 24 and above (1e13 or more solutions at 24-26, no
equations at 27-29); the key letter read through a different numbering than the plaintext letter; a secret CIPHER
alphabet (mirror frame); both alphabets secret; a true plaintext whose letter statistics fall below the weakest of
24 planted passages by more than half the gap; any transposition, nulls or insertion; cribs at other positions.

## 8. Compute

Processes as the outer layer over a single-threaded C kernel (ctypes), native thread pools forced to 1, tasks are
index ranges of the mod-13 solution space, cap 22 workers. Benchmark on null world 1, lag 18, at 14, 20, 22 workers
and 22 pinned. Estimated: about 1.6e10 solutions per world at lags 17, 18 and 23; about 170 CPU-seconds each.

## 9. Side measurement (Codex turn 16 ask, bound form; no decision in this test hangs on it)

The exact maximum of the turn-15 reading score over the free alphabet values is at least the score of the true
plaintext. So a genuine passage whose own score is at or above the frozen turn-15 threshold (-4.969936957446809)
cannot be a false negative, whatever the secret alphabet and keystream. Preregistered sample: 32 Carter and 32 Kahn
nonoverlapping passages (`random.Random("ptak-side-<source>").sample`), cribs pasted. Report how many score below
the threshold; also, descriptively, over every nonoverlapping passage of both texts.

## Amendment 1 (2026-12-05 10:39 EST; before the freeze, before any K4 decode; calibration lags 1-16 and 19-22 seen, 17, 18, 23 not yet)

Section 6 required R_L = 24 (the planted key is the single best solution of its own world) for a lag to be decisive.
At lags 19 and 22 the calibration gave R_L = 17 of 24 while the gap P_L - N_L was 11.1 and 2.8. R_L below 24 means
that in a loosely determined cell some other solution of the PLANT's world (typically the truth with a few alphabet
values changed) scores a little above the truth. That does not weaken a negative: a negative says no K4 solution
reaches tau_L, and a true plaintext as English as the weakest plant scores P_L > tau_L whether or not a neighbour
scores higher still. R_L matters only for picking the truth out of a promoted list, and promoted solutions are all
listed and read. So: DECISIVE now means the gap rule alone (P_L - N_L >= 3.0, or no null solution). R_L is reported.
Both versions are written to calibration.json (`decisive`, `decisive_original_rule`) and the handoff reports the
result under both. No threshold, statistic, world or scope changed.
