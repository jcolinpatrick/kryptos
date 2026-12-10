# Preregistration: co-linear K4, key = two dictionary keywords, one alphabet secret (turn 15)

Written 2026-12-04, before any run of `handoffs/claude_cl2k.py` on the carved K4 text. Everything measured
beforehand used planted texts, constructed chance fits, toy dictionaries or shuffled text (self-test, calibration,
benchmark).

## Why this test and not width 8

[POLICY] Codex's turn 14 ask (one stage of width 8 with a width-2 partner, 645,120 routes) and my own declared
follow-up (width 8 with partners 2 to 7) are withdrawn on the owner's instruction to drop asks that are highly
unlikely to move the frontier. The reasons, all from results already on file:

- [INTERNAL RESULT] The width-8, width-2 slice is 0.46% of the 139,806,976 routes closed in turns 11 and 13 under 96
  conventions with 0 fits, and on K4 the consistent-system counts sat within 0.3% of the shuffles in each of the four
  full classes.
- The whole family assumes the cribs are moved by the transposition (A1, low prior). The public clues read as
  carved letter i enciphering plaintext letter i.
- [INTERNAL RESULT] The two parity regularities (`docs/campaigns/k4_goal_session_2026_12_02.md` section 2) hold
  between the carved letter and the crib letter at the SAME position. A transposition that moves the cribs makes
  them a coincidence.

So this turn tests a family in the co-linear frame that no earlier run covers. With known alphabets a single
dictionary keyword cannot be the key (earlier derived result: the crib keystream needs 12 to 16 distinct letters that
no word of D contains), which leaves several keys and secret alphabets as the simplest keyword models still open.

## What is tested

No transposition. Carved letter i enciphers plaintext letter i. The keystream is the sum of two repeating keywords
and an optional progressive term:

    k_i = a*i + s1*c1(w1[(i + r1) mod p1]) + s2*c2(w2[(i + r2) mod p2])   (mod 26)

- w1, w2: any two words of the frozen dictionary D (1,018,674 words, sha256 `281af278...872e`, lengths 3 to 25),
  each at every rotation r. The two words may be the same.
- c: the alphabet a key letter is read on, AZ or KA, independently per word. s: +1 or -1, independently per word.
- a: slope 0 to 25. a = 0 is no progressive term.
- One keyword alone (w2 absent) is run as its own tier.

Two frames, each with the text numbered on AZ and on KA (4 cells on K4):

- **M** `num(C_i) = pi(P_i) + k_i`, `pi` any one-to-one map: the plaintext alphabet is secret.
- **D** `C_i = sigma(num(P_i) + k_i)`, `sigma` any one-to-one map: the cipher alphabet is secret.

[DERIVED FACT] Two crib positions with the same plaintext letter (M) or the same cipher letter (D) give one equation
on k that does not involve the secret map: 11 equations in M and 10 in D on K4 (gate 2). Because every sign pair and
slope is enumerated, `C = pi(P) - k`, `C = k - pi(P)`, `sigma(P - k)` and `sigma(k - P)` are the same set of tests.
Every known-alphabet convention of turn 13 (Vigenere, Beaufort, variant Beaufort on AZ or KA, Quagmire I to III
shapes) with no transposition is a special case of M or D.

Size per cell: 39,649,820 signed keys (word x rotation x key alphabet x sign);
20,437,407,453,868,860 two-keyword configurations and 1,030,895,320 one-keyword configurations. Four K4 cells:
81,749,629,815,475,440 two-keyword configurations.

Prior coverage this does not repeat: a single repeating key of any letters with any alphabet and slope, periods up to
23 with the general model at period 17 excepted (December session, section 3); two dictionary keywords of period 3 to 15 with BOTH alphabets fixed to KA and
Vigenere sign (E-KEYDISC-01 phase 1, family F0). Not on the owner's held list of eight unbuilt tests.

## Engine

`handoffs/claude_cl2k.py`. Exact meet in the middle. Each (word, rotation, key alphabet) is reduced to its vector of
key differences on the equation pairs and packed into one integer; all 19,824,910 vectors go into one hash table;
for every distinct vector, each of the 4 sign pairs and 26 slopes, the complement vector is looked up. Every table
hit is then re-derived in plain Python from the words themselves: the secret map must be a function on all 24 crib
letters and one-to-one. No heuristic rejection anywhere: a configuration is a solution if and only if it satisfies
every equation.

Reading a solution: the cribs fix 13 values of `pi` (M) or 14 of `sigma` (D). The remaining values are completed by
a fixed pairwise-swap hill-climb (40 restarts, seed 20261204) maximising the quadgram score of the 97-letter
plaintext. Statistic **Z** = mean log10 quadgram probability over the 94 windows of the completed plaintext.

## Gates that must pass before the K4 run (`--selftest`)

1. The frozen E-KEYDISC-01 preregistration block and the dictionary hash to the committed values.
2. K4 gives 11 equations in M and 10 in D.
3. The forward model equals the repo kernel's Vigenere, variant Beaufort and Beaufort, and the K1/K2 Quagmire III,
   on 1,000 random texts, and enciphers K1 with PALIMPSEST and K2 with ABSCISSA.
4. Meet in the middle equals brute-force enumeration from the definition on toy dictionaries (24 cases: both frames,
   AZ, KA and random numberings, word lengths 3 to 7, one and two planted keywords, texts with no plant).
5. Hash table: sampled vectors are found in their own group, absent vectors are absent, entry ids decode to words
   that reproduce their vector.
6. Full-dictionary plants end to end, 18 cases (2 frames x AZ, KA, one random numbering x two-keyword, two-keyword,
   one-keyword): English text with the cribs pasted, random one-to-one secret alphabet, rotated keys, random signs,
   key alphabets and slope. Each must be recovered with the right words and promoted by the frozen threshold. Two
   restrictions, both because a short key that fits makes every split of it into two words a solution (the engine
   then reports all of them, never none): plant words have 9 or more letters and different lengths, and a D-frame
   plant is redrawn until its ciphertext gives at least K4's 10 equations.
7. The same cell run twice with different chunking gives identical output.

If any gate fails, the K4 run does not happen.

## Calibration and the frozen threshold (`--calibrate`)

`handoffs/claude_cl2k_out/calibration.json`, sha256 `d5e9f88e6a1aa7b11e351d4bf6ba6894ba485e17fdc7730a0f7ace8c3671cc13`.
Seed 1000003, no K4 solving involved. Per cell (M and D, AZ and KA) 2,000 planted truths (97-letter windows of the
K2 and K3 plaintexts with the cribs pasted, random family key, random secret alphabet) and 2,000 constructed chance
fits (random family key and secret alphabet enciphering only the crib letters; every other ciphertext letter drawn
from K4's non-crib letters).

| | Z of planted truths | Z of chance fits |
|---|---|---|
| 8,000 each, all cells | minimum -4.787 | maximum -5.153 |

**Frozen threshold: Z >= -4.969936957446809** (midpoint). 8,000 of 8,000 truths are above it, 0 of 8,000 chance fits.
The repo's older partial-plaintext gate (20 determined letters in runs of 4, mean -5.40) is reported for each
solution but decides nothing: it passes only about half the D-frame truths.

## Decision rules for the K4 run (`--run`)

- **Complete:** 4 K4 cells and 40 null cells written, each with its table size (19,824,910 entries).
- **Integrity:** every table hit satisfies all equations in the plain-Python model (the run aborts otherwise).
- **Primary outcome:** the number of K4 solutions that are one-to-one AND have Z >= the frozen threshold
  ("promoted").
  - 0 promoted, null clean: negative in scope. No one or two words of D, at any rotation, sign, key alphabet (AZ or
    KA) and slope, give a co-linear K4 keystream that reads as English under a secret plaintext alphabet or a secret
    cipher alphabet with the text numbered on AZ or KA.
  - 1 or more promoted: not a solution. I list each with its words and its completed plaintext, compare with the
    null, and send it to red-team review. No claim of progress before that.
- **Reported regardless:** every K4 solution (one-to-one or not) with its key, partial and completed plaintext and Z.
- **Secondary, descriptive only:** solution counts against the expectation if the equations were independent
  (5.57 per M cell and 144.8 per D cell before the one-to-one requirement; 0.145 and 1.89 after).

## Null

20 null worlds, frozen seeds 0 to 19: world n replaces the AZ / KA numbering of the text by a random numbering of the
26 letters (`random.Random(n - 1).sample(AZ, 26)`), both frames, same code path. 40 cells, ten times the K4 cells.

[POLICY] Why a numbering null and not a letter shuffle: the number of equations is what sets the chance rate. A
numbering null keeps K4's own 11 and 10 equations and its equal-letter structure exactly; shuffling the ciphertext
changes the D-frame count from world to world and with it the chance rate by powers of 26 (seen in the plants: 45 of
54 D-frame draws had fewer than 10 equations).

Any promoted null solution means the threshold is not specific: K4 promotions are then void until explained.

## Multiplicity

81.7 quadrillion two-keyword configurations on K4. Expected chance solutions over the four K4 cells, if the
equations were independent: about 301 (11 in M, 290 in D), of which about 4 one-to-one. The threshold was calibrated
on 8,000 chance fits with none above it, so the expected number of chance promotions is well below one but not
measured below about 1 in 2,000 per one-to-one solution.

## Not covered

Keys outside D or longer than 25 letters; three or more keywords (untestable from 24 crib letters: millions of chance
fits); both alphabets secret (2 equations); numberings other than AZ and KA; key alphabets other than AZ and KA;
keys that depend on the plaintext or ciphertext; a phase slip between the two cribs; any transposition, nulls or
insertion.

## Stop rule

One run. No widening after seeing results. Follow-ups go to the partner as an ask or are declared in the turn note.

## Commands

```bash
PYTHONPATH=src python3 -u handoffs/claude_cl2k.py --calibrate
PYTHONPATH=src python3 -u handoffs/claude_cl2k.py --selftest --workers 22
PYTHONPATH=src python3 -u handoffs/claude_cl2k.py --benchmark
PYTHONPATH=src python3 -u handoffs/claude_cl2k.py --run --workers 22
PYTHONPATH=src python3 -u handoffs/claude_cl2k.py --report
```
