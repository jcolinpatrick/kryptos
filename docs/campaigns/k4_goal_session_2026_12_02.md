# K4 goal session, 2026-12-02/03: dual parity, archive read, co-linear key families closed

Status: **K4 is not solved. No candidate plaintext was produced.** Everything below is an exact scoped negative,
an exploratory observation, or a record of primary-source reading. Nothing was preregistered except where stated;
every exact test had a planted positive control (recovered) and matched nulls.

Conventions: 0-indexed positions; cribs PT[21..33] = EASTNORTHEAST, PT[63..73] = BERLINCLOCK; co-linearity
(carved letter i encrypts plaintext letter i) assumed throughout; AZ = A=0..Z=25, KA = index in KRYPTOSABCDEFGHIJLMNQUVWXZ.

Artifacts: [INTERNAL RESULT] the full working record is `analysis_runs/k4_goal_20261202/NOTES.md` (local-only,
private class 3; `analysis_runs` is a symlink to `/data/kryptos/analysis_runs`). The session's own test scripts are
copied to `scripts/campaigns/k4_goal_20261202/` (they import helpers from the analysis_runs folder by absolute path).
Per-lens command logs: `analysis_runs/k4_goal_20261202/ideate_*/NOTES.md`, `synth/`.

## 1. The exact filter used everywhere

Model M: `num(C_i) = pi(P_i) + k_i (mod 26)` (or `k_i - pi(P_i)`), `pi` ANY letter map. Two crib positions with the same
plaintext letter give `k_j - k_i = C_j - C_i`, whatever `pi` is: 11 independent equations (chance pass 26^-11 per
parameter-free key rule). Mirror model D: `C_i = sigma(num(P_i) + k_i)`, `sigma` any map: same-cipher-letter pairs give
10 equations. One alphabet on both sides: 4 loop equations (`k73 = 0, k32 = 0, k65 = k27, k23 - k28 + k33 = 0`).
Both alphabets free: only `k27 = k65` and `k23 + k33 = k28 + k32`.

## 2. Observation: a mirror ("dual") parity regularity [INTERNAL RESULT, exploratory]

Known (owner, 2026-10-11, `formal/k4_parity`): `(C_i + i) mod 2` depends only on the plaintext letter (11 checks).
New: for the 10 same-cipher-letter crib pairs, `(P_i + i) mod 2` depends only on the cipher letter. AZ numbering only
(KA: 6/11 and 3/10). Found independently by two agents. Joint form: `(C_i + P_i + i) mod 2` is 1 on plaintext
{A,B,C,H,K,R} <-> cipher {K,L,M,N,P} and 0 on {E,I,L,N,O,S,T} <-> {F,G,Q,R,S,T,V,Y,Z}.

| null (4M trials) | primal | dual | both |
|---|---|---|---|
| uniform letters at crib slots | 1 in 2,061 | 1 in 203 | about 1 in 444,000 |
| K4's own letters shuffled | 1 in 2,036 | 1 in 171 | about 1 in 235,000 |

Look-elsewhere not quantified (the dual was the first mirror statistic examined; the primal was found after an unknown
number of looks). Exact consequences: in a Quagmire-type cipher with text-independent key at most one of the two can be
structural; both structural requires a class-preserving cipher with balanced classes. Ciphertext-only tests on the 73
unknown letters: "both structural" disfavoured (K4 near the 1st percentile of English under the coarse map); "primal
structural" compatible (power 0.5). In the formula search (section 3) the real cribs are ordinary once the null keeps
parity and unit slope (p = 0.62 and 0.99), so there is no further hidden regularity of that kind.

K1-K3 control (`q15_k123_parity_control.py`, 2026-12-03): K4's crib template slid over the verified K2 and K3 texts
(K1 is too short). Expected passes = sum of 2^-checks; null = ciphertext shuffled 1,000 times.

| section | placements | primal | dual | both |
|---|---|---|---|---|
| K2 AZ (Quagmire III on KA) | 296 | 0 (exp 0.26) | 0 (exp 1.28) | 0 (exp 0.001) |
| K2 KA | 296 | 0 | 1 (exp 1.28) | 0 |
| K3 AZ (transposition only) | 263 | 2 (exp 0.35, P 0.07) | 0 (exp 0.17) | 0 |
| K3 KA | 263 | 0 | 0 | 0 |

The K1/K2 system does not produce either regularity beyond chance, nor does English against unrelated letters; if K4's
regularities are structural they come from a different system. Weak control (expected counts below 2): it excludes only
a large built-in excess.

## 3. Closed families (co-linear; 0 valid survivors on real K4 in every row)

| family | size | notes |
|---|---|---|
| `alpha*row + beta*col` on a grid, widths 2-97, all offsets, 4 fills | 12.8M | M_AZ; also under D and KA frames |
| `a*i + w[i mod p]`, p 1-60; plus `b*floor((i+phi)/m)` | all p | no config with >= 2 (>= 4) tested cycles; one D_AZ F2b pair dead at the one-to-one stage |
| position formulas (grammar: grids w 2-40, digit sums, mod, floor, abs-distance, cumsum, products, order-2 recurrences mod 10/26), each also +-f + s*i | 1,334,558,464 distinct functions | best 8/11 (9/11 with slope, parity artefact); nulls uniform p 0.11 |
| linear combination of up to 4 features (polynomials, grids, digit sums, triangle waves, ciphertext lags/cumsums, tableau overlays, sculpture texts at every offset) | tiers to XAAA/TXA | all four targets; chance-rate hits only, none one-to-one |
| sculpture and reference texts as running key, strides 1-40, any alphabet | 1.5e7 to 2.0e11 per scan | only the trivial self-key (K4's own ciphertext inside the panel text) |
| 29.5M letters of text (120 sources) through 13-row and 26-row charts, multipliers, running totals, Porta-type signs | up to 2.0e11 | 0 |
| repeating keys of 13-26 letters from 762,985 words/pairs/substrings | 7.1e9 configs | 0 |
| repeating key p 13-23 (+ slope), any alphabet: crib-forced, all completions read | 477M completions | best -9.4 bits vs +39 to +84 planted; not English. p 17 (general model), p >= 24 not covered |
| +-1 key walk; pure progressive `a*i` with any two alphabets; geared disks; C_i depending only on the last 1-3 plaintext letters | algebra | impossible (see section 5) |
| hand number streams: number zoo, calendar walks, word counts, compass, spelled enumerations, route order numbers, 143,003 OEIS sequences, numbers indexing sculpture texts, streams along routes | about 3.2e8 streams x 650 (a,s) x 4 frames | 0 valid |
| clock read-outs: Berlin-clock lamps/rows, digital digits, world-clock names, calendars, wheels, clock-paced or clock-indexed keywords | 28 lens scripts + `q14_clock.py` (6.2M minute settings, 15.3M second settings, free linear combination, all 4 targets) | 0 |
| tableau geometry: overlays, strip reads, finger walks, border/body crossings + free keyword, feedback rows, copper neighbours | up to 1.5e12 / 3.2e13 (hashing) | 0 |
| stepped keyword on charts from 1,544,073 keyword alphabets, periods 2-23 | 1.06e10 | 0 |
| interrupted disk, every cipher-letter trigger set; restarts on every plaintext-letter set; odometers; two/three wheels; slope + up to 3 jumps | up to 5.9e11 per frame | 0 |
| evolving alphabets (extract/insert/swap + rotate rules) | 2.97M rule configs | 0 |
| letter and digit chain addition (short primers), 20 arithmetic frames (2x13, Z27, ...) | | closed for primers <= 5-7; longer at chance (undecidable) |
| `q12`: keyword-built alphabet (1,544,073) x unknown English or on-disk-text running key, 90 readings | 138,966,570 readings | English score K4 -82.03 vs nulls -80.89/-81.42/-83.01; exact text lookup 0; plants ranked 3,1,1 |
| `q13`: Quagmire IV with ANY TWO keyword-built alphabets, period p + slope d, crib phase slip free (meet-in-the-middle) | 2.38e12 pairs x 7,072 cells | 0 hits in every cell with >= 11 equations (all p <= 13); p 14-16 at chance rate (17 vs null 30) |

Measured untestable from 24 crib letters: two unrelated secret alphabets (2 equations); an unknown book as running key
under a secret alphabet (planted truth found in 1 of 12 worlds); repeating keys of 24+ letters.

Not covered by any row: non-co-linear models (transposition, nulls, insertion), key rules depending on the plaintext
beyond those listed, non-additive tableaux beyond those listed.

## 4. Archive read: the Smithsonian's online Jim Sanborn papers [PUBLIC FACT for the sources; readings are INTERNAL RESULT]

1,350 scans in 22 online folders fetched anonymously and read page by page; top pages re-read blind (three re-reads did
not complete). Result: **no K4 working, key, chart or plaintext is online.**

- The owner's IMG_1221-1238 are Box 6, Folder 18 ("Cracked Codes and Charts", online id ref80). Tableau sheet = scan 7,
  its back = scan 8, the IMG_1236 sketch = scan 9.
- Tableau sheet: the four SPEC-E rings are confirmed (D(5,7) faint, T(8,24), K(14,14), H(21,21)). New, recorded only
  (any K4 use needs the owner's preregistration, `docs/archive_aaa_doctrine.md` item 11): fine frames round the first-column
  letters R (2,1), T (5,1), A (8,1); seam between rows 13 and 14; no label column. No ring or frame matches a crib pair.
- Back of the sheet: three handwritten lines read alike by three blind readers: `Shadow in the` / `NiXNiXNiXNil .` /
  `ZQr em .`. Not an encipherment of line 1 under NIX in any of 6,656 simple tableau conventions.
- Dedication transcript (CIA typed transcript, 5 Nov 1990, ref78): "I used that table to encipher the top plate ... The
  bottom plate is enciphered in a much more difficult fashion ... There are two systems of enciphering the bottom text."
  In context "the bottom text" is the bottom plate (K3 + K4). `docs/two_systems_landscape.md` line 11 paraphrases it as
  K4 alone using two systems; that is an interpretation. (Not edited; owner decision.)
- The artist's book draft (ref74): plates cut before the plaintext was written; at the dedication he passed "some of the
  plain text and a partial code key" to Webster; later works "stuck with the coding systems developed during the Kryptos period".
- Printed clue sheets: NORTHEAST over cells 26-34 (numbering from O = 1) and a typed sheet with BERLIN handwritten under 64-69.
- ref73 scans 30-48 are worksheets for a Russian-language piece (keys МЕДУЗА and row ЧШЖИФ, chart keyed ТЕНЬ, note
  "Round room (3) / corrected Russian Matrix"), no Kryptos text. They match the descriptions of IMG_1211 and IMG_1218 in
  `reference/archive_photo_evidence_inventory.md`, so the "IMG_1212 = ACTUAL working tableau for Kryptos / null mask"
  reading is probably wrong (not yet compared image by image). ref73 scan 26 is Gillogly's 1999 K3 worksheet.
- 1988 scale model photo (ref215 scan 54) = the community's known "Pre-K" model; nothing new.
- Correspondence 1984-2017 (Box 3 Folders 6-8): clean negative for code, method or key.
- Finding aid 2025-03 vs 2026: "Box 6, Folder 13: Stencil Patterns, circa 1988" and an unlabeled CD (Box 6, Folder 25)
  are no longer listed; "Cracked Codes and Charts" went from three folders to two; a 2026 donation (Boxes 18-20) was added.

## 5. Exact arguments (no compute)

- Pure progressive key `a*i`, any two alphabets: `k27 = k65` forces `38a = 0 (mod 26)`, a in {0, 13}, both fail. One
  alphabet on both sides: S->S at 32 and K->K at 73 (41 apart) exclude every slope.
- +-1 key walk (M_AZ): crib 1 forces steps 25-28 = -1 and then needs `s23 + s28 + s29 = 5`. Impossible.
- Geared disk (key = completed turns): `k23 + k33 = k28 + k32` needs zero turns across T, N, O, R, T.
- C_i depending only on P_i and the previous 1-3 plaintext letters: EA/EAS/EAST at 21 and 30 give different cipher letters.
- Disk advanced by any function of the plaintext letter: E 21->30 (+1) and A 22->31 (-1) sum g over the same multiset.

## 6. Open (specified, not built)

Eight curated test specifications from the session's workflow were not built (usage limit): one-alphabet loop filter
completion, long-key solve-and-read at p 17 and 24 in all frames, plaintext autokey with secret alphabets,
keyword-alphabet join against rule keys and streams, alternating lookup direction, mask-then-keyword chart over the full
keyword list, clock-paced keyword, chain-addition digit pads. Specs are in the workflow journal referenced in NOTES.md.
