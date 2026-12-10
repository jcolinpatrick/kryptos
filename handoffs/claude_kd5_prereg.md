# Preregistration: the F1k universe under every table convention (turn 13)

Written 2026-12-04, before any run of `handoffs/claude_kd5.py` on the carved K4 text. Everything measured
beforehand was on K1 to K3 or on shuffled text (self-test, benchmark).

## What is tested

[POLICY] Turn 11 closed the frozen phase 4 of E-KEYDISC-01 for one way of using the table: Vigenere sign,
Kryptos alphabet for text and key. This test keeps everything else from that phase and varies only the table
convention. Unchanged, and still checked against the frozen hashes at start-up:

- Transpositions: two keyed columnar stages, each width 2 to 7, every column order, each read down or up.
  5,912 x 5,912 x 4 = 139,806,976.
- Keyword systems: one keyword (periods 3 to 25) or two keywords (periods 3 to 15 each), each placed before,
  between or after the stages. 849 per transposition.
- Cribs: the 24 public plaintext letters at positions 21-33 and 63-73, imported from the kernel.
- Dictionary D: 1,018,674 words, sha256 `281af278...872e`. Every rotation, every indicator (free offset T).
- Assumption A1 (inherited, low prior): the cribs sit at plaintext positions and the transposition moves them.

New: how a keyword letter is applied. Each layer is Vigenere (C = P + K), variant Beaufort (C = P - K) or
Beaufort (C = K - P). Text letters are indexed on the Kryptos alphabet (KA) or the standard alphabet (AZ). The
key letter is read on KA or on AZ, independently per layer.

- Two keywords: 9 mode pairs x 2 text alphabets x 4 key-alphabet pairs = 72 named conventions. The two layers
  must share the text alphabet, otherwise their shifts do not add and the crib equations are not linear.
- One keyword: 3 modes x 4 (ciphertext alphabet, plaintext alphabet) pairs x 2 key alphabets = 24 named
  conventions. The mixed pairs are the Quagmire I and II shapes with the two alphabets Kryptos carries.

All 96 are the linear system `a(C) - s*b(P) = sigma1*c1(w1) + sigma2*c2(w2) - T (mod 26)`. They reduce to 80
distinct equation conventions in 8 consistency classes (a, b, s): 56 for two keywords, 24 for one. Two of the
80 were run in turn 11 (KA Vigenere, one and two keywords) and are run again as a regression. The sign pattern
`-P - K1 - K2` is not produced by any of the nine mode pairs and is not tested.

Size of one pass over K4: 513,371,215,872 linear systems solved (4 classes x 849 systems + 4 classes x 69
one-keyword systems, per transposition), deciding 45,336 (system, convention) pairs per transposition,
6,338,289,063,936 in all, of which 6,219,592,941,312 are new.

A (transposition, system, convention) SURVIVES if some dictionary word, or pair of words, satisfies all 24
crib equations. Each survivor must then (i) return 24 of 24 crib letters through the reference engine's
independent rebuild on the relabelled text, and (ii) decrypt to the same 97 letters, with 24 of 24 cribs, through
a separate stage-by-stage model of its named convention, and re-encrypt to the carved text.

## Engine

`handoffs/claude_kd5.py`, importing the turn 11 kernel pieces from `handoffs/claude_kd4.py`. Per class the
kernel decides consistency of every system exactly as in turn 11. For a consistent two-keyword system it
evaluates the turn 11 rejection step for four key variants per layer (alphabet x sign) and keeps the variant
pairs it cannot reject. Two speed changes, neither of which alters a verdict: when a keyword's largest linked
group has four or more letters the candidate words are listed from a four-position index instead of the
three-position one (each listed word is still checked against every in-group difference), and the keyword that
is cheaper to list is tried first. Rejection only. Every system with a kept variant, and every consistent one-keyword
system, goes to the unchanged reference engine (`solver.solve`, `screen.screen_one`, `screen.screen_two`,
`verify_survivor`) through a letter-by-letter relabelling of text, cribs and words that turns the convention
into the reference engine's own equations. When the two layers use different variants the join is
`screen_two`'s, copied, with one relabelled dictionary per layer.

## Gates that must pass before the K4 pass (`--selftest`)

1. The frozen preregistration block still hashes to the committed value.
2. The stage-by-stage model equals the repo kernel's Vigenere, Beaufort and variant Beaufort, equals the repo
   kernel's Quagmire encryption for all four alphabet pairings, decrypts K1 with PALIMPSEST and K2 with
   ABSCISSA, and equals the reference `encrypt_model` on 200 random routes for the turn 11 convention.
3. Class 0 reproduces the turn 11 kernel exactly on 3 whole shuffled tasks (consistent counts and not-rejected
   counts).
4. Kernel consistent counts equal the reference engine run on relabelled text, 8 classes x 4 cells.
5. Variant rejection never drops a pair the reference keeps (6,000 reduced-crib systems, every allowed variant
   pair), and equals the reference verdict wherever both layers have a three-letter linked group.
6. A random sample of kernel-rejected (system, variant pair) from whole shuffled tasks in classes 0 to 3: the
   reference engine agrees each is consistent and finds no word pair.
7. The two-dictionary join equals brute force on toy dictionaries (240 planted systems, a quarter of them twin
   systems), and equals `screen_two` when both layers use the same variant.
8. All 96 named conventions planted with rotated keys and random indicators, each recovered end to end with the
   right words, rotations, variants, offset and all 97 plaintext letters. Two restrictions, both for run time:
   one-keyword plants use periods 16 to 25, and a plant is redrawn if its text also satisfies a twin system (two
   keywords, same placement, same period). A consistent twin has no constraint inside either keyword, so the
   reference engine lists every word pair of that period for 16 variant pairs, which takes minutes. On real or
   shuffled text a twin can only be consistent where a one-keyword system of period 15 or less is, which turn 11
   saw 0 times in 139,806,976 transpositions; if one occurs in the K4 pass it is screened in full, not skipped.
9. The same task run twice gives identical counts.

If any gate fails, the K4 pass does not run.

## Decision rules for the K4 pass (`--run`)

- **Complete:** 94,592 of 94,592 jobs (8 classes x 11,824 stage-1 orders) and 139,806,976 transpositions
  counted in every class.
- **Integrity**, all required:
  - 0 systems the kernel called consistent and the reference engine called inconsistent;
  - class 0 consistent counts equal the turn 11 checkpoint in every one of its 122,256 x 849 cells, and the
    (KA+, KA+) not-rejected count equals turn 11's 106;
  - the class 0 slice for first-stage widths 2 to 4 hashes to `951f8074e7f9884d...`, the value Codex
    reproduced independently in turn 12. Class 1 (variant Beaufort and Beaufort on KA) uses a different
    right-hand side for s = -1; for s = +1 the variant Beaufort consistency array IS class 0's, which is the
    identity Codex asked me to confirm.
- **Primary outcome:** the number of verified survivors over the 78 new equation conventions.
  - 0, null clean, integrity met: clean negative in scope. No dictionary-D keyword or keyword pair, at any
    rotation and indicator, fits the cribs under any F1k transposition with these 849 systems under any of the
    96 named conventions, under A1.
  - 1 or more: not a solution. I report each with its convention, words, plaintext, the frozen language gate
    (quadgram mean against -5.40) and rank, run the full 20-shuffle null on its cell and convention, and send it
    to red-team review. No claim of progress before that.
- **Secondary, descriptive only:** consistent counts per class and cell; not-rejected counts per variant pair.

## Null (`--null`)

The turn 11 design, unchanged: 20 letter-preserving shuffles with the frozen seeds 0 to 19, the same stratified
5% of stage-1 orders (596 per shuffle, seed 20260927), every class, same code path. 95,360 jobs, the compute of
one K4 pass. Any null survivor or failed verification is a suspected engine fault: halt, audit, and the K4
result is void until explained.

## Multiplicity

80 conventions instead of 1 multiplies the chance of an accidental fit by at most 80. Turn 11 observed, for one
convention, 0 fits among 2.2 billion consistent systems on K4 and 0 among 2.2 billion on shuffles, so the
expected count stays far below one. A survivor here would still be treated as a candidate, never as a result.

## Not covered

Keys outside D; a stage of width 8 or more; two keywords through a mixed table (plaintext and ciphertext on
different alphabets), which is not linear; alphabets other than KA and AZ; autokey, running key or progressive
keys; models where the cribs are not transposed.

## Stop rule

One pass over this universe. No widening after seeing results. The follow-up is handed to the partner and
declared in the turn note before it is run.

## Commands

```bash
PYTHONPATH=src python3 -u handoffs/claude_kd5.py --selftest
PYTHONPATH=src python3 -u handoffs/claude_kd5.py --benchmark
PYTHONPATH=src python3 -u handoffs/claude_kd5.py --run  --workers 22
PYTHONPATH=src python3 -u handoffs/claude_kd5.py --null --workers 22
PYTHONPATH=src python3 -u handoffs/claude_kd5.py --report
```
