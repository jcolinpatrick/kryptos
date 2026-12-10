# Preregistration: E-KEYDISC-01 phase 4 (family F1k) with a compiled prefilter

Written 2026-12-03, before any run on the carved K4 text. Everything below was fixed first; the only things
measured beforehand were on shuffled text (self-test, a 3-task timing probe, the benchmark).

## What is tested

[POLICY] The test itself is not new and not mine to change. It is phase 4 of E-KEYDISC-01, frozen on
2026-09-27 (`docs/campaigns/key_discovery_algebraic_design_2026_09_27.md`, preregistration hash
`2d84125e041fd192eb26bb8d67636b038a819f2b0d58f9420a6abcae22e06820`, checked by the script at start-up).
Phases 1 to 3 ran and closed with 0 survivors. Phase 4 never ran because the reference engine needs about
3,700 CPU-hours for it.

- Transpositions: two keyed columnar stages, each of width 2 to 7, every column order, each read down or up.
  5,912 x 5,912 x 4 = 139,806,976.
- Substitution: one or two keyword layers on the Kryptos alphabet (K1/K2 style, Vigenere sign), each placed
  before, between or after the two stages. One layer: periods 3 to 25. Two layers: periods 3 to 15 each.
  849 systems per transposition, 118,696,122,624 systems in all.
- Cribs: the 24 public plaintext letters at positions 21-33 and 63-73, imported from the kernel.
- Dictionary D: 1,018,674 words of 3 to 25 letters, sha256 `281af278...872e`, checked at start-up. Every
  rotation of every word is tried, and every indicator letter (the free offset T).
- Assumption A1 (inherited, low prior): the cribs sit at plaintext positions and the transposition moves them.

A (transposition, system) pair SURVIVES if some dictionary word, or pair of words, satisfies all 24 crib
equations. Each survivor is then re-decrypted through the reference engine's independent rebuild
(`keydisc/verify_path.py`) and must return 24 of 24 crib letters.

## What is new: the engine only

`handoffs/claude_kd4.py`. A compiled kernel decides consistency of every system. For a consistent two-layer
system it then tries to prove that one layer admits no dictionary word, using a precomputed index of three
letter positions. That step can only reject. Every system it cannot reject is handed to the reference
engine unchanged (`solver.solve`, `screen.screen_one` / `screen_two`, `verify_survivor`). A survivor is
whatever the reference engine says is a survivor.

## Gates that must pass before the K4 pass (`--selftest`, all on K1 to K3 or shuffled text)

1. The frozen preregistration block still hashes to the committed value.
2. Kernel stage map equals the reference stage map on 400 random stages; the K3 route maps K3 plaintext to
   K3 ciphertext, 336 of 336.
3. K1 returns PALIMPSEST and K2 returns ABSCISSA at phase 0.
4. Kernel consistent counts equal the reference engine's for every (cell, system) of 3 whole blocks.
5. The rejection step never drops a system the reference keeps, on 6,000 random reduced-crib systems, and
   equals the reference verdict wherever both layers have a three-letter linked group.
6. A random sample of kernel-rejected systems from whole shuffled-text tasks: the reference engine agrees
   each is consistent and finds no word pair.
7. 40 planted keys recovered end to end with the right words, rotations and offset, covering one and two
   layers, all three placements, a period 3 or 4 key, a non-K indicator, a rotated key, two or more
   components, and untouched key letters.
8. The same task run twice gives identical counts.

If any gate fails, the K4 pass does not run.

## Decision rules for the K4 pass (`--run`)

- **Complete** means 11,824 of 11,824 stage-1 tasks done and exactly 139,806,976 transpositions counted.
- **Integrity:** the count of systems the kernel called consistent and the reference engine called
  inconsistent must be 0. Anything else voids the pass.
- **Primary outcome:** the number of verified survivors.
  - 0 verified survivors, null clean, integrity 0: phase 4 is a clean negative in scope. Scope statement:
    no dictionary-D keyword or keyword pair, at any rotation and indicator, fits the cribs under any F1k
    transposition with these 849 systems, under A1. It says nothing about keys outside D, widths above 7,
    other tableaus, or cribs that do not move with the transposition.
  - 1 or more: not a solution. I report every survivor with its words, plaintext, the frozen language gate
    (quadgram mean against the floor of -5.40) and whether the key is identified, run the full 20-shuffle
    null on its cell, and send it to red-team review. Promotion follows section 7.2 of the frozen spec, not
    my judgement. No claim of progress before that.
- **Secondary, descriptive only:** consistent counts per (w1, d1, w2, d2, system). No decision hangs on them.

## Null (`--null`)

20 letter-preserving shuffles of K4, the frozen seeds 0 to 19 (`random.Random(seed).shuffle`), same universe,
same code path. Any null survivor or failed verification is a suspected bug: halt, audit, and the K4 result
is void until explained. The spec's own analysis puts the expected number of false survivors far below one,
so the null can only expose engine faults; it cannot rank K4.

## Deviations from the frozen spec (declared now)

- **D1, null sample.** The spec samples 5% of cells (seed 20260927) and adds cells with a K4 survivor or a
  consistency-excess flag. My kernel works a whole stage-1 order at a time, so I sample 5% of the stage-1
  orders inside every (width, direction) pair, at least one each, with the same seed: 596 tasks x 20 shuffles
  = 11,920 tasks, the same compute as one K4 pass. Every one of the 122,256 cells is touched in every
  shuffle, at 5% depth. A cell with a K4 survivor still gets the full null.
- **D2, consistency-excess flag.** Not computed. In the reference engine it only selected extra null cells.
- **D3, units.** My consistent counts are raw configurations. The reference engine also reports counts
  de-duplicated by crib image. Survivors are counted per configuration in both.
- **D4, artefacts.** No per-cell coverage ledger CSV. The checkpoint holds consistent and not-rejected counts
  for all 122,256 cells, the list of finished tasks, and every survivor record.
- **D5, shuffled benchmark text.** Seed 1000003, the frozen `bench_seed`.

## Stop rule

One pass over the frozen universe. No widening after seeing results. If the K4 pass is clean, the turn's
follow-up is a parameter extension handed to the partner, declared in the turn note before it is run.

## Commands

```bash
PYTHONPATH=src python3 -u handoffs/claude_kd4.py --selftest
PYTHONPATH=src python3 -u handoffs/claude_kd4.py --benchmark
PYTHONPATH=src python3 -u handoffs/claude_kd4.py --run  --workers 22
PYTHONPATH=src python3 -u handoffs/claude_kd4.py --null --workers 22
PYTHONPATH=src python3 -u handoffs/claude_kd4.py --report
```
