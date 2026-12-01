# Sculpture-intrinsic running keys for K4, on verified texts (2026-11-30)

**Script:** `scripts/crib_analysis/e_crib_75_sculpture_running_key_verified.py`
**Summary data:** `docs/audits/sculpture_running_key_verified_2026_11_30.json`
**Reproduce (about one minute on 22 cores; needs `numpy`, pinned in `requirements.txt`):**

```bash
PYTHONPATH=src python3 -u scripts/crib_analysis/e_crib_75_sculpture_running_key_verified.py --selftest
PYTHONPATH=src python3 -u scripts/crib_analysis/e_crib_75_sculpture_running_key_verified.py --workers 22
```

## Why this exists

The "running key from the K1-K3 texts" elimination rested partly on scripts
that carried their own copies of the K1-K3 texts, and many of those copies
were invented after the first 20 to 60 letters (see
`docs/audits/kryptos_text_integrity_audit_2026_09_29.md`). The conclusion was
re-derived on verified texts on 2026-09-29, in a session whose scripts were
never committed. This imports that work. Every number below is identical to
that session's.

## What was tested

**The idea:** K4's key is a stretch of text already on the sculpture, used as
a running key, one key letter per K4 letter, in the direct frame.

**Texts (31).** K1, K2 and K3 plaintext, as carved and with the known
misspellings corrected; the three joined in sculpture order and in Antipodes
order; K1, K2 and K3 ciphertext; the whole cipher panel; the Antipodes
ciphertext order; the Vigenere tableau read by rows and by columns, with and
without its extra letters; the K0 Morse text in its disputed readings, with
and without the extra dits; and the K2 coordinates spelled out.

**Before any search the texts are verified:** K1 and K2 ciphertext decrypt to
their plaintext under the known keys, K3 ciphertext unscrambles to its
plaintext by the known double rotation, and all agree with the repo reference
(`kryptosbot/panel_cribs.py`). The script stops if any check fails.

**How each text is used.** Read forward or reversed; with punctuation dropped,
or kept as a key cell that leaves the cipher letter unchanged; starting at
every possible offset, wrapping around.

**Tableau conventions.** Plaintext, ciphertext and key letter each indexed in
AZ or in KA.
- Primary scope: Vigenere, Beaufort and Variant Beaufort forms, no shift.
  24 conventions, 1,008,768 configurations.
- Extended scope: a fourth sign pattern and every constant shift 0 to 25.
  832 conventions, 34,970,624 configurations.

**Score:** how many of the 24 known plaintext letters come out right.

## Result [INTERNAL RESULT]

**Best score: 8 of 24, in both scopes.** That is at or below what chance
gives. Each null repeats the entire search 200 times, so the best score is
compared with the best score.

| Null | Scope | Real best | Null best, range over 200 repeats | p (null best >= real) |
|---|---|---|---|---|
| Letters of every text shuffled | primary | 8 | 7 to 11 | 0.76 |
| Letters of every text shuffled | extended | 8 | 8 to 11 | 1.00 |
| K4's letters shuffled | primary | 8 | 6 to 9 | 0.39 |
| K4's letters shuffled | extended | 8 | 8 to 10 | 1.00 |

Restricting to offsets that do not wrap around the end of a text gives the
same picture (primary p 0.64 and 0.32; extended p 1.00 and 1.00).

Best score by text group, primary scope: K1-K3 plaintexts 7, ciphertexts 8,
tableau 7, K0 Morse 5, coordinates 5.

**Physical overlay.** Pairing each K4 cell on the cipher panel with the
tableau cell at the same row and column, or its mirror image, gives at most
3 of 24 in the primary scope and 6 of 24 in the extended scope.

**Conclusion.** None of these texts is K4's running key under any of these
conventions in the direct frame.

## Secondary look at the middle of the distribution (exploratory)

The maximum is the pre-stated statistic. As a secondary check the script also
counts **distinct** configurations scoring 6 or more, and 7 or more, per text
group, against both nulls. These are many cells (2 nulls x 2 scopes x 2
thresholds x up to 6 groups) and no multiplicity correction is applied, so
none of this is a finding. It is recorded so that nobody has to rediscover it.

- **Against shuffled K4**, the extended-scope count at 6 or more is higher
  than the null mean: 4,062 against 2,318 (p 0.040). By group: ciphertexts
  p 0.005, K0 Morse 0.015, plaintexts 0.025, tableau 0.045. At 7 or more
  nothing is below p 0.11. The primary scope shows nothing below p 0.05.
- **Against shuffled texts**, the same counts are well *below* the null for
  every group except the tableau: for example plaintexts 836 against a null
  mean of 2,375. A real running key would beat this null, not trail it.
- **Explanation of the shuffled-K4 excess.** If key letters were drawn at
  random with English letter frequencies, with no order at all, the expected
  number of extended-scope conventions scoring 6 or more is already higher for
  the real K4 than for 98.5% of shuffles (0.231 against a mean of 0.200,
  p 0.015). So that excess is a letter-frequency effect of where K4's crib
  letters fall, not a sign of a text in the right order.
- **The tableau** is the one group above the shuffled-text null (extended, 6
  or more: 2,370 against 1,865, p 0.005, which is the smallest p that 200
  repeats can give). Shuffling the tableau's letters destroys what makes it a
  tableau, 26 shifts of one alphabet, so that null is not matched to it. The
  null that keeps the tableau intact is shuffled K4, where the tableau count
  is unremarkable (p 0.045, with null repeats reaching 5,052) and the count at
  7 or more is p 0.14. The tableau's best score is 7 to 8, the same as chance.

## Controls

`--selftest` passes:

- **Text verification** as described above.
- **Real-data control:** the first 97 letters of K2, with key ABSCISSA and the
  K1/K2 convention, score 24 of 24 at offset 0.
- **12 planted keys:** a random plaintext carrying the K4 crib words is
  enciphered with a randomly chosen text, mode, direction, offset and
  convention; the search finds each at 24 of 24.
- **Cross-check:** the vectorised scores equal a plain decrypt-and-count on
  3,000 random configurations.
- The crib keystreams under AZ Vigenere, AZ Beaufort and KA Vigenere match the
  known values.

The 2026-09-29 session also had a second, independently written
implementation that agreed with the first on the texts, the controls and the
real search. That second implementation is in the rescue copy and is not
imported.

## What changed on import

- K4 comes from `kryptos.kernel.constants`; ciphertext and cribs are explicit
  arguments throughout.
- K1-K3 plaintexts are not embedded as literals. They are produced by
  decrypting the carved panel and checked against the repo reference, so the
  text-integrity guard has nothing new to flag (it reports none in this
  script).
- The distinct-configuration tail counts are computed inside the same 200 +
  200 null repeats as the maxima. The original used separate, smaller null
  runs for them, so those p-values differ slightly from the original logs; the
  real counts are identical.

## Scope and limits

- Direct frame only. A transposition, mask or any crib-moving layer is not
  covered.
- Only the 31 listed texts. External texts (Carter, other books) are separate
  work.
- Only AZ and KA as alphabets. A different mixed alphabet is not covered here.

## Performance notes

- **Hot path:** one search is a dense matrix product and takes about a second.
  The cost is the 400 null repeats, run in a process pool with BLAS threads
  set to 1.
- **Run measured:** 22 workers, unpinned, Python 3.12.3, numpy 2.4.3, AVX2 and
  AVX-512 visible. 49 seconds in total, 43 of them for the nulls.
- **Worker count:** not tuned beyond the 22-worker cap; no claim that this is
  the fastest configuration.
