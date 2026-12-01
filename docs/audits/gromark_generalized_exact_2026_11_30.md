# Generalized Gromark on K4, decided exactly (2026-11-30)

**Script:** `scripts/crib_analysis/e_crib_74_gromark_generalized_exact.py`
**Summary data:** `docs/audits/gromark_generalized_exact_2026_11_30.json`
**Reproduce (about 4 minutes on 22 cores; needs `numpy` and `ortools`, pinned in `requirements.txt`):**

```bash
PYTHONPATH=src python3 -u scripts/crib_analysis/e_crib_74_gromark_generalized_exact.py --selftest
PYTHONPATH=src python3 -u scripts/crib_analysis/e_crib_74_gromark_generalized_exact.py --phase all --workers 22
PYTHONPATH=src python3 -u scripts/crib_analysis/e_crib_74_gromark_generalized_exact.py --summarize
```

## The model

A Gromark-type cipher adds a running numeric key to the plaintext, with the
plaintext and cipher letters read through two mixed alphabets. The key starts
from a short primer and extends by a lagged recurrence:

    k_i = (a*k_{i-n} + c*k_{i-n+j}) mod b

The sweep covers 729 rules: base `b` from 3 to 26, primer length `n` from 2 to
8 with `b^n <= 300,000`, `(a, c)` in {(1,1), (1,-1), (-1,1)}, and every lag
`1 <= j < n`. That is 36,203,781 primers. Base 10, length 5, `a = c = 1`,
`j = 1` is the classic Gromark that Bean (2021) analysed.

**Scope.** Direct frame only (carved position i holds the cipher letter of
plaintext letter i), and these 729 rules only.

## Results [INTERNAL RESULT]

| Phase | Question | Result |
|---|---|---|
| Sweep | For how many primers does **some** pair of mixed alphabets fit all 24 crib letters? | 9,884 of 36,203,781 (308,602 pass the fast necessary filter). No solver timeouts. |
| Keyword lookup, two alphabets | Does any of those 9,884 keys fit with one alphabet from the thematic pool (19,926 alphabets, including AZ and KA) and the other from the full keyword pool (1,547,991), in either order, with any constant shift and either sign of the key? | 0 hits |
| Keyword lookup, same alphabet | Does any key fit with the same keyword alphabet on both sides (1,547,991 alphabets)? | 0 hits |
| Shared free alphabet, as on 2026-09-29 | Does any key fit with one mixed alphabet on both sides, over all 26!, no shift, Vigenere or Beaufort form? | 0 of 19,768 |
| Shared free alphabet, extension | Same, with a free constant shift and a third (subtractive) form | 0 of 29,652 |

Keyword alphabets are built two ways from every word of two or more letters in
`wordlists/english.txt` and the four thematic lists: keyword first, then the
rest of the alphabet; and the ACA keyed-columnar construction.

**What this means.** A Gromark of these 729 kinds cannot have produced K4 in
the direct frame with a straight alphabet on either side, with AZ or KA on
either side paired with a keyword alphabet, with two keyword alphabets when
one comes from the thematic pool, or with any single alphabet used on both
sides. It remains possible only with two different mixed alphabets that fall
outside those pools. The 9,884 feasible primers are not evidence for Gromark:
two free alphabets have enough freedom to fit 24 letters.

**Why the shared-alphabet phase is fast.** K4 has two crib positions where the
cipher letter equals the plaintext letter (0-indexed 32 and 73). With one
alphabet on both sides, the key digits there are forced to be equal for the
Vigenere-type forms; only 744 of the 9,884 keys satisfy even that, and the
solver rejects the rest in about a millisecond each.

## Agreement with earlier work

- **2026-09-29 clean-room session** (never committed; this imports it): the
  sweep matches rule by rule. For all 729 rules the filter count, the feasible
  count and the list of feasible primers are identical. Lookup hits and the
  0 of 19,768 shared-alphabet result are also identical.
- **Bean 2021:** for the classic rule, 1,040 primers pass the filter and 39 are
  feasible, as published.

## Controls

`--selftest` passes 13 checks: the Bean reproduction above; three synthetic
ciphertexts built from a known keyword alphabet and a known Gromark key (cipher
alphabet from PALIMPSEST, SHADOW or BERLIN; plaintext alphabet AZ, KA or the
same alphabet), where the true primer must survive the filter, the solver must
find the true key feasible, and the lookup must return the planted alphabets;
a planted random shared alphabet that the shared solve must find feasible; and
a deliberately wrong key that it must reject.

## What changed on import, and what was left out

- Ciphertext and cribs come from `kryptos.kernel.constants` and are passed
  explicitly to every function.
- The keyword lookups are vectorised hash joins; any hash match is re-checked
  exactly, so a hash collision cannot create or hide a hit.
- The keyword pool uses words of two or more letters throughout (the original
  single-side lookup used three or more), so it is slightly larger.
- The free-shift arm of the shared phase is new.
- **Not imported:** the annealing stage that searched two free alphabets for a
  readable decrypt. Its original notes carry a search-power caveat, so it is
  not an exact result and is not claimed here.

## What this corrects

`docs/elimination_tiers.md` and `docs/invariants.md` once marked Gromark as
eliminated on reasoning that does not hold ("Vimark is periodic", and the
retracted E-FRAC-35), using sweeps that fixed AZ or KA on both sides. Those
rows now cite this result with its actual scope. This is the second of the
three evidence imports AUDIT-6 is waiting on.

## Performance notes

- **Hot paths:** a numpy recurrence and boolean filter over primers, many
  small CP-SAT solves, and numpy hashing with `searchsorted` for the lookup.
  All native and CPU-bound, parallelised by a process pool with native thread
  pools forced to one thread.
- **Run measured:** 22 workers, unpinned, Python 3.12.3, numpy 2.4.3, ortools
  9.15.6755, AVX2 and AVX-512 visible. Sweep 41 s wall (889 CPU-seconds;
  slowest rule 17 s). Lookup 137 s including 19 s to build the alphabets.
  Shared phase 2 s for 49,420 solves.
- **Worker count:** not tuned beyond the 22-worker cap; no claim that this is
  the fastest configuration. The lookup is the longest phase.
- **Memory:** the lookup tables are about 200 MB, built once and shared with
  forked workers.
