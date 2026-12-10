#!/usr/bin/env python3
"""Attainable crib-score ceiling for periodic-substitution-over-transposition models.

ID:     attainable_crib_ceiling
Family: _infra (structural pre-filter, not an attack)
Origin: red-team finding D1 against
        f_released_length_q3_outer_columnar_inner_2026_08_23 (2026-08-23)

WHAT THIS COMPUTES

For the model  CT = Q(transpose(PT))  where Q is any periodic substitution whose
shift depends only on (position mod p), the maximum crib_score attainable over
ALL 26^p keys and ALL 26 indicators is a CLOSED-FORM function of the geometry
alone. No search required.

    Decrypt gives  PT[q] = D[iperm[q]]  with  D[j] = pt_alpha[(ct_idx[CT[j]] - shift_j) % 26]
    and            shift_j = (ct_idx[key[j mod p]] - indicator_pos) % 26

    So a crib (q -> c) at intermediate index j = iperm[q] REQUIRES

        shift_j == t_q := (ct_idx[CT[j]] - pt_idx[c]) % 26

    t_q contains no key letter and no indicator: it is fixed by the ciphertext,
    the crib, and the permutation. But shift_j is constant within each residue
    class j mod p. Therefore cribs whose intermediate indices are congruent
    mod p must demand the SAME t, and at most the largest agreeing subset of
    each class can be satisfied simultaneously:

        ceiling = sum over residue classes r of  max multiplicity of t within r

WHY IT MATTERS

This is the permutation-transformed form of the Bean-style structural argument.
A campaign that declares "Bean is inapplicable by construction because the inner
layer is a non-additive transposition" is literally right about the canonical
index sets and operationally wrong: the constraint transfers through the
permutation, and computing it costs seconds. Cf. docs/elimination_tiers.md
E-FRAC-35 ("ANY transposition + periodic key", universal over all 97!
permutations) which states the same class of result at length 97.

MEASURED CONSEQUENCE (2026-08-23): for single-layer Quagmire III over keyed
columnar, over every length 74-96, every thematic columnar keyword, and every
tableau/convention pair, the maximum attainable crib_score at period lengths
3-15 is 18/24. A solution needs 24. Both the 2026-06-17 campaign (L=97, max
19/24) and tiers P1/S1/S2 of the 2026-08-23 campaign were therefore searching
spaces that could not contain the answer, for any key whatsoever.

The STACKED case: the lcm-class bound computed here (--stacked) is LOOSE. For same-alphabet additive
stacks, the exact bipartite test (scripts/crib_analysis/f_stacked_and_nonperiodic_ceiling.py, and the
E-KEYDISC-01 solver) shows survivors only at the null rate, and only where the pair's exact rank reaches
24 (p1 + p2 >= 25). "A ceiling of 24 is common" holds only for pairs whose exact rank is below 24 under
this loose bound; do not use it as a gate for stacked campaigns.

USE THIS AS A PRE-FILTER before spending compute on any campaign in this family.

Run:
    PYTHONPATH=src python3 scripts/_infra/attainable_crib_ceiling.py --by-period
    PYTHONPATH=src python3 scripts/_infra/attainable_crib_ceiling.py --verify
    PYTHONPATH=src python3 scripts/_infra/attainable_crib_ceiling.py --length 97 --by-period
"""
from __future__ import annotations

import argparse
import os
import random
import re
import sys
from collections import Counter
from math import lcm
from typing import Optional

_ROOT = os.path.dirname(os.path.abspath(__file__))
while not os.path.exists(os.path.join(_ROOT, "src")):
    _ROOT = os.path.dirname(_ROOT)
sys.path.insert(0, os.path.join(_ROOT, "src"))

from kryptos.kernel.alphabet import keyword_mixed_alphabet
from kryptos.kernel.constants import CRIB_DICT, CT
from kryptos.kernel.transforms.quagmire import quagmire_decrypt
from kryptos.kernel.transforms.transposition import (apply_perm, columnar_perm,
                                                     invert_perm)

TABLEAUS = ("KRYPTOS", "PALIMPSEST", "ABSCISSA")
CONVENTIONS = (("KRYPTOS", "KRYPTOS"), ("PALIMPSEST", "PALIMPSEST"),
               ("ABSCISSA", "ABSCISSA"), ("KRYPTOS", "PALIMPSEST"),
               ("KRYPTOS", "ABSCISSA"))


def col_order(kw: str) -> list[int]:
    kw = kw.upper()
    ranked = sorted(range(len(kw)), key=lambda i: (kw[i], i))
    return [ranked.index(c) for c in range(len(kw))]


def columnar_pool() -> list[str]:
    path = os.path.join(_ROOT, "wordlists", "thematic_keywords.txt")
    words = set()
    with open(path, encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            w = line.strip().upper()
            if re.fullmatch(r"[A-Z]+", w or "x") and 5 <= len(w) <= 21:
                words.add(w)
    return sorted(words)


def required_shifts(length: int, colkw: str, ct_kw: str, pt_kw: str
                    ) -> list[tuple[int, int]]:
    """[(intermediate index j, required shift t)] for every in-frame crib."""
    ct_idx = {c: i for i, c in enumerate(keyword_mixed_alphabet(ct_kw))}
    pt_idx = {c: i for i, c in enumerate(keyword_mixed_alphabet(pt_kw))}
    iperm = invert_perm(columnar_perm(len(colkw), col_order(colkw), length))
    body = CT[:length]
    out = []
    for q, ch in sorted(CRIB_DICT.items()):
        if q >= length:
            continue
        j = iperm[q]
        out.append((j, (ct_idx[body[j]] - pt_idx[ch]) % 26))
    return out


def ceiling_single(length: int, colkw: str, ct_kw: str, pt_kw: str, p: int) -> int:
    """Max crib_score over all 26^p keys and all 26 indicators, single layer."""
    classes: dict[int, list[int]] = {}
    for j, t in required_shifts(length, colkw, ct_kw, pt_kw):
        classes.setdefault(j % p, []).append(t)
    return sum(Counter(v).most_common(1)[0][1] for v in classes.values())


def ceiling_stacked(length: int, colkw: str, ct_kw: str, pt_kw: str,
                    p_a: int, p_b: int) -> int:
    """Necessary-condition ceiling for two stacked periodic layers.

    The total shift at j is s_a(j mod p_a) + s_b(j mod p_b), so the binding
    classes are j mod lcm(p_a, p_b). This is an UPPER bound only: it ignores the
    additive counting constraints linking the two layers, so a config reaching
    24 here is not guaranteed solvable, merely not excluded.
    """
    classes: dict[tuple[int, int], list[int]] = {}
    for j, t in required_shifts(length, colkw, ct_kw, pt_kw):
        classes.setdefault((j % p_a, j % p_b), []).append(t)
    return sum(Counter(v).most_common(1)[0][1] for v in classes.values())


def verify(n: int = 4000, seed: int = 1) -> dict:
    """Brute-force check that the ceiling is never exceeded by a real decrypt."""
    rng = random.Random(seed)
    pool = [w for w in columnar_pool()]
    viol, runs, tight = 0, 0, 0
    for _ in range(n):
        length = rng.randint(74, 97)
        kws = [w for w in pool if length % len(w) == 0]
        if not kws:
            continue
        colkw = rng.choice(kws)
        ct_kw, pt_kw = rng.choice(CONVENTIONS)
        p = rng.randint(3, 15)
        key = "".join(rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ") for _ in range(p))
        ind = rng.choice(keyword_mixed_alphabet(ct_kw))   # ANY indicator
        cap = ceiling_single(length, colkw, ct_kw, pt_kw, p)
        pt = apply_perm(
            quagmire_decrypt(CT[:length], period_keyword=key,
                             ct_alphabet_keyword=ct_kw, pt_alphabet_keyword=pt_kw,
                             indicator=ind),
            invert_perm(columnar_perm(len(colkw), col_order(colkw), length)))
        got = sum(1 for q, ch in CRIB_DICT.items() if q < length and pt[q] == ch)
        runs += 1
        viol += got > cap
        tight += got == cap
    return {"runs": runs, "violations": viol, "ties_at_ceiling": tight,
            "bound_holds": viol == 0}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--by-period", action="store_true",
                    help="max attainable ceiling per period length")
    ap.add_argument("--verify", action="store_true",
                    help="brute-force check that the bound is never exceeded")
    ap.add_argument("--length", type=int, default=None,
                    help="restrict to one plaintext length (default: sweep 74-96)")
    ap.add_argument("--periods", default="3-26")
    ap.add_argument("--stacked", action="store_true",
                    help="report the two-layer (lcm) ceiling instead")
    args = ap.parse_args()

    if args.verify:
        r = verify()
        print(f"bound check: {r['runs']} random (key, indicator) decrypts, "
              f"violations={r['violations']}, ties at ceiling={r['ties_at_ceiling']}")
        print(f"BOUND HOLDS: {r['bound_holds']}")
        if not args.by_period:
            return 0 if r["bound_holds"] else 1

    lo, hi = (int(x) for x in args.periods.split("-"))
    lengths = [args.length] if args.length else list(range(74, 97))
    pool = columnar_pool()

    if args.stacked:
        print(f"two-layer (coprime lcm) ceiling, lengths {lengths[0]}..{lengths[-1]}")
        best = 0
        reach = 0
        tot = 0
        for pa in range(lo, min(hi, 15) + 1):
            for pb in range(lo, min(hi, 15) + 1):
                if lcm(pa, pb) != pa * pb:
                    continue
                tot += 1
                c = max(ceiling_stacked(L, k, "KRYPTOS", "ABSCISSA", pa, pb)
                        for L in lengths for k in pool if L % len(k) == 0)
                best = max(best, c)
                reach += c >= 24
        print(f"  coprime pairs tested: {tot}   max attainable: {best}/24   "
              f"pairs reaching 24: {reach}")
        return 0

    print(f"max attainable crib_score over ALL keys and indicators")
    print(f"  lengths {lengths[0]}..{lengths[-1]}, {len(pool)} columnar keywords, "
          f"{len(CONVENTIONS)} conventions")
    for p in range(lo, hi + 1):
        m = max(ceiling_single(L, k, a, b, p)
                for L in lengths for k in pool if L % len(k) == 0
                for a, b in CONVENTIONS)
        mark = ""
        if m >= 24:
            mark = "  <-- 24 REACHABLE (a solution is not excluded)"
        elif 3 <= p <= 15:
            mark = "  <-- inside the thematic pool's length range"
        print(f"  period length {p:>2}: {m:>2}/24{mark}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
