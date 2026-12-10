#!/usr/bin/env python3
"""Audit: prior art for a periodic key read through a transposition (H-KTR).

ID:     audit_ktr_prior_art_2026_10_02
Family: audit
Origin: 2026-10-02 prior-art check of the "transposition on both sides of the
        substitution" reading (docs/REAL_K4_CREATOR_STATEMENT_INVENTORY_2026_10_02.md, S01)

MODEL

  PT -> T -> periodic additive key (period p) -> T^-1 -> CT keeps every plaintext
  letter in its carved slot, so the 24 released cribs keep their direct-frame key
  values. The effective keystream is k_eff[i] = key[sigma(i) mod p], where sigma is
  T's position map. This is the "keystream transposition" of E-SOLVE-05 (H21) and
  E-SOLVE-12.

WHAT THIS AUDIT ESTABLISHES

  1. [DERIVED FACT] Distinct-value bound. A period-p key supplies at most p distinct
     key values whatever the order, so p must be at least the number of distinct
     direct-frame key values at the crib slots (AZ: 14/12/14 for Vig/Beau/VBeau;
     KA: 16/14/16). This holds for all 97! orderings and is not affected by the
     Bean frame defect, because the model never moves a crib.
  2. [INTERNAL RESULT] Prior coverage. E-SOLVE-12 tested periods 2-13 (AZ Vig, Beau)
     and E-SOLVE-05 H21 periods 2-7. Below the bound a zero is forced, so the only
     non-vacuous cells were AZ Beaufort periods 12-13 in E-SOLVE-12.
  3. [INTERNAL RESULT] Direction. Both scripts model k_eff[i] = key[o2i[i] mod p],
     the keystream as the columnar ENCRYPTION of the periodic key. That is the
     cipher "undo columnar on PT, encrypt, redo columnar". The hand-natural cipher
     "columnar on PT, encrypt, undo columnar" gives k_eff[i] = key[i2o[i] mod p].
     The constructive check below shows E-SOLVE-12's own consistency test rejects
     every true configuration of the natural direction, and the two permutation
     families do not overlap. The natural direction was never tested.

No K4 search is run here. The direction check uses synthetic plaintexts and keys.
"""
from __future__ import annotations

import ast
import itertools
import math
import random
import sys
from collections import Counter
from pathlib import Path
from typing import Callable

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(_ROOT / "src"))

from kryptos.kernel.constants import CRIB_DICT, CT  # noqa: E402

AZ = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
KA = "KRYPTOSABCDEFGHIJLMNQUVWXZ"
N = 97
E_SOLVE_12 = _ROOT / "scripts/transposition/other/e_solve_12_keystream_transposition.py"

_VARIANTS: dict[str, Callable[[int, int], int]] = {
    "vig": lambda c, p: (c - p) % 26,
    "beau": lambda c, p: (c + p) % 26,
    "varbeau": lambda c, p: (p - c) % 26,
}


def crib_key_values(alphabet: str, variant: str) -> list[int]:
    """Direct-frame key values at the 24 crib slots, in position order."""
    ix = {ch: i for i, ch in enumerate(alphabet)}
    f = _VARIANTS[variant]
    return [f(ix[CT[i]], ix[CRIB_DICT[i]]) for i in sorted(CRIB_DICT)]


def min_period_any_order() -> dict[str, int]:
    """Smallest period a key read in ANY order can have: the distinct-value count."""
    return {
        f"{name}_{variant}": len(Counter(crib_key_values(alph, variant)))
        for name, alph in (("AZ", AZ), ("KA", KA))
        for variant in _VARIANTS
    }


def load_esolve12_columnar() -> tuple[Callable[..., list[int]], Callable[[list[int]], list[int]]]:
    """Load E-SOLVE-12's own columnar map and inverse without running its search."""
    ns: dict[str, object] = {"math": math}
    for node in ast.parse(E_SOLVE_12.read_text()).body:
        if isinstance(node, ast.FunctionDef) and node.name in ("columnar_transposition_map", "invert_map"):
            exec(compile(ast.Module([node], []), str(E_SOLVE_12), "exec"), ns)  # noqa: S102
    return ns["columnar_transposition_map"], ns["invert_map"]  # type: ignore[return-value]


def _col_apply(x: list[int], o2i: list[int]) -> list[int]:
    """Columnar encryption in E-SOLVE-12's convention: out[o] = x[o2i[o]]."""
    return [x[o2i[o]] for o in range(len(o2i))]


def _col_undo(y: list[int], o2i: list[int]) -> list[int]:
    """Inverse of _col_apply."""
    out = [0] * len(o2i)
    for o, i in enumerate(o2i):
        out[i] = y[o]
    return out


def _add_periodic(x: list[int], key: list[int]) -> list[int]:
    """Periodic additive (Vigenere) encryption in the frame it is applied in."""
    return [(v + key[o % len(key)]) % 26 for o, v in enumerate(x)]


def _consistent(keff: list[int], src: list[int], p: int, slots: list[int]) -> bool:
    seen: dict[int, int] = {}
    for i in slots:
        if seen.setdefault(src[i] % p, keff[i]) != keff[i]:
            return False
    return True


def direction_check(trials: int = 400, seed: int = 20261002) -> dict[str, list[int]]:
    """Count true synthetic configurations accepted by [E-SOLVE-12 map, the other map]."""
    col_map, invert = load_esolve12_columnar()
    rng = random.Random(seed)
    slots = rng.sample(range(N), 24)
    out = {"natural": [0, 0], "esolve12_direction": [0, 0]}
    for _ in range(trials):
        w = rng.randint(3, 12)
        o2i = col_map(w, N, rng.sample(range(w), w))
        i2o = invert(o2i)
        p = rng.randint(14, 20)
        key = [rng.randrange(26) for _ in range(p)]
        pt = [rng.randrange(26) for _ in range(N)]
        # Built by performing the operations, not from the k_eff formula.
        # natural: X = Col(PT); Y = X + key; CT = Col^-1(Y)
        ct_nat = _col_undo(_add_periodic(_col_apply(pt, o2i), key), o2i)
        # E-SOLVE-12 direction: X = Col^-1(PT); Y = X + key; CT = Col(Y)
        ct_e12 = _col_apply(_add_periodic(_col_undo(pt, o2i), key), o2i)
        for label, ct in (("natural", ct_nat), ("esolve12_direction", ct_e12)):
            keff = [(ct[i] - pt[i]) % 26 for i in range(N)]
            out[label][0] += _consistent(keff, o2i, p, slots)
            out[label][1] += _consistent(keff, i2o, p, slots)
    return out


def family_overlap(widths: range = range(3, 9)) -> dict[str, int]:
    """Do columnar permutations and their inverses coincide on a 97-letter text?"""
    col_map, invert = load_esolve12_columnar()
    fwd: set[tuple[int, ...]] = set()
    bwd: set[tuple[int, ...]] = set()
    for w in widths:
        for order in itertools.permutations(range(w)):
            o2i = col_map(w, N, list(order))
            fwd.add(tuple(o2i))
            bwd.add(tuple(invert(o2i)))
    return {"forward": len(fwd), "inverse": len(bwd), "overlap": len(fwd & bwd)}


def run_audit() -> dict[str, object]:
    return {
        "min_period_any_order": min_period_any_order(),
        "esolve12_scope": {"periods": "2-13", "widths": "3-12", "variants": "AZ vig, beau",
                           "recorded": "9,818,640 configs, 0 consistent"},
        "esolve05_h21_scope": {"periods": "2-7", "recorded": "277,392 configs, best 0"},
        "direction_check": direction_check(),
        "family_overlap_w3_8": family_overlap(),
    }


if __name__ == "__main__":
    import json

    print(json.dumps(run_audit(), indent=2))
