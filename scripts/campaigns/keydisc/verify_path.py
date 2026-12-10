"""Independent transposition rebuild for survivor verification (spec section 5, item 6; gate G8).

It does NOT call columnar_gather:
- columns are explicit lists;
- 'up' is an explicit reversal;
- the fill geometries are the inverse permutation of the read geometries.
"""
from __future__ import annotations

from typing import Mapping, Optional, Sequence

from keydisc.cipher import Layer, decrypt_model


def indep_read_cols(seq: Sequence[int], w: int, L: int, up: bool) -> tuple:
    cols = [list(range(c, L, w)) for c in range(w)]
    order: list[int] = []
    for c in seq:
        order.extend(reversed(cols[c]) if up else cols[c])
    j = [0] * L
    for i, q in enumerate(order):
        j[q] = i
    return tuple(j)


def indep_geometry(seq: Sequence[int], w: int, L: int, geometry: str) -> tuple:
    rj = indep_read_cols(seq, w, L, geometry.endswith("_up"))
    if geometry.startswith("read_cols"):
        return rj
    inv = [0] * L
    for q, x in enumerate(rj):
        inv[x] = q
    return tuple(inv)


def _seq(order, w: int) -> list[int]:
    if order == "identity":
        return list(range(w))
    if order == "reversed":
        return list(range(w - 1, -1, -1))
    return list(order)


def rebuild(family: str, params: tuple, L: int) -> tuple[tuple, Optional[tuple]]:
    if family == "F0":
        return tuple(range(L)), None
    if family == "F1s":
        w, order, d = params
        return indep_read_cols(_seq(order, w), w, L, d == "up"), None
    if family in ("F1u", "F1k"):
        w1, o1, d1, w2, o2, d2 = params
        m1 = indep_read_cols(_seq(o1, w1), w1, L, d1 == "up")
        m2 = indep_read_cols(_seq(o2, w2), w2, L, d2 == "up")
        return tuple(m2[x] for x in m1), m1
    if family == "F2A":
        w, geometry, seq = params
        return indep_geometry(seq, w, L, geometry), None
    if family == "F2D":
        w, geometry, seq, word = params
        from keydisc.transpo import dict_order_seq
        if tuple(dict_order_seq(word, w)) != tuple(seq):
            raise AssertionError(f"F2D order does not match its word {word}")
        return indep_geometry(seq, w, L, geometry), None
    raise ValueError(f"unknown family {family}")


def verify_survivor(ct: str, cribs: Mapping[int, str], family: str, params: tuple,
                    layers: Sequence[Layer]) -> dict:
    j, j1 = rebuild(family, params, len(ct))
    pt = decrypt_model(ct, j, j1, layers)
    return {"ok": all(pt[q] == c for q, c in cribs.items()), "plaintext": pt}
