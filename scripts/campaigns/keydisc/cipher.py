"""Additive Quagmire III (KA/KA) model for any transposition and placement (spec section 4).

For plaintext position q, layer i contributes KA(word[(x_i(q) + phase) % p]) - KA(indicator),
where x_i is the key index given by its placement:
- before: q;
- between: j1[q];
- after: j[q].
Output: out[j[q]] = KA[KA(pt[q]) + sum of the layers' contributions].
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping, Optional, Sequence

from keydisc.prereg import KA, KA_IDX, MOD

PLACEMENTS = ("before", "between", "after")


@dataclass(frozen=True)
class Layer:
    word: str
    placement: str
    phase: int = 0
    indicator: str = "K"


def index_maps(L: int, j: Sequence[int], j1: Optional[Sequence[int]]) -> dict[str, Sequence[int]]:
    maps: dict[str, Sequence[int]] = {"before": range(L), "after": j}
    if j1 is not None:
        maps["between"] = j1
    return maps


def total_shift(q: int, layers: Sequence[Layer], maps: Mapping[str, Sequence[int]]) -> int:
    s = 0
    for lay in layers:
        x = maps[lay.placement][q]
        s += KA_IDX[lay.word[(x + lay.phase) % len(lay.word)]] - KA_IDX[lay.indicator]
    return s % MOD


def encrypt_model(pt: str, j: Sequence[int], j1: Optional[Sequence[int]], layers: Sequence[Layer]) -> str:
    L = len(pt)
    maps = index_maps(L, j, j1)
    out = [""] * L
    for q in range(L):
        out[j[q]] = KA[(KA_IDX[pt[q]] + total_shift(q, layers, maps)) % MOD]
    return "".join(out)


def decrypt_model(ct: str, j: Sequence[int], j1: Optional[Sequence[int]], layers: Sequence[Layer]) -> str:
    L = len(ct)
    maps = index_maps(L, j, j1)
    return "".join(KA[(KA_IDX[ct[j[q]]] - total_shift(q, layers, maps)) % MOD] for q in range(L))
