"""Transposition families (spec section 4.2). Every map is a SCATTER map: plaintext position q goes to output j[q].

Stages use the typo engine's columnar_gather with read_cols geometries; gate G3 verifies the scatter reading on K3.
"""
from __future__ import annotations

import importlib.util
import itertools
import os
import sys
from dataclasses import dataclass
from functools import lru_cache
from typing import Iterable, Iterator, Optional, Sequence

from kryptos.kernel.transforms.transposition import invert_perm, keyword_to_order

from keydisc.prereg import ROOT

F2_GEOMETRIES = ("read_cols_down", "read_cols_up", "fill_cols_down", "fill_cols_up")
ORDERS = ("identity", "reversed")
DIRECTIONS = ("down", "up")


@lru_cache(maxsize=1)
def typo_engine():
    name = "e_typo_matrix_transposition_01"
    if name in sys.modules:
        return sys.modules[name]
    path = os.path.join(ROOT, "scripts", "transposition", name + ".py")
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


@dataclass(frozen=True)
class Trans:
    family: str
    params: tuple
    j: tuple
    j1: Optional[tuple] = None


def seq_for(order, w: int) -> list[int]:
    if order == "identity":
        return list(range(w))
    if order == "reversed":
        return list(range(w - 1, -1, -1))
    return list(order)


@lru_cache(maxsize=65536)
def stage_map(w: int, order, direction: str, L: int) -> tuple:
    geometry = "read_cols_up" if direction == "up" else "read_cols_down"
    return tuple(typo_engine().columnar_gather(seq_for(order, w), w, L, geometry))


def compose(j1: Sequence[int], j2: Sequence[int]) -> tuple:
    return tuple(j2[x] for x in j1)


def dict_order_seq(word: str, w: int) -> list[int]:
    ranks = keyword_to_order(word, w)
    if ranks is None:
        raise ValueError(f"word {word!r} shorter than width {w}")
    return list(invert_perm(list(ranks)))


def iter_f0(L: int) -> Iterator[Trans]:
    yield Trans("F0", (), tuple(range(L)))


def iter_f1s(L: int, widths: Iterable[int]) -> Iterator[Trans]:
    for w in widths:
        for order in ORDERS:
            for d in DIRECTIONS:
                yield Trans("F1s", (w, order, d), stage_map(w, order, d, L))


def iter_f1u_block(L: int, w1: int, widths2: Iterable[int]) -> Iterator[Trans]:
    widths2 = list(widths2)
    for o1 in ORDERS:
        for d1 in DIRECTIONS:
            m1 = stage_map(w1, o1, d1, L)
            for w2 in widths2:
                for o2 in ORDERS:
                    for d2 in DIRECTIONS:
                        yield Trans("F1u", (w1, o1, d1, w2, o2, d2), compose(m1, stage_map(w2, o2, d2, L)), m1)


def iter_f1k_block(L: int, w1: int, d1: str, o1_index: int, w2: int, d2: str) -> Iterator[Trans]:
    o1 = next(itertools.islice(itertools.permutations(range(w1)), o1_index, None))
    m1 = stage_map(w1, tuple(o1), d1, L)
    for o2 in itertools.permutations(range(w2)):
        yield Trans("F1k", (w1, tuple(o1), d1, w2, tuple(o2), d2), compose(m1, stage_map(w2, tuple(o2), d2, L)), m1)


def iter_f2a_block(L: int, w: int, geometry: str, prefix: tuple) -> Iterator[Trans]:
    gather = typo_engine().columnar_gather
    rest = [c for c in range(w) if c not in prefix]
    for tail in itertools.permutations(rest):
        seq = list(prefix) + list(tail)
        yield Trans("F2A", (w, geometry, tuple(seq)), tuple(gather(seq, w, L, geometry)))


def f2d_unique_orders(words: Iterable[str], w: int) -> list[tuple[tuple, str]]:
    seen: dict[tuple, str] = {}
    for word in sorted(words):
        seen.setdefault(tuple(dict_order_seq(word, w)), word)
    return sorted(seen.items())


def iter_f2d_block(L: int, w: int, geometry: str, orders: Sequence[tuple[tuple, str]]) -> Iterator[Trans]:
    gather = typo_engine().columnar_gather
    for seq, word in orders:
        yield Trans("F2D", (w, geometry, seq, word), tuple(gather(list(seq), w, L, geometry)))


def crib_key(t: Trans, crib_positions: Sequence[int]) -> tuple:
    return (tuple(t.j[q] for q in crib_positions),
            tuple(t.j1[q] for q in crib_positions) if t.j1 is not None else None)
