"""Exact dictionary screen (spec section 5, items 3-4).

The freedom is one coupled shift per union-find component plus one global offset T.

Layer 1 in component c satisfies KA(w1[pos_r]) - accA_r = sigma1_c; layer 2 satisfies KA(w2[pos_r]) + accB_r = sigma2_c.
A word tuple fits iff sigma1_c + sigma2_c = T for every component c.
Candidate sets per layer come from AND-ing pair-difference bitsets (Python ints built from numpy masks),
followed by a hash join on the normalized sigma vector.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Iterable, Iterator, Mapping, Optional, Sequence

import numpy as np

from keydisc.prereg import KA_IDX


class DictIndex:
    def __init__(self, words: Iterable[str], lengths: Optional[Iterable[int]] = None):
        wanted = set(lengths) if lengths is not None else None
        by_len: dict[int, list[str]] = defaultdict(list)
        for w in sorted(set(words)):
            if wanted is None or len(w) in wanted:
                by_len[len(w)].append(w)
        self.words: dict[int, list[str]] = dict(by_len)
        self.vals: dict[int, np.ndarray] = {
            p: np.array([[KA_IDX[c] for c in w] for w in ws], dtype=np.int8) for p, ws in self.words.items()}
        self.all_bits: dict[int, int] = {p: (1 << len(ws)) - 1 for p, ws in self.words.items()}
        self._pairs: dict[int, dict[tuple[int, int, int], int]] = {}

    def size(self, p: int) -> int:
        return len(self.words.get(p, ()))

    def _build(self, p: int) -> dict:
        v = self.vals[p].astype(np.int16)
        table: dict[tuple[int, int, int], int] = {}
        for i in range(p):
            for j in range(i + 1, p):
                diff = (v[:, j] - v[:, i]) % 26
                for delta in range(26):
                    table[(i, j, delta)] = int.from_bytes(
                        np.packbits(diff == delta, bitorder="little").tobytes(), "little")
        self._pairs[p] = table
        return table

    def build_all(self) -> None:
        for p in self.words:
            if p not in self._pairs:
                self._build(p)

    def pair(self, p: int, i: int, j: int, delta: int) -> int:
        """Bitset of length-p words with KA(w[j]) - KA(w[i]) == delta (mod 26)."""
        if i == j:
            return self.all_bits[p] if delta % 26 == 0 else 0
        if i > j:
            i, j, delta = j, i, -delta
        table = self._pairs.get(p) or self._build(p)
        return table[(i, j, delta % 26)]


_DENSE_POPCOUNT_THRESHOLD = 256


def iter_bits(x: int) -> Iterator[int]:
    """Yield set-bit positions of `x` in ascending order.

    Dense bitsets (more set bits than `_DENSE_POPCOUNT_THRESHOLD`) go through a
    numpy unpack path that is near-linear in bit width; the `x & -x` int loop is
    quadratic in bit width for dense sets (each iteration touches the whole
    bigint), so it stays reserved for the sparse case where it is fast.
    """
    if x.bit_count() > _DENSE_POPCOUNT_THRESHOLD:
        nbytes = (x.bit_length() + 7) // 8
        b = x.to_bytes(nbytes, "little")
        yield from np.flatnonzero(np.unpackbits(np.frombuffer(b, dtype=np.uint8), bitorder="little")).tolist()
        return
    while x:
        low = x & -x
        yield low.bit_length() - 1
        x ^= low


def screen_one(index: DictIndex, p: int, values: Mapping[int, int], rotations: bool) -> list[tuple]:
    if index.size(p) == 0 or not values:
        return []
    items = sorted(values.items())
    r0, v0 = items[0]
    out = []
    for rho in (range(p) if rotations else (0,)):
        pos0 = (r0 + rho) % p
        cand = index.all_bits[p]
        for r, v in items[1:]:
            cand &= index.pair(p, pos0, (r + rho) % p, v - v0)
            if not cand:
                break
        for k in iter_bits(cand):
            out.append((index.words[p][k], rho, (int(index.vals[p][k, pos0]) - v0) % 26))
    return out


def _layer_candidates(index: DictIndex, p: int, members: Mapping[int, list], sign: int, rotations: bool) -> list:
    """members: component -> [(residue, acc)]; letter = sigma_c + sign * acc. Returns (k, rho, sigma tuple)."""
    comps = sorted(members)
    out = []
    for rho in (range(p) if rotations else (0,)):
        cand = index.all_bits[p]
        refs = []
        for c in comps:
            mem = members[c]
            r0, a0 = mem[0]
            pos0 = (r0 + rho) % p
            refs.append((pos0, a0))
            for r, a in mem[1:]:
                cand &= index.pair(p, pos0, (r + rho) % p, sign * (a - a0))
                if not cand:
                    break
            if not cand:
                break
        if not cand:
            continue
        ks = list(iter_bits(cand))
        if not ks:
            continue
        rows = index.vals[p][ks].astype(np.int16)
        pos_arr = np.array([pos for pos, _ in refs], dtype=np.intp)
        acc_arr = np.array([a for _, a in refs], dtype=np.int16)
        sigma = (rows[:, pos_arr] - sign * acc_arr) % 26
        for k, sigma_row in zip(ks, sigma.tolist()):
            out.append((k, rho, tuple(sigma_row)))
    return out


def screen_two(index: DictIndex, p1: int, p2: int, solved, rotations: bool, symmetric: bool = False) -> list[tuple]:
    if symmetric and p1 != p2:
        raise ValueError(f"screen_two: symmetric=True requires p1 == p2 (got p1={p1}, p2={p2})")
    if index.size(p1) == 0 or index.size(p2) == 0 or not solved.nodes_a:
        return []
    mem1: dict[int, list] = defaultdict(list)
    mem2: dict[int, list] = defaultdict(list)
    for r, (c, acc) in sorted(solved.nodes_a.items()):
        mem1[c].append((r, acc))
    for r, (c, acc) in sorted(solved.nodes_b.items()):
        mem2[c].append((r, acc))
    cand1 = _layer_candidates(index, p1, mem1, +1, rotations)
    if not cand1:
        return []
    cand2 = _layer_candidates(index, p2, mem2, -1, rotations)
    if not cand2:
        return []
    table: dict[tuple, list] = defaultdict(list)
    for k2, rho2, s2 in cand2:
        table[tuple((-(x - s2[0])) % 26 for x in s2)].append((k2, rho2, s2[0]))
    out = []
    for k1, rho1, s1 in cand1:
        for k2, rho2, s20 in table.get(tuple((x - s1[0]) % 26 for x in s1), ()):
            t = (index.words[p1][k1], rho1, index.words[p2][k2], rho2, (s1[0] + s20) % 26)
            if symmetric and (t[2], t[3]) < (t[0], t[1]):
                continue
            out.append(t)
    return out


def naive_one(words_by_len: Mapping[int, Sequence[str]], p: int, eqs: Sequence[tuple], rotations: bool) -> list:
    out = []
    for w in words_by_len.get(p, ()):
        for rho in (range(p) if rotations else (0,)):
            for T in range(26):
                if all((KA_IDX[w[(r + rho) % p]] - T - d) % 26 == 0 for r, d in eqs):
                    out.append((w, rho, T))
    return out


def naive_two(words_by_len: Mapping[int, Sequence[str]], p1: int, p2: int, eqs: Sequence[tuple],
              rotations: bool, symmetric: bool = False) -> list:
    out = []
    for w1 in words_by_len.get(p1, ()):
        for rho1 in (range(p1) if rotations else (0,)):
            for w2 in words_by_len.get(p2, ()):
                for rho2 in (range(p2) if rotations else (0,)):
                    T = None
                    for r1, r2, d in eqs:
                        t = (KA_IDX[w1[(r1 + rho1) % p1]] + KA_IDX[w2[(r2 + rho2) % p2]] - d) % 26
                        if T is None:
                            T = t
                        elif t != T:
                            T = -1
                            break
                    if T is not None and T >= 0:
                        if symmetric and (w2, rho2) < (w1, rho1):
                            continue
                        out.append((w1, rho1, w2, rho2, T))
    return out
