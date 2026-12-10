#!/usr/bin/env python3
"""
Cipher: matrix transposition (keyed columnar x4 geometries, grid routes, rail fence), optionally with a periodic additive key, under a one-typo carving model
Family: transposition
Status: exhausted
Keyspace: columnar widths 2-30 (every column order, exact branch-and-bound) x 4 geometries; routes on every grid C=2..L-1 x 4 flips x 2 directions + rail fence 2-24 + identity; Mode B 8 arithmetic cells x 2 layer orders x periods 1-13; typo classes S(2,425) O(98) X(97) T(90 = 96 minus 6 equal-letter no-op swaps)
Last run: never (engine + tests built 2026-09-27; full real-K4 search NOT run)
Best score: n/a

E-TYPO-MATRIX-01: typo-tolerant matrix transpositions. Is K4 a matrix transposition
(optionally + periodic additive key) of an intended ciphertext that differs from the
carved CT by exactly ONE typo (substitution / omission / extra letter / adjacent swap)?
Exact branch-and-bound over column orders; matched shuffle null; pre-registered
promotion.  Design notes follow as comments; pre-registration:
docs/campaigns/typo_matrix_transposition_prereg_2026_09_27.md
"""
# ── DESIGN NOTES ─────────────────────────────────────────────────────────────
# E-TYPO-MATRIX-01: typo-tolerant matrix transpositions.
#
# QUESTION
#     Is K4 a matrix transposition (optionally combined with a periodic
#     additive key) of an intended ciphertext C* that differs from the carved
#     97-letter CT by exactly ONE human typo?
#
# ERROR MODEL (exactly one typo, never composed)
#     S  substitution  one carved letter is wrong            len(C*) = 97
#     O  omission      C* = C[:t] + '?' + C[t:], t in 0..97  len(C*) = 98
#     X  extra letter  C* = C[:t] + C[t+1:],     t in 0..96  len(C*) = 96
#     T  adjacent swap C* = C with t, t+1 swapped, t in 0..95 len(C*) = 97
#        (swaps of two equal letters are no-ops and are excluded + logged)
#     '?' is a wildcard: an unknown letter that satisfies any constraint.
#     ASSUMPTION: the cribs sit at the canonical CRIB_DICT positions in the
#     INTENDED plaintext frame for every length L = len(C*).
#
# TRANSPOSITION
#     Gather permutation g of length L (decryption direction):
#     X[q] = C*[g[q]], X is the intermediate text (kernel convention
#     output[i] = input[perm[i]]).
#
# MODE A (pure transposition, P = X)
#     Crib q is satisfied iff C*[g[q]] == crib[q] or C*[g[q]] == '?'.
#     S: survive iff mismatches <= 1 on C* = C; the typo is then forced.
#     O: survive iff 0 mismatches (wildcard counts as a match).
#     X, T: STRUCTURALLY_EMPTY whenever the carved text supplies fewer copies
#        of some crib letter than the cribs need (K4: E, 2 supplied, 3 needed;
#        derived from kernel constants at runtime, never hardcoded).
#
# MODE B (transposition + periodic additive key, key value free per class)
#     Arithmetic cell (ca, pa, sign), ca, pa in {AZ, KA}, sign in {+1, -1}:
#         ca_idx(X letter) == sign * pa_idx(P letter) + key[class]  (mod 26)
#     8 cells.  sign=+1 is Vigenere/Quagmire-style addition, sign=-1 is
#     Beaufort-style (X = key - P).  Variant Beaufort (X = P - key) is NOT a
#     separate cell: it is ca_idx(X) = pa_idx(P) + (-key) and because the key
#     value of every class is a FREE unknown, key' = -key ranges over the same
#     26 values, so every Variant-Beaufort configuration is exactly a sign=+1
#     configuration with a relabelled key.  The same argument absorbs the
#     decrypt/encrypt direction flip P = X + key.
#     Layer orders:
#         key_then_trans  key indexed by plaintext position, then transpose:
#                         class(q) = q mod p
#         trans_then_key  transpose, then key indexed by intended-CT position:
#                         class(q) = g[q] mod p
#     Required key for crib q: t_q = (ca_idx(C*[g[q]]) - sign*pa_idx(crib[q]))
#     mod 26; a wildcard gives no constraint.
#     deficit = sum over classes of (class size - max multiplicity of t).
#     [DERIVED FACT] deficit never decreases as cribs are added (adding one
#     element raises a class size by 1 and its max multiplicity by 0 or 1),
#     so it is a sound pruning bound.  Property-tested.
#     S: survive iff deficit <= 1.  deficit 0 = NO_TYPO_NEEDED (reported
#        separately; it independently cross-checks prior no-typo eliminations).
#        deficit 1: every forced typo option is enumerated (size-2 tied classes
#        give two options).
#     O, X, T: survive iff deficit == 0 on the repaired C*.
#
# SURVIVOR BOOKKEEPING (per cell)
#     A full order (route: perm) SURVIVES a cell when it fits every crib after
#     one typo of the cell's class OR with no typo at all.  No-typo survivors
#     are S leaves at objective 0 and T configurations whose UNSWAPPED carved
#     text already fits every crib (every surviving swap of such a
#     configuration is "not load-bearing").  A T survivor is load-bearing iff
#     the configuration fails on the carved text; the typo is then needed.
#     Reported per cell: orders (distinct full orders with a load-bearing
#     typo), no_typo_orders (distinct full orders that need no typo; disjoint
#     from orders), and the (order, typo) pair counts.  Status, SATURATED,
#     the matched null and the verdict use orders + no_typo_orders, never
#     the pair counts.  A cell with any no-typo survivor is never an
#     elimination (verdict NO_TYPO_SURVIVORS_EXACT).
#
# SEARCH (exact)
#     F1 keyed columnar, width 2..30, four geometries, EXACT branch-and-bound
#     over column orders (see _bnb_read / _bnb_fill for the symmetry reduction
#     and its proof sketch; tests/test_typo_matrix_transposition.py proves it
#     against brute force for every order at widths 2..8).
#     F2 grid routes + rail fence + identity, evaluated directly per perm.
#     For O/X/T the whole typo-position sweep is carried as a bitmask of
#     surviving typo positions t (exact: a branch is pruned only when no t in
#     the requested range survives).
#
# NULL, PROMOTION: see the PREREG block and
# docs/campaigns/typo_matrix_transposition_prereg_2026_09_27.md.
# PROMOTED means "hand to red-team", never "solved".
#
# PARALLELISM
#     CPU-bound pure-Python branch-and-bound (branchy, not vectorisable), so
#     ProcessPoolExecutor over compact task descriptors; no threads, no numpy,
#     no native thread pools (OMP/OPENBLAS/MKL/NUMEXPR still forced to 1 in
#     workers as a guard).  Worker count is a benchmarked parameter.
#
# Repro (tests + self-test + small benchmark on a SHUFFLED CT):
#     PYTHONPATH=src pytest tests/test_typo_matrix_transposition.py -q
#     PYTHONPATH=src python3 -u scripts/transposition/e_typo_matrix_transposition_01.py --self-test
#     PYTHONPATH=src python3 -u scripts/transposition/e_typo_matrix_transposition_01.py --benchmark --widths 2-10 --periods 1,7,13
from __future__ import annotations

import argparse
import cProfile
import csv
import hashlib
import heapq
import io
import itertools
import json
import logging
import math
import os
import platform
import pstats
import random
import signal
import sys
import threading
import time
from collections import Counter, defaultdict
from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, wait
from dataclasses import dataclass, field
from typing import Any, Callable, Iterator, NamedTuple, Optional, Sequence

_ROOT = os.path.dirname(os.path.abspath(__file__))
while not os.path.exists(os.path.join(_ROOT, "src")):
    _PARENT = os.path.dirname(_ROOT)
    if _PARENT == _ROOT:
        raise RuntimeError("could not locate the repo root (a directory containing src/)")
    _ROOT = _PARENT
if os.path.join(_ROOT, "src") not in sys.path:
    sys.path.insert(0, os.path.join(_ROOT, "src"))

from kryptos.kernel.alphabet import AZ, KA  # noqa: E402
from kryptos.kernel.constants import CRIB_DICT, CT  # noqa: E402
from kryptos.kernel.scoring.ngram import NgramScorer  # noqa: E402
from kryptos.kernel.transforms.transposition import (  # noqa: E402
    columnar_perm,
    diagonal_perm,
    invert_perm,
    rail_fence_perm,
    serpentine_perm,
    spiral_perm,
    validate_perm,
)

LOG = logging.getLogger("e_typo_matrix_transposition_01")

# ════════════════════════════════════════════════════════════════════════════
# PREREG — pre-registered constants.  Frozen before any real-K4 run.
# Changing any value here after a real-K4 run invalidates that run's claims;
# bump the campaign id instead.  Mirrors docs/campaigns/
# typo_matrix_transposition_prereg_2026_09_27.md.
# ════════════════════════════════════════════════════════════════════════════
PREREG: dict[str, Any] = {
    "campaign_id": "E-TYPO-MATRIX-01",
    "prereg_doc": "docs/campaigns/typo_matrix_transposition_prereg_2026_09_27.md",
    "typo_classes": ("S", "O", "X", "T"),
    "columnar_widths": (2, 30),
    "periods": (1, 13),
    "null_shuffles": 20,
    "null_seeds": "seeds 0..N-1; random.Random(seed).shuffle(list(CT))",
    "discriminating_rule": (
        "a cell is DISCRIMINATING iff all N = null_shuffles (20) null runs completed (not capped) "
        "and zero of them produced a survivor of ANY kind: a full order/perm that fits every crib "
        "after one typo of the cell's class, or with no typo at all"
    ),
    "survivor_count": (
        "per cell: distinct full column orders (route: distinct perms) with at least one survivor, "
        "typo or no-typo; (order, typo) pair counts are reported alongside, never used for status"
    ),
    "saturation_multiplicity": 1_000_000,
    "node_cap": 2_000_000,
    "example_cap": 50,
    "score_cap": 2_000,
    "promotion_min_mean_quadgram_log10": -5.40,
    "promotion_min_determined_noncrib_chars": 20,
    "promotion_min_run_length": 4,
    "promotion_meaning": "PROMOTED = hand to red-team; never 'solved'",
}
SATURATION_MULTIPLICITY: int = PREREG["saturation_multiplicity"]
DEFAULT_NODE_CAP: int = PREREG["node_cap"]
EXAMPLE_CAP: int = PREREG["example_cap"]
SCORE_CAP: int = PREREG["score_cap"]
PROMOTION_MIN_MEAN_QUADGRAM: float = PREREG["promotion_min_mean_quadgram_log10"]
PROMOTION_MIN_CHARS: int = PREREG["promotion_min_determined_noncrib_chars"]
PROMOTION_MIN_RUN: int = PREREG["promotion_min_run_length"]
# ════════════════════════════════ end PREREG ════════════════════════════════

# Engineering constant (not a pre-registered threshold): number of survivors
# per null cell that are re-verified from scratch, so an engine false
# positive cannot silently inflate the null.
NULL_VERIFY_CAP = 3

TYPO_CLASSES: tuple[str, ...] = ("S", "O", "X", "T")
GEOMETRIES: tuple[str, ...] = ("read_cols_down", "read_cols_up", "fill_cols_down", "fill_cols_up")
LAYER_ORDERS: tuple[str, ...] = ("key_then_trans", "trans_then_key")
ALPHABETS: dict[str, str] = {"AZ": AZ.sequence, "KA": KA.sequence}
ARITH_CELLS: tuple[tuple[str, str, int], ...] = tuple(
    (ca, pa, s) for ca in ("AZ", "KA") for pa in ("AZ", "KA") for s in (1, -1)
)
WILD = "?"
UNDET = "."
MOD = 26

CELL_STATUSES = ("DISCRIMINATING", "UNDERDETERMINED", "SATURATED",
                 "CAPPED_INCONCLUSIVE", "STRUCTURALLY_EMPTY")
ROUTE_FAMILIES: tuple[str, ...] = (
    "identity", "rail_fence", "row_major", "column_major", "serpentine_rows",
    "serpentine_cols", "spiral", "diagonal",
)
DEFAULT_ROUTE_CHUNK = 1500


def arith_label(arith: tuple[str, str, int]) -> str:
    ca, pa, s = arith
    return f"{ca}/{pa}/{'+' if s > 0 else '-'}"


def parse_arith_label(label: str) -> tuple[str, str, int]:
    ca, pa, s = label.split("/")
    return (ca, pa, 1 if s == "+" else -1)


# ════════════════════════════════════════════════════════════════════════════
# Typo model
# ════════════════════════════════════════════════════════════════════════════

Typo = tuple  # ("N",) | ("S", pos, letter) | ("O", t) | ("X", t) | ("T", t)


def repaired_length(n: int, typo_class: str) -> int:
    """Length of the intended ciphertext C* for a carved text of length n."""
    return {"S": n, "O": n + 1, "X": n - 1, "T": n, "N": n}[typo_class]


def n_typo_positions(n: int, typo_class: str) -> int:
    """Number of labelled typo positions t (S: letter positions)."""
    return {"S": n, "O": n + 1, "X": n, "T": n - 1}[typo_class]


def apply_typo(carved: str, typo: Typo) -> str:
    """Return the intended C* obtained by repairing ``carved`` with ``typo``."""
    kind = typo[0]
    if kind == "N":
        return carved
    if kind == "S":
        _, pos, letter = typo
        if not (0 <= pos < len(carved)) or len(letter) != 1 or letter == carved[pos]:
            raise ValueError(f"invalid substitution {typo!r}")
        return carved[:pos] + letter + carved[pos + 1:]
    t = typo[1]
    if kind == "O":
        if not 0 <= t <= len(carved):
            raise ValueError(f"invalid omission {typo!r}")
        return carved[:t] + WILD + carved[t:]
    if kind == "X":
        if not 0 <= t < len(carved):
            raise ValueError(f"invalid extra-letter repair {typo!r}")
        return carved[:t] + carved[t + 1:]
    if kind == "T":
        if not 0 <= t < len(carved) - 1:
            raise ValueError(f"invalid swap {typo!r}")
        return carved[:t] + carved[t + 1] + carved[t] + carved[t + 2:]
    raise ValueError(f"unknown typo kind {kind!r}")


def noop_swaps(carved: str) -> list[int]:
    """T positions whose swap exchanges two equal letters (C* == C); excluded as no-ops."""
    return [t for t in range(len(carved) - 1) if carved[t] == carved[t + 1]]


def labelled_repair_count(carved: str, typo_class: str) -> int:
    n = len(carved)
    return {"S": n * (MOD - 1), "O": n + 1, "X": n, "T": n - 1 - len(noop_swaps(carved))}[typo_class]


def letter_shortfall(text: str, cribs: dict[int, str]) -> dict[str, int]:
    """Letters the cribs need more often than ``text`` supplies them (wildcards ignored)."""
    need = Counter(cribs.values())
    have = Counter(ch for ch in text if ch != WILD)
    return {ch: need[ch] - have[ch] for ch in sorted(need) if need[ch] > have[ch]}


def mode_a_mismatch_lower_bound(text: str, cribs: dict[int, str]) -> int:
    """Pigeonhole lower bound on Mode A crib mismatches for ANY permutation of ``text``."""
    return max(0, sum(letter_shortfall(text, cribs).values()) - text.count(WILD))


def structurally_empty(carved: str, cribs: dict[int, str], mode: str, typo_class: str) -> Optional[str]:
    """Reason string when a (mode, typo class) cannot have survivors, else None.

    Mode A only.  Let sf = total letter shortfall of the carved text against
    the cribs.  X (deletion) and T (swap) cannot add letters, and after the
    typo the mismatch budget is 0, so they are empty iff sf >= 1.  S and O
    can repair at most one missing letter, so they are empty iff sf >= 2.
    """
    if mode != "A":
        return None
    sf = letter_shortfall(carved, cribs)
    total = sum(sf.values())
    if typo_class in ("X", "T") and total >= 1:
        return (f"Mode A {typo_class}: carved text has letter shortfall {sf} against the cribs; "
                f"{'a deletion' if typo_class == 'X' else 'an adjacent swap'} cannot add letters and "
                f"the post-typo mismatch budget is 0, so every permutation fails")
    if typo_class in ("S", "O") and total >= 2:
        return f"Mode A {typo_class}: letter shortfall {sf} exceeds what one typo can repair"
    return None


# ════════════════════════════════════════════════════════════════════════════
# Columnar geometry
# ════════════════════════════════════════════════════════════════════════════

def column_lengths(L: int, w: int) -> list[int]:
    """Column lengths when the first L cells of a width-w grid are occupied row-major."""
    if not 1 <= w < L:
        raise ValueError(f"width {w} must satisfy 1 <= w < L={L}")
    R = -(-L // w)
    rem = L % w
    if rem == 0:
        return [R] * w
    return [R if c < rem else R - 1 for c in range(w)]


def seq_to_ranks(seq: Sequence[int]) -> list[int]:
    """Key-order sequence (seq[k] = k-th column read) -> kernel col_order (rank per column)."""
    ranks = [0] * len(seq)
    for k, c in enumerate(seq):
        ranks[c] = k
    return ranks


def columnar_gather(seq: Sequence[int], w: int, L: int, geometry: str) -> list[int]:
    """Decryption gather g (X[q] = C*[g[q]]) for a keyed columnar geometry.

    ``seq`` is the key order: seq[k] is the k-th column in key order.
    start(c) = total length of the columns preceding c in the key order.

    read_cols_down : q=(r,c) <- C*[start(c) + r]
    read_cols_up   : q=(r,c) <- C*[start(c) + len(c) - 1 - r]
    fill_cols_down : i = start(c) + r <- C*[r*w + c]
    fill_cols_up   : i = start(c) + k <- C*[(len(c) - 1 - k)*w + c]

    Relation to the kernel (tested): with ranks = seq_to_ranks(seq),
    fill_cols_down == columnar_perm(w, ranks, L) and
    read_cols_down == invert_perm(columnar_perm(w, ranks, L)).
    """
    lens = column_lengths(L, w)
    if sorted(seq) != list(range(w)):
        raise ValueError(f"not a column order of width {w}: {seq!r}")
    if geometry not in GEOMETRIES:
        raise ValueError(f"unknown geometry {geometry!r}")
    g = [0] * L
    S = 0
    for c in seq:
        n = lens[c]
        for r in range(n):
            if geometry == "read_cols_down":
                g[r * w + c] = S + r
            elif geometry == "read_cols_up":
                g[r * w + c] = S + n - 1 - r
            elif geometry == "fill_cols_down":
                g[S + r] = r * w + c
            else:  # fill_cols_up
                g[S + r] = (n - 1 - r) * w + c
        S += n
    return g


# ════════════════════════════════════════════════════════════════════════════
# Arithmetic and deficit
# ════════════════════════════════════════════════════════════════════════════

def _index(alph: str) -> dict[str, int]:
    return {ch: i for i, ch in enumerate(alph)}


def required_key(x_letter: str, p_letter: str, arith: tuple[str, str, int]) -> int:
    """t = (ca_idx(x) - sign * pa_idx(p)) mod 26."""
    ca, pa, s = arith
    return (_index(ALPHABETS[ca])[x_letter] - s * _index(ALPHABETS[pa])[p_letter]) % MOD


def deficit_of(pairs: Sequence[tuple[int, int]]) -> int:
    """Deficit of a multiset of (class, t) pairs: sum_k (|class k| - max multiplicity)."""
    by_class: dict[int, Counter] = defaultdict(Counter)
    for k, t in pairs:
        by_class[k][t] += 1
    return sum(sum(c.values()) - max(c.values()) for c in by_class.values())


# ════════════════════════════════════════════════════════════════════════════
# Evaluators (incremental objective state for the branch-and-bound)
# ════════════════════════════════════════════════════════════════════════════

class _EvBase:
    """Incremental objective state for the branch-and-bound.

    Protocol: ``tok = ev.prepare(cells)`` turns a list of (crib index, C*
    source position) cells into an evaluator-specific immutable token (the
    engine caches tokens per candidate placement); ``ev.push(tok, avail)``
    applies it and returns False (state unchanged) when the objective would
    exceed its limit; ``ev.pop()`` undoes the last successful push.  Every
    token entry ends with (qi, j) so ``placed`` lists the crib sources.
    """

    uses_avail = False
    kind = "base"

    def __init__(self) -> None:
        self.placed: list[tuple[int, int]] = []
        self._marks: list[int] = []

    def _mark(self, tok: Sequence[tuple]) -> None:
        self._marks.append(len(self.placed))
        self.placed.extend((e[-2], e[-1]) for e in tok)

    def _unmark(self) -> None:
        del self.placed[self._marks.pop():]


class _EvABudget(_EvBase):
    """Mode A, mismatch budget, no wildcards (typo class S).

    Also applies the pigeonhole bound: remaining crib cells needing letter x
    can use at most ``avail[x]`` copies (avail = a superset of the carved
    cells still unassigned), so need[x] - avail[x] more mismatches are forced.
    """

    uses_avail = True
    kind = "budget"

    def __init__(self, cstar: str, crib_letters: Sequence[str], budget: int) -> None:
        super().__init__()
        self.cstar = cstar
        self.cl = list(crib_letters)
        self.budget = budget
        self.letters = sorted(set(self.cl))
        self._slot = {ch: i for i, ch in enumerate(self.letters)}
        self.ls = [self._slot[ch] for ch in self.cl]
        self.need = [0] * len(self.letters)
        for s in self.ls:
            self.need[s] += 1
        self.nslots = len(self.letters)
        self.mm = 0
        self.mm_list: list[tuple[int, int]] = []
        self.stack: list[tuple[int, int, tuple]] = []

    def slot_counts(self, text: str) -> tuple[int, ...]:
        cnt = [0] * self.nslots
        for ch in text:
            s = self._slot.get(ch)
            if s is not None:
                cnt[s] += 1
        return tuple(cnt)

    def prepare(self, cells: Sequence[tuple[int, int]]) -> tuple:
        return tuple((self.ls[qi], self.cstar[j] != self.cl[qi], qi, j) for qi, j in cells)

    def push(self, tok: tuple, avail: Optional[Sequence[int]]) -> bool:
        need, budget = self.need, self.budget
        new_mm = self.mm
        for _s, bad, _qi, _j in tok:
            if bad:
                new_mm += 1
        if new_mm > budget:
            return False
        for s, _bad, _qi, _j in tok:
            need[s] -= 1
        if avail is not None:
            bound = 0
            for x in range(self.nslots):
                d = need[x] - avail[x]
                if d > 0:
                    bound += d
            if new_mm + bound > budget:
                for s, _bad, _qi, _j in tok:
                    need[s] += 1
                return False
        self.stack.append((self.mm, len(self.mm_list), tok))
        self.mm = new_mm
        self.mm_list.extend((qi, j) for _s, bad, qi, j in tok if bad)
        self._mark(tok)
        return True

    def pop(self) -> None:
        mm, n, tok = self.stack.pop()
        for s, _bad, _qi, _j in tok:
            self.need[s] += 1
        self.mm = mm
        del self.mm_list[n:]
        self._unmark()

    def objective(self) -> int:
        return self.mm


class _EvBBudget(_EvBase):
    """Mode B, deficit budget, no wildcards (typo class S).  Token entries: (class, key, qi, j)."""

    kind = "budget"

    def __init__(self, cstar: str, crib_q: Sequence[int], crib_letters: Sequence[str],
                 arith: tuple[str, str, int], layer: str, period: int, budget: int) -> None:
        super().__init__()
        ca, pa, s = arith
        ca_idx, pa_idx = _index(ALPHABETS[ca]), _index(ALPHABETS[pa])
        self.ca_alph = ALPHABETS[ca]
        self.cav = [ca_idx[ch] for ch in cstar]
        self.sv = [(s * pa_idx[ch]) % MOD for ch in crib_letters]
        self.p = period
        self.kq = [q % period for q in crib_q] if layer == "key_then_trans" else None
        self.budget = budget
        self.counts = [[0] * MOD for _ in range(period)]
        self.maxm = [0] * period
        self.deficit = 0
        self.stack: list[tuple[int, list[int], tuple]] = []

    def prepare(self, cells: Sequence[tuple[int, int]]) -> tuple:
        kq, p, cav, sv = self.kq, self.p, self.cav, self.sv
        return tuple((kq[qi] if kq is not None else j % p, (cav[j] - sv[qi]) % MOD, qi, j) for qi, j in cells)

    def push(self, tok: tuple, avail: Optional[Sequence[int]]) -> bool:
        counts, maxm, budget = self.counts, self.maxm, self.budget
        d = self.deficit
        if len(tok) == 1:  # fast path (most placements at larger widths): decide before mutating
            k, t, _qi, _j = tok[0]
            cnt = counts[k]
            v = cnt[t]
            old = maxm[k]
            if v < old:
                if d + 1 > budget:
                    return False
                d += 1
            else:
                maxm[k] = v + 1
            cnt[t] = v + 1
            self.stack.append((self.deficit, [old], tok))
            self.deficit = d
            self._mark(tok)
            return True
        olds: list[int] = []
        for k, t, _qi, _j in tok:
            cnt = counts[k]
            v = cnt[t] + 1
            cnt[t] = v
            old = maxm[k]
            olds.append(old)
            if v > old:
                maxm[k] = v
            else:
                d += 1
                if d > budget:
                    for i in range(len(olds) - 1, -1, -1):
                        kk, tt, _q, _jj = tok[i]
                        counts[kk][tt] -= 1
                        maxm[kk] = olds[i]
                    return False
        self.stack.append((self.deficit, olds, tok))
        self.deficit = d
        self._mark(tok)
        return True

    def pop(self) -> None:
        d, olds, tok = self.stack.pop()
        counts, maxm = self.counts, self.maxm
        for i in range(len(tok) - 1, -1, -1):
            k, t, _qi, _j = tok[i]
            counts[k][t] -= 1
            maxm[k] = olds[i]
        self.deficit = d
        self._unmark()

    def objective(self) -> int:
        return self.deficit

    def typo_options(self) -> list[tuple[Typo, int, int]]:
        """At deficit 1: [(typo, class, key value)] for every forced repair (rebuilt from ``placed``)."""
        members: dict[int, list[tuple[int, int, int]]] = defaultdict(list)
        for qi, j in self.placed:
            k = self.kq[qi] if self.kq is not None else j % self.p
            members[k].append((qi, j, (self.cav[j] - self.sv[qi]) % MOD))
        out: list[tuple[Typo, int, int]] = []
        for k in sorted(members):
            mem = members[k]
            vals = Counter(t for _q, _j, t in mem)
            if len(mem) - max(vals.values()) != 1:
                continue
            if len(mem) == 2:
                (qa, ja, ta), (qb, jb, tb) = mem
                pairs = [((qa, ja), tb), ((qb, jb), ta)]
            else:
                major = max(vals, key=lambda v: vals[v])
                if vals[major] != len(mem) - 1:
                    raise AssertionError("deficit-1 class without a unique majority")
                pairs = [((q, j), major) for q, j, t in mem if t != major]
            for (qi, j), target in pairs:
                letter = self.ca_alph[(target + self.sv[qi]) % MOD]
                out.append((("S", j, letter), k, target))
        return out


class _EvAMask(_EvBase):
    """Mode A over a bitmask of typo positions t (O/X/T and wildcard).  Token entries: (okmask, qi, j)."""

    kind = "mask"

    def __init__(self, okmask: list[list[int]], init_mask: int) -> None:
        super().__init__()
        self.ok = okmask
        self.m = init_mask
        self.stack: list[int] = []

    def prepare(self, cells: Sequence[tuple[int, int]]) -> tuple:
        return tuple((self.ok[qi][j], qi, j) for qi, j in cells)

    def push(self, tok: tuple, avail: Optional[Sequence[int]]) -> bool:
        m = self.m
        for mk, _qi, _j in tok:
            m &= mk
            if not m:
                return False
        self.stack.append(self.m)
        self.m = m
        self._mark(tok)
        return True

    def pop(self) -> None:
        self.m = self.stack.pop()
        self._unmark()


class _EvBMask(_EvBase):
    """Mode B deficit == 0 over a bitmask of typo positions t.  Token entries: (class, seg, qi, j).

    For a fixed t, deficit == 0 iff every pair of non-wildcard cribs in the
    same class needs the same key value, so the surviving-t mask is the AND
    over same-class pairs of pair_mask = {t : either is wild or values agree}.
    """

    kind = "mask"

    def __init__(self, vsegs: list[list[tuple[int, dict[int, int]]]], crib_q: Sequence[int],
                 layer: str, period: int, init_mask: int) -> None:
        super().__init__()
        self.vsegs = vsegs
        self.p = period
        self.kq = [q % period for q in crib_q] if layer == "key_then_trans" else None
        self.members: list[list[tuple[int, dict[int, int]]]] = [[] for _ in range(period)]
        self.m = init_mask
        self.stack: list[tuple[int, tuple]] = []

    def prepare(self, cells: Sequence[tuple[int, int]]) -> tuple:
        kq, p, vsegs = self.kq, self.p, self.vsegs
        return tuple((kq[qi] if kq is not None else j % p, vsegs[qi][j], qi, j) for qi, j in cells)

    def push(self, tok: tuple, avail: Optional[Sequence[int]]) -> bool:
        m = self.m
        members = self.members
        n_added = 0
        for k, seg, _qi, _j in tok:
            wa, da = seg
            for wb, db in members[k]:
                r = wa | wb
                for v, mk in da.items():
                    mk2 = db.get(v)
                    if mk2:
                        r |= mk & mk2
                m &= r
                if not m:
                    break
            members[k].append(seg)
            n_added += 1
            if not m:
                for i in range(n_added - 1, -1, -1):
                    members[tok[i][0]].pop()
                return False
        self.stack.append((self.m, tok))
        self.m = m
        self._mark(tok)
        return True

    def pop(self) -> None:
        m, tok = self.stack.pop()
        for i in range(len(tok) - 1, -1, -1):
            self.members[tok[i][0]].pop()
        self.m = m
        self._unmark()


def typo_letter_masks(carved: str, typo_class: str) -> list[dict[str, int]]:
    """segs[j][letter] = bitmask of typo positions t for which C*_t[j] == letter.

    Built by explicitly constructing every C*_t with apply_typo, so it is
    correct by construction (the wildcard letter is '?').
    """
    n_t = n_typo_positions(len(carved), typo_class)
    L = repaired_length(len(carved), typo_class)
    segs: list[dict[str, int]] = [dict() for _ in range(L)]
    for t in range(n_t):
        cstar = apply_typo(carved, (typo_class, t))
        bit = 1 << t
        for j, ch in enumerate(cstar):
            d = segs[j]
            d[ch] = d.get(ch, 0) | bit
    return segs


def initial_mask(carved: str, typo_class: str, t_range: Optional[tuple[int, int]]) -> int:
    """Bits for the requested typo positions (T: equal-letter no-op swaps removed)."""
    n_t = n_typo_positions(len(carved), typo_class)
    lo, hi = (0, n_t - 1) if t_range is None else t_range
    lo, hi = max(0, lo), min(n_t - 1, hi)
    m = 0
    for t in range(lo, hi + 1):
        m |= 1 << t
    if typo_class == "T":
        for t in noop_swaps(carved):
            m &= ~(1 << t)
    return m


def _bits(m: int) -> Iterator[int]:
    while m:
        low = m & -m
        yield low.bit_length() - 1
        m ^= low


# ════════════════════════════════════════════════════════════════════════════
# Search results
# ════════════════════════════════════════════════════════════════════════════

@dataclass
class Leaf:
    """One canonical survivor class of the reduced search.

    skel      columnar: tuple of (a, b, c) groups = a long + b short token
              columns, then specific column c; route: ('route', perm id)
    trailing  (long, short) token columns after the last group
    mult      number of full column orders this leaf stands for
    """
    skel: tuple
    trailing: tuple[int, int]
    mult: int
    sources: tuple[tuple[int, int], ...]
    objective: Optional[int]
    mask: Optional[int]
    typos: tuple[Typo, ...]
    keys: tuple[Optional[tuple[int, int]], ...]
    no_typo: bool = False
    not_load_bearing: tuple[Typo, ...] = ()


@dataclass
class SearchResult:
    status: str                      # complete | capped | saturated | structurally_empty
    nodes: int = 0
    multiplicity: int = 0            # labelled (order, typo) PAIRS, load-bearing typo survivors
    canonical: int = 0               # distinct (leaf, typo) pairs
    orders: int = 0                  # distinct full orders / perms with >= 1 load-bearing typo survivor
    no_typo_multiplicity: int = 0    # pairs: S objective-0 orders; T (order, swap) of configs needing no typo
    no_typo_canonical: int = 0
    no_typo_orders: int = 0          # distinct full orders / perms fitting every crib with NO typo
    objective_hist: dict[int, int] = field(default_factory=dict)
    t_hist: dict[int, int] = field(default_factory=dict)
    leaves: list[Leaf] = field(default_factory=list)
    leaves_truncated: bool = False
    reason: str = ""

    @property
    def survivor_orders(self) -> int:
        """Distinct full orders / perms with ANY survivor (orders and no_typo_orders are disjoint)."""
        return self.orders + self.no_typo_orders


def carved_fit_fn(carved: str, mode: str, crib_q: Sequence[int], crib_letters: Sequence[str], *,
                  arith: Optional[tuple[str, str, int]] = None, layer: Optional[str] = None,
                  period: Optional[int] = None) -> Callable[[Sequence[tuple[int, int]]], bool]:
    """fit(sources) -> True iff the configuration whose crib q reads carved[j] fits EVERY crib with no typo.

    ``sources`` lists (crib index, C* position j) for all cribs.  Used for
    length-preserving typo classes (T), where C* and the carved text have the
    same length, to decide whether a surviving swap is load-bearing.
    """
    cl = list(crib_letters)
    if mode == "A":
        return lambda sources: all(carved[j] == cl[qi] for qi, j in sources)
    if arith is None or layer not in LAYER_ORDERS or not period:
        raise ValueError("Mode B fit needs arith, layer and period")
    ca, pa, s = arith
    ca_idx, pa_idx = _index(ALPHABETS[ca]), _index(ALPHABETS[pa])
    cav = [ca_idx[ch] for ch in carved]
    sv = [(s * pa_idx[ch]) % MOD for ch in cl]
    kq = [q % period for q in crib_q] if layer == "key_then_trans" else None

    def fit(sources: Sequence[tuple[int, int]]) -> bool:
        need: dict[int, int] = {}
        for qi, j in sources:
            k = kq[qi] if kq is not None else j % period  # type: ignore[operator]
            t = (cav[j] - sv[qi]) % MOD
            if need.setdefault(k, t) != t:
                return False
        return True

    return fit


class _Capped(Exception):
    pass


class _Saturated(Exception):
    pass


class _Collector:
    """Interprets evaluator state at leaves into labelled survivors."""

    def __init__(self, ev: _EvBase, mode: str, typo_class: str, crib_letters: Sequence[str],
                 shortfall: dict[str, int], saturation: Optional[int], leaf_cap: Optional[int],
                 track_t_hist: bool,
                 carved_fit: Optional[Callable[[Sequence[tuple[int, int]]], bool]] = None) -> None:
        if typo_class == "T" and carved_fit is None:
            raise ValueError("class T needs carved_fit to split load-bearing from no-typo survivors")
        self.ev = ev
        self.mode = mode
        self.typo_class = typo_class
        self.cl = list(crib_letters)
        self.shortfall = shortfall
        self.saturation = saturation
        self.leaf_cap = leaf_cap
        self.track_t_hist = track_t_hist
        self.carved_fit = carved_fit
        self.res = SearchResult(status="running")

    def _store(self, leaf: Leaf) -> None:
        if self.leaf_cap is None or len(self.res.leaves) < self.leaf_cap:
            self.res.leaves.append(leaf)
        else:
            self.res.leaves_truncated = True

    def on_leaf(self, skel: tuple, trailing: tuple[int, int], mult: int) -> None:
        ev, res = self.ev, self.res
        sources = tuple(ev.placed)
        if ev.kind == "budget":
            obj = ev.objective()  # type: ignore[attr-defined]
            res.objective_hist[obj] = res.objective_hist.get(obj, 0) + mult
            if obj == 0:
                if self.mode == "A" and self.shortfall:
                    raise AssertionError(
                        f"Mode A zero-mismatch leaf although the carved text has letter shortfall "
                        f"{self.shortfall}: impossible by pigeonhole, engine bug")
                res.no_typo_multiplicity += mult
                res.no_typo_canonical += 1
                res.no_typo_orders += mult
                self._store(Leaf(skel, trailing, mult, sources, 0, None, (), (), no_typo=True))
            elif obj == 1:
                if self.mode == "A":
                    (qi, j), = ev.mm_list  # type: ignore[attr-defined]
                    if self.shortfall and self.cl[qi] not in self.shortfall:
                        raise AssertionError(
                            f"Mode A single mismatch on crib letter {self.cl[qi]!r}, not on a "
                            f"shortfall letter {self.shortfall}: impossible, engine bug")
                    opts: list[tuple[Typo, Optional[tuple[int, int]]]] = [(("S", j, self.cl[qi]), None)]
                else:
                    opts = [(typo, (k, v)) for typo, k, v in ev.typo_options()]  # type: ignore[attr-defined]
                res.multiplicity += mult * len(opts)
                res.canonical += len(opts)
                res.orders += mult
                self._store(Leaf(skel, trailing, mult, sources, 1, None,
                                 tuple(o[0] for o in opts), tuple(o[1] for o in opts)))
            else:
                self._store(Leaf(skel, trailing, mult, sources, obj, None, (), ()))
        else:
            m = ev.m  # type: ignore[attr-defined]
            if self.mode == "A" and self.typo_class == "O" and self.shortfall:
                src = {j: qi for qi, j in sources}
                for t in _bits(m):
                    qi = src.get(t)
                    if qi is None or self.cl[qi] not in self.shortfall:
                        raise AssertionError(
                            f"Mode A O survivor with wildcard at C*[{t}] not on a shortfall-letter crib "
                            f"{self.shortfall}: impossible, engine bug")
            nlb = 0
            fits_untyped = False
            if self.typo_class == "T":
                # A swap is load-bearing iff the configuration FAILS on the unswapped carved text.
                # If it fits already, every surviving swap is unnecessary (a no-typo survivor).
                fits_untyped = self.carved_fit(sources)  # type: ignore[misc]
                if fits_untyped:
                    lb, nlb = 0, m
                else:
                    touch = 0
                    for _qi, j in sources:
                        touch |= 1 << j
                        if j >= 1:
                            touch |= 1 << (j - 1)
                    if m & ~touch:
                        raise AssertionError(
                            "T survivor whose swap touches no crib source although the unswapped "
                            "configuration fails: impossible, engine bug")
                    lb = m
            else:
                lb = m
            n_lb, n_nlb = lb.bit_count(), nlb.bit_count()
            res.multiplicity += mult * n_lb
            res.canonical += n_lb
            if n_lb:
                res.orders += mult
            res.no_typo_multiplicity += mult * n_nlb
            res.no_typo_canonical += n_nlb
            if fits_untyped:
                res.no_typo_orders += mult
            if self.track_t_hist:
                for t in _bits(m):
                    res.t_hist[t] = res.t_hist.get(t, 0) + mult
            lb_typos = tuple((self.typo_class, t) for t in _bits(lb))
            self._store(Leaf(skel, trailing, mult, sources, None, m, lb_typos, tuple(None for _ in lb_typos),
                             no_typo=fits_untyped,
                             not_load_bearing=tuple((self.typo_class, t) for t in _bits(nlb))))
        if self.saturation is not None and res.survivor_orders >= self.saturation:
            raise _Saturated


# ════════════════════════════════════════════════════════════════════════════
# Exact branch-and-bound over column orders
# ════════════════════════════════════════════════════════════════════════════
#
# SYMMETRY REDUCTION (both geometries), proved against brute force in tests.
#
# Every column has a length class: long (R) or short (R-1).  A full column
# order is decomposed into GROUPS: a run of a long + b short "token" columns
# whose identity cannot affect any crib, followed by one "specific" column
# whose identity does.  The objective depends only on the specific columns and
# on the (a, b) counts before them (which fix every start offset), never on the
# arrangement of the tokens inside a run nor on which identities fill them.
#
#   read_cols  a column's crib cells are fixed by its identity (q % w == c):
#              specific = crib columns; tokens = crib-free columns.
#   fill_cols  crib coverage depends on the slot offset: a slot of class k at
#              offset S is specific iff [S, S+len_k) contains a crib position.
#              A run of token slots is crib-free iff its union [S, S1) is,
#              i.e. iff S1 <= next_crib(S), so every arrangement of the run is
#              valid; the slot after the run must intersect a crib.
#
# The search stops as soon as every crib position is determined (read: all
# crib columns placed; fill: offset past the last crib) and multiplies by the
# number of completions.  Multiplicity of a leaf:
#     prod_groups C(a+b, a) * C(r0+r1, r0) * |pool_long|! * |pool_short|!
# where (r0, r1) are the trailing token counts and pool_k are the class-k
# identities not used as specific columns (they fill all token slots of class
# k bijectively).  Each full order maps to exactly one leaf, so the leaf
# multiplicities over ALL leaves sum to w!.

@dataclass
class _Geo:
    L: int
    w: int
    geometry: str
    lens: list[int]
    R: int
    col_cls: list[int]
    n_cls: tuple[int, int]
    len_cls: tuple[int, int]
    cols_by_cls: tuple[list[int], list[int]]
    read: bool
    up: bool


def _make_geo(L: int, w: int, geometry: str) -> _Geo:
    if geometry not in GEOMETRIES:
        raise ValueError(f"unknown geometry {geometry!r}")
    lens = column_lengths(L, w)
    R = lens[0]
    col_cls = [0 if n == R else 1 for n in lens]
    cols0 = [c for c in range(w) if col_cls[c] == 0]
    cols1 = [c for c in range(w) if col_cls[c] == 1]
    return _Geo(L, w, geometry, lens, R, col_cls, (len(cols0), len(cols1)), (R, R - 1),
                (cols0, cols1), geometry.startswith("read"), geometry.endswith("up"))


def _bnb_read(geo: _Geo, crib_q: Sequence[int], ev: _EvBase, on_leaf: Callable, node_cap: int,
              counter: list[int], suffix_avail: Optional[list[tuple[int, ...]]]) -> None:
    w, R, lens, up = geo.w, geo.R, geo.lens, geo.up
    Rm1 = R - 1
    col_cells: list[list[tuple[int, int]]] = [[] for _ in range(w)]
    for qi, q in enumerate(crib_q):
        col_cells[q % w].append((qi, q // w))
    crib_cols = [c for c in range(w) if col_cells[c]]
    n_crib_cols = len(crib_cols)
    free = [0, 0]
    for c in range(w):
        if not col_cells[c]:
            free[geo.col_cls[c]] += 1
    fact_pool = math.factorial(free[0]) * math.factorial(free[1])
    used = [False] * w
    skel: list[tuple[int, int, int]] = []
    push, pop, prepare, comb = ev.push, ev.pop, ev.prepare, math.comb  # type: ignore[attr-defined]
    use_avail = ev.uses_avail and suffix_avail is not None
    cache: dict[int, tuple] = {}
    stride = geo.L + 1

    def rec(S: int, f0: int, f1: int, placed: int, weight: int) -> None:
        counter[0] += 1
        if counter[0] > node_cap:
            raise _Capped
        if placed == n_crib_cols:
            on_leaf(tuple(skel), (f0, f1), weight * comb(f0 + f1, f0) * fact_pool)
            return
        for a in range(f0 + 1):
            for b in range(f1 + 1):
                S1 = S + a * R + b * Rm1
                wab = weight * comb(a + b, a)
                for c in crib_cols:
                    if used[c]:
                        continue
                    n = lens[c]
                    ck = c * stride + S1
                    tok = cache.get(ck)
                    if tok is None:
                        if up:
                            base = S1 + n - 1
                            tok = prepare([(qi, base - r) for qi, r in col_cells[c]])
                        else:
                            tok = prepare([(qi, S1 + r) for qi, r in col_cells[c]])
                        cache[ck] = tok
                    S2 = S1 + n
                    if push(tok, suffix_avail[S2] if use_avail else None):  # type: ignore[index]
                        used[c] = True
                        skel.append((a, b, c))
                        rec(S2, f0 - a, f1 - b, placed + 1, wab)
                        skel.pop()
                        used[c] = False
                        pop()

    rec(0, free[0], free[1], 0, 1)


def _bnb_fill(geo: _Geo, crib_q: Sequence[int], ev: _EvBase, on_leaf: Callable, node_cap: int,
              counter: list[int], col_avail: Optional[list[tuple[int, ...]]],
              total_avail: Optional[tuple[int, ...]]) -> None:
    w, R, L, up = geo.w, geo.R, geo.L, geo.up
    Rm1 = R - 1
    pos_to_qi = {q: qi for qi, q in enumerate(crib_q)}
    max_crib = max(crib_q)
    next_crib = [0] * (L + 1)
    nxt = L  # sentinel: no crib at or after
    for S in range(L, -1, -1):
        if S in pos_to_qi:
            nxt = S
        next_crib[S] = nxt
    n0, n1 = geo.n_cls
    len_cls = geo.len_cls
    cols_by_cls = geo.cols_by_cls
    seg_cache: dict[tuple[int, int], list[tuple[int, int]]] = {}

    def seg_cells(S1: int, n: int) -> list[tuple[int, int]]:
        key = (S1, n)
        got = seg_cache.get(key)
        if got is None:
            got = [(pos_to_qi[i], i - S1) for i in range(S1, min(S1 + n, L)) if i in pos_to_qi]
            seg_cache[key] = got
        return got

    used = [False] * w
    skel: list[tuple[int, int, int]] = []
    push, pop, prepare = ev.push, ev.pop, ev.prepare  # type: ignore[attr-defined]
    comb, fact = math.comb, math.factorial
    cache: dict[int, tuple] = {}
    stride = L + 1
    use_avail = ev.uses_avail and col_avail is not None
    avail_stack: list[Optional[tuple[int, ...]]] = [total_avail if use_avail else None]

    def rec(S: int, r0: int, r1: int, s0: int, s1: int, weight: int) -> None:
        counter[0] += 1
        if counter[0] > node_cap:
            raise _Capped
        if S > max_crib:
            on_leaf(tuple(skel), (r0, r1), weight * comb(r0 + r1, r0) * fact(n0 - s0) * fact(n1 - s1))
            return
        nc = next_crib[S]
        for a in range(r0 + 1):
            Sa = S + a * R
            if Sa > nc:
                break
            for b in range(r1 + 1):
                S1 = Sa + b * Rm1
                if S1 > nc:
                    break
                wab = weight * comb(a + b, a)
                for cls in (0, 1):
                    if (r0 - a if cls == 0 else r1 - b) <= 0:
                        continue
                    n = len_cls[cls]
                    if S1 + n <= nc:
                        continue  # crib-free slot: it belongs to a longer token run
                    cells_k = seg_cells(S1, n)
                    for c in cols_by_cls[cls]:
                        if used[c]:
                            continue
                        ck = c * stride + S1
                        tok = cache.get(ck)
                        if tok is None:
                            if up:
                                tok = prepare([(qi, (n - 1 - k) * w + c) for qi, k in cells_k])
                            else:
                                tok = prepare([(qi, k * w + c) for qi, k in cells_k])
                            cache[ck] = tok
                        new_avail: Optional[tuple[int, ...]] = None
                        if use_avail:
                            cur = avail_stack[-1]
                            new_avail = tuple(x - y for x, y in zip(cur, col_avail[c]))  # type: ignore[arg-type,index]
                        if push(tok, new_avail):
                            used[c] = True
                            skel.append((a, b, c))
                            avail_stack.append(new_avail)
                            if cls == 0:
                                rec(S1 + n, r0 - a - 1, r1 - b, s0 + 1, s1, wab)
                            else:
                                rec(S1 + n, r0 - a, r1 - b - 1, s0, s1 + 1, wab)
                            avail_stack.pop()
                            skel.pop()
                            used[c] = False
                            pop()

    rec(0, n0, n1, 0, 0, 1)


def _crib_items(cribs: Optional[dict[int, str]]) -> tuple[dict[int, str], list[int], list[str]]:
    cr = dict(CRIB_DICT if cribs is None else cribs)
    crib_q = sorted(cr)
    return cr, crib_q, [cr[q] for q in crib_q]


def _vsegs_for(segs: list[dict[str, int]], crib_letters: Sequence[str],
               arith: tuple[str, str, int]) -> list[list[tuple[int, dict[int, int]]]]:
    ca, pa, s = arith
    ca_idx, pa_idx = _index(ALPHABETS[ca]), _index(ALPHABETS[pa])
    out = []
    for ch in crib_letters:
        sv = (s * pa_idx[ch]) % MOD
        row = []
        for d in segs:
            wild = d.get(WILD, 0)
            vals: dict[int, int] = {}
            for letter, mk in d.items():
                if letter == WILD:
                    continue
                v = (ca_idx[letter] - sv) % MOD
                vals[v] = vals.get(v, 0) | mk
            row.append((wild, vals))
        out.append(row)
    return out


def make_evaluator(carved: str, mode: str, typo_class: str, crib_q: Sequence[int], crib_letters: Sequence[str],
                   *, arith: Optional[tuple[str, str, int]] = None, layer: Optional[str] = None,
                   period: Optional[int] = None, budget: Optional[int] = None,
                   t_range: Optional[tuple[int, int]] = None,
                   _segs: Optional[list[dict[str, int]]] = None,
                   _vsegs: Optional[list[list[tuple[int, dict[int, int]]]]] = None) -> _EvBase:
    """Build the evaluator for (mode, typo class[, arithmetic cell, layer, period])."""
    if mode not in ("A", "B"):
        raise ValueError(f"mode must be A or B, got {mode!r}")
    if mode == "B":
        if arith is None or layer not in LAYER_ORDERS or not period or period < 1:
            raise ValueError("Mode B needs arith, layer and period >= 1")
    if typo_class == "S":
        b = 1 if budget is None else budget
        if mode == "A":
            return _EvABudget(carved, crib_letters, b)
        return _EvBBudget(carved, crib_q, crib_letters, arith, layer, period, b)  # type: ignore[arg-type]
    if typo_class not in ("O", "X", "T"):
        raise ValueError(f"unknown typo class {typo_class!r}")
    if budget not in (None, 0):
        raise ValueError("O/X/T survive only at objective 0; budget must be None or 0")
    segs = _segs if _segs is not None else typo_letter_masks(carved, typo_class)
    init = initial_mask(carved, typo_class, t_range)
    if mode == "A":
        ok = [[d.get(ch, 0) | d.get(WILD, 0) for d in segs] for ch in crib_letters]
        return _EvAMask(ok, init)
    vsegs = _vsegs if _vsegs is not None else _vsegs_for(segs, crib_letters, arith)  # type: ignore[arg-type]
    return _EvBMask(vsegs, crib_q, layer, period, init)  # type: ignore[arg-type]


def columnar_search(carved: str, width: int, geometry: str, mode: str, typo_class: str, *,
                    arith: Optional[tuple[str, str, int]] = None, layer: Optional[str] = None,
                    period: Optional[int] = None, cribs: Optional[dict[int, str]] = None,
                    budget: Optional[int] = None, t_range: Optional[tuple[int, int]] = None,
                    node_cap: int = DEFAULT_NODE_CAP, saturation: Optional[int] = SATURATION_MULTIPLICITY,
                    leaf_cap: Optional[int] = 2000, track_t_hist: bool = False) -> SearchResult:
    """Exact branch-and-bound over every column order for one cell.

    ``budget`` (S only) defaults to 1; other budgets exist for testing the
    engine against brute force.  ``t_range`` restricts O/X/T typo positions.
    """
    cr, crib_q, cl = _crib_items(cribs)
    reason = structurally_empty(carved, cr, mode, typo_class)
    if reason:
        return SearchResult(status="structurally_empty", reason=reason)
    L = repaired_length(len(carved), typo_class)
    if max(crib_q) >= L:
        raise ValueError("crib position beyond the repaired length")
    geo = _make_geo(L, width, geometry)
    ev = make_evaluator(carved, mode, typo_class, crib_q, cl, arith=arith, layer=layer,
                        period=period, budget=budget, t_range=t_range)
    shortfall = letter_shortfall(carved, cr) if mode == "A" else {}
    fit = (carved_fit_fn(carved, mode, crib_q, cl, arith=arith, layer=layer, period=period)
           if typo_class == "T" else None)
    coll = _Collector(ev, mode, typo_class, cl, shortfall, saturation, leaf_cap, track_t_hist, fit)
    counter = [0]
    status = "complete"
    try:
        if geo.read:
            suffix = None
            if isinstance(ev, _EvABudget):
                suffix = [ev.slot_counts(carved[S:]) for S in range(L + 1)]
            _bnb_read(geo, crib_q, ev, coll.on_leaf, node_cap, counter, suffix)
        else:
            col_av = total = None
            if isinstance(ev, _EvABudget):
                col_av = [ev.slot_counts("".join(carved[r * width + c] for r in range(geo.lens[c])))
                          for c in range(width)]
                total = ev.slot_counts(carved)
            _bnb_fill(geo, crib_q, ev, coll.on_leaf, node_cap, counter, col_av, total)
    except _Capped:
        status = "capped"
    except _Saturated:
        status = "saturated"
    res = coll.res
    res.status = status
    res.nodes = counter[0]
    return res


def _multiset_arrangements(a: int, b: int) -> list[tuple[int, ...]]:
    out = []
    for ones in itertools.combinations(range(a + b), b):
        s = set(ones)
        out.append(tuple(1 if i in s else 0 for i in range(a + b)))
    return out


def expand_skeleton(skel: tuple, trailing: tuple[int, int], w: int, L: int) -> Iterator[list[int]]:
    """Every full column order (key-order sequence) represented by a columnar leaf."""
    lens = column_lengths(L, w)
    R = lens[0]
    col_cls = [0 if n == R else 1 for n in lens]
    specific = {c for _a, _b, c in skel}
    pools = [[c for c in range(w) if col_cls[c] == k and c not in specific] for k in (0, 1)]
    group_arrs = [_multiset_arrangements(a, b) for a, b, _c in skel] + [_multiset_arrangements(*trailing)]
    for combo in itertools.product(*group_arrs):
        slots: list[tuple[str, int]] = []
        for gi, (_a, _b, c) in enumerate(skel):
            slots.extend(("tok", k) for k in combo[gi])
            slots.append(("col", c))
        slots.extend(("tok", k) for k in combo[-1])
        tok_idx = [[i for i, s in enumerate(slots) if s == ("tok", k)] for k in (0, 1)]
        if len(tok_idx[0]) != len(pools[0]) or len(tok_idx[1]) != len(pools[1]):
            raise AssertionError("token slot count does not match the identity pool")
        base = [s[1] if s[0] == "col" else -1 for s in slots]
        for p0 in itertools.permutations(pools[0]):
            for p1 in itertools.permutations(pools[1]):
                seq = list(base)
                for i, c in zip(tok_idx[0], p0):
                    seq[i] = c
                for i, c in zip(tok_idx[1], p1):
                    seq[i] = c
                yield seq


# ════════════════════════════════════════════════════════════════════════════
# F2: routes, rail fence, identity
# ════════════════════════════════════════════════════════════════════════════

class RoutePerm(NamedTuple):
    name: str
    family: str
    g: tuple[int, ...]


def _flip_filter(full_route: Sequence[int], R: int, C: int, L: int, flip: str) -> list[int]:
    """Apply a rectangle flip to a full R x C read order, then keep occupied cells (< L)."""
    out = []
    for pos in full_route:
        r, c = divmod(pos, C)
        if flip in ("rows", "both"):
            r = R - 1 - r
        if flip in ("cols", "both"):
            c = C - 1 - c
        p2 = r * C + c
        if p2 < L:
            out.append(p2)
    return out


_ROUTE_CACHE: dict[int, tuple[list[RoutePerm], dict[str, Any]]] = {}


def route_perms(L: int) -> tuple[list[RoutePerm], dict[str, Any]]:
    """All distinct F2 gathers for length L, with a generation log.

    Each named route is a READ order on an R x C rectangle whose first L cells
    (row-major) are occupied; both g = perm and g = invert_perm(perm) are
    evaluated; identical g are deduplicated (first name wins, count logged).
    """
    if L in _ROUTE_CACHE:
        return _ROUTE_CACHE[L]
    out: list[RoutePerm] = []
    seen: dict[tuple[int, ...], int] = {}
    log: dict[str, Any] = {"generated": 0, "duplicates": 0, "invalid": [], "by_family": Counter()}

    def add(name: str, family: str, perm: Sequence[int]) -> None:
        if not validate_perm(list(perm), L):
            log["invalid"].append(name)
            return
        for direction, g in (("fwd", list(perm)), ("inv", invert_perm(list(perm)))):
            log["generated"] += 1
            key = tuple(g)
            if key in seen:
                log["duplicates"] += 1
                continue
            seen[key] = len(out)
            out.append(RoutePerm(f"{name}|{direction}", family, key))
            log["by_family"][family] += 1

    add("identity", "identity", list(range(L)))
    for depth in range(2, 25):
        add(f"rail_fence|depth={depth}", "rail_fence", rail_fence_perm(L, depth))
    for C in range(2, L):
        R = -(-L // C)
        N = R * C
        bases: list[tuple[str, str, list[int]]] = [
            ("row_major", "row_major", list(range(N))),
            ("column_major", "column_major", columnar_perm(C, list(range(C)), N)),
            ("serpentine_rows", "serpentine_rows", serpentine_perm(R, C, N, vertical=False)),
            ("serpentine_cols", "serpentine_cols", serpentine_perm(R, C, N, vertical=True)),
        ]
        for cw in (True, False):
            for corner in ("top_left", "top_right", "bottom_right", "bottom_left"):
                bases.append((f"spiral_{'cw' if cw else 'ccw'}_{corner}", "spiral",
                              spiral_perm(R, C, N, clockwise=cw, start_corner=corner)))
        for axis, edges in (("main", ("top_then_left", "left_then_top")),
                            ("anti", ("top_then_right", "right_then_top"))):
            for order in ("forward", "reverse"):
                for edge in edges:
                    for cell_order in ("forward", "reverse", "alternate"):
                        bases.append((f"diagonal_{axis}_{order}_{edge}_{cell_order}", "diagonal",
                                      diagonal_perm(R, C, N, axis=axis, order=order,
                                                    start_edge=edge, cell_order=cell_order)))
        for name, family, full in bases:
            if not validate_perm(list(full), N):
                log["invalid"].append(f"{name}|C={C}|full-rectangle")
                continue
            for flip in ("none", "rows", "cols", "both"):
                if name == "row_major" and flip == "none":
                    continue  # the identity; evaluated once as the named control
                add(f"{name}|C={C}|flip={flip}", family, _flip_filter(full, R, C, L, flip))
    log["by_family"] = dict(log["by_family"])
    if log["invalid"]:
        LOG.warning("route_perms(L=%d): %d invalid routes skipped: %s", L, len(log["invalid"]),
                    log["invalid"][:10])
    _ROUTE_CACHE[L] = (out, log)
    return out, log


def route_family_chunks(L: int, chunk: int) -> dict[str, int]:
    perms, _ = route_perms(L)
    counts = Counter(p.family for p in perms)
    return {fam: -(-counts[fam] // chunk) for fam in ROUTE_FAMILIES if counts.get(fam, 0)}


def route_family_slice(L: int, family: str, chunk_idx: int, chunk: int) -> list[tuple[int, RoutePerm]]:
    perms, _ = route_perms(L)
    fam = [(i, p) for i, p in enumerate(perms) if p.family == family]
    return fam[chunk_idx * chunk:(chunk_idx + 1) * chunk]


def evaluate_perms(carved: str, perms: Sequence[tuple[int, Sequence[int]]], mode: str, typo_class: str, *,
                   arith: Optional[tuple[str, str, int]] = None, layer: Optional[str] = None,
                   period: Optional[int] = None, cribs: Optional[dict[int, str]] = None,
                   budget: Optional[int] = None, t_range: Optional[tuple[int, int]] = None,
                   leaf_cap: Optional[int] = 2000, track_t_hist: bool = False,
                   _segs: Optional[list[dict[str, int]]] = None,
                   _vsegs: Optional[list[list[tuple[int, dict[int, int]]]]] = None) -> SearchResult:
    """Direct evaluation of explicit gathers (F2).  Leaf skel = ('route', perm id)."""
    cr, crib_q, cl = _crib_items(cribs)
    reason = structurally_empty(carved, cr, mode, typo_class)
    if reason:
        return SearchResult(status="structurally_empty", reason=reason)
    L = repaired_length(len(carved), typo_class)
    ev = make_evaluator(carved, mode, typo_class, crib_q, cl, arith=arith, layer=layer, period=period,
                        budget=budget, t_range=t_range, _segs=_segs, _vsegs=_vsegs)
    shortfall = letter_shortfall(carved, cr) if mode == "A" else {}
    fit = (carved_fit_fn(carved, mode, crib_q, cl, arith=arith, layer=layer, period=period)
           if typo_class == "T" else None)
    coll = _Collector(ev, mode, typo_class, cl, shortfall, None, leaf_cap, track_t_hist, fit)
    n = 0
    for pid, g in perms:
        if len(g) != L:
            raise ValueError(f"perm {pid} has length {len(g)} != {L}")
        n += 1
        if ev.push(ev.prepare([(qi, g[q]) for qi, q in enumerate(crib_q)]), None):  # type: ignore[attr-defined]
            coll.on_leaf(("route", pid), (0, 0), 1)
            ev.pop()
    res = coll.res
    res.status = "complete"
    res.nodes = n
    return res


# ════════════════════════════════════════════════════════════════════════════
# Independent survivor verification, language score, promotion
# ════════════════════════════════════════════════════════════════════════════

def verify_survivor(carved: str, g: Sequence[int], typo: Typo, mode: str, *,
                    arith: Optional[tuple[str, str, int]] = None, layer: Optional[str] = None,
                    period: Optional[int] = None, cribs: Optional[dict[int, str]] = None) -> dict[str, Any]:
    """Recompute a survivor from scratch (no search state) and check every crib.

    Returns plaintext ('.' = undetermined) and the per-class key.  Raises
    AssertionError when the survivor does not actually satisfy the cribs.
    """
    cr, crib_q, _cl = _crib_items(cribs)
    cstar = apply_typo(carved, typo)
    L = len(cstar)
    if not validate_perm(list(g), L):
        raise AssertionError("gather is not a permutation of the repaired length")
    X = [cstar[g[q]] for q in range(L)]
    if mode == "A":
        for q in crib_q:
            if X[q] != cr[q] and X[q] != WILD:
                raise AssertionError(f"Mode A crib {q} fails: {X[q]} != {cr[q]}")
        pt = [cr[q] if (q in cr and X[q] == WILD) else (UNDET if X[q] == WILD else X[q]) for q in range(L)]
        return {"plaintext": "".join(pt), "key": None, "cstar": cstar}
    if arith is None or layer is None or not period:
        raise ValueError("Mode B verification needs arith, layer and period")
    ca, pa, s = arith
    ca_alph, pa_alph = ALPHABETS[ca], ALPHABETS[pa]
    ca_idx, pa_idx = _index(ca_alph), _index(pa_alph)

    def cls(q: int) -> int:
        return q % period if layer == "key_then_trans" else g[q] % period

    key: dict[int, int] = {}
    for q in crib_q:
        if X[q] == WILD:
            continue
        t = (ca_idx[X[q]] - s * pa_idx[cr[q]]) % MOD
        k = cls(q)
        if k in key and key[k] != t:
            raise AssertionError(f"Mode B class {k} needs keys {key[k]} and {t}")
        key[k] = t
    pt = []
    for q in range(L):
        k = cls(q)
        if X[q] != WILD and k in key:
            pt.append(pa_alph[(s * (ca_idx[X[q]] - key[k])) % MOD])
        elif q in cr:
            pt.append(cr[q])
        else:
            pt.append(UNDET)
    for q in crib_q:
        if pt[q] != cr[q]:
            raise AssertionError(f"Mode B crib {q} decrypts to {pt[q]} not {cr[q]}")
    return {"plaintext": "".join(pt), "key": [key.get(k) for k in range(period)], "cstar": cstar}


_SCORER: Optional[NgramScorer] = None


def _scorer() -> NgramScorer:
    global _SCORER
    if _SCORER is None:
        _SCORER = NgramScorer.from_file(os.path.join(_ROOT, "data", "english_quadgrams.json"))
    return _SCORER


def quadgram_run_score(plaintext: str, crib_positions: Sequence[int]) -> dict[str, Any]:
    """Mean quadgram log10 over maximal runs (>= PROMOTION_MIN_RUN) of determined non-crib letters.

    'Per character' follows the kernel NgramScorer.score_per_char convention:
    total log10 probability divided by the number of quadgrams scored.
    Unseen quadgrams get the table floor (NgramScorer._floor).
    """
    cset = set(crib_positions)
    runs: list[tuple[int, int]] = []
    start: Optional[int] = None
    for i in range(len(plaintext) + 1):
        ok = i < len(plaintext) and i not in cset and "A" <= plaintext[i] <= "Z"
        if ok and start is None:
            start = i
        elif not ok and start is not None:
            if i - start >= PROMOTION_MIN_RUN:
                runs.append((start, i))
            start = None
    sc = _scorer()
    total, n_q, n_chars = 0.0, 0, 0
    for a, b in runs:
        seg = plaintext[a:b]
        n_chars += b - a
        for i in range(len(seg) - 3):
            total += sc.log_probs.get(seg[i:i + 4], sc._floor)
            n_q += 1
    return {"mean": (total / n_q) if n_q else None, "n_chars": n_chars, "n_quadgrams": n_q, "runs": runs}


def language_gate(plaintext: str, crib_positions: Sequence[int]) -> tuple[bool, str, dict[str, Any]]:
    """The language half of the PRE-REGISTERED promotion rule (no cell-status check).

    Passes iff the maximal runs of >= 4 determined non-crib letters hold >= 20
    characters and their mean quadgram log10 is >= -5.40.
    """
    sc = quadgram_run_score(plaintext, crib_positions)
    if sc["n_chars"] < PROMOTION_MIN_CHARS:
        return False, (f"only {sc['n_chars']} determined non-crib chars in runs >= {PROMOTION_MIN_RUN} "
                       f"(< {PROMOTION_MIN_CHARS})"), sc
    if sc["mean"] is None or sc["mean"] < PROMOTION_MIN_MEAN_QUADGRAM:
        return False, f"mean quadgram {sc['mean']:.3f} < {PROMOTION_MIN_MEAN_QUADGRAM}", sc
    return True, f"mean quadgram {sc['mean']:.3f} over {sc['n_chars']} chars", sc


def language_calibration(n: int = 2000, seed: int = 12345) -> dict[str, Any]:
    """Language-gate scores of crib-pasted RANDOM plaintexts (CT permutations, uniform letters).

    Shows how far below the -5.40 promotion floor chance plaintexts sit; this
    gate, not DISCRIMINATING, is what stops chance survivors being promoted.
    """
    crib_q = sorted(CRIB_DICT)
    out: dict[str, Any] = {"n": n, "seed": seed, "floor": PROMOTION_MIN_MEAN_QUADGRAM}
    gens: dict[str, Callable[[random.Random], Sequence[str]]] = {
        "ct_permutation": lambda r: r.sample(CT, len(CT)),
        "uniform_letters": lambda r: [AZ.sequence[r.randrange(MOD)] for _ in range(len(CT))],
    }
    for name, gen in gens.items():
        rng = random.Random(seed)
        means = []
        for _ in range(n):
            letters = gen(rng)
            pt = "".join(CRIB_DICT.get(q, letters[q]) for q in range(len(CT)))
            means.append(quadgram_run_score(pt, crib_q)["mean"])
        mu = sum(means) / n
        out[name] = {"mean": round(mu, 3), "sd": round(math.sqrt(sum((m - mu) ** 2 for m in means) / n), 3),
                     "max": round(max(means), 3),
                     "n_at_or_above_floor": sum(1 for m in means if m >= PROMOTION_MIN_MEAN_QUADGRAM)}
    return out


def example_rank(ex: dict[str, Any]) -> tuple[bool, float]:
    """Ranking of scored survivors: language-gate passes first, then quadgram mean.

    Ranking by mean alone would let short high-scoring runs (too few
    characters to be promotable) crowd promotable survivors out of the
    example cap.
    """
    mean = ex.get("quadgram_mean")
    return (bool(ex.get("language_pass")), mean if mean is not None else -99.0)


def promote_survivor(survivor: dict[str, Any], cell_stats: dict[str, Any]) -> tuple[bool, str]:
    """PRE-REGISTERED promotion rule.  PROMOTED = hand to red-team, never 'solved'.

    Promote only if the run follows the PREREG block (no PREREG_DEVIATION),
    the cell is DISCRIMINATING and the non-crib plaintext (maximal runs of
    >= 4 determined non-crib letters) has mean quadgram log10 >= -5.40 over
    >= 20 characters.  Applies to typo and no-typo survivors alike.
    """
    if cell_stats.get("prereg_deviation"):
        return False, "PREREG_DEVIATION run: promotion disabled (exploratory results only)"
    status = cell_stats.get("status")
    if status != "DISCRIMINATING":
        return False, f"cell status {status}: survivor is UNDERDETERMINED, never promoted"
    cribs = survivor.get("cribs") or CRIB_DICT
    ok, why, _sc = language_gate(survivor["plaintext"], list(cribs))
    if not ok:
        return False, why
    return True, f"PROMOTED (hand to red-team; NOT a solution): {why} in a DISCRIMINATING cell"


# ════════════════════════════════════════════════════════════════════════════
# Tasks, cells, CT variants
# ════════════════════════════════════════════════════════════════════════════

class Task(NamedTuple):
    """Compact task descriptor; workers rebuild everything else locally."""
    family: str      # columnar | route
    param: str       # columnar: width; route: "<route family>#<chunk index>"
    geometry: str    # columnar geometry | '-'
    mode: str        # A | B
    arith: str       # arith label | '-' (Mode A) | comma list of ARITH_CELLS indices (route Mode B)
    layer: str       # layer | '-' | comma list (route Mode B)
    period: str      # period | '0' | comma list (route Mode B)
    typo: str        # S | O | X | T
    t_lo: int
    t_hi: int
    variant: str     # k4 | shuf:<seed> | bench:<seed>

    @property
    def task_id(self) -> str:
        return "|".join(str(x) for x in self)


def ct_variant(variant: str) -> str:
    """Carved text for a variant id (the real CT or a seeded letter-preserving shuffle)."""
    if variant == "k4":
        return CT
    kind, _, seed = variant.partition(":")
    if kind in ("shuf", "bench"):
        letters = list(CT)
        random.Random(int(seed)).shuffle(letters)
        return "".join(letters)
    raise ValueError(f"unknown CT variant {variant!r}")


def cell_key(family: str, param: str, geometry: str, mode: str, arith: str, layer: str,
             period: int, typo: str) -> str:
    return "|".join((family, param, geometry, mode, arith, layer, f"p={period}", typo))


def parse_int_spec(spec: str) -> list[int]:
    """'2-8,12,21' -> [2, 3, ..., 8, 12, 21]."""
    out: list[int] = []
    for part in str(spec).split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            out.extend(range(int(a), int(b) + 1))
        else:
            out.append(int(part))
    return sorted(set(out))


@dataclass
class RunConfig:
    modes: tuple[str, ...] = ("A", "B")
    families: tuple[str, ...] = ("columnar", "route")
    widths: tuple[int, ...] = tuple(range(2, 31))
    periods: tuple[int, ...] = tuple(range(1, 14))
    typo_classes: tuple[str, ...] = TYPO_CLASSES
    geometries: tuple[str, ...] = GEOMETRIES
    arith_idx: tuple[int, ...] = tuple(range(len(ARITH_CELLS)))
    layers: tuple[str, ...] = LAYER_ORDERS
    route_families: tuple[str, ...] = ROUTE_FAMILIES
    null_shuffles: int = PREREG["null_shuffles"]
    null_scope: str = "complete"   # complete: nulls only where the K4 run completed (status-invariant); all
    node_cap: int = DEFAULT_NODE_CAP
    saturation: int = SATURATION_MULTIPLICITY
    example_cap: int = EXAMPLE_CAP
    score_cap: int = SCORE_CAP
    route_chunk: int = DEFAULT_ROUTE_CHUNK

    def to_json(self) -> dict[str, Any]:
        return {k: list(v) if isinstance(v, tuple) else v for k, v in self.__dict__.items()}


def structurally_empty_cells(cfg: RunConfig, carved: str = CT) -> list[tuple[str, str]]:
    """(cell key, reason) for every cell not searched because it is structurally empty."""
    out: list[tuple[str, str]] = []
    if "A" not in cfg.modes:
        return out
    for tc in cfg.typo_classes:
        reason = structurally_empty(carved, dict(CRIB_DICT), "A", tc)
        if not reason:
            continue
        if "columnar" in cfg.families:
            for w in cfg.widths:
                for geo in cfg.geometries:
                    out.append((cell_key("columnar", f"w={w}", geo, "A", "-", "-", 0, tc), reason))
        if "route" in cfg.families:
            for fam in cfg.route_families:
                out.append((cell_key("route", fam, "-", "A", "-", "-", 0, tc), reason))
    return out


def task_cells(task: Task) -> list[str]:
    """Ledger cell keys a task contributes to."""
    if task.family == "columnar":
        return [cell_key("columnar", f"w={task.param}", task.geometry, task.mode, task.arith, task.layer,
                         int(task.period), task.typo)]
    fam = task.param.partition("#")[0]
    if task.mode == "A":
        return [cell_key("route", fam, "-", "A", "-", "-", 0, task.typo)]
    return [cell_key("route", fam, "-", "B", arith_label(ARITH_CELLS[int(ai)]), layer, int(p), task.typo)
            for ai in task.arith.split(",") for layer in task.layer.split(",") for p in task.period.split(",")]


def select_null_tasks(null_tasks: Sequence[Task], results: dict[str, dict[str, Any]], scope: str) -> list[Task]:
    """Null tasks to run.  scope 'complete': only cells whose main (k4) run completed.

    Status-invariant: under the PREREG rule a capped or saturated K4 cell is
    CAPPED_INCONCLUSIVE / SATURATED whatever the null says, so shuffles there
    cannot change any ledger status; they would only burn compute.
    """
    if scope == "all":
        return list(null_tasks)
    complete = {c["cell"] for r in results.values() for c in r["cells"]
                if c["variant"] == "k4" and c["status"] == "complete"}
    return [t for t in null_tasks if any(k in complete for k in task_cells(t))]


def build_tasks(cfg: RunConfig, variants: Sequence[str], carved_override: Optional[str] = None) -> list[Task]:
    """Deterministic task list; structurally empty cells are ledger entries, not tasks."""
    tasks: list[Task] = []
    for variant in variants:
        carved = carved_override if carved_override is not None else ct_variant(variant)
        n = len(carved)
        for tc in cfg.typo_classes:
            n_t = n_typo_positions(n, tc)
            t_lo, t_hi = 0, n_t - 1
            for mode in cfg.modes:
                if structurally_empty(carved, dict(CRIB_DICT), mode, tc):
                    continue
                if "columnar" in cfg.families:
                    for w in cfg.widths:
                        for geo in cfg.geometries:
                            if mode == "A":
                                tasks.append(Task("columnar", str(w), geo, "A", "-", "-", "0", tc,
                                                  t_lo, t_hi, variant))
                                continue
                            for ai in cfg.arith_idx:
                                for layer in cfg.layers:
                                    for p in cfg.periods:
                                        tasks.append(Task("columnar", str(w), geo, "B",
                                                          arith_label(ARITH_CELLS[ai]), layer, str(p), tc,
                                                          t_lo, t_hi, variant))
                if "route" in cfg.families:
                    chunks = route_family_chunks(repaired_length(n, tc), cfg.route_chunk)
                    for fam in cfg.route_families:
                        for ci in range(chunks.get(fam, 0)):
                            if mode == "A":
                                tasks.append(Task("route", f"{fam}#{ci}", "-", "A", "-", "-", "0", tc,
                                                  t_lo, t_hi, variant))
                            else:
                                tasks.append(Task("route", f"{fam}#{ci}", "-", "B",
                                                  ",".join(str(i) for i in cfg.arith_idx),
                                                  ",".join(cfg.layers),
                                                  ",".join(str(p) for p in cfg.periods), tc,
                                                  t_lo, t_hi, variant))
    return tasks


# ════════════════════════════════════════════════════════════════════════════
# Worker
# ════════════════════════════════════════════════════════════════════════════

_WORKER_CFG: dict[str, Any] = {}


def _die_with_parent(parent_pid: Optional[int]) -> None:
    """Make this worker exit when the parent dies, even by SIGKILL (Linux prctl PR_SET_PDEATHSIG).

    Degrades gracefully elsewhere: _run_batch also checks os.getppid() between batches.
    """
    if sys.platform.startswith("linux"):
        try:
            import ctypes
            libc = ctypes.CDLL(None, use_errno=True)
            pr_set_pdeathsig = 1
            if libc.prctl(pr_set_pdeathsig, int(signal.SIGTERM), 0, 0, 0) != 0:
                LOG.warning("prctl(PR_SET_PDEATHSIG) failed with errno %d", ctypes.get_errno())
        except (OSError, AttributeError) as exc:
            LOG.warning("PR_SET_PDEATHSIG unavailable: %s", exc)
    if parent_pid is not None and os.getppid() != parent_pid:
        os._exit(1)  # the parent died before the death signal was armed


def _worker_init(cfg_json: dict[str, Any], plan: Optional[list[int]], slot_counter: Any,
                 parent_pid: Optional[int] = None) -> None:
    for var in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS", "NUMEXPR_NUM_THREADS"):
        os.environ[var] = "1"
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    # fork copies the parent's SIGTERM -> KeyboardInterrupt handler; workers must die on SIGTERM instead.
    signal.signal(signal.SIGTERM, signal.SIG_DFL)
    _die_with_parent(parent_pid)
    _WORKER_CFG.clear()
    _WORKER_CFG.update(cfg_json)
    _WORKER_CFG["_parent_pid"] = parent_pid
    if plan and slot_counter is not None and hasattr(os, "sched_setaffinity"):
        with slot_counter.get_lock():
            me = slot_counter.value
            slot_counter.value += 1
        cpu = plan[me % len(plan)]
        try:
            os.sched_setaffinity(0, {cpu})
        except OSError as exc:
            LOG.warning("worker %d: could not pin to CPU %d: %s", me, cpu, exc)


def _collect_examples(res: SearchResult, carved: str, *, g_of: Callable[[Leaf, list[int]], Sequence[int]],
                      expand: Callable[[Leaf], Iterator[list[int]]], describe: Callable[[Leaf, list[int]], dict],
                      mode: str, arith: Optional[tuple[str, str, int]], layer: Optional[str],
                      period: Optional[int], cribs: dict[int, str], score_cap: int, example_cap: int,
                      no_typo: bool = False, verify_only: bool = False) -> tuple[list[dict], int, bool, int]:
    """Expand stored leaves into explicit survivors and verify each from scratch.

    Typo survivors are (order, typo) pairs; no-typo survivors are expanded
    once per order with typo ('N',) (for T the unnecessary swap is dropped).
    Every scored survivor goes through the language gate; the kept examples
    are the top ``example_cap`` by example_rank (gate passes first).
    Returns (examples, n scored, exhaustive, n passing the language gate).
    ``verify_only`` (null variants) verifies up to ``score_cap`` survivors
    without scoring or keeping them.
    """
    heap: list[tuple[bool, float, int, dict]] = []
    n = 0
    n_pass = 0
    capped = False
    for leaf in res.leaves:
        if no_typo:
            typos: Sequence[Typo] = (("N",),) if leaf.no_typo else ()
        else:
            typos = leaf.typos
        for typo in typos:
            for seq in expand(leaf):
                if n >= score_cap:
                    capped = True
                    break
                g = g_of(leaf, seq)
                info = verify_survivor(carved, g, typo, mode, arith=arith, layer=layer, period=period, cribs=cribs)
                n += 1
                if verify_only:
                    continue
                ok, _why, sc = language_gate(info["plaintext"], list(cribs))
                n_pass += ok
                ex = describe(leaf, seq)
                ex.update({
                    "typo": list(typo), "no_typo": no_typo, "mode": mode,
                    "arith": arith_label(arith) if arith else "-", "layer": layer or "-", "period": period or 0,
                    "key": info["key"], "plaintext": info["plaintext"],
                    "quadgram_mean": sc["mean"], "n_scored_chars": sc["n_chars"], "language_pass": ok,
                })
                item = (*example_rank(ex), -n, ex)
                if len(heap) < example_cap:
                    heapq.heappush(heap, item)
                else:
                    heapq.heappushpop(heap, item)
            if capped:
                break
        if capped:
            break
    exhaustive = not capped and not res.leaves_truncated
    kept = [e for *_k, e in sorted(heap, key=lambda x: x[:3], reverse=True)]
    return kept, n, exhaustive, n_pass


def _cell_record(key: str, variant: str, res: SearchResult, elapsed: float) -> dict[str, Any]:
    return {
        "cell": key, "variant": variant, "status": res.status, "reason": res.reason,
        "multiplicity": res.multiplicity, "canonical": res.canonical, "orders": res.orders,
        "no_typo_multiplicity": res.no_typo_multiplicity, "no_typo_canonical": res.no_typo_canonical,
        "no_typo_orders": res.no_typo_orders,
        "nodes": res.nodes, "elapsed": round(elapsed, 4), "leaves_truncated": res.leaves_truncated,
        "examples": [], "n_scored": 0, "scoring_exhaustive": True, "n_lang_pass": 0,
        "no_typo_examples": [], "no_typo_n_scored": 0, "no_typo_scoring_exhaustive": True,
        "no_typo_n_lang_pass": 0, "null_verified": 0,
    }


def _attach_examples(rec: dict[str, Any], res: SearchResult, carved: str, cribs: dict[int, str],
                     mode: str, arith: Optional[tuple[str, str, int]], layer: Optional[str],
                     period: Optional[int], score_cap: int, example_cap: int, **fns: Any) -> None:
    if res.multiplicity:
        (rec["examples"], rec["n_scored"], rec["scoring_exhaustive"],
         rec["n_lang_pass"]) = _collect_examples(
            res, carved, mode=mode, arith=arith, layer=layer, period=period, cribs=cribs,
            score_cap=score_cap, example_cap=example_cap, **fns)
    if res.no_typo_orders:
        (rec["no_typo_examples"], rec["no_typo_n_scored"], rec["no_typo_scoring_exhaustive"],
         rec["no_typo_n_lang_pass"]) = _collect_examples(
            res, carved, mode=mode, arith=arith, layer=layer, period=period, cribs=cribs,
            score_cap=score_cap, example_cap=example_cap, no_typo=True, **fns)


def _verify_null_sample(rec: dict[str, Any], res: SearchResult, carved: str, cribs: dict[int, str],
                        mode: str, arith: Optional[tuple[str, str, int]], layer: Optional[str],
                        period: Optional[int], **fns: Any) -> None:
    """Null variants: re-verify the first few typo and no-typo survivors from scratch (no scoring)."""
    n = 0
    for no_typo in (False, True):
        _k, m, _e, _p = _collect_examples(res, carved, mode=mode, arith=arith, layer=layer, period=period,
                                          cribs=cribs, score_cap=NULL_VERIFY_CAP, example_cap=0,
                                          no_typo=no_typo, verify_only=True, **fns)
        n += m
    rec["null_verified"] = n


def run_task(task: Task, carved_override: Optional[str] = None,
             cfg_json: Optional[dict[str, Any]] = None) -> dict[str, Any]:
    """Execute one task; returns compact per-cell records (counts + capped, verified examples)."""
    cfg = cfg_json if cfg_json is not None else _WORKER_CFG
    node_cap = int(cfg.get("node_cap", DEFAULT_NODE_CAP))
    saturation = int(cfg.get("saturation", SATURATION_MULTIPLICITY))
    example_cap = int(cfg.get("example_cap", EXAMPLE_CAP))
    score_cap = int(cfg.get("score_cap", SCORE_CAP))
    route_chunk = int(cfg.get("route_chunk", DEFAULT_ROUTE_CHUNK))
    carved = carved_override if carved_override is not None else ct_variant(task.variant)
    # Main variant: expand, verify, score and keep examples.  Null variants
    # ('shuf:<seed>'): count only, but re-verify a small sample of survivors.
    want_examples = not task.variant.startswith("shuf")
    cribs = dict(CRIB_DICT)
    t_range = (task.t_lo, task.t_hi) if task.typo != "S" else None
    L = repaired_length(len(carved), task.typo)
    t0 = time.perf_counter()
    cells: list[dict[str, Any]] = []

    if task.family == "columnar":
        w = int(task.param)
        arith = parse_arith_label(task.arith) if task.mode == "B" else None
        layer = task.layer if task.mode == "B" else None
        period = int(task.period) if task.mode == "B" else None
        res = columnar_search(carved, w, task.geometry, task.mode, task.typo, arith=arith, layer=layer,
                              period=period, t_range=t_range, node_cap=node_cap, saturation=saturation)
        key = cell_key("columnar", f"w={w}", task.geometry, task.mode, task.arith, task.layer,
                       int(task.period), task.typo)
        rec = _cell_record(key, task.variant, res, time.perf_counter() - t0)
        fns = dict(g_of=lambda _leaf, seq: columnar_gather(seq, w, L, task.geometry),
                   expand=lambda leaf: expand_skeleton(leaf.skel, leaf.trailing, w, L),
                   describe=lambda _leaf, seq: {"family": "columnar", "width": w, "geometry": task.geometry,
                                                "order": list(seq), "ranks": seq_to_ranks(seq)})
        if want_examples and res.leaves:
            _attach_examples(rec, res, carved, cribs, task.mode, arith, layer, period, score_cap, example_cap,
                             **fns)
        elif res.leaves:
            _verify_null_sample(rec, res, carved, cribs, task.mode, arith, layer, period, **fns)
        cells.append(rec)
    elif task.family == "route":
        fam, _, chunk_s = task.param.partition("#")
        chunk = route_family_slice(L, fam, int(chunk_s), route_chunk)
        perms_all, _log = route_perms(L)
        plist = [(pid, rp.g) for pid, rp in chunk]
        combos: list[tuple[Optional[tuple[str, str, int]], Optional[str], Optional[int]]]
        if task.mode == "A":
            combos = [(None, None, None)]
        else:
            combos = [(ARITH_CELLS[int(ai)], layer, int(p))
                      for ai in task.arith.split(",") for layer in task.layer.split(",")
                      for p in task.period.split(",")]
        segs = typo_letter_masks(carved, task.typo) if task.typo != "S" else None
        vseg_cache: dict[tuple[str, str, int], Any] = {}
        crib_letters = [cribs[q] for q in sorted(cribs)]
        for arith, layer, period in combos:
            tc0 = time.perf_counter()
            vsegs = None
            if task.mode == "B" and segs is not None:
                assert arith is not None
                if arith not in vseg_cache:
                    vseg_cache[arith] = _vsegs_for(segs, crib_letters, arith)
                vsegs = vseg_cache[arith]
            res = evaluate_perms(carved, plist, task.mode, task.typo, arith=arith, layer=layer, period=period,
                                 cribs=cribs, t_range=t_range, _segs=segs, _vsegs=vsegs)
            key = cell_key("route", fam, "-", task.mode, arith_label(arith) if arith else "-",
                           layer or "-", period or 0, task.typo)
            rec = _cell_record(key, task.variant, res, time.perf_counter() - tc0)
            rfns = dict(g_of=lambda leaf, _seq: perms_all[leaf.skel[1]].g,
                        expand=lambda _leaf: iter([[]]),
                        describe=lambda leaf, _seq: {"family": "route", "route": perms_all[leaf.skel[1]].name,
                                                     "route_family": perms_all[leaf.skel[1]].family})
            if want_examples and res.leaves:
                _attach_examples(rec, res, carved, cribs, task.mode, arith, layer, period, score_cap,
                                 example_cap, **rfns)
            elif res.leaves:
                _verify_null_sample(rec, res, carved, cribs, task.mode, arith, layer, period, **rfns)
            cells.append(rec)
    else:
        raise ValueError(f"unknown family {task.family!r}")
    return {"task_id": task.task_id, "task": list(task), "cells": cells,
            "elapsed": round(time.perf_counter() - t0, 4)}


def _run_batch(batch: list[tuple]) -> list[dict[str, Any]]:
    parent = _WORKER_CFG.get("_parent_pid")
    if parent is not None and os.getppid() != parent:
        os._exit(1)  # orphaned (portable fallback for platforms without PR_SET_PDEATHSIG)
    return [run_task(Task(*t)) for t in batch]


# ════════════════════════════════════════════════════════════════════════════
# Topology / affinity
# ════════════════════════════════════════════════════════════════════════════

def usable_cpus() -> list[int]:
    if hasattr(os, "sched_getaffinity"):
        return sorted(os.sched_getaffinity(0))
    n = getattr(os, "process_cpu_count", os.cpu_count)() or 1
    return list(range(n))


def default_workers() -> int:
    """Repo doctrine default max(1, usable CPUs - 2), from sched_getaffinity at runtime.

    Not a benchmarked optimum: the 14/20/28 (pinned and unpinned) comparison
    the org policy requires is still owed, so --workers should be set
    explicitly for a campaign run.
    """
    return max(1, len(usable_cpus()) - 2)


def detect_topology() -> dict[str, Any]:
    """Linux-visible topology: usable CPUs, SMT sibling groups, NUMA nodes (best effort, logged)."""
    cpus = usable_cpus()
    topo: dict[str, Any] = {"usable_cpus": cpus, "sibling_groups": None, "numa_nodes": None}
    try:
        groups: dict[str, list[int]] = {}
        for c in cpus:
            with open(f"/sys/devices/system/cpu/cpu{c}/topology/thread_siblings_list") as fh:
                groups.setdefault(fh.read().strip(), []).append(c)
        topo["sibling_groups"] = sorted(groups.values())
        topo["smt_detected"] = any(len(g) > 1 for g in groups.values())
    except OSError as exc:
        topo["sibling_error"] = str(exc)
    try:
        nodes: dict[str, list[int]] = {}
        base = "/sys/devices/system/node"
        for name in sorted(os.listdir(base)):
            if name.startswith("node") and name[4:].isdigit():
                with open(os.path.join(base, name, "cpulist")) as fh:
                    nodes[name] = parse_int_spec(fh.read().strip())
        topo["numa_nodes"] = nodes
    except OSError as exc:
        topo["numa_error"] = str(exc)
    return topo


def pin_plan(workers: int, topo: dict[str, Any]) -> list[int]:
    """Guest CPU per worker slot: one CPU per sibling group first, filling NUMA nodes in order."""
    usable = set(topo["usable_cpus"])
    groups = topo.get("sibling_groups") or [[c] for c in sorted(usable)]
    firsts = [g[0] for g in groups if g and g[0] in usable]
    seconds = [c for g in groups for c in g[1:] if c in usable]
    node_of = {c: n for n, cl in (topo.get("numa_nodes") or {}).items() for c in cl}
    firsts.sort(key=lambda c: (node_of.get(c, ""), c))
    order = firsts + seconds
    return [order[i % len(order)] for i in range(workers)]


# ════════════════════════════════════════════════════════════════════════════
# Parallel execution, checkpointing, aggregation
# ════════════════════════════════════════════════════════════════════════════

def universe_hash(cfg: RunConfig, variants: Sequence[str], tasks: Sequence[Task]) -> str:
    h = hashlib.sha256()
    h.update(json.dumps({"prereg": {k: (list(v) if isinstance(v, tuple) else v) for k, v in PREREG.items()},
                         "cfg": cfg.to_json(), "variants": list(variants),
                         "ct_sha": hashlib.sha256(CT.encode()).hexdigest(),
                         "cribs": sorted(CRIB_DICT.items())}, sort_keys=True).encode())
    for t in tasks:
        h.update(t.task_id.encode())
        h.update(b"\n")
    return h.hexdigest()


def repair_checkpoint_tail(path: str) -> int:
    """Truncate a partial last line left by an interrupted write; returns the bytes dropped.

    Without this, the resumed run's first append would be glued onto the
    partial line and corrupt that record permanently.  Reads backwards in
    chunks, so a large checkpoint is never loaded whole.
    """
    with open(path, "rb+") as fh:
        fh.seek(0, os.SEEK_END)
        size = fh.tell()
        if size == 0:
            return 0
        fh.seek(size - 1)
        if fh.read(1) == b"\n":
            return 0
        cut = 0
        pos = size
        while pos > 0:
            start = max(0, pos - 65536)
            fh.seek(start)
            i = fh.read(pos - start).rfind(b"\n")
            if i >= 0:
                cut = start + i + 1
                break
            pos = start
        fh.truncate(cut)
    LOG.warning("checkpoint %s ended in a partial line (interrupted write): dropped %d bytes", path, size - cut)
    return size - cut


def load_checkpoint(path: str, uhash: str) -> dict[str, dict[str, Any]]:
    """Completed task results keyed by task id; refuses a checkpoint from another universe.

    Repairs a partial last line first.  A missing or undecodable header is a
    hard error (the universe check could not be made).
    """
    done: dict[str, dict[str, Any]] = {}
    if not os.path.exists(path):
        return done
    repair_checkpoint_tail(path)
    if os.path.getsize(path) == 0:
        raise SystemExit(f"checkpoint {path} is empty (no header line); refusing to resume")
    with open(path) as fh:
        for i, line in enumerate(fh):
            line = line.strip()
            if i == 0:
                try:
                    hdr = json.loads(line)["header"]
                except (json.JSONDecodeError, KeyError, TypeError) as exc:
                    raise SystemExit(f"checkpoint {path} has no valid header line ({exc}); refusing to resume")
                if hdr.get("universe_hash") != uhash:
                    raise SystemExit(f"checkpoint {path} belongs to a different universe; refusing to resume")
                continue
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                LOG.warning("checkpoint line %d is undecodable; its task will be re-run", i + 1)
                continue
            done[obj["task_id"]] = obj
    return done


def _terminate_pool(ex: ProcessPoolExecutor) -> None:
    terminate = getattr(ex, "terminate_workers", None)  # public from CPython 3.14
    if terminate is not None:
        terminate()
        return
    # CPython <= 3.13 has no public terminate: reach the worker processes directly.
    for p in list((getattr(ex, "_processes", None) or {}).values()):
        p.terminate()


def execute_tasks(tasks: Sequence[Task], cfg: RunConfig, workers: int, batch_size: int, affinity: str,
                  checkpoint: Optional[str], done: dict[str, dict[str, Any]],
                  progress_every: float = 30.0) -> dict[str, dict[str, Any]]:
    """Run pending tasks (serially if workers == 1), appending each result to the checkpoint."""
    results = dict(done)
    pending = [t for t in tasks if t.task_id not in done]
    LOG.info("tasks: %d total, %d restored, %d pending", len(tasks), len(done), len(pending))
    ck = open(checkpoint, "a") if checkpoint else None
    t_start = time.perf_counter()
    last = t_start
    n_done = 0

    def absorb(r: dict[str, Any]) -> None:
        nonlocal n_done, last
        results[r["task_id"]] = r
        n_done += 1
        if ck:
            ck.write(json.dumps(r) + "\n")
            ck.flush()
        now = time.perf_counter()
        if now - last >= progress_every:
            last = now
            rate = n_done / (now - t_start)
            LOG.info("progress: %d/%d tasks (%.2f tasks/s, ETA %.0fs)", n_done, len(pending), rate,
                     (len(pending) - n_done) / rate if rate else float("nan"))

    try:
        if workers <= 1:
            cfg_json = cfg.to_json()
            for t in pending:
                absorb(run_task(t, cfg_json=cfg_json))
        else:
            import multiprocessing as mp
            ctx = mp.get_context("fork") if "fork" in mp.get_all_start_methods() else mp.get_context()
            plan = None
            slot = None
            if affinity == "pin":
                plan = pin_plan(workers, detect_topology())
                slot = ctx.Value("i", 0)
                LOG.info("affinity pin plan (worker slot -> guest CPU): %s", plan)
            batches = [[tuple(t) for t in pending[i:i + batch_size]] for i in range(0, len(pending), batch_size)]
            ex = ProcessPoolExecutor(max_workers=workers, mp_context=ctx, initializer=_worker_init,
                                     initargs=(cfg.to_json(), plan, slot, os.getpid()))
            in_flight: set = set()
            try:
                it = iter(batches)
                for b in itertools.islice(it, workers * 3):
                    in_flight.add(ex.submit(_run_batch, b))
                while in_flight:
                    fin, in_flight = wait(in_flight, return_when=FIRST_COMPLETED)
                    for f in fin:
                        for r in f.result():
                            absorb(r)
                        nxt = next(it, None)
                        if nxt is not None:
                            in_flight.add(ex.submit(_run_batch, nxt))
            except BaseException:
                for f in in_flight:
                    f.cancel()
                _terminate_pool(ex)
                ex.shutdown(wait=False, cancel_futures=True)
                raise
            ex.shutdown(wait=True)
    finally:
        if ck:
            ck.close()
    return results


_SUM_FIELDS = ("multiplicity", "canonical", "orders", "no_typo_multiplicity", "no_typo_canonical",
               "no_typo_orders", "nodes", "n_scored", "n_lang_pass", "no_typo_n_scored",
               "no_typo_n_lang_pass", "null_verified")


def _new_acc() -> dict[str, Any]:
    acc: dict[str, Any] = {k: 0 for k in _SUM_FIELDS}
    acc.update({"elapsed": 0.0, "capped": False, "saturated": False, "leaves_truncated": False,
                "examples": [], "no_typo_examples": [], "scoring_exhaustive": True,
                "no_typo_scoring_exhaustive": True, "parts": 0, "part_ids": set()})
    return acc


def aggregate(results: dict[str, dict[str, Any]]) -> dict[str, dict[str, dict[str, Any]]]:
    """cell -> variant -> accumulated record (sums across route chunks).

    Distinct-order counts are additive only across parts that partition the
    orders / perms (route chunks).  build_tasks never splits a cell by typo
    range; a checkpoint that does so is rejected rather than double-counted.
    """
    agg: dict[str, dict[str, dict[str, Any]]] = defaultdict(dict)
    for r in results.values():
        task = r.get("task")
        part_id = task[1] if task else r["task_id"]  # route: '<family>#<chunk>'
        for c in r["cells"]:
            acc = agg[c["cell"]].setdefault(c["variant"], _new_acc())
            if part_id in acc["part_ids"]:
                raise ValueError(f"cell {c['cell']} variant {c['variant']} has two parts for {part_id!r} "
                                 "(typo-range split?): distinct-order counts would be double-counted")
            acc["part_ids"].add(part_id)
            for k in _SUM_FIELDS:
                acc[k] += c.get(k, 0)
            acc["elapsed"] += c["elapsed"]
            acc["capped"] |= c["status"] == "capped"
            acc["saturated"] |= c["status"] == "saturated"
            acc["leaves_truncated"] |= c["leaves_truncated"]
            acc["scoring_exhaustive"] &= c["scoring_exhaustive"]
            acc["no_typo_scoring_exhaustive"] &= c.get("no_typo_scoring_exhaustive", True)
            acc["examples"].extend(c["examples"])
            acc["no_typo_examples"].extend(c["no_typo_examples"])
            acc["parts"] += 1
    for cell in agg.values():
        for acc in cell.values():
            del acc["part_ids"]
            for k in ("examples", "no_typo_examples"):
                acc[k].sort(key=example_rank, reverse=True)
                del acc[k][EXAMPLE_CAP:]
    return agg


def survivor_orders(x: dict[str, Any]) -> int:
    """Distinct full orders / perms with any survivor (typo or no-typo) in a cell record."""
    return x["orders"] + x["no_typo_orders"]


def classify_cell(k4: Optional[dict[str, Any]], nulls: list[Optional[dict[str, Any]]], n_null: int,
                  saturation: int, n_required: Optional[int] = None) -> dict[str, Any]:
    """Coverage-ledger status and verdict for one cell (PREREG discriminating_rule).

    Every count here is DISTINCT full orders (route: perms) with a survivor
    of ANY kind, typo or no-typo: survivor_orders().  DISCRIMINATING needs
    at least ``n_required`` (default PREREG null_shuffles = 20) null runs,
    all present, none capped, and none with a survivor.
    """
    n_req = PREREG["null_shuffles"] if n_required is None else n_required
    out: dict[str, Any] = {"n_null_expected": n_null, "n_null_required": n_req}
    present = [x for x in nulls if x is not None]
    vals = [survivor_orders(x) for x in present]
    nt_vals = [x["no_typo_orders"] for x in present]
    out["null_runs"] = len(present)
    out["null_mean"] = (sum(vals) / len(vals)) if vals else None
    out["null_max"] = max(vals) if vals else None
    out["null_frac_with_survivor"] = (sum(1 for v in vals if v > 0) / len(vals)) if vals else None
    out["no_typo_null_max"] = max(nt_vals) if nt_vals else None
    out["no_typo_null_frac"] = (sum(1 for v in nt_vals if v > 0) / len(nt_vals)) if nt_vals else None
    out["null_any_capped"] = any(x["capped"] for x in present)
    if k4 is None:
        out["status"] = "NOT_RUN"
        out["k4_verdict"] = "NOT_RUN"
        return out
    m = survivor_orders(k4)
    out.update({"k4_survivor_orders": m, "k4_typo_orders": k4["orders"], "k4_no_typo_orders": k4["no_typo_orders"],
                "k4_typo_pairs": k4["multiplicity"], "k4_no_typo_pairs": k4["no_typo_multiplicity"]})
    if k4["capped"]:
        out["status"] = "SATURATED" if m >= saturation else "CAPPED_INCONCLUSIVE"
    elif k4["saturated"] or m >= saturation:
        out["status"] = "SATURATED"
    elif (n_null >= max(1, n_req) and len(present) == n_null and not out["null_any_capped"]
          and all(v == 0 for v in vals)):
        out["status"] = "DISCRIMINATING"
    else:
        out["status"] = "UNDERDETERMINED"
    if k4["capped"]:
        out["k4_verdict"] = "CAPPED_LOWER_BOUND"
    elif k4["saturated"]:
        out["k4_verdict"] = "SATURATED_LOWER_BOUND"
    elif m == 0:
        out["k4_verdict"] = "ZERO_SURVIVORS_EXACT"
    elif k4["no_typo_orders"]:
        out["k4_verdict"] = "NO_TYPO_SURVIVORS_EXACT"
    else:
        out["k4_verdict"] = "SURVIVORS_EXACT"
    return out


def _promotion_complete(k4: dict[str, Any], prefix: str, target: int) -> bool:
    """Every survivor of this kind was scored, and every language-gate pass was kept for promotion."""
    if not target:
        return True
    exs = k4[f"{prefix}examples"]
    kept_pass = sum(1 for e in exs if e.get("language_pass"))
    return bool(k4[f"{prefix}scoring_exhaustive"] and k4[f"{prefix}n_scored"] >= target
                and k4[f"{prefix}n_lang_pass"] <= kept_pass)


def build_report(agg: dict[str, dict[str, dict[str, Any]]], cfg: RunConfig, variants: Sequence[str],
                 empty_cells: list[tuple[str, str]],
                 prereg_deviation: Optional[dict[str, Any]] = None) -> dict[str, Any]:
    null_vs = [v for v in variants if v.startswith("shuf:")]
    n_null = len(null_vs)
    main_v = "k4" if "k4" in variants else variants[0]
    ledger: list[dict[str, Any]] = []
    promoted: list[dict[str, Any]] = []
    survivors: list[dict[str, Any]] = []
    for key, reason in empty_cells:
        ledger.append({"cell": key, "status": "STRUCTURALLY_EMPTY", "k4_verdict": "STRUCTURALLY_EMPTY",
                       "reason": reason, "prereg_deviation": bool(prereg_deviation)})
    for key in sorted(agg):
        per = agg[key]
        k4 = per.get(main_v)
        nulls = [per.get(v) for v in null_vs]
        st = classify_cell(k4, nulls, n_null, cfg.saturation)
        st["prereg_deviation"] = bool(prereg_deviation)
        row: dict[str, Any] = {"cell": key, **st, "k4_canonical": k4["canonical"] if k4 else None,
                               "k4_nodes": k4["nodes"] if k4 else None}
        if n_null and st["null_runs"] == 0 and k4 and (k4["capped"] or k4["saturated"]):
            row["null_note"] = "null not run: K4 run capped/saturated, so the status cannot depend on the null"
        if k4 and survivor_orders(k4):
            promos = []
            for kind, exs in (("typo", k4["examples"]), ("no_typo", k4["no_typo_examples"])):
                for ex in exs:
                    ok, why = promote_survivor(ex, st)
                    promos.append({"kind": kind, "promoted": ok, "reason": why})
                    if ok:
                        promoted.append({"cell": key, "kind": kind, "example": ex, "reason": why})
            row["promotion_evaluated"] = len(promos)
            row["promotion_complete"] = (_promotion_complete(k4, "", k4["multiplicity"])
                                         and _promotion_complete(k4, "no_typo_", k4["no_typo_orders"]))
            if prereg_deviation:
                row["promotion_note"] = "PROMOTION_DISABLED: PREREG_DEVIATION run"
            elif st["status"] == "DISCRIMINATING" and not row["promotion_complete"]:
                row["promotion_note"] = (
                    "PROMOTION_INCOMPLETE: not every survivor was scored, or more survivors passed the language "
                    f"gate than were kept (typo: {k4['n_scored']} scored of {k4['multiplicity']} pairs, "
                    f"{k4['n_lang_pass']} passes; no-typo: {k4['no_typo_n_scored']} scored of "
                    f"{k4['no_typo_orders']} orders, {k4['no_typo_n_lang_pass']} passes); re-run the cell "
                    "with a larger --score-cap under a new campaign id")
            if k4["orders"]:
                survivors.append({"cell": key, "kind": "typo", "status": st["status"],
                                  "orders": k4["orders"], "pairs": k4["multiplicity"],
                                  "canonical": k4["canonical"], "examples": k4["examples"],
                                  "promotion": [p for p in promos if p["kind"] == "typo"]})
            if k4["no_typo_orders"]:
                survivors.append({"cell": key, "kind": "NO_TYPO", "status": st["status"],
                                  "orders": k4["no_typo_orders"], "pairs": k4["no_typo_multiplicity"],
                                  "canonical": k4["no_typo_canonical"], "examples": k4["no_typo_examples"],
                                  "promotion": [p for p in promos if p["kind"] == "no_typo"]})
        ledger.append(row)
    return {"ledger": ledger, "promoted": promoted, "survivors": survivors,
            "status_counts": dict(Counter(r["status"] for r in ledger)),
            "verdict_counts": dict(Counter(str(r.get("k4_verdict")) for r in ledger)),
            "main_variant": main_v, "null_variants": null_vs, "prereg_deviation": prereg_deviation or {}}


def render_summary(report: dict[str, Any], meta: dict[str, Any]) -> str:
    dev = report.get("prereg_deviation") or {}
    title = f"# {PREREG['campaign_id']} run summary"
    if dev:
        title = f"# {PREREG['campaign_id']} EXPLORATORY run summary: PREREG_DEVIATION"
    lines = [title, ""]
    if dev:
        lines += [f"**PREREG_DEVIATION** {json.dumps(dev, default=str)}. Promotion is disabled; these are "
                  "exploratory results, not campaign results.", ""]
    lines += [f"[INTERNAL RESULT] run `{meta.get('run_id')}`; universe hash `{meta.get('universe_hash')}`.",
              f"Main variant: `{report['main_variant']}`; null variants: {len(report['null_variants'])} "
              f"(DISCRIMINATING needs {PREREG['null_shuffles']}).",
              f"Repro: `{meta.get('repro')}`", "", "## Coverage ledger status counts", ""]
    lines += [f"- {k}: {v}" for k, v in sorted(report["status_counts"].items())]
    lines += ["", "## Main-variant verdict counts", ""]
    lines += [f"- {k}: {v}" for k, v in sorted(report["verdict_counts"].items())]
    lines += ["", "## Promoted (hand to red-team; NOT solutions)", ""]
    lines += [f"- `{p['cell']}` [{p['kind']}]: {p['reason']}" for p in report["promoted"]] or ["- none"]
    lines += ["", "## Cells with main-variant survivors (top 40 by distinct full orders)", ""]
    surv = sorted(report["survivors"], key=lambda s: -s["orders"])[:40]
    lines += [f"- `{s['cell']}` [{s['kind']}] status={s['status']} orders={s['orders']} pairs={s['pairs']}"
              for s in surv] or ["- none"]
    lines += ["", "## Environment", "", "```", json.dumps(meta.get("env", {}), indent=1, default=str), "```", "",
              f"Interpretation rules: `{PREREG['prereg_doc']}`. Counts are distinct full orders (route: perms); "
              "(order, typo) pair counts are reported alongside. A main-variant ZERO_SURVIVORS_EXACT in a "
              "complete cell (no order fits every crib after one typo of the cell's class, nor with no typo) "
              "is an exact elimination of that cell only. NO_TYPO_SURVIVORS_EXACT means some order fits every "
              "crib with NO typo: never an elimination. Survivors in non-DISCRIMINATING cells are "
              "UNDERDETERMINED and never promoted. DISCRIMINATING alone is not evidence (0/20 nulls is "
              "compatible with a per-shuffle survivor rate up to ~14%); the language gate is the operative "
              "filter. CAPPED_INCONCLUSIVE cells are not eliminations.", ""]
    return "\n".join(lines)


LEDGER_FIELDS = ["cell", "status", "k4_verdict", "k4_survivor_orders", "k4_typo_orders", "k4_no_typo_orders",
                 "k4_typo_pairs", "k4_no_typo_pairs", "k4_canonical", "k4_nodes", "null_runs",
                 "n_null_required", "null_mean", "null_max", "null_frac_with_survivor", "null_any_capped",
                 "no_typo_null_max", "no_typo_null_frac", "promotion_evaluated", "promotion_complete",
                 "promotion_note", "null_note", "prereg_deviation", "reason"]


def write_outputs(out_dir: str, report: dict[str, Any], meta: dict[str, Any]) -> None:
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "results.json"), "w") as fh:
        json.dump({"meta": meta, "status_counts": report["status_counts"],
                   "verdict_counts": report["verdict_counts"], "promoted": report["promoted"],
                   "prereg_deviation": report.get("prereg_deviation") or {},
                   "survivors": report["survivors"]}, fh, indent=1, default=str)
    with open(os.path.join(out_dir, "coverage_ledger.csv"), "w", newline="") as fh:
        wr = csv.DictWriter(fh, fieldnames=LEDGER_FIELDS, extrasaction="ignore")
        wr.writeheader()
        for row in report["ledger"]:
            wr.writerow(row)
    with open(os.path.join(out_dir, "summary.md"), "w") as fh:
        fh.write(render_summary(report, meta))


def env_report(workers: int, affinity: str, correctness: str) -> dict[str, Any]:
    flags, model = "", ""
    try:
        with open("/proc/cpuinfo") as fh:
            for line in fh:
                if line.startswith("flags") and not flags:
                    flags = line.split(":", 1)[1].strip()
                if line.startswith("model name") and not model:
                    model = line.split(":", 1)[1].strip()
    except OSError as exc:
        flags = f"unavailable ({exc})"
    return {
        "python": sys.version.split()[0], "platform": platform.platform(), "cpu_model": model,
        "cpu_flags_subset": " ".join(f for f in flags.split() if f.startswith(("avx", "sse4", "bmi", "popcnt"))),
        "libraries": "engine is stdlib-only (+ kryptos kernel); numpy not imported",
        "workers": workers, "affinity": affinity,
        "native_threads": {v: os.environ.get(v, "(unset in parent; workers force 1)") for v in
                           ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS", "NUMEXPR_NUM_THREADS")},
        "topology": detect_topology(), "correctness": correctness,
    }


# ════════════════════════════════════════════════════════════════════════════
# Self-test (fast gate; the pytest suite is the full proof)
# ════════════════════════════════════════════════════════════════════════════

def grid_encrypt(X: Sequence[str], seq: Sequence[int], w: int, geometry: str) -> list:
    """Simulate the columnar ENCRYPTION on an explicit (row, col) grid (independent of columnar_gather).

    read_cols_*: write X row-major into the first L cells, read whole columns
    in key order (down or up).  fill_cols_*: fill whole columns in key order
    (down or up) with X, then read the grid row-major.
    """
    L = len(X)
    lens = column_lengths(L, w)
    down = geometry.endswith("down")
    if geometry.startswith("read"):
        grid = {(q // w, q % w): X[q] for q in range(L)}
        out = []
        for c in seq:
            rows = range(lens[c]) if down else reversed(range(lens[c]))
            out.extend(grid[(r, c)] for r in rows)
        return out
    grid = {}
    pos = 0
    for c in seq:
        rows = range(lens[c]) if down else reversed(range(lens[c]))
        for r in rows:
            grid[(r, c)] = X[pos]
            pos += 1
    return [grid[(q // w, q % w)] for q in range(L)]


def grid_gather(seq: Sequence[int], w: int, L: int, geometry: str) -> list[int]:
    """Decryption gather derived from grid_encrypt: C*[j] = X[enc[j]], so g[enc[j]] = j."""
    enc = grid_encrypt(list(range(L)), seq, w, geometry)
    g = [0] * L
    for j, q in enumerate(enc):
        g[q] = j
    return g


def _brute_columnar(carved: str, w: int, geometry: str, mode: str, typo_class: str, cribs: dict[int, str], *,
                    arith: Optional[tuple[str, str, int]] = None, layer: Optional[str] = None,
                    period: Optional[int] = None, budget: int = 1) -> Counter:
    """Pure-Python brute force over all w! orders -> Counter of (order, label).

    Uses grid_gather (explicit grid simulation), NOT columnar_gather or the
    branch-and-bound, so a geometry bug cannot pass the self-test silently.
    """
    out: Counter = Counter()
    crib_q = sorted(cribs)
    n_t = n_typo_positions(len(carved), typo_class)
    variants: list[tuple[Typo, str]]
    if typo_class == "S":
        variants = [(("N",), carved)]
    else:
        variants = [((typo_class, t), apply_typo(carved, (typo_class, t))) for t in range(n_t)
                    if not (typo_class == "T" and carved[t] == carved[t + 1])]
    L = repaired_length(len(carved), typo_class)
    for seq in itertools.permutations(range(w)):
        g = grid_gather(seq, w, L, geometry)
        for typo, cs in variants:
            if mode == "A":
                obj = sum(1 for q in crib_q if cs[g[q]] != cribs[q] and cs[g[q]] != WILD)
            else:
                pairs = []
                for q in crib_q:
                    if cs[g[q]] == WILD:
                        continue
                    k = q % period if layer == "key_then_trans" else g[q] % period  # type: ignore[operator]
                    pairs.append((k, required_key(cs[g[q]], cribs[q], arith)))  # type: ignore[arg-type]
                obj = deficit_of(pairs)
            if obj <= (budget if typo_class == "S" else 0):
                out[(seq, ("obj", obj) if typo_class == "S" else typo)] += 1
    return out


def _engine_as_counter(res: SearchResult, w: int, L: int, typo_class: str) -> Counter:
    out: Counter = Counter()
    for leaf in res.leaves:
        labels: list[Any] = ([("obj", leaf.objective)] if typo_class == "S"
                             else list(leaf.typos) + list(leaf.not_load_bearing))
        for seq in expand_skeleton(leaf.skel, leaf.trailing, w, L):
            for lab in labels:
                out[(tuple(seq), lab)] += 1
    return out


def synth_plaintext(L: int, cribs: Optional[dict[int, str]] = None) -> str:
    """K4-shaped English-like plaintext of length L with the cribs at their canonical positions."""
    filler = ("THEREWASAHIDDENMESSAGEBURIEDUNDERTHEOLDSTONEWALLWHEREWEMETLASTSUMMERANDTHESHADOWS"
              "FALLACROSSTHEGARDENATDUSKWHENTHEBELLSRINGOUTOVERTHEQUIETTOWN")
    cr = dict(CRIB_DICT if cribs is None else cribs)
    chars = [filler[i % len(filler)] for i in range(L)]
    for q, ch in cr.items():
        chars[q] = ch
    return "".join(chars)


# Self-test brute-force cases: reduced crib sets on seeded shuffles, chosen so
# that every comparison has a NON-EMPTY survivor multiset (asserted), in
# every geometry.  With all 24 cribs these small cells are empty and an
# equality check would be vacuous.
_ST_REDUCED_A = (21, 22, 23, 63, 64, 65)
_ST_REDUCED_B = (21, 22, 23, 24, 63, 64, 65, 66)
_ST_ARITH_B = ("AZ", "KA", 1)


def self_test(verbose: bool = True) -> bool:
    """Fast correctness gate (a few seconds); returns True when every check passes."""
    ok = True

    def check(name: str, cond: bool) -> None:
        nonlocal ok
        ok &= bool(cond)
        if verbose:
            print(f"  [{'PASS' if cond else 'FAIL'}] {name}")

    t0 = time.perf_counter()
    sf = letter_shortfall(CT, dict(CRIB_DICT))
    check(f"K4 letter shortfall from kernel constants = {sf} (total 1)", sum(sf.values()) == 1)
    check("Mode A X/T structurally empty on K4",
          all(structurally_empty(CT, dict(CRIB_DICT), "A", tc) for tc in ("X", "T")))
    rng = random.Random(7)
    for L in (96, 97, 98):
        for w in (5, 7, 13):
            seq = list(range(w))
            rng.shuffle(seq)
            kp = columnar_perm(w, seq_to_ranks(seq), L)
            check(f"gather vs kernel columnar_perm L={L} w={w}",
                  columnar_gather(seq, w, L, "read_cols_down") == invert_perm(kp)
                  and columnar_gather(seq, w, L, "fill_cols_down") == kp)
            check(f"gather vs explicit grid simulation, all 4 geometries, L={L} w={w}",
                  all(columnar_gather(seq, w, L, geo) == grid_gather(seq, w, L, geo) for geo in GEOMETRIES))
    sh_a, sh_b = ct_variant("shuf:0"), ct_variant("shuf:1")
    red_a = {q: CRIB_DICT[q] for q in _ST_REDUCED_A}
    red_b = {q: CRIB_DICT[q] for q in _ST_REDUCED_B}
    w = 5
    for geo in GEOMETRIES:
        res = columnar_search(sh_a, w, geo, "A", "S", cribs=red_a, budget=5, saturation=None, leaf_cap=None)
        brute = _brute_columnar(sh_a, w, geo, "A", "S", red_a, budget=5)
        check(f"B&B == brute, Mode A S budget 5, {geo} w={w} ({sum(brute.values())} survivors, must be > 0)",
              sum(brute.values()) > 0 and _engine_as_counter(res, w, 97, "S") == brute)
        for tc in ("S", "O", "T"):
            res = columnar_search(sh_b, w, geo, "B", tc, cribs=red_b, arith=_ST_ARITH_B, layer="trans_then_key",
                                  period=13, saturation=None, leaf_cap=None)
            brute = _brute_columnar(sh_b, w, geo, "B", tc, red_b, arith=_ST_ARITH_B, layer="trans_then_key",
                                    period=13)
            L = repaired_length(97, tc)
            check(f"B&B == brute, Mode B {tc} p=13, {geo} w={w} ({sum(brute.values())} survivors, must be > 0)",
                  sum(brute.values()) > 0 and _engine_as_counter(res, w, L, tc) == brute)
    # planted Mode A S typo, encrypted on an explicit grid (independent of columnar_gather)
    P = synth_plaintext(97)
    w, geo = 9, "read_cols_up"
    seq = list(range(w))
    random.Random(3).shuffle(seq)
    cstar = grid_encrypt(list(P), seq, w, geo)
    j = grid_gather(seq, w, 97, geo)[64]
    carved = "".join(cstar[:j]) + ("Q" if cstar[j] != "Q" else "Z") + "".join(cstar[j + 1:])
    res = columnar_search(carved, w, geo, "A", "S")
    found = any(tuple(s) == tuple(seq) and ("S", j, cstar[j]) in lf.typos
                for lf in res.leaves for s in expand_skeleton(lf.skel, lf.trailing, w, 97))
    check("planted Mode A S typo recovered (width 9, read_cols_up)", found)
    # planted EXACT (no-typo) Mode B solution: must be a NO_TYPO survivor of both the S and T cells
    w, geo, arith, layer, p = 7, "fill_cols_up", ("AZ", "AZ", 1), "key_then_trans", 4
    seq = list(range(w))
    random.Random(5).shuffle(seq)
    key = [random.Random(6 + i).randrange(26) for i in range(p)]
    Y = [AZ.sequence[(AZ.sequence.index(P[q]) + key[q % p]) % MOD] for q in range(97)]
    carved = "".join(grid_encrypt(Y, seq, w, geo))
    for tc in ("S", "T"):
        res = columnar_search(carved, w, geo, "B", tc, arith=arith, layer=layer, period=p, saturation=None,
                              leaf_cap=None)
        found = any(lf.no_typo and tuple(s) == tuple(seq)
                    for lf in res.leaves for s in expand_skeleton(lf.skel, lf.trailing, w, 97))
        check(f"planted no-typo Mode B solution is a NO_TYPO survivor of the {tc} cell "
              f"(no_typo_orders={res.no_typo_orders})", found and res.no_typo_orders >= 1)
    perms, log = route_perms(97)
    check(f"route perms L=97: {len(perms)} distinct, {len(log['invalid'])} invalid",
          len(perms) > 1000 and not log["invalid"])
    if verbose:
        print(f"  self-test {'PASS' if ok else 'FAIL'} in {time.perf_counter() - t0:.1f}s")
    return ok


# ════════════════════════════════════════════════════════════════════════════
# Benchmark (shuffled CT only)
# ════════════════════════════════════════════════════════════════════════════

def run_benchmark(cfg: RunConfig, workers: int, batch_size: int, affinity: str, seed: int) -> dict[str, Any]:
    """Time every task of the configured scope on a SHUFFLED CT and project the default universe.

    The printed report is also returned (``report_lines``) so main() can archive it.
    """
    lines: list[str] = []

    def emit(text: str = "") -> None:
        print(text)
        lines.extend(str(text).splitlines())

    variant = f"bench:{seed}"
    if ct_variant(variant) == CT:
        raise AssertionError("benchmark CT equals the real K4 CT; choose another seed")
    tasks = build_tasks(cfg, [variant])
    LOG.info("benchmark: %d tasks on shuffled CT %s, workers=%d", len(tasks), variant, workers)
    t0 = time.perf_counter()
    results = execute_tasks(tasks, cfg, workers, batch_size, affinity, None, {})
    wall = time.perf_counter() - t0
    groups: dict[tuple[str, str, str, str], list[tuple[float, int, str]]] = defaultdict(list)
    for r in results.values():
        t = Task(*r["task"])
        for c in r["cells"]:
            gk = (t.family, t.mode, t.typo, t.param if t.family == "columnar" else t.param.split("#")[0])
            groups[gk].append((c["elapsed"], c["nodes"], c["status"]))
    cpu = sum(e for v in groups.values() for e, _n, _s in v)
    nodes = sum(n for v in groups.values() for _e, n, _s in v)
    emit(f"\nBENCHMARK (shuffled CT {variant}); wall {wall:.2f}s; summed cell CPU {cpu:.2f}s; "
          f"{nodes:,} nodes/perm-evals ({nodes / cpu if cpu else 0:,.0f} per CPU-s); "
          f"{len(tasks) / wall if wall else 0:.1f} tasks/s at workers={workers}")
    emit(f"{'family':9} {'mode':4} {'typo':4} {'param':16} {'cells':>6} {'mean_s':>9} {'max_s':>9} "
          f"{'mean_nodes':>11} {'capped':>6} {'sat':>4}")

    def sort_key(k: tuple[str, str, str, str]) -> tuple:
        return (k[0], k[1], k[2], int(k[3]) if k[3].isdigit() else 0, k[3])

    for gk in sorted(groups, key=sort_key):
        v = groups[gk]
        es = [e for e, _n, _s in v]
        ns = [n for _e, n, _s in v]
        emit(f"{gk[0]:9} {gk[1]:4} {gk[2]:4} {gk[3]:16} {len(v):6d} {sum(es) / len(es):9.4f} {max(es):9.4f} "
              f"{sum(ns) / len(ns):11.0f} {sum(1 for *_x, s in v if s == 'capped'):6d} "
              f"{sum(1 for *_x, s in v if s == 'saturated'):4d}")
    full = RunConfig(node_cap=cfg.node_cap, null_scope=cfg.null_scope)
    measured_w = sorted({int(k[3]) for k in groups if k[0] == "columnar"})
    proj = 0.0
    proj_null_cell = 0.0
    unmeasured = 0
    extrap: set[int] = set()
    for tc in full.typo_classes:
        for mode in full.modes:
            if structurally_empty(CT, dict(CRIB_DICT), mode, tc):
                continue
            per_w = len(full.geometries) * (1 if mode == "A" else
                                            len(full.arith_idx) * len(full.layers) * len(full.periods))
            for w in full.widths:
                v = groups.get(("columnar", mode, tc, str(w)))
                if v is None and measured_w:
                    near = min(measured_w, key=lambda m: abs(m - w))
                    v = groups.get(("columnar", mode, tc, str(near)))
                    if v is not None:
                        extrap.add(w)
                if v:
                    proj += per_w * sum(e for e, _n, _s in v) / len(v)
                    if full.null_scope == "all":
                        proj_null_cell += per_w * sum(e for e, _n, _s in v) / len(v)
                    else:
                        proj_null_cell += per_w * sum(e for e, _n, st in v if st == "complete") / len(v)
                else:
                    unmeasured += per_w
    n_null = full.null_shuffles
    total = proj + n_null * proj_null_cell
    capped = sum(1 for v in groups.values() for *_x, st in v if st == "capped")
    n_cells = sum(len(v) for v in groups.values())
    emit(f"\nPROJECTION (columnar F1 only; default universe; node_cap={cfg.node_cap:,}; "
          f"null scope '{full.null_scope}'):")
    emit(f"  K4 phase   : {proj:,.0f} CPU-s")
    emit(f"  null phase : {n_null} x {proj_null_cell:,.0f} CPU-s = {n_null * proj_null_cell:,.0f} CPU-s")
    emit(f"  total      : {total / 3600:,.1f} CPU-h; ~{total / max(1, workers) / 3600:,.2f} h wall at {workers} "
          f"workers (perfect scaling assumed)")
    emit(f"  capped cells in this benchmark: {capped}/{n_cells} (CAPPED_INCONCLUSIVE, never eliminations)")
    if extrap:
        emit(f"  WARNING: widths {sorted(extrap)} were NOT measured and reuse the nearest measured width's cost."
              f" Branch-and-bound cost grows super-exponentially with width, so this is a LOWER BOUND there;"
              f" a capped cell costs about node_cap / node-rate CPU-s.")
    if unmeasured:
        emit(f"  {unmeasured} (mode, typo, width) cells had no measurement for their (mode, typo) at all.")
    return {"wall": wall, "cpu": cpu, "nodes": nodes, "projection_cpu_s_per_variant": proj,
            "projection_null_cpu_s": n_null * proj_null_cell, "capped": capped, "cells": n_cells,
            "extrapolated_widths": sorted(extrap), "groups": {"|".join(k): v for k, v in groups.items()},
            "report_lines": lines}


# ════════════════════════════════════════════════════════════════════════════
# Standard attack() contract
# ════════════════════════════════════════════════════════════════════════════

def attack(ciphertext: str, **params: Any) -> list[tuple[float, str, str]]:
    """Standard contract: bounded typo-tolerant search on ``ciphertext`` (no null, no promotion).

    params: modes (default ('A',)), widths (default range(2, 13)), typo_classes
    (default ('S', 'O')), families (default ('columnar',)), periods (default
    (1, 2, 3)), node_cap (default 200_000).  Returns (mean quadgram log10,
    plaintext, method) sorted by score desc, for typo AND no-typo survivors;
    every returned survivor was re-verified from scratch.  The method string
    carries the cell's search status; a capped / saturated / truncated cell
    is also logged as a warning, because an empty result there is NOT
    exhaustive.
    """
    cfg = RunConfig(modes=tuple(params.get("modes", ("A",))),
                    families=tuple(params.get("families", ("columnar",))),
                    widths=tuple(params.get("widths", range(2, 13))),
                    periods=tuple(params.get("periods", (1, 2, 3))),
                    typo_classes=tuple(params.get("typo_classes", ("S", "O"))),
                    node_cap=int(params.get("node_cap", 200_000)), null_shuffles=0)
    cfg_json = cfg.to_json()
    out: list[tuple[float, str, str]] = []
    for t in build_tasks(cfg, ["k4"], carved_override=ciphertext):
        r = run_task(t, carved_override=ciphertext, cfg_json=cfg_json)
        for c in r["cells"]:
            exhaustive = (c["status"] == "complete" and c["scoring_exhaustive"]
                          and c["no_typo_scoring_exhaustive"] and not c["leaves_truncated"])
            if not exhaustive:
                LOG.warning("attack(): cell %s is NOT exhaustive (status=%s, leaves_truncated=%s, scoring "
                            "exhaustive=%s/%s)", c["cell"], c["status"], c["leaves_truncated"],
                            c["scoring_exhaustive"], c["no_typo_scoring_exhaustive"])
            tag = f"status={c['status']}{'' if exhaustive else ' NOT_EXHAUSTIVE'}"
            for kind, exs in (("typo", c["examples"]), ("no_typo", c["no_typo_examples"])):
                for ex in exs:
                    sc = ex["quadgram_mean"] if ex["quadgram_mean"] is not None else -99.0
                    out.append((float(sc), ex["plaintext"],
                                f"{c['cell']} {tag} {kind} typo={ex['typo']} "
                                f"{ex.get('order') or ex.get('route')}"))
    out.sort(key=lambda x: -x[0])
    return out


# ════════════════════════════════════════════════════════════════════════════
# CLI
# ════════════════════════════════════════════════════════════════════════════

def prereg_deviations(cfg: RunConfig) -> dict[str, dict[str, Any]]:
    """Frozen PREREG values that this run's configuration changes (empty dict = none).

    Scope SUBSETS (fewer widths, periods, cells) are partial runs, not
    deviations; the universe hash records them.  Widening beyond the
    pre-registered universe, and any change of a cap or of the null count,
    is a deviation.
    """
    dev: dict[str, dict[str, Any]] = {}
    for name, pkey in (("null_shuffles", "null_shuffles"), ("node_cap", "node_cap"),
                       ("saturation", "saturation_multiplicity"), ("example_cap", "example_cap"),
                       ("score_cap", "score_cap")):
        if getattr(cfg, name) != PREREG[pkey]:
            dev[name] = {"prereg": PREREG[pkey], "run": getattr(cfg, name)}
    wlo, whi = PREREG["columnar_widths"]
    wide = [w for w in cfg.widths if not wlo <= w <= whi]
    if wide and "columnar" in cfg.families:
        dev["widths_outside_prereg"] = {"prereg": [wlo, whi], "run": wide}
    plo, phi = PREREG["periods"]
    far = [p for p in cfg.periods if not plo <= p <= phi]
    if far and "B" in cfg.modes:
        dev["periods_outside_prereg"] = {"prereg": [plo, phi], "run": far}
    return dev


def _parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="E-TYPO-MATRIX-01: exact typo-tolerant matrix-transposition search (see module docstring).",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--modes", default="A,B")
    ap.add_argument("--families", default="columnar,route")
    ap.add_argument("--widths", default="2-30")
    ap.add_argument("--periods", default="1-13")
    ap.add_argument("--typo-classes", default="S,O,X,T")
    ap.add_argument("--geometries", default=",".join(GEOMETRIES))
    ap.add_argument("--arith", default="0-7", help="indices into ARITH_CELLS (0=AZ/AZ/+ ... 7=KA/KA/-)")
    ap.add_argument("--layers", default=",".join(LAYER_ORDERS))
    ap.add_argument("--route-families", default=",".join(ROUTE_FAMILIES))
    ap.add_argument("--null-shuffles", type=int, default=PREREG["null_shuffles"],
                    help=f"PREREG value {PREREG['null_shuffles']}; any other value is a PREREG_DEVIATION")
    ap.add_argument("--null-scope", choices=("complete", "all"), default="complete",
                    help="complete: run the shuffles only for cells whose K4 run completed (a capped/saturated "
                         "K4 cell's status cannot depend on the null); all: every cell")
    ap.add_argument("--workers", type=int, default=default_workers(),
                    help="worker processes (default max(1, usable CPUs - 2) from sched_getaffinity; NOT yet "
                         "benchmarked: the 14/20/28 comparison is owed, so set it explicitly)")
    ap.add_argument("--batch-size", type=int, default=16, help="tasks per submitted future")
    ap.add_argument("--route-chunk", type=int, default=DEFAULT_ROUTE_CHUNK, help="perms per route task")
    ap.add_argument("--affinity", choices=("auto", "none", "pin"), default="auto",
                    help="auto resolves to none (logged): no benchmark yet shows pinning helps this workload")
    ap.add_argument("--node-cap", type=int, default=DEFAULT_NODE_CAP,
                    help=f"PREREG value {DEFAULT_NODE_CAP:,}; any other value is a PREREG_DEVIATION")
    ap.add_argument("--score-cap", type=int, default=SCORE_CAP,
                    help=f"PREREG value {SCORE_CAP:,}; any other value is a PREREG_DEVIATION")
    ap.add_argument("--allow-prereg-deviation", action="store_true",
                    help="permit a real-K4 run that deviates from the PREREG block; it is stamped "
                         "PREREG_DEVIATION (exploratory) and promotion is disabled")
    ap.add_argument("--benchmark", action="store_true",
                    help="time the scope on a SHUFFLED CT (never real K4); archives benchmark.json/.txt in "
                         "--out-dir (default results/e_typo_matrix_transposition_01/benchmarks/<id>/)")
    ap.add_argument("--bench-seed", type=int, default=1_000_003)
    ap.add_argument("--profile", action="store_true", help="cProfile a serial benchmark of the scope")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--calibrate-language", type=int, default=0, metavar="N",
                    help="print language-gate scores of N crib-pasted random plaintexts, then exit")
    ap.add_argument("--plan", action="store_true", help="print the universe and task counts, then exit")
    ap.add_argument("--resume", action="store_true", help="resume the run in --out-dir")
    ap.add_argument("--out-dir", default=None)
    ap.add_argument("-q", "--quiet", action="store_true")
    ap.add_argument("-v", "--verbose", action="store_true")
    return ap.parse_args(argv)


def _config_from_args(a: argparse.Namespace) -> RunConfig:
    def csv_list(s: str) -> tuple[str, ...]:
        return tuple(x.strip() for x in s.split(",") if x.strip())

    cfg = RunConfig(modes=csv_list(a.modes), families=csv_list(a.families),
                    widths=tuple(parse_int_spec(a.widths)), periods=tuple(parse_int_spec(a.periods)),
                    typo_classes=csv_list(a.typo_classes), geometries=csv_list(a.geometries),
                    arith_idx=tuple(parse_int_spec(a.arith)), layers=csv_list(a.layers),
                    route_families=csv_list(a.route_families), null_shuffles=a.null_shuffles,
                    null_scope=a.null_scope,
                    node_cap=a.node_cap, score_cap=a.score_cap, route_chunk=a.route_chunk)
    bad = ([m for m in cfg.modes if m not in ("A", "B")]
           + [t for t in cfg.typo_classes if t not in TYPO_CLASSES]
           + [g for g in cfg.geometries if g not in GEOMETRIES]
           + [x for x in cfg.layers if x not in LAYER_ORDERS]
           + [f for f in cfg.families if f not in ("columnar", "route")]
           + [f for f in cfg.route_families if f not in ROUTE_FAMILIES])
    if bad:
        raise SystemExit(f"invalid scope values: {bad}")
    if (any(not 2 <= w <= 95 for w in cfg.widths) or any(p < 1 for p in cfg.periods)
            or any(not 0 <= i < len(ARITH_CELLS) for i in cfg.arith_idx) or cfg.null_shuffles < 0):
        raise SystemExit("scope out of range: widths 2..95, periods >= 1, arith 0..7, null >= 0")
    return cfg


_TERM_SIGNALS: list[int] = []


def _signal_to_interrupt(signum: int, _frame: Any) -> None:
    """SIGTERM -> KeyboardInterrupt, so the Ctrl-C path (terminate the pool, keep the checkpoint) runs."""
    _TERM_SIGNALS.append(signum)
    raise KeyboardInterrupt(f"signal {signum}")


def _interrupt_code() -> int:
    return 128 + _TERM_SIGNALS[-1] if _TERM_SIGNALS else 130


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entry point; SIGTERM is handled like Ctrl-C for the duration of the call."""
    installed = threading.current_thread() is threading.main_thread()
    old = signal.signal(signal.SIGTERM, _signal_to_interrupt) if installed else None
    _TERM_SIGNALS.clear()
    try:
        return _main(argv)
    finally:
        if installed:
            signal.signal(signal.SIGTERM, old)


def _run_benchmark_cli(a: argparse.Namespace, cfg: RunConfig, affinity: str) -> int:
    ok = self_test(verbose=not a.quiet)
    env = env_report(1 if a.profile else a.workers, affinity, "self-test PASS" if ok else "self-test FAIL")
    print(json.dumps(env, indent=1, default=str))
    if not ok:
        return 1
    try:
        if a.profile:
            prof = cProfile.Profile()
            prof.enable()
            run_benchmark(cfg, 1, a.batch_size, "none", a.bench_seed)
            prof.disable()
            s = io.StringIO()
            pstats.Stats(prof, stream=s).sort_stats("cumulative").print_stats(25)
            print(s.getvalue())
            return 0
        bench = run_benchmark(cfg, a.workers, a.batch_size, affinity, a.bench_seed)
    except KeyboardInterrupt:
        LOG.warning("benchmark interrupted")
        return _interrupt_code()
    bid = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + f"_bench{a.bench_seed}"
    out_dir = a.out_dir or os.path.join(_ROOT, "results", "e_typo_matrix_transposition_01", "benchmarks", bid)
    os.makedirs(out_dir, exist_ok=True)
    repro = ("PYTHONPATH=src python3 -u scripts/transposition/e_typo_matrix_transposition_01.py "
             + " ".join(sys.argv[1:] if a._argv is None else list(a._argv)))
    with open(os.path.join(out_dir, "benchmark.json"), "w") as fh:
        json.dump({"benchmark_id": bid, "repro": repro, "env": env, "cfg": cfg.to_json(),
                   **{k: v for k, v in bench.items() if k != "report_lines"}}, fh, indent=1, default=str)
    with open(os.path.join(out_dir, "benchmark.txt"), "w") as fh:
        fh.write(f"# {repro}\n" + "\n".join(bench["report_lines"]) + "\n")
    LOG.info("benchmark archived in %s", out_dir)
    return 0


def _main(argv: Optional[Sequence[str]]) -> int:
    a = _parse_args(argv)
    a._argv = argv
    logging.basicConfig(level=logging.WARNING if a.quiet else (logging.DEBUG if a.verbose else logging.INFO),
                        format="%(asctime)s %(levelname)s %(message)s")
    if a.self_test:
        return 0 if self_test() else 1
    if a.calibrate_language:
        print(json.dumps(language_calibration(a.calibrate_language), indent=1))
        return 0
    cfg = _config_from_args(a)
    affinity = "none" if a.affinity == "auto" else a.affinity
    if a.affinity == "auto":
        LOG.info("--affinity auto resolves to none (no benchmark yet shows pinning helps this workload)")
    if a.benchmark or a.profile:
        return _run_benchmark_cli(a, cfg, affinity)
    variants = ["k4"] + [f"shuf:{s}" for s in range(cfg.null_shuffles)]
    k4_tasks = build_tasks(cfg, ["k4"])
    null_pool = build_tasks(cfg, variants[1:]) if cfg.null_shuffles else []
    empty = structurally_empty_cells(cfg)
    uhash = universe_hash(cfg, variants, k4_tasks + null_pool)
    dev = prereg_deviations(cfg)
    if a.plan:
        print(json.dumps({"k4_tasks": len(k4_tasks), "null_tasks_max": len(null_pool), "variants": len(variants),
                          "structurally_empty_cells": len(empty), "universe_hash": uhash,
                          "prereg_deviations": dev, "cfg": cfg.to_json()}, indent=1))
        return 0
    if dev and not a.allow_prereg_deviation:
        raise SystemExit(f"PREREG deviation(s) on a real-K4 run: {json.dumps(dev)}. Refusing. Pass "
                         "--allow-prereg-deviation for an EXPLORATORY run (stamped PREREG_DEVIATION, promotion "
                         "disabled), or register a new campaign id.")
    if dev:
        LOG.warning("PREREG_DEVIATION (exploratory run; promotion disabled): %s", dev)
    if a.resume and not a.out_dir:
        raise SystemExit("--resume needs --out-dir pointing at the run to resume")
    run_id = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "_" + uhash[:8]
    out_dir = a.out_dir or os.path.join(_ROOT, "results", "e_typo_matrix_transposition_01", run_id)
    os.makedirs(out_dir, exist_ok=True)
    ck = os.path.join(out_dir, "checkpoint.jsonl")
    if os.path.exists(ck) and not a.resume:
        raise SystemExit(f"{ck} exists; pass --resume to continue it or choose another --out-dir")
    done = load_checkpoint(ck, uhash) if a.resume else {}
    if not os.path.exists(ck):
        with open(ck, "w") as fh:
            fh.write(json.dumps({"header": {"universe_hash": uhash, "created": run_id,
                                            "prereg_deviation": dev,
                                            "k4_tasks": len(k4_tasks), "null_tasks_max": len(null_pool)}}) + "\n")
    if not self_test(verbose=not a.quiet):
        LOG.error("self-test FAILED; refusing to run")
        return 1
    env = env_report(a.workers, affinity, "self-test PASS")
    LOG.info("run %s: phase 1 = %d K4 tasks -> %s", run_id, len(k4_tasks), out_dir)
    t0 = time.perf_counter()
    try:
        results = execute_tasks(k4_tasks, cfg, a.workers, a.batch_size, affinity, ck, done)
        null_tasks = select_null_tasks(null_pool, results, cfg.null_scope)
        LOG.info("phase 2 = %d null tasks (%d skipped: K4 cell capped/saturated, null cannot change its status)",
                 len(null_tasks), len(null_pool) - len(null_tasks))
        results = execute_tasks(null_tasks, cfg, a.workers, a.batch_size, affinity, ck, results)
    except KeyboardInterrupt:
        LOG.warning("interrupted%s; completed tasks are checkpointed in %s. Resume with: --resume --out-dir %s",
                    f" by signal {_TERM_SIGNALS[-1]}" if _TERM_SIGNALS else "", ck, out_dir)
        return _interrupt_code()
    report = build_report(aggregate(results), cfg, variants, empty, prereg_deviation=dev)
    meta = {"run_id": run_id, "universe_hash": uhash, "cfg": cfg.to_json(), "prereg": PREREG,
            "prereg_deviation": dev,
            "wall_seconds": round(time.perf_counter() - t0, 2), "env": env,
            "repro": "PYTHONPATH=src python3 -u scripts/transposition/e_typo_matrix_transposition_01.py "
                     + " ".join(sys.argv[1:] if argv is None else list(argv))}
    write_outputs(out_dir, report, meta)
    LOG.info("status counts: %s", report["status_counts"])
    LOG.info("promoted (hand to red-team; NOT solutions): %d", len(report["promoted"]))
    LOG.info("outputs: %s", out_dir)
    return 0


if __name__ == "__main__":
    sys.exit(main())
