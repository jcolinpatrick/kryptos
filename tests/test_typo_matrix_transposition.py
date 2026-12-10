"""Tests for scripts/transposition/e_typo_matrix_transposition_01.py (E-TYPO-MATRIX-01).

The branch-and-bound engine is used to make scoped elimination claims, so
these tests check it against INDEPENDENT oracles:

1. brute force over every column order (w = 2..8, all four geometries),
   written here with numpy from the geometry definitions, NOT from the
   engine's columnar_gather or search code;
2. planted recovery of one typo of each class (columnar and route);
3. the Mode A E-crib premise and X/T emptiness, derived from kernel constants;
4. deficit monotonicity;
5. read_cols_down / fill_cols_down against kernel columnar_perm.
"""
from __future__ import annotations

import importlib.util
import itertools
import json
import math
import os
import random
import signal
import subprocess
import sys
import time
import zlib
from collections import Counter

import pytest

_ROOT = os.path.dirname(os.path.abspath(__file__))
while not os.path.exists(os.path.join(_ROOT, "src")):
    _ROOT = os.path.dirname(_ROOT)
sys.path.insert(0, os.path.join(_ROOT, "src"))

from kryptos.kernel.alphabet import AZ, KA  # noqa: E402
from kryptos.kernel.constants import CRIB_DICT, CT  # noqa: E402
from kryptos.kernel.transforms.transposition import (  # noqa: E402
    apply_perm,
    columnar_perm,
    invert_perm,
    validate_perm,
)

_PATH = os.path.join(_ROOT, "scripts", "transposition", "e_typo_matrix_transposition_01.py")
_SPEC = importlib.util.spec_from_file_location("e_typo_matrix_transposition_01", _PATH)
E = importlib.util.module_from_spec(_SPEC)
sys.modules["e_typo_matrix_transposition_01"] = E
_SPEC.loader.exec_module(E)  # type: ignore[union-attr]

np = pytest.importorskip("numpy")

ALPH = {"AZ": AZ.sequence, "KA": KA.sequence}
CRIB_Q = sorted(CRIB_DICT)
CT_VARIANTS = {"k4": CT, "shuf0": E.ct_variant("shuf:0"), "shuf1": E.ct_variant("shuf:1")}
REDUCED_A = {q: CRIB_DICT[q] for q in (21, 22, 23, 63, 64, 65)}
REDUCED_O = {q: CRIB_DICT[q] for q in (24, 32, 73)}  # T, S, K: frequent carved letters -> many survivors
MODE_B_COMBOS = [
    (("AZ", "AZ", 1), "key_then_trans", 3),
    (("KA", "AZ", -1), "trans_then_key", 7),
    (("AZ", "KA", 1), "trans_then_key", 13),
]
REDUCED_B = {q: CRIB_DICT[q] for q in (21, 22, 23, 24, 63, 64, 65, 66)}


# ════════════════════════════════════════════════════════════════════════════
# Independent oracle (numpy, from the geometry definitions)
# ════════════════════════════════════════════════════════════════════════════

def _lens(L: int, w: int) -> list[int]:
    R = -(-L // w)
    rem = L % w
    return [R if (rem == 0 or c < rem) else R - 1 for c in range(w)]


_ORDERS_CACHE: dict[int, "np.ndarray"] = {}


def _orders(w: int):
    if w not in _ORDERS_CACHE:
        _ORDERS_CACHE[w] = np.array(list(itertools.permutations(range(w))), dtype=np.int64)
    return _ORDERS_CACHE[w]


def oracle_sources(w: int, L: int, geometry: str, crib_q: list[int]):
    """J[n, i] = C* position feeding crib crib_q[i] under order n (orders[n] = key sequence)."""
    lens = np.array(_lens(L, w))
    orders = _orders(w)
    N = len(orders)
    lens_seq = lens[orders]
    ends_seq = np.cumsum(lens_seq, axis=1)
    starts_seq = ends_seq - lens_seq
    J = np.empty((N, len(crib_q)), dtype=np.int64)
    rows = np.arange(N)
    if geometry.startswith("read"):
        start_c = np.empty_like(orders)
        start_c[rows[:, None], orders] = starts_seq
        for i, q in enumerate(crib_q):
            c, r = q % w, q // w
            J[:, i] = start_c[:, c] + (r if geometry == "read_cols_down" else lens[c] - 1 - r)
    else:
        for i, q in enumerate(crib_q):
            k = (ends_seq <= q).sum(axis=1)
            c = orders[rows, k]
            off = q - starts_seq[rows, k]
            J[:, i] = off * w + c if geometry == "fill_cols_down" else (lens[c] - 1 - off) * w + c
    return orders, J


def repaired(carved: str, typo_class: str, t: int) -> str:
    if typo_class == "O":
        return carved[:t] + "?" + carved[t:]
    if typo_class == "X":
        return carved[:t] + carved[t + 1:]
    if typo_class == "T":
        return carved[:t] + carved[t + 1] + carved[t] + carved[t + 2:]
    raise ValueError(typo_class)


def _deficit_rows(V, crib_q, sv, period, layer, J):
    """Full deficit per row: histogram of (class, key) per row via chunked bincount."""
    N, n = V.shape
    wild = V < 0
    T = (V - sv[None, :]) % 26
    K = (np.array(crib_q)[None, :] % period).repeat(N, 0) if layer == "key_then_trans" else J % period
    cells = period * 26
    d = np.empty(N, dtype=np.int64)
    for a in range(0, N, 4096):
        b = min(N, a + 4096)
        flat = (np.arange(b - a)[:, None] * cells + K[a:b] * 26 + T[a:b])[~wild[a:b]]
        counts = np.bincount(flat, minlength=(b - a) * cells).reshape(b - a, period, 26)
        d[a:b] = (counts.sum(2) - counts.max(2)).sum(1)
    return d, T, K


def oracle(carved: str, w: int, geometry: str, mode: str, typo_class: str, cribs: dict[int, str], *,
           arith=None, layer=None, period=None, budget: int = 1, t_values=None) -> Counter:
    """Counter of (order tuple, label).  S: label = typo (budget 1) or ('obj', k); O/X/T: typo."""
    crib_q = sorted(cribs)
    letters = [cribs[q] for q in crib_q]
    L = len(carved) + {"S": 0, "O": 1, "X": -1, "T": 0}[typo_class]
    orders, J = oracle_sources(w, L, geometry, crib_q)
    out: Counter = Counter()
    if typo_class == "S":
        variants = [(None, carved)]
    else:
        n_t = {"O": len(carved) + 1, "X": len(carved), "T": len(carved) - 1}[typo_class]
        ts = range(n_t) if t_values is None else t_values
        variants = [((typo_class, t), repaired(carved, typo_class, t)) for t in ts
                    if not (typo_class == "T" and carved[t] == carved[t + 1])]
    for typo, cstar in variants:
        if mode == "A":
            codes = np.array([ord(ch) for ch in cstar])
            got = codes[J]
            want = np.array([ord(ch) for ch in letters])
            mism = (got != want[None, :]) & (got != ord("?"))
            cnt = mism.sum(1)
            lim = budget if typo_class == "S" else 0
            for n in np.nonzero(cnt <= lim)[0]:
                key = tuple(int(x) for x in orders[n])
                if typo_class != "S":
                    out[(key, typo)] += 1
                elif budget == 1:
                    if cnt[n] == 0:
                        out[(key, ("N",))] += 1
                    else:
                        i = int(np.nonzero(mism[n])[0][0])
                        out[(key, ("S", int(J[n, i]), letters[i]))] += 1
                else:
                    out[(key, ("obj", int(cnt[n])))] += 1
            continue
        ca, pa, s = arith
        tbl = np.full(128, -1, dtype=np.int64)
        for i, ch in enumerate(ALPH[ca]):
            tbl[ord(ch)] = i
        V = tbl[np.array([ord(ch) for ch in cstar])][J]
        sv = np.array([(s * ALPH[pa].index(ch)) % 26 for ch in letters])
        d, T, K = _deficit_rows(V, crib_q, sv, period, layer, J)
        lim = budget if typo_class == "S" else 0
        for n in np.nonzero(d <= lim)[0]:
            key = tuple(int(x) for x in orders[n])
            if typo_class != "S":
                out[(key, typo)] += 1
            elif budget != 1:
                out[(key, ("obj", int(d[n])))] += 1
            elif d[n] == 0:
                out[(key, ("N",))] += 1
            else:
                by: dict[int, list[tuple[int, int]]] = {}
                for i in range(len(crib_q)):
                    by.setdefault(int(K[n, i]), []).append((i, int(T[n, i])))
                for mem in by.values():
                    vals = Counter(t for _i, t in mem)
                    if len(mem) - max(vals.values()) != 1:
                        continue
                    if len(mem) == 2:
                        opts = [(mem[0][0], mem[1][1]), (mem[1][0], mem[0][1])]
                    else:
                        major = max(vals, key=lambda v: vals[v])
                        opts = [(i, major) for i, t in mem if t != major]
                    for i, target in opts:
                        letter = ALPH[ca][(target + sv[i]) % 26]
                        out[(key, ("S", int(J[n, i]), letter))] += 1
    return out


def engine_counter(res, w: int, L: int, typo_class: str, budget: int = 1) -> Counter:
    out: Counter = Counter()
    for leaf in res.leaves:
        if typo_class == "S":
            if budget != 1:
                labels = [("obj", leaf.objective)]
            elif leaf.objective == 0:
                labels = [("N",)]
            else:
                labels = list(leaf.typos)
        else:
            labels = list(leaf.typos) + list(leaf.not_load_bearing)
        for seq in E.expand_skeleton(leaf.skel, leaf.trailing, w, L):
            for lab in labels:
                out[(tuple(seq), lab)] += 1
    return out


def _check(carved, w, geo, mode, tc, cribs, *, arith=None, layer=None, period=None, budget=1,
           t_range=None) -> int:
    res = E.columnar_search(carved, w, geo, mode, tc, arith=arith, layer=layer, period=period, cribs=cribs,
                            budget=budget if tc == "S" else None, t_range=t_range, saturation=None,
                            leaf_cap=None, node_cap=10**9)
    assert res.status == "complete"
    L = len(carved) + {"S": 0, "O": 1, "X": -1, "T": 0}[tc]
    t_values = None if t_range is None else range(t_range[0], t_range[1] + 1)
    want = oracle(carved, w, geo, mode, tc, cribs, arith=arith, layer=layer, period=period, budget=budget,
                  t_values=t_values)
    got = engine_counter(res, w, L, tc, budget)
    assert got == want, (w, geo, mode, tc, sum(got.values()), sum(want.values()),
                         list((got - want).items())[:3], list((want - got).items())[:3])
    # the pair AND distinct-order bookkeeping must agree with the oracle
    if tc == "S" and budget == 1:
        assert res.multiplicity == sum(v for (k, lab), v in want.items() if lab[0] == "S")
        assert res.no_typo_multiplicity == sum(v for (k, lab), v in want.items() if lab == ("N",))
        assert res.orders == len({k for (k, lab) in want if lab[0] == "S"})
        assert res.no_typo_orders == len({k for (k, lab) in want if lab == ("N",)})
    elif tc in ("O", "X"):
        assert res.multiplicity == sum(want.values()) and res.no_typo_multiplicity == 0
        assert res.orders == len({k for (k, _lab) in want}) and res.no_typo_orders == 0
    elif tc == "T":
        # A swap is load-bearing iff the order FAILS on the unswapped carved text.  Oracle for "fits
        # the unswapped text": the S oracle at budget 0 (0 mismatches / deficit 0) on the carved text.
        fits = {k for (k, _lab) in oracle(carved, w, geo, mode, "S", cribs, arith=arith, layer=layer,
                                          period=period, budget=0)}
        lb = {key: v for key, v in want.items() if key[0] not in fits}
        nlb = {key: v for key, v in want.items() if key[0] in fits}
        assert res.multiplicity == sum(lb.values()) and res.no_typo_multiplicity == sum(nlb.values())
        assert res.orders == len({k for (k, _lab) in lb})
        assert res.no_typo_orders == len({k for (k, _lab) in nlb})
        got_lb: Counter = Counter()
        for leaf in res.leaves:
            assert not (leaf.typos and leaf.not_load_bearing)
            for seq in E.expand_skeleton(leaf.skel, leaf.trailing, w, L):
                assert (tuple(seq) in fits) == leaf.no_typo
                for lab in leaf.typos:
                    got_lb[(tuple(seq), lab)] += 1
        assert got_lb == Counter(lb)
    return sum(want.values())


# ════════════════════════════════════════════════════════════════════════════
# 1. Branch-and-bound == brute force (every order, w = 2..8, four geometries)
# ════════════════════════════════════════════════════════════════════════════

@pytest.mark.parametrize("geo", E.GEOMETRIES)
@pytest.mark.parametrize("w", range(2, 9))
def test_bnb_equals_brute_force_mode_a(w, geo):
    for name, carved in CT_VARIANTS.items():
        _check(carved, w, geo, "A", "S", dict(CRIB_DICT))
        _check(carved, w, geo, "A", "O", dict(CRIB_DICT))
    sh = CT_VARIANTS["shuf0"]
    _check(sh, w, geo, "A", "S", REDUCED_A, budget=3)
    _check(sh, w, geo, "A", "O", REDUCED_O, t_range=None if w <= 7 else (30, 60))
    _check(sh, w, geo, "A", "S", REDUCED_O)


@pytest.mark.parametrize("geo", E.GEOMETRIES)
@pytest.mark.parametrize("w", range(2, 9))
def test_bnb_equals_brute_force_mode_b(w, geo):
    """Every combo on K4 + 2 shuffles for w <= 6; at w = 7, 8 (5,040 / 40,320 orders) the oracle is
    heavier, so each geometry runs one rotating combo on K4 + one shuffle and a 5-position typo window."""
    full_t = w <= 5
    gi = E.GEOMETRIES.index(geo)
    combos = list(enumerate(MODE_B_COMBOS))
    if w >= 7:
        combos = [combos[(gi + w) % len(combos)]]
    for ci, (arith, layer, p) in combos:
        variants = list(CT_VARIANTS.items()) if w <= 6 else [("k4", CT), ("shuf0", CT_VARIANTS["shuf0"])]
        for name, carved in variants:
            _check(carved, w, geo, "B", "S", dict(CRIB_DICT), arith=arith, layer=layer, period=p)
            for tc in ("O", "X", "T"):
                _check(carved, w, geo, "B", tc, dict(CRIB_DICT), arith=arith, layer=layer, period=p,
                       t_range=None if full_t else (40, 44))
        sh = CT_VARIANTS["shuf1"]
        _check(sh, w, geo, "B", "S", REDUCED_B, arith=arith, layer=layer, period=p)
        _check(sh, w, geo, "B", "S", REDUCED_B, arith=arith, layer=layer, period=p, budget=2)
        for tc in ("O", "X", "T"):
            _check(sh, w, geo, "B", tc, REDUCED_B, arith=arith, layer=layer, period=p,
                   t_range=None if w <= 6 else (20, 29))


@pytest.mark.parametrize("geo", E.GEOMETRIES)
def test_brute_force_comparisons_are_not_vacuous(geo):
    """Reduced-crib cases where brute force and the engine agree on a NON-EMPTY survivor multiset.

    (With all 24 cribs almost every small-width cell is empty on K4 and shuffles, which
    would make the equality tests above pass trivially; these cases have real survivors.)
    """
    sh0, sh1 = CT_VARIANTS["shuf0"], CT_VARIANTS["shuf1"]
    assert _check(sh0, 6, geo, "A", "S", REDUCED_A, budget=5) > 0
    arith, layer, p = MODE_B_COMBOS[2]
    assert _check(sh1, 5, geo, "B", "S", REDUCED_B, arith=arith, layer=layer, period=p) > 0
    assert _check(sh1, 5, geo, "B", "S", REDUCED_B, arith=arith, layer=layer, period=p, budget=2) > 0
    for tc in ("O", "X", "T"):
        assert _check(sh1, 5, geo, "B", tc, REDUCED_B, arith=arith, layer=layer, period=p) > 0
    if geo.startswith("fill"):
        assert _check(sh0, 6, geo, "A", "O", REDUCED_O) > 0


@pytest.mark.parametrize("geo", E.GEOMETRIES)
def test_leaf_multiplicities_partition_all_orders(geo):
    """With an unbounded budget every order survives: leaf multiplicities must sum to w! (w up to 30)."""
    cribs2 = {21: CRIB_DICT[21], 64: CRIB_DICT[64]}
    for w in (3, 9, 14, 21, 26, 30):
        res = E.columnar_search(CT, w, geo, "A", "S", cribs=cribs2, budget=2, saturation=None, leaf_cap=None)
        assert res.status == "complete"
        assert sum(res.objective_hist.values()) == math.factorial(w), (geo, w)
    for w in (4, 5, 6):
        res = E.columnar_search(CT, w, geo, "A", "S", budget=24, saturation=None, leaf_cap=None)
        assert sum(res.objective_hist.values()) == math.factorial(w)
        expanded = sum(1 for lf in res.leaves for _ in E.expand_skeleton(lf.skel, lf.trailing, w, 97))
        assert expanded == math.factorial(w)
        assert sum(lf.mult for lf in res.leaves) == math.factorial(w)


# ════════════════════════════════════════════════════════════════════════════
# 2. Planted recovery (independent encryption simulator)
# ════════════════════════════════════════════════════════════════════════════

def encrypt_columnar(X, seq, w: int, geometry: str) -> list:
    """Simulate the ENCRYPTION described for each geometry on an explicit grid."""
    L = len(X)
    lens = _lens(L, w)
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


def enc_letter(p_letter: str, k: int, arith) -> str:
    ca, pa, s = arith
    return ALPH[ca][(s * ALPH[pa].index(p_letter) + k) % 26]


def planted_cstar(P: str, transpose, arith=None, layer=None, period=None, key=None):
    """(C*, src) where src[q] = C* position of plaintext position q."""
    L = len(P)
    src_list = transpose(list(range(L)))
    src = [0] * L
    for j, q in enumerate(src_list):
        src[q] = j
    if arith is None:
        return "".join(transpose(list(P))), src
    if layer == "key_then_trans":
        Y = [enc_letter(P[q], key[q % period], arith) for q in range(L)]
        return "".join(transpose(Y)), src
    Z = transpose(list(P))
    return "".join(enc_letter(Z[j], key[j % period], arith) for j in range(L)), src


def plant_typo(cstar: str, src: list[int], typo_class: str, rng: random.Random, arith=None, layer=None,
               period=None):
    """Return (carved text, typo the engine must report)."""
    if typo_class == "S":
        # hit a crib whose key class holds >= 3 cribs (Mode B) so the repair is forced
        cands = []
        for q in CRIB_Q:
            if arith is None:
                cands.append(q)
                continue
            k = q % period if layer == "key_then_trans" else src[q] % period
            same = [q2 for q2 in CRIB_Q if (q2 % period if layer == "key_then_trans" else src[q2] % period) == k]
            if len(same) >= 3:
                cands.append(q)
        q = rng.choice(cands)
        j = src[q]
        bad = rng.choice([ch for ch in "ABCDEFGHIJKLMNOPQRSTUVWXYZ" if ch != cstar[j]])
        return cstar[:j] + bad + cstar[j + 1:], ("S", j, cstar[j])
    if typo_class == "O":
        t = rng.randrange(len(cstar))
        return cstar[:t] + cstar[t + 1:], ("O", t)
    if typo_class == "X":
        t = rng.randrange(len(cstar) + 1)
        return cstar[:t] + rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ") + cstar[t:], ("X", t)
    # T: swap two different letters so that a crib source changes letter; in Mode B the crib's key
    # class must hold another crib, so the unswapped carved text fails and the swap is load-bearing
    def cls(q):
        return q % period if layer == "key_then_trans" else src[q] % period
    opts = [src[q] for q in CRIB_Q if src[q] + 1 < len(cstar) and cstar[src[q]] != cstar[src[q] + 1]
            and (arith is None or sum(1 for q2 in CRIB_Q if cls(q2) == cls(q)) >= 2)]
    t = rng.choice(opts)
    return cstar[:t] + cstar[t + 1] + cstar[t] + cstar[t + 2:], ("T", t)


PLANTED_CASES = [
    # (typo class, mode, width, geometry, arith, layer, period)
    ("S", "A", 9, "read_cols_down", None, None, None),
    ("O", "A", 8, "fill_cols_up", None, None, None),
    ("X", "A", 10, "read_cols_up", None, None, None),
    ("T", "A", 7, "fill_cols_down", None, None, None),
    ("S", "B", 8, "fill_cols_down", ("KA", "AZ", 1), "key_then_trans", 4),
    ("O", "B", 9, "read_cols_up", ("AZ", "KA", -1), "trans_then_key", 5),
    ("X", "B", 7, "fill_cols_up", ("KA", "KA", 1), "trans_then_key", 3),
    ("T", "B", 10, "read_cols_down", ("AZ", "AZ", -1), "key_then_trans", 6),
]


@pytest.mark.parametrize("tc,mode,w,geo,arith,layer,period", PLANTED_CASES)
def test_planted_columnar_recovery(tc, mode, w, geo, arith, layer, period):
    rng = random.Random(zlib.crc32(repr((tc, mode, w, geo)).encode()))  # stable across PYTHONHASHSEED
    L = {"S": 97, "O": 98, "X": 96, "T": 97}[tc]
    P = E.synth_plaintext(L)
    seq = list(range(w))
    rng.shuffle(seq)
    key = [rng.randrange(26) for _ in range(period)] if period else None
    cstar, src = planted_cstar(P, lambda X: encrypt_columnar(X, seq, w, geo), arith, layer, period, key)
    carved, typo = plant_typo(cstar, src, tc, rng, arith, layer, period)
    assert len(carved) == 97
    res = E.columnar_search(carved, w, geo, mode, tc, arith=arith, layer=layer, period=period,
                            saturation=None, leaf_cap=None)
    assert res.status == "complete"
    hits = [lf for lf in res.leaves if typo in lf.typos
            and any(tuple(s) == tuple(seq) for s in E.expand_skeleton(lf.skel, lf.trailing, w, L))]
    assert hits, f"planted {typo} with order {seq} not among {res.multiplicity} survivors"
    g = E.columnar_gather(seq, w, L, geo)
    if tc in ("S", "T"):  # the planted typo is load-bearing: the untyped carved text must fail
        with pytest.raises(AssertionError):
            E.verify_survivor(carved, g, ("N",), mode, arith=arith, layer=layer, period=period)
    info = E.verify_survivor(carved, g, typo, mode, arith=arith, layer=layer, period=period)
    assert all(info["plaintext"][q] == CRIB_DICT[q] for q in CRIB_Q)
    if mode == "A":
        assert info["plaintext"] == "".join(ch for ch in P) or tc == "O"
    else:
        for q in range(L):
            if info["plaintext"][q] != ".":
                assert info["plaintext"][q] == P[q]


@pytest.mark.parametrize("tc,mode,arith,layer,period,family,marker", [
    ("S", "A", None, None, None, "spiral", "|C=11|"),
    ("O", "B", ("KA", "AZ", -1), "trans_then_key", 4, "serpentine_cols", "|C=13|"),
    ("X", "B", ("AZ", "AZ", 1), "key_then_trans", 5, "diagonal", "|C=9|"),
    ("T", "B", ("AZ", "KA", 1), "trans_then_key", 7, "rail_fence", "depth=5|"),
])
def test_planted_route_recovery(tc, mode, arith, layer, period, family, marker):
    rng = random.Random(len(family) * 31 + len(tc))
    L = {"S": 97, "O": 98, "X": 96, "T": 97}[tc]
    perms, _ = E.route_perms(L)
    cands = [(i, p) for i, p in enumerate(perms) if p.family == family and marker in p.name]
    assert cands, (family, marker)
    pid, rp = cands[len(cands) // 2]
    g = list(rp.g)
    P = E.synth_plaintext(L)
    key = [rng.randrange(26) for _ in range(period)] if period else None

    def transpose(X):  # encryption scatter for gather g: C*[g[q]] = X[q]
        out = [None] * L
        for q in range(L):
            out[g[q]] = X[q]
        return out

    cstar, src = planted_cstar(P, transpose, arith, layer, period, key)
    carved, typo = plant_typo(cstar, src, tc, rng, arith, layer, period)
    fam = [(i, p.g) for i, p in enumerate(perms) if p.family == rp.family]
    res = E.evaluate_perms(carved, fam, mode, tc, arith=arith, layer=layer, period=period, leaf_cap=None)
    assert any(lf.skel == ("route", pid) and typo in lf.typos for lf in res.leaves), typo
    E.verify_survivor(carved, g, typo, mode, arith=arith, layer=layer, period=period)


def test_identity_route_is_a_named_control_and_routes_are_valid():
    for L in (96, 97, 98):
        perms, log = E.route_perms(L)
        assert perms[0].name.startswith("identity") and perms[0].g == tuple(range(L))
        assert not log["invalid"]
        assert len({p.g for p in perms}) == len(perms)
        for p in perms:
            assert validate_perm(list(p.g), L)
        fams = Counter(p.family for p in perms)
        assert set(fams) == set(E.ROUTE_FAMILIES)
        assert fams["rail_fence"] >= 23
    perms, _ = E.route_perms(97)
    gs = {p.g for p in perms}
    for p in perms[:300]:
        assert tuple(invert_perm(list(p.g))) in gs  # both directions are present


# ════════════════════════════════════════════════════════════════════════════
# 3. Mode A E-crib premise and X/T emptiness, from kernel constants
# ════════════════════════════════════════════════════════════════════════════

def test_k4_letter_shortfall_is_exactly_one_e():
    need = Counter(CRIB_DICT.values())
    have = Counter(CT)
    short = {ch: need[ch] - have[ch] for ch in need if need[ch] > have[ch]}
    assert short == {"E": need["E"] - have["E"]} and short["E"] == 1
    assert [q for q in CRIB_Q if CRIB_DICT[q] == "E"] == [21, 30, 64]
    assert E.letter_shortfall(CT, dict(CRIB_DICT)) == short
    assert E.mode_a_mismatch_lower_bound(CT, dict(CRIB_DICT)) == 1


def test_mode_a_x_and_t_are_structurally_empty_for_every_repair():
    cr = dict(CRIB_DICT)
    assert E.structurally_empty(CT, cr, "A", "X") and E.structurally_empty(CT, cr, "A", "T")
    assert not E.structurally_empty(CT, cr, "A", "S") and not E.structurally_empty(CT, cr, "A", "O")
    for t in range(len(CT)):
        assert E.mode_a_mismatch_lower_bound(E.apply_typo(CT, ("X", t)), cr) >= 1
    for t in range(len(CT) - 1):
        assert E.mode_a_mismatch_lower_bound(E.apply_typo(CT, ("T", t)), cr) >= 1
    for t in range(len(CT) + 1):  # O: the wildcard can cover the one missing E, nothing more
        assert E.mode_a_mismatch_lower_bound(E.apply_typo(CT, ("O", t)), cr) == 0
    res = E.columnar_search(CT, 7, "read_cols_down", "A", "X")
    assert res.status == "structurally_empty" and "shortfall" in res.reason


E_SHORT_SUBSETS = [
    {q: CRIB_DICT[q] for q in (21, 30, 64)},      # the three E cribs
    {q: CRIB_DICT[q] for q in (21, 25, 30, 64)},  # + N: the single mismatch must still land on an E
]


def test_mode_a_survivors_repair_an_e_crib_when_e_is_short():
    """Non-vacuous: shuffles keep K4's letter multiset (E: 2 supplied), and these crib subsets need
    3 E's, so every Mode A survivor must repair an E crib.  Runs only on shuffles, never real K4."""
    seen_s = seen_o = 0
    for cribs in E_SHORT_SUBSETS:
        crib_q = sorted(cribs)
        e_cribs = {q for q in crib_q if cribs[q] == "E"}
        for seed in (0, 1, 2):
            carved = E.ct_variant(f"shuf:{seed}")
            assert E.letter_shortfall(carved, cribs) == {"E": 1}
            for w in range(2, 9):
                for geo in E.GEOMETRIES:
                    r = E.columnar_search(carved, w, geo, "A", "S", cribs=cribs, saturation=None, leaf_cap=None)
                    assert r.status == "complete" and r.no_typo_orders == 0
                    for lf in r.leaves:
                        (_, j, letter), = lf.typos
                        assert letter == "E"
                        assert any(jj == j and crib_q[qi] in e_cribs for qi, jj in lf.sources)
                        seen_s += lf.mult
                    r = E.columnar_search(carved, w, geo, "A", "O", cribs=cribs, saturation=None, leaf_cap=None)
                    for lf in r.leaves:
                        for _o, t in lf.typos:
                            assert any(jj == t and crib_q[qi] in e_cribs for qi, jj in lf.sources)
                            seen_o += lf.mult
    assert seen_s > 0 and seen_o > 0, (seen_s, seen_o)


def test_engine_asserts_on_shortfall_violations():
    """The per-leaf E-crib assertions fire on impossible states (a violation means an engine bug)."""
    cl = [CRIB_DICT[q] for q in CRIB_Q]
    ev = E._EvABudget(CT, cl, 1)
    j_non_e = next(j for j in range(97) if CT[j] != "A")
    qi_a = cl.index("A")  # crib 22 needs A: a single mismatch on a non-shortfall letter
    assert ev.push(ev.prepare([(qi_a, j_non_e)]), None)
    coll = E._Collector(ev, "A", "S", cl, {"E": 1}, None, None, False)
    with pytest.raises(AssertionError):
        coll.on_leaf((), (0, 0), 1)
    okm = [[(1 << 98) - 1 for _ in range(98)] for _ in cl]
    ev = E._EvAMask(okm, 1 << 5)
    assert ev.push(ev.prepare([(qi_a, 5)]), None)  # wildcard at C*[5] on a non-E crib
    coll = E._Collector(ev, "A", "O", cl, {"E": 1}, None, None, False)
    with pytest.raises(AssertionError):
        coll.on_leaf((), (0, 0), 1)


def test_engine_asserts_on_impossible_zero_mismatch_leaf():
    ev = E._EvABudget(CT, [CRIB_DICT[q] for q in CRIB_Q], 1)
    coll = E._Collector(ev, "A", "S", [CRIB_DICT[q] for q in CRIB_Q], {"E": 1}, None, None, False)
    with pytest.raises(AssertionError):
        coll.on_leaf((), (0, 0), 1)  # ev.mm == 0 with a letter shortfall: must be flagged as a bug


def test_repair_counts_and_noop_swaps():
    assert E.labelled_repair_count(CT, "S") == 97 * 25 == 2425
    assert E.labelled_repair_count(CT, "O") == 98
    assert E.labelled_repair_count(CT, "X") == 97
    noops = [t for t in range(96) if CT[t] == CT[t + 1]]
    assert E.noop_swaps(CT) == noops
    assert E.labelled_repair_count(CT, "T") == 96 - len(noops)
    m = E.initial_mask(CT, "T", None)
    assert all(not (m >> t) & 1 for t in noops)
    for t in (0, 50, 97):
        assert E.apply_typo(CT, ("O", t))[t] == "?"
    assert len(E.apply_typo(CT, ("X", 5))) == 96
    with pytest.raises(ValueError):
        E.apply_typo(CT, ("S", 0, CT[0]))


# ════════════════════════════════════════════════════════════════════════════
# 4. Deficit monotonicity
# ════════════════════════════════════════════════════════════════════════════

def test_deficit_is_monotone_under_adding_cribs():
    rng = random.Random(11)
    for _ in range(3000):
        p = rng.randint(1, 13)
        pairs = [(rng.randrange(p), rng.randrange(rng.choice((2, 5, 26)))) for _ in range(rng.randint(1, 30))]
        prev = 0
        for i in range(1, len(pairs) + 1):
            d = E.deficit_of(pairs[:i])
            assert d >= prev
            assert d - prev in (0, 1)
            prev = d


def test_incremental_deficit_matches_recomputation():
    rng = random.Random(5)
    carved = E.ct_variant("shuf:3")
    letters = [CRIB_DICT[q] for q in CRIB_Q]
    for _ in range(200):
        arith = rng.choice(E.ARITH_CELLS)
        layer = rng.choice(E.LAYER_ORDERS)
        p = rng.randint(1, 13)
        ev = E._EvBBudget(carved, CRIB_Q, letters, arith, layer, p, budget=99)
        order = list(range(len(CRIB_Q)))
        rng.shuffle(order)
        srcs = rng.sample(range(97), len(CRIB_Q))
        placed = []
        for qi in order:
            assert ev.push(ev.prepare([(qi, srcs[qi])]), None)
            placed.append(qi)
            pairs = [((CRIB_Q[i] % p) if layer == "key_then_trans" else srcs[i] % p,
                      E.required_key(carved[srcs[i]], letters[i], arith)) for i in placed]
            assert ev.deficit == E.deficit_of(pairs)
        for _qi in order:
            ev.pop()
        assert ev.deficit == 0 and not ev.placed


# ════════════════════════════════════════════════════════════════════════════
# 5. Kernel relation
# ════════════════════════════════════════════════════════════════════════════

def test_read_cols_down_is_inverse_of_kernel_columnar_perm():
    """Kernel columnar_perm(w, ranks, L) is the ENCRYPTION gather (CT[i] = PT[perm[i]]).

    read_cols_down (decryption gather) == invert_perm(columnar_perm), and
    fill_cols_down == columnar_perm itself.
    """
    rng = random.Random(1)
    for L in (96, 97, 98):
        for w in range(2, 31):
            for _ in range(3):
                seq = list(range(w))
                rng.shuffle(seq)
                ranks = E.seq_to_ranks(seq)
                kp = columnar_perm(w, ranks, L)
                g = E.columnar_gather(seq, w, L, "read_cols_down")
                assert g == invert_perm(kp)
                assert E.columnar_gather(seq, w, L, "fill_cols_down") == kp
                P = E.synth_plaintext(L)
                C = apply_perm(P, kp)
                assert apply_perm(C, g) == P
                for geo in E.GEOMETRIES:
                    assert validate_perm(E.columnar_gather(seq, w, L, geo), L)
                    assert "".join(encrypt_columnar(list(P), seq, w, geo)) == \
                        "".join(P[q] for q in invert_perm(E.columnar_gather(seq, w, L, geo)))


# ════════════════════════════════════════════════════════════════════════════
# Promotion, verification, CLI plumbing
# ════════════════════════════════════════════════════════════════════════════

def test_promotion_rule():
    P = E.synth_plaintext(97)
    disc = {"status": "DISCRIMINATING"}
    ok, why = E.promote_survivor({"plaintext": P}, disc)
    assert ok and "red-team" in why and "NOT a solution" in why
    assert not E.promote_survivor({"plaintext": P}, {"status": "UNDERDETERMINED"})[0]
    ok, why = E.promote_survivor({"plaintext": P}, {"status": "DISCRIMINATING", "prereg_deviation": True})
    assert not ok and "PREREG_DEVIATION" in why
    rnd = list(P)
    random.Random(2).shuffle(rnd)
    gib = "".join(CRIB_DICT.get(q, rnd[q]) for q in range(97))
    assert not E.promote_survivor({"plaintext": gib}, disc)[0]
    sparse = "".join(CRIB_DICT.get(q, P[q] if q % 2 else ".") for q in range(97))  # no run >= 4
    ok, why = E.promote_survivor({"plaintext": sparse}, disc)
    assert not ok and "determined" in why
    assert E.PREREG["promotion_min_mean_quadgram_log10"] == -5.40


def test_verify_survivor_rejects_wrong_configuration():
    g = list(range(97))
    with pytest.raises(AssertionError):
        E.verify_survivor(CT, g, ("N",), "A")
    with pytest.raises(AssertionError):
        E.verify_survivor(CT, g, ("N",), "B", arith=("AZ", "AZ", 1), layer="key_then_trans", period=1)


def _acc(orders=0, nt=0, capped=False, sat=False, pairs=None):
    return {"orders": orders, "no_typo_orders": nt, "multiplicity": orders if pairs is None else pairs,
            "no_typo_multiplicity": nt, "capped": capped, "saturated": sat}


def test_classify_cell_rules():
    acc = _acc
    C = E.classify_cell
    assert E.PREREG["null_shuffles"] == 20
    assert C(acc(2), [acc(0)] * 3, 3, 10**6, n_required=3)["status"] == "DISCRIMINATING"
    assert C(acc(2), [acc(0)] * 3, 3, 10**6)["status"] == "UNDERDETERMINED"  # PREREG needs all 20
    assert C(acc(2), [acc(0)] * 20, 20, 10**6)["status"] == "DISCRIMINATING"
    assert C(acc(2), [acc(0), acc(1), acc(0)], 3, 10**6, n_required=3)["status"] == "UNDERDETERMINED"
    assert C(acc(2), [acc(0), acc(0, capped=True), acc(0)], 3, 10**6, n_required=3)["status"] == "UNDERDETERMINED"
    assert C(acc(2), [], 0, 10**6, n_required=0)["status"] == "UNDERDETERMINED"
    assert C(acc(0, capped=True), [acc(0)], 1, 10**6)["status"] == "CAPPED_INCONCLUSIVE"
    assert C(acc(10**6), [acc(0)], 1, 10**6)["status"] == "SATURATED"
    v = C(acc(0), [acc(3)], 1, 10**6)
    assert v["status"] == "UNDERDETERMINED" and v["k4_verdict"] == "ZERO_SURVIVORS_EXACT"
    # a NO-TYPO survivor on a shuffle is a survivor: the cell is not DISCRIMINATING
    assert C(acc(2), [acc(0)] * 19 + [acc(0, nt=1)], 20, 10**6)["status"] == "UNDERDETERMINED"
    # a NO-TYPO survivor on the main variant is never ZERO_SURVIVORS_EXACT
    v = C(acc(0, nt=1), [acc(0)] * 20, 20, 10**6)
    assert v["k4_verdict"] == "NO_TYPO_SURVIVORS_EXACT" and v["status"] == "DISCRIMINATING"
    assert v["k4_survivor_orders"] == 1 and v["k4_no_typo_orders"] == 1
    assert C(acc(3, nt=2), [acc(0)] * 20, 20, 10**6)["k4_verdict"] == "NO_TYPO_SURVIVORS_EXACT"
    assert C(acc(3), [acc(0)] * 20, 20, 10**6)["k4_verdict"] == "SURVIVORS_EXACT"
    # SATURATED counts distinct full orders, not (order, typo) pairs
    v = C(acc(50, pairs=5000), [acc(0)] * 20, 20, 100)
    assert v["status"] == "DISCRIMINATING" and v["k4_typo_pairs"] == 5000
    assert C(acc(60, nt=40), [acc(0)] * 20, 20, 100)["status"] == "SATURATED"


def test_saturation_and_node_cap_are_reported_not_silent():
    r = E.columnar_search(CT, 12, "read_cols_down", "B", "S", arith=("AZ", "AZ", 1), layer="key_then_trans",
                          period=13, node_cap=500)
    assert r.status == "capped" and r.nodes == 501
    few = {21: "E", 64: "E"}
    r = E.columnar_search(CT, 12, "fill_cols_down", "B", "O", cribs=few, arith=("AZ", "AZ", 1),
                          layer="key_then_trans", period=13, saturation=1000)
    assert r.status == "saturated" and r.survivor_orders >= 1000


def test_saturation_counts_distinct_orders_not_pairs():
    """One order can survive under many typo positions: SATURATED must use distinct full orders."""
    cribs = {q: CRIB_DICT[q] for q in (22, 26, 29, 66, 69, 73)}
    carved = E.ct_variant("shuf:2")
    kw = dict(arith=("AZ", "KA", 1), layer="key_then_trans", period=5, cribs=cribs)
    full = E.columnar_search(carved, 7, "fill_cols_down", "B", "X", saturation=None, leaf_cap=None, **kw)
    assert full.status == "complete"
    n_orders = full.survivor_orders
    assert n_orders == sum(lf.mult for lf in full.leaves)
    assert full.multiplicity > n_orders + 1  # pairs exceed orders here
    r = E.columnar_search(carved, 7, "fill_cols_down", "B", "X", saturation=n_orders + 1, **kw)
    assert r.status == "complete" and r.orders == n_orders and r.multiplicity == full.multiplicity
    r = E.columnar_search(carved, 7, "fill_cols_down", "B", "X", saturation=n_orders, **kw)
    assert r.status == "saturated"


def _planted_no_typo(w=7, geo="read_cols_down", arith=("AZ", "AZ", 1), layer="key_then_trans", p=4, seed=1):
    """An EXACT columnar + periodic ciphertext with NO typo (encrypted on an explicit grid)."""
    rng = random.Random(seed)
    seq = list(range(w))
    rng.shuffle(seq)
    key = [rng.randrange(26) for _ in range(p)]
    P = E.synth_plaintext(97)
    cstar, _src = planted_cstar(P, lambda X: encrypt_columnar(X, seq, w, geo), arith, layer, p, key)
    return P, seq, cstar


def test_t_swaps_on_a_config_that_needs_no_typo_are_not_load_bearing():
    """Period 13 key_then_trans has singleton crib classes (residues 9, 10): swaps touching them must
    still count as no-typo survivors, because the unswapped configuration already fits."""
    w, geo, arith, layer, p = 7, "read_cols_down", ("AZ", "AZ", 1), "key_then_trans", 13
    P, seq, carved = _planted_no_typo(w, geo, arith, layer, p)
    assert Counter(q % 13 for q in CRIB_Q)[9] == 1
    res = E.columnar_search(carved, w, geo, "B", "T", arith=arith, layer=layer, period=p, saturation=None,
                            leaf_cap=None)
    planted_seen = False
    for lf in res.leaves:
        for s in E.expand_skeleton(lf.skel, lf.trailing, w, 97):
            g = E.columnar_gather(s, w, 97, geo)
            try:
                E.verify_survivor(carved, g, ("N",), "B", arith=arith, layer=layer, period=p)
                fits = True
            except AssertionError:
                fits = False
            assert fits == lf.no_typo
            assert not (fits and lf.typos) and not (not fits and lf.not_load_bearing)
            planted_seen |= tuple(s) == tuple(seq)
    assert planted_seen and res.no_typo_orders >= 1


def _run_cells(cfg, texts):
    results = {}
    for v, txt in texts.items():
        for t in E.build_tasks(cfg, [v], carved_override=txt):
            r = E.run_task(t, carved_override=txt, cfg_json=cfg.to_json())
            results[r["task_id"]] = r
    return results


def test_planted_no_typo_solution_is_reported_discriminated_and_promoted():
    """An error-free columnar + periodic ciphertext: its S and T cells must report it (never
    ZERO_SURVIVORS_EXACT), the matched null must count it, and promotion must reach it."""
    w, geo, arith, layer, p = 7, "read_cols_down", ("AZ", "AZ", 1), "key_then_trans", 4
    P, seq, carved = _planted_no_typo(w, geo, arith, layer, p)
    cfg = E.RunConfig(modes=("B",), families=("columnar",), widths=(w,), periods=(p,), typo_classes=("S", "T"),
                      geometries=(geo,), arith_idx=(E.ARITH_CELLS.index(arith),), layers=(layer,),
                      null_shuffles=20)
    texts = {"k4": carved}
    for s in range(20):
        letters = list(carved)
        random.Random(s).shuffle(letters)
        texts[f"shuf:{s}"] = "".join(letters)
    variants = list(texts)
    agg = E.aggregate(_run_cells(cfg, texts))
    rep = E.build_report(agg, cfg, variants, [])
    rows = {row["cell"].rsplit("|", 1)[1]: row for row in rep["ledger"]}
    for tc in ("S", "T"):
        assert rows[tc]["k4_verdict"] == "NO_TYPO_SURVIVORS_EXACT", rows[tc]
        assert rows[tc]["status"] == "DISCRIMINATING" and rows[tc]["k4_no_typo_orders"] >= 1
        assert rows[tc]["promotion_complete"]
    hits = [x for x in rep["promoted"] if x["kind"] == "no_typo" and x["example"]["plaintext"] == P]
    assert {x["cell"].rsplit("|", 1)[1] for x in hits} == {"S", "T"}
    assert any(tuple(x["example"]["order"]) == tuple(seq) for x in hits)
    summary = E.render_summary(rep, {"run_id": "t", "universe_hash": "h", "repro": "r", "env": {}})
    assert "NO_TYPO_SURVIVORS_EXACT: 2" in summary
    # the same data under a PREREG deviation: stamped, promotion disabled
    dev = E.build_report(agg, cfg, variants, [], prereg_deviation={"null_shuffles": {"prereg": 20, "run": 20}})
    assert dev["promoted"] == [] and all(r["prereg_deviation"] for r in dev["ledger"])
    assert "PREREG_DEVIATION" in E.render_summary(dev, {"env": {}})


def test_null_variants_count_and_verify_but_do_not_score():
    w, geo, arith, layer, p = 7, "read_cols_down", ("AZ", "AZ", 1), "key_then_trans", 4
    _P, _seq, carved = _planted_no_typo(w, geo, arith, layer, p)
    t = E.Task("columnar", str(w), geo, "B", E.arith_label(arith), layer, str(p), "S", 0, 96, "shuf:0")
    cfg_json = E.RunConfig().to_json()
    cap = E.NULL_VERIFY_CAP
    c, = E.run_task(t, carved_override=carved, cfg_json=cfg_json)["cells"]
    assert c["no_typo_orders"] >= 1  # the no-typo path is verified too
    assert c["null_verified"] == min(cap, c["multiplicity"]) + min(cap, c["no_typo_orders"]) >= 1
    assert c["examples"] == [] and c["no_typo_examples"] == []
    t_o = t._replace(typo="O", t_hi=97)
    c, = E.run_task(t_o, carved_override=carved, cfg_json=cfg_json)["cells"]
    assert c["multiplicity"] > cap and c["null_verified"] == cap  # typo path: capped sample
    real = E.expand_skeleton

    def wrong_orders(skel, trailing, w_, L):  # an engine false positive: the leaf names the wrong order
        for s in real(skel, trailing, w_, L):
            yield list(reversed(s))
    E.expand_skeleton = wrong_orders
    try:
        with pytest.raises(AssertionError):
            E.run_task(t, carved_override=carved, cfg_json=cfg_json)
    finally:
        E.expand_skeleton = real


def _fake_cell(cell, variant, orders=0, examples=(), n_lang_pass=0):
    return {"cell": cell, "variant": variant, "status": "complete", "reason": "", "multiplicity": orders,
            "canonical": orders, "orders": orders, "no_typo_multiplicity": 0, "no_typo_canonical": 0,
            "no_typo_orders": 0, "nodes": 1, "elapsed": 0.0, "leaves_truncated": False,
            "examples": list(examples), "n_scored": orders, "scoring_exhaustive": True, "n_lang_pass": n_lang_pass,
            "no_typo_examples": [], "no_typo_n_scored": 0, "no_typo_scoring_exhaustive": True,
            "no_typo_n_lang_pass": 0, "null_verified": 0}


def _scored(pt):
    ok, _why, sc = E.language_gate(pt, CRIB_Q)
    return {"plaintext": pt, "quadgram_mean": sc["mean"], "n_scored_chars": sc["n_chars"], "language_pass": ok}


def test_promotion_is_not_crowded_out_by_short_high_scoring_runs():
    """Survivors with one short English run outscore full English on the mean but are not promotable;
    they must not push promotable survivors out of the example cap."""
    full = _scored(E.synth_plaintext(97))
    assert full["language_pass"]
    best_short = None
    for word in ("THATIS", "INTHEM", "ATIONS", "THETHE", "OFTHEM", "ANDTHE"):
        pt = word + "".join(CRIB_DICT.get(q, ".") for q in range(len(word), 97))
        ex = _scored(pt)
        if best_short is None or ex["quadgram_mean"] > best_short["quadgram_mean"]:
            best_short = ex
    assert best_short["quadgram_mean"] > full["quadgram_mean"] and not best_short["language_pass"]
    cell = "columnar|w=7|read_cols_down|B|AZ/AZ/+|key_then_trans|p=4|S"
    cfg = E.RunConfig()

    def report(n_pass):
        pool = [dict(best_short) for _ in range(55)] + [dict(full) for _ in range(n_pass)]
        kept = sorted(pool, key=E.example_rank, reverse=True)[:E.EXAMPLE_CAP]  # the worker's heap order
        results = {"k": {"task_id": "k", "cells": [_fake_cell(cell, "k4", len(pool), kept, n_pass)]}}
        for s in range(20):
            results[f"n{s}"] = {"task_id": f"n{s}", "cells": [_fake_cell(cell, f"shuf:{s}")]}
        return E.build_report(E.aggregate(results), cfg, ["k4"] + [f"shuf:{s}" for s in range(20)], [])

    rep = report(5)
    row, = rep["ledger"]
    assert row["status"] == "DISCRIMINATING" and len(rep["promoted"]) == 5 and row["promotion_complete"]
    rep = report(60)  # more promotable survivors than the example cap: flagged, never silent
    row, = rep["ledger"]
    assert len(rep["promoted"]) == E.EXAMPLE_CAP and not row["promotion_complete"]
    assert row["promotion_note"].startswith("PROMOTION_INCOMPLETE")


def test_checkpoint_tail_repair_and_header_checks(tmp_path):
    ck = tmp_path / "checkpoint.jsonl"
    hdr = json.dumps({"header": {"universe_hash": "H"}}) + "\n"
    recs = [json.dumps({"task_id": f"t{i}", "cells": []}) + "\n" for i in range(3)]
    ck.write_text(hdr + "".join(recs) + recs[0][:15])  # interrupted write: partial last line
    assert set(E.load_checkpoint(str(ck), "H")) == {"t0", "t1", "t2"}
    assert ck.read_text() == hdr + "".join(recs)  # partial line dropped, nothing else touched
    with open(ck, "a") as fh:
        fh.write(json.dumps({"task_id": "t3", "cells": []}) + "\n")
    assert set(E.load_checkpoint(str(ck), "H")) == {"t0", "t1", "t2", "t3"}
    for line in ck.read_text().splitlines():
        json.loads(line)
    with pytest.raises(SystemExit):
        E.load_checkpoint(str(ck), "OTHER")
    bad = tmp_path / "bad.jsonl"
    bad.write_text(hdr[:10])  # truncated header only
    with pytest.raises(SystemExit):
        E.load_checkpoint(str(bad), "H")
    bad.write_text(hdr[:10] + "\n" + recs[0])  # undecodable header followed by records
    with pytest.raises(SystemExit):
        E.load_checkpoint(str(bad), "H")


CLI_ARGS = ["--modes", "A,B", "--families", "columnar,route", "--widths", "2-3", "--periods", "2",
            "--typo-classes", "S,X", "--geometries", "read_cols_down", "--arith", "0", "--layers",
            "key_then_trans", "--route-families", "identity,rail_fence", "--null-shuffles", "2",
            "--workers", "1", "-q"]


def test_cli_refuses_prereg_deviation_without_flag(tmp_path):
    out = tmp_path / "run"
    with pytest.raises(SystemExit) as ei:
        E.main(CLI_ARGS + ["--out-dir", str(out)])
    assert "PREREG" in str(ei.value) and "null_shuffles" in str(ei.value)
    assert not out.exists()
    cfg = E.RunConfig()
    assert E.prereg_deviations(cfg) == {}
    assert set(E.prereg_deviations(E.RunConfig(node_cap=5, widths=(2, 31), periods=(14,)))) == {
        "node_cap", "widths_outside_prereg", "periods_outside_prereg"}


def test_cli_run_checkpoint_resume_and_ledger(tmp_path):
    out = str(tmp_path / "run")
    args = CLI_ARGS + ["--allow-prereg-deviation", "--out-dir", out]
    assert E.main(args) == 0
    ck = os.path.join(out, "checkpoint.jsonl")
    lines = open(ck).read().splitlines()
    hdr = json.loads(lines[0])["header"]
    assert hdr["prereg_deviation"]["null_shuffles"] == {"prereg": 20, "run": 2}
    n_tasks = hdr["k4_tasks"] + hdr["null_tasks_max"]  # every K4 cell completes here, so no null task is skipped
    assert len(lines) == n_tasks + 1
    ledger = open(os.path.join(out, "coverage_ledger.csv")).read()
    assert "STRUCTURALLY_EMPTY" in ledger and "prereg_deviation" in ledger.splitlines()[0]
    assert "columnar|w=2|read_cols_down|A|-|-|p=0|S" in ledger
    assert "PREREG_DEVIATION" in open(os.path.join(out, "summary.md")).read()
    assert E.main(args + ["--resume"]) == 0
    assert len(open(ck).read().splitlines()) == n_tasks + 1
    # interrupted write: drop the last record and leave half of it without a newline, then resume
    with open(ck, "w") as fh:
        fh.write("\n".join(lines[:-1]) + "\n" + lines[-1][:25])
    assert E.main(args + ["--resume"]) == 0
    final = open(ck).read().splitlines()
    assert len(final) == n_tasks + 1 and {json.loads(x).get("task_id") for x in final[1:]} == {
        json.loads(x)["task_id"] for x in lines[1:]}
    with pytest.raises(SystemExit):
        E.main(args)  # refusing to overwrite an existing run without --resume
    res = json.load(open(os.path.join(out, "results.json")))
    assert res["meta"]["universe_hash"] and res["meta"]["prereg_deviation"]
    assert res["promoted"] == []
    assert set(res["status_counts"]) <= set(E.CELL_STATUSES)


def test_null_scheduling_skips_only_capped_cells_and_is_status_invariant():
    cfg = E.RunConfig(modes=("B",), families=("columnar",), widths=(5, 6), periods=(2,), typo_classes=("S",),
                      geometries=("read_cols_down",), arith_idx=(0,), layers=("key_then_trans",),
                      null_shuffles=3)
    k4 = E.build_tasks(cfg, ["k4"])
    pool = E.build_tasks(cfg, ["shuf:0", "shuf:1", "shuf:2"])
    fake = {}
    for t in k4:
        key, = E.task_cells(t)
        status = "capped" if t.param == "5" else "complete"
        fake[t.task_id] = {"task_id": t.task_id, "cells": [{"cell": key, "variant": "k4", "status": status}]}
    kept = E.select_null_tasks(pool, fake, "complete")
    assert {t.param for t in kept} == {"6"} and len(kept) == 3
    assert len(E.select_null_tasks(pool, fake, "all")) == len(pool)
    capped, clean = _acc(capped=True), _acc()
    assert (E.classify_cell(capped, [], 3, 10**6)["status"]
            == E.classify_cell(capped, [clean] * 3, 3, 10**6)["status"] == "CAPPED_INCONCLUSIVE")


def test_parallel_execution_matches_serial():
    cfg = E.RunConfig(modes=("A", "B"), families=("columnar",), widths=(4, 9), periods=(3,),
                      typo_classes=("S", "O"), geometries=("fill_cols_up",), arith_idx=(2,), null_shuffles=0)
    tasks = E.build_tasks(cfg, ["shuf:7"])
    ser = E.execute_tasks(tasks, cfg, 1, 4, "none", None, {})
    par = E.execute_tasks(tasks, cfg, 2, 1, "pin", None, {})
    strip = lambda r: [(c["cell"], c["multiplicity"], c["orders"], c["no_typo_orders"], c["nodes"])
                       for c in r["cells"]]
    assert {k: strip(v) for k, v in ser.items()} == {k: strip(v) for k, v in par.items()}


def _session_pids(sid: int) -> list[int]:
    out = []
    for d in os.listdir("/proc"):
        if not d.isdigit():
            continue
        try:
            with open(f"/proc/{d}/stat") as fh:
                fields = fh.read().rsplit(")", 1)[1].split()
        except OSError:
            continue
        if int(fields[3]) == sid and fields[0] != "Z":  # fields: state ppid pgrp session ...
            out.append(int(d))
    return out


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="uses /proc and PR_SET_PDEATHSIG")
def test_parent_sigterm_or_sigkill_leaves_no_worker_processes(tmp_path):
    """SIGTERM runs the Ctrl-C cleanup (exit 143); SIGKILL of the parent kills workers via PDEATHSIG.
    Runs the --benchmark path, so only a seeded SHUFFLED CT is searched."""
    cmd = [sys.executable, "-u", _PATH, "--benchmark", "--modes", "B", "--families", "columnar", "--widths",
           "10-12", "--periods", "1-13", "--arith", "0", "--typo-classes", "S", "--workers", "2",
           "--batch-size", "1", "-q"]
    env = dict(os.environ, PYTHONPATH=os.path.join(_ROOT, "src"))
    procs = {sig: subprocess.Popen(cmd + ["--out-dir", str(tmp_path / sig.name)], env=env, cwd=_ROOT,
                                   start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
             for sig in (signal.SIGTERM, signal.SIGKILL)}
    try:
        deadline = time.time() + 90
        while time.time() < deadline and not all(len(_session_pids(p.pid)) >= 3 for p in procs.values()):
            assert all(p.poll() is None for p in procs.values()), "benchmark exited before workers started"
            time.sleep(0.2)
        assert all(len(_session_pids(p.pid)) >= 3 for p in procs.values())
        for sig, p in procs.items():
            os.kill(p.pid, sig)
        for sig, p in procs.items():
            p.wait(timeout=30)
        assert procs[signal.SIGTERM].returncode == 128 + signal.SIGTERM
        assert procs[signal.SIGKILL].returncode == -signal.SIGKILL
        deadline = time.time() + 15
        while time.time() < deadline and any(_session_pids(p.pid) for p in procs.values()):
            time.sleep(0.2)
        assert not any(_session_pids(p.pid) for p in procs.values())
    finally:
        for p in procs.values():
            subprocess.run(["pkill", "-KILL", "-s", str(p.pid)], check=False)
            if p.poll() is None:
                p.kill()
                p.wait()


def test_self_test_is_non_vacuous_and_independent_of_columnar_gather(monkeypatch, capsys):
    """Every self-test brute-force comparison has survivors, and the brute force uses the grid
    simulator, so a geometry bug in columnar_gather fails the gate instead of passing it."""
    for geo in E.GEOMETRIES:
        for L in (96, 97, 98):
            seq = [2, 0, 4, 1, 3]
            assert E.grid_gather(seq, 5, L, geo) == invert_perm(
                [q for q in encrypt_columnar(list(range(L)), seq, 5, geo)])
    real = E.columnar_gather

    def buggy(seq, w, L, geometry):
        return real(seq, w, L, "read_cols_down" if geometry == "read_cols_up" else geometry)
    monkeypatch.setattr(E, "columnar_gather", buggy)
    assert not E.self_test(verbose=True)
    out = capsys.readouterr().out
    bnb = [ln for ln in out.splitlines() if "B&B == brute" in ln]
    assert len(bnb) == 16 and all("[PASS]" in ln for ln in bnb)
    assert all("(0 survivors" not in ln for ln in bnb)
    assert any("[FAIL] gather vs explicit grid simulation" in ln for ln in out.splitlines())


def test_attack_contract_returns_verified_triples(caplog):
    P = E.synth_plaintext(97)
    seq = [3, 0, 4, 1, 2]
    C = "".join(encrypt_columnar(list(P), seq, 5, "read_cols_down"))
    j = E.columnar_gather(seq, 5, 97, "read_cols_down")[30]
    carved = C[:j] + ("Z" if C[j] != "Z" else "Y") + C[j + 1:]
    out = E.attack(carved, widths=(5,), typo_classes=("S",))
    assert out and all(isinstance(s, float) and isinstance(p, str) and isinstance(m, str) for s, p, m in out)
    assert any(p == P and "status=complete" in m and " typo " in m for _s, p, m in out)
    # an error-free ciphertext is returned as a NO-TYPO survivor (it used to be dropped)
    out = E.attack(C, widths=(5,), typo_classes=("S",))
    assert any(p == P and " no_typo " in m and "typo=['N']" in m for _s, p, m in out)
    # a capped cell is reported as not exhaustive, never silently empty
    with caplog.at_level("WARNING"):
        E.attack(carved, modes=("B",), widths=(12,), periods=(13,), typo_classes=("S",), node_cap=50)
    assert "NOT exhaustive" in caplog.text
