#!/usr/bin/env python3
"""Turn 10: E-KEYDISC-01 phase 4 (family F1k) with a compiled consistency kernel.

Test (frozen 2026-09-27; the spec is docs/campaigns/key_discovery_algebraic_design_2026_09_27.md, phase 4):
two keyed columnar stages, each width 2..7, every column order, each read down or up (139,806,976
transpositions), with one or two keyword Quagmire III layers (KA/KA, Vigenere sign) placed before, between or
after the stages (849 systems per transposition). For each (transposition, system) the 24 crib letters are
linear equations mod 26 in the key letters. A system SURVIVES iff some dictionary word (pair), at some
rotation, satisfies every equation. Dictionary D: 1,018,674 words, sha256 281af278...

What is new here is only the engine. The repo's reference engine (scripts/campaigns/keydisc/) is pure Python
and was benchmarked at about 3,700 CPU-hours for this phase. This script:
  1. decides consistency of every system in a numba kernel (weighted union-find mod 26);
  2. for a consistent two-layer system, tries to PROVE in the kernel that one layer admits no dictionary word:
     three key letters in one linked group fix two letter differences; a precomputed index lists the words with
     those differences, and each is checked against every other in-group difference of that layer. This step
     can only reject. It never accepts;
  3. hands every system it could not reject to the reference engine unchanged (solve, exact dictionary screen,
     independent re-decryption). A survivor is whatever the reference engine says is a survivor.

Run order (see handoffs/claude_kd4_prereg.md):
    PYTHONPATH=src python3 -u handoffs/claude_kd4.py --selftest
    PYTHONPATH=src python3 -u handoffs/claude_kd4.py --benchmark            # shuffled text only
    PYTHONPATH=src python3 -u handoffs/claude_kd4.py --run  --workers 22     # carved K4, resumable
    PYTHONPATH=src python3 -u handoffs/claude_kd4.py --null --workers 22     # 20 shuffles x 5% of tasks
    PYTHONPATH=src python3 -u handoffs/claude_kd4.py --report
"""
from __future__ import annotations

import argparse
import hashlib
import itertools
import json
import logging
import math
import os
import platform
import random
import signal
import sys
import time
from collections import defaultdict
from multiprocessing import get_context
from typing import Any, Optional, Sequence

for _v in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS", "NUMEXPR_NUM_THREADS", "NUMBA_NUM_THREADS"):
    os.environ.setdefault(_v, "1")            # processes are the outer parallel layer; no nested native threads

import numpy as np  # noqa: E402
from numba import njit  # noqa: E402

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
for _p in (os.path.join(_ROOT, "src"), os.path.join(_ROOT, "scripts", "campaigns")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from kryptos.kernel.constants import CRIB_DICT, CT  # noqa: E402
from keydisc import transpo as T  # noqa: E402
from keydisc.cipher import Layer, encrypt_model  # noqa: E402
from keydisc.prereg import KA, KA_IDX, PREREG, build_dictionary, prereg_hash, FROZEN_PREREG_HASH  # noqa: E402
from keydisc.screen import DictIndex, _layer_candidates, screen_one, screen_two  # noqa: E402
from keydisc.solver import build_equations, solve  # noqa: E402
from keydisc.sweep import Universe, make_layers, run_sweep, system_str, systems_for  # noqa: E402
from keydisc.verify_path import verify_survivor  # noqa: E402

LOG = logging.getLogger("kd4")
L = len(CT)
WIDTHS = tuple(range(PREREG["f1k_widths"][0], PREREG["f1k_widths"][1] + 1))            # 2..7
UNIVERSE = Universe(tuple(PREREG["one_layer_periods"]), tuple(PREREG["two_layer_periods"]), PREREG["rotations"])
SYSTEMS = systems_for("F1k", UNIVERSE)
NS = len(SYSTEMS)
assert NS == 849 and WIDTHS == (2, 3, 4, 5, 6, 7) and L == 97
PL_CODE = {"before": 0, "between": 1, "after": 2}
SYS_N = np.array([len(s) for s in SYSTEMS], dtype=np.int64)
SYS_PL = np.array([[PL_CODE[s[0][0]], PL_CODE[s[-1][0]]] for s in SYSTEMS], dtype=np.int64)
SYS_P = np.array([[s[0][1], s[-1][1]] for s in SYSTEMS], dtype=np.int64)
CRIB_Q = np.array(sorted(CRIB_DICT), dtype=np.int64)
CRIB_P = np.array([KA_IDX[CRIB_DICT[q]] for q in sorted(CRIB_DICT)], dtype=np.int64)
ORDERS_PER_WIDTH = {w: math.factorial(w) for w in WIDTHS}
N_ORDERS = sum(ORDERS_PER_WIDTH.values())                                             # 5,912
N_TRANS = N_ORDERS * N_ORDERS * 4                                                     # 139,806,976
TRI_MAX_P = 15
WORKER_CAP = 22
OUT_DIR = os.path.join(_HERE, "claude_kd4_out")
NULL_WORLDS = PREREG["null_shuffles"]     # 20; world n in 1..20 = random.Random(n - 1).shuffle (frozen seeds 0-19)
NULL_FRACTION = PREREG["canary_fraction"]  # 0.05
NULL_SAMPLE_SEED = PREREG["canary_seed"]   # 20260927
BENCH_WORLD = -1                          # random.Random(bench_seed 1000003).shuffle; the benchmark never touches K4
EMIT_CAP = 4096


# ═══════════════════════════════════ compiled kernel ═══════════════════════════════════

@njit(cache=True)
def stage_prepare(length, w, seq, start, lens):
    """Column lengths and start offsets of one keyed columnar stage (spec 4.1)."""
    nrows = (length + w - 1) // w
    full = length - (nrows - 1) * w
    for c in range(w):
        lens[c] = nrows if c < full else nrows - 1
    acc = 0
    for k in range(w):
        c = seq[k]
        start[c] = acc
        acc += lens[c]


@njit(cache=True)
def stage_apply(x, w, up, start, lens):
    r = x // w
    c = x % w
    if up:
        return start[c] + lens[c] - 1 - r
    return start[c] + r


@njit(cache=True)
def stage_full(length, w, seq, up, out):
    """Whole stage map (used by the gates only)."""
    start = np.zeros(w, dtype=np.int64)
    lens = np.zeros(w, dtype=np.int64)
    stage_prepare(length, w, seq, start, lens)
    for x in range(length):
        out[x] = stage_apply(x, w, up, start, lens)


@njit(cache=True)
def next_perm(a, n):
    i = n - 2
    while i >= 0 and a[i] > a[i + 1]:
        i -= 1
    if i < 0:
        return False
    j = n - 1
    while a[j] < a[i]:
        j -= 1
    a[i], a[j] = a[j], a[i]
    lo, hi = i + 1, n - 1
    while lo < hi:
        a[lo], a[hi] = a[hi], a[lo]
        lo += 1
        hi -= 1
    return True


@njit(cache=True)
def one_layer(res, d, n, p, val, full_rank, out):
    """All cribs in one key residue must agree. out[0] = rank. Returns 1 if consistent."""
    for r in range(p):
        val[r] = -1
    rank = 0
    ok = 1
    for i in range(n):
        r = res[i]
        if val[r] < 0:
            val[r] = d[i]
            rank += 1
        elif val[r] != d[i]:
            ok = 0
            if not full_rank:
                break
    out[0] = rank
    return ok


@njit(cache=True)
def layer_has_candidate(p, base, sign, touched, root, acc, vals, woff, wcnt, tri_ids, tri_off, tri_lookup,
                        first, cnt, cx, cref, cdel, out):
    """False only if NO dictionary word of length p, at any rotation, satisfies this layer's in-group letter
    differences. True means "not rejected". out[1] is set to 1 when the index was used (exact for this layer).

    Layer letters: KA(w[(r + rho) % p]) - sign * acc[r] is constant inside a linked group."""
    out[1] = 0
    if wcnt[p] == 0:
        return False
    for x in range(base, base + p):
        if touched[x]:
            first[root[x]] = -1
            cnt[root[x]] = 0
    ncon = 0
    best_root = -1
    best_cnt = 0
    for r in range(p):
        x = base + r
        if not touched[x]:
            continue
        rt = root[x]
        if first[rt] < 0:
            first[rt] = r
        else:
            cx[ncon] = r
            cref[ncon] = first[rt]
            cdel[ncon] = (sign * (acc[x] - acc[base + first[rt]])) % 26
            ncon += 1
        cnt[rt] += 1
        if cnt[rt] > best_cnt:
            best_cnt = cnt[rt]
            best_root = rt
    if best_cnt < 3 or p > 15:
        return True
    out[1] = 1
    r0 = r1 = r2 = -1
    for r in range(p):
        x = base + r
        if touched[x] and root[x] == best_root:
            if r0 < 0:
                r0 = r
            elif r1 < 0:
                r1 = r
            else:
                r2 = r
                break
    t0 = (sign * acc[base + r0]) % 26
    t1 = (sign * acc[base + r1]) % 26
    t2 = (sign * acc[base + r2]) % 26
    w0 = woff[p]
    for rho in range(p):
        a, ta = (r0 + rho) % p, t0
        b, tb = (r1 + rho) % p, t1
        c, tc = (r2 + rho) % p, t2
        if a > b:
            a, b, ta, tb = b, a, tb, ta
        if b > c:
            b, c, tb, tc = c, b, tc, tb
        if a > b:
            a, b, ta, tb = b, a, tb, ta
        t = tri_lookup[p, a, b, c]
        key = ((tb - ta) % 26) * 26 + (tc - ta) % 26
        for idx in range(tri_off[t, key], tri_off[t, key + 1]):
            row = w0 + tri_ids[idx] * p
            ok = True
            for k in range(ncon):
                if (vals[row + (cx[k] + rho) % p] - vals[row + (cref[k] + rho) % p] - cdel[k]) % 26 != 0:
                    ok = False
                    break
            if ok:
                return True
    return False


@njit(cache=True)
def two_layer(ra, rb, d, n, p1, p2, full_rank, do_screen, parent, pot, touched, root, acc,
              vals, woff, wcnt, tri_ids, tri_off, tri_lookup, first, cnt, cx, cref, cdel, out):
    """alpha[ra] + beta[rb] = d for every crib. Nodes 0..p1-1 carry alpha, p1..p1+p2-1 carry -beta.

    Returns 0 inconsistent, 1 consistent but one layer admits no dictionary word, 2 not rejected.
    out[0] = rank, out[2] = bit0: layer 1 used the index, bit1: layer 2 used the index."""
    nn = p1 + p2
    for x in range(nn):
        parent[x] = x
        pot[x] = 0
        touched[x] = 0
    rank = 0
    ok = True
    for i in range(n):
        a = ra[i]
        b = p1 + rb[i]
        touched[a] = 1
        touched[b] = 1
        pa = 0
        while parent[a] != a:
            pa += pot[a]
            a = parent[a]
        pb = 0
        while parent[b] != b:
            pb += pot[b]
            b = parent[b]
        if a == b:
            if (pa - pb - d[i]) % 26 != 0:
                ok = False
                if not full_rank:
                    break
        else:
            parent[a] = b
            pot[a] = (d[i] - pa + pb) % 26
            rank += 1
    out[0] = rank
    out[2] = 0
    if not ok:
        return 0
    if not do_screen:
        return 2
    for x in range(nn):
        if touched[x]:
            y = x
            s = 0
            while parent[y] != y:
                s += pot[y]
                y = parent[y]
            root[x] = y
            acc[x] = s % 26
    if not layer_has_candidate(p1, 0, 1, touched, root, acc, vals, woff, wcnt, tri_ids, tri_off, tri_lookup,
                               first, cnt, cx, cref, cdel, out):
        return 1
    used = out[1]
    if not layer_has_candidate(p2, p1, -1, touched, root, acc, vals, woff, wcnt, tri_ids, tri_off, tri_lookup,
                               first, cnt, cx, cref, cdel, out):
        return 1
    out[2] = used + 2 * out[1]
    return 2


@njit(cache=True)
def scan(ctk, cq, cp, length, w1, up1, seq1, w2_list, up2_list, sysn, spl, sp, full_rank, emit_mode,
         vals, woff, wcnt, tri_ids, tri_off, tri_lookup, cons, passed, hist, emit):
    """Every stage-2 order for the given stage 1. cons/passed[cell, system]; hist[system, checks] if full_rank.

    emit rows: (w2, up2, lexicographic rank of the stage-2 order, system). Returns (n_emit, n_transpositions)."""
    n = len(cq)
    ns = len(sysn)
    res = np.zeros((3, 26, n), dtype=np.int64)
    x1 = np.zeros(n, dtype=np.int64)
    jv = np.zeros(n, dtype=np.int64)
    d = np.zeros(n, dtype=np.int64)
    start = np.zeros(8, dtype=np.int64)
    lens = np.zeros(8, dtype=np.int64)
    seq2 = np.zeros(8, dtype=np.int64)
    parent = np.zeros(64, dtype=np.int64)
    pot = np.zeros(64, dtype=np.int64)
    touched = np.zeros(64, dtype=np.int64)
    root = np.zeros(64, dtype=np.int64)
    acc = np.zeros(64, dtype=np.int64)
    first = np.zeros(64, dtype=np.int64)
    cnt = np.zeros(64, dtype=np.int64)
    cx = np.zeros(64, dtype=np.int64)
    cref = np.zeros(64, dtype=np.int64)
    cdel = np.zeros(64, dtype=np.int64)
    val = np.zeros(32, dtype=np.int64)
    out = np.zeros(4, dtype=np.int64)
    cap = emit.shape[0]

    stage_prepare(length, w1, seq1, start, lens)
    for i in range(n):
        x1[i] = stage_apply(cq[i], w1, up1, start, lens)
    for p in range(3, 26):
        for i in range(n):
            res[0, p, i] = cq[i] % p
            res[1, p, i] = x1[i] % p
    n_emit = 0
    n_trans = 0
    cell = 0
    for wi in range(len(w2_list)):
        w2 = w2_list[wi]
        for ui in range(len(up2_list)):
            up2 = up2_list[ui]
            for c in range(w2):
                seq2[c] = c
            rank2 = 0
            while True:
                stage_prepare(length, w2, seq2, start, lens)
                for i in range(n):
                    j = stage_apply(x1[i], w2, up2, start, lens)
                    jv[i] = j
                    d[i] = (ctk[j] - cp[i]) % 26
                for p in range(3, 26):
                    for i in range(n):
                        res[2, p, i] = jv[i] % p
                for s in range(ns):
                    if sysn[s] == 1:
                        code = one_layer(res[spl[s, 0], sp[s, 0]], d, n, sp[s, 0], val, full_rank, out)
                        if code:
                            code = 2
                    else:
                        code = two_layer(res[spl[s, 0], sp[s, 0]], res[spl[s, 1], sp[s, 1]], d, n, sp[s, 0], sp[s, 1],
                                         full_rank, True, parent, pot, touched, root, acc,
                                         vals, woff, wcnt, tri_ids, tri_off, tri_lookup, first, cnt, cx, cref, cdel, out)
                    if full_rank:
                        hist[s, n - out[0]] += 1
                    if code:
                        cons[cell, s] += 1
                        if code == 2:
                            passed[cell, s] += 1
                        if (code == 2 and emit_mode == 0) or (code == 1 and emit_mode == 1):
                            if n_emit < cap:
                                emit[n_emit, 0] = w2
                                emit[n_emit, 1] = up2
                                emit[n_emit, 2] = rank2
                                emit[n_emit, 3] = s
                            n_emit += 1
                n_trans += 1
                rank2 += 1
                if not next_perm(seq2, w2):
                    break
            cell += 1
    return n_emit, n_trans


# ═══════════════════════════════════ dictionary index ═══════════════════════════════════

class Index:
    """Flat word table plus, for lengths 3..15, every position triple (i<j<k) keyed by two letter differences."""

    def __init__(self, engine_index: DictIndex):
        self.engine = engine_index
        self.woff = np.zeros(27, dtype=np.int64)
        self.wcnt = np.zeros(27, dtype=np.int64)
        chunks, off = [], 0
        for p in range(3, 26):
            v = engine_index.vals.get(p)
            if v is None:
                continue
            self.woff[p], self.wcnt[p] = off, len(v)
            chunks.append(np.ascontiguousarray(v, dtype=np.int8).ravel())
            off += v.size
        self.vals = np.concatenate(chunks).astype(np.int8)
        self.tri_lookup = np.full((16, 16, 16, 16), -1, dtype=np.int32)
        ids, offs, base, t = [], [], 0, 0
        for p in range(3, TRI_MAX_P + 1):
            v = engine_index.vals[p].astype(np.int16)
            for i, j, k in itertools.combinations(range(p), 3):
                key = ((v[:, j] - v[:, i]) % 26) * 26 + (v[:, k] - v[:, i]) % 26
                order = np.argsort(key, kind="stable").astype(np.int32)
                counts = np.bincount(key, minlength=676)
                row = np.empty(677, dtype=np.int64)
                row[0] = base
                row[1:] = base + np.cumsum(counts)
                ids.append(order)
                offs.append(row)
                base += len(order)
                self.tri_lookup[p, i, j, k] = t
                t += 1
        self.tri_ids = np.concatenate(ids)
        self.tri_off = np.vstack(offs)

    def arrays(self) -> tuple:
        return self.vals, self.woff, self.wcnt, self.tri_ids, self.tri_off, self.tri_lookup


_G: dict[str, Any] = {}


def setup(words: Optional[Sequence[str]] = None) -> None:
    """Build the dictionary indexes once in the parent; fork workers inherit them."""
    if "index" in _G and words is None:
        return
    t0 = time.perf_counter()
    if words is None:
        full, motivated = build_dictionary()          # verifies both frozen sha256 values
        assert len(full) == PREREG["dictionary_size"]
        _G["motivated"] = motivated
        words = full
    eng = DictIndex(words)
    eng.build_all()
    _G["index"] = Index(eng)
    LOG.info("dictionary indexes built in %.1f s: %d words, %d triple-index entries",
             time.perf_counter() - t0, sum(len(v) for v in eng.words.values()), len(_G["index"].tri_ids))


def world_text(world: int) -> str:
    if world == 0:
        return CT
    letters = list(CT)
    random.Random(PREREG["bench_seed"] if world == BENCH_WORLD else world - 1).shuffle(letters)
    out = "".join(letters)
    assert out != CT
    return out


def unrank_lex(rank: int, w: int) -> tuple[int, ...]:
    items, out = list(range(w)), []
    for i in range(w, 0, -1):
        f = math.factorial(i - 1)
        out.append(items.pop(rank // f))
        rank %= f
    return tuple(out)


# ═══════════════════════════════════ tasks ═══════════════════════════════════

def all_tasks() -> list[tuple[int, int, int]]:
    """(w1, up1, lexicographic index of the stage-1 order). 11,824 tasks of 11,824 transpositions each."""
    return [(w1, up1, o1) for w1 in WIDTHS for up1 in (0, 1) for o1 in range(ORDERS_PER_WIDTH[w1])]


def task_id(task: tuple[int, int, int]) -> str:
    return f"{task[0]},{'up' if task[1] else 'down'},{task[2]}"


def confirm(text: str, cribs: dict[int, str], w1: int, up1: int, o1: tuple, w2: int, up2: int, rank2: int,
            s: int) -> tuple[bool, list[dict]]:
    """Reference engine on one system the kernel could not reject. Returns (engine says consistent, survivors)."""
    d1, d2 = ("up" if up1 else "down"), ("up" if up2 else "down")
    o2 = unrank_lex(rank2, w2)
    m1 = T.stage_map(w1, tuple(o1), d1, len(text))
    t = T.Trans("F1k", (w1, tuple(o1), d1, w2, o2, d2), T.compose(m1, T.stage_map(w2, o2, d2, len(text))), m1)
    system = SYSTEMS[s]
    solved = solve(build_equations(text, cribs, t, system), len(system))
    if not solved.consistent:
        return False, []
    eng = _G["index"].engine
    if len(system) == 1:
        tuples = [((w,), (rho,), tt) for w, rho, tt in screen_one(eng, system[0][1], solved.values, UNIVERSE.rotations)]
    else:
        (pl1, p1), (pl2, p2) = system
        tuples = [((a, b), (ra, rb), tt) for a, ra, b, rb, tt in
                  screen_two(eng, p1, p2, solved, UNIVERSE.rotations, symmetric=(pl1 == pl2 and p1 == p2))]
    out = []
    for words, rhos, tt in tuples:
        v = verify_survivor(text, cribs, "F1k", t.params, make_layers(system, words, rhos, tt))
        lang_ok, _reason, sc = T.typo_engine().language_gate(v["plaintext"], sorted(cribs))
        out.append({"params": [w1, list(o1), d1, w2, list(o2), d2], "system": system_str(system), "words": list(words),
                    "rotations": list(rhos), "T": tt, "rank": solved.rank, "checks": solved.checks,
                    "components": solved.n_components, "verified": v["ok"], "plaintext": v["plaintext"],
                    "language_pass": bool(lang_ok), "language_mean": sc.get("mean")})
    return True, out


def run_task(args: tuple) -> dict[str, Any]:
    """One (world, stage-1 descriptor). Optional restriction to some (w2, up2) and to full-rank accounting."""
    world, task, w2_list, up2_list, full_rank, text_override = args
    w1, up1, o1i = task
    text = text_override if text_override is not None else world_text(world)
    cribs = dict(CRIB_DICT)
    o1 = unrank_lex(o1i, w1)
    w2s = np.array(w2_list if w2_list else WIDTHS, dtype=np.int64)
    ups = np.array(up2_list if up2_list else (0, 1), dtype=np.int64)
    ctk = np.array([KA_IDX[c] for c in text], dtype=np.int64)
    idx = _G["index"]
    t0 = time.perf_counter()
    cap = EMIT_CAP
    while True:
        cons = np.zeros((len(w2s) * len(ups), NS), dtype=np.int64)
        passed = np.zeros_like(cons)
        hist = np.zeros((NS, 26), dtype=np.int64)
        emit = np.zeros((cap, 4), dtype=np.int64)
        n_emit, n_trans = scan(ctk, CRIB_Q, CRIB_P, L, w1, bool(up1), np.array(o1, dtype=np.int64), w2s, ups,
                               SYS_N, SYS_PL, SYS_P, bool(full_rank), 0, *idx.arrays(), cons, passed, hist, emit)
        if n_emit <= cap:
            break
        cap = int(n_emit)
    t1 = time.perf_counter()
    survivors, engine_disagree = [], 0
    for w2, up2, rank2, s in emit[:n_emit].tolist():
        okay, found = confirm(text, cribs, w1, up1, o1, w2, up2, rank2, s)
        engine_disagree += not okay
        survivors.extend(found)
    return {"world": world, "task": task, "n_trans": int(n_trans), "cons": cons, "passed": passed,
            "hist": hist if full_rank else None, "n_emit": int(n_emit), "engine_disagree": engine_disagree,
            "survivors": survivors, "kernel_s": t1 - t0, "confirm_s": time.perf_counter() - t1}


def rejected_systems(world: int, task: tuple[int, int, int], w2_list: Sequence[int]) -> list[list[int]]:
    """Audit only: every consistent two-layer system of one task that the kernel REJECTED, as (w2, up2, rank2, s)."""
    w1, up1, o1i = task
    ctk = np.array([KA_IDX[c] for c in world_text(world)], dtype=np.int64)
    w2s, ups = np.array(w2_list, dtype=np.int64), np.array((0, 1), dtype=np.int64)
    cap = 1 << 16
    while True:
        cons = np.zeros((len(w2s) * 2, NS), dtype=np.int64)
        emit = np.zeros((cap, 4), dtype=np.int64)
        n_emit, _ = scan(ctk, CRIB_Q, CRIB_P, L, w1, bool(up1), np.array(unrank_lex(o1i, w1), dtype=np.int64), w2s, ups,
                         SYS_N, SYS_PL, SYS_P, False, 1, *_G["index"].arrays(), cons, np.zeros_like(cons),
                         np.zeros((NS, 26), dtype=np.int64), emit)
        if n_emit <= cap:
            return emit[:n_emit].tolist()
        cap = int(n_emit)


def init_worker(affinity: str) -> None:
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    if affinity == "pin" and hasattr(os, "sched_setaffinity"):
        cpus = sorted(os.sched_getaffinity(0))
        ident = get_context("fork").current_process()._identity
        os.sched_setaffinity(0, {cpus[(ident[0] - 1) % len(cpus)] if ident else cpus[0]})


def warm() -> None:
    """Compile in the parent so forked workers start hot."""
    run_task((BENCH_WORLD, (2, 0, 0), (2,), (0,), False, None))


# ═══════════════════════════════════ gates ═══════════════════════════════════

def ref_layer_exists(eng: DictIndex, p: int, members: dict, sign: int) -> bool:
    """Reference answer to "does some word of length p, at some rotation, fit this layer's in-group differences".

    Same bitset logic as keydisc.screen._layer_candidates (the reference pair index), without listing the words."""
    for rho in range(p):
        cand = eng.all_bits[p]
        for mem in members.values():
            r0, a0 = mem[0]
            pos0 = (r0 + rho) % p
            for r, a in mem[1:]:
                cand &= eng.pair(p, pos0, (r + rho) % p, sign * (a - a0))
                if not cand:
                    break
            if not cand:
                break
        if cand:
            return True
    return False


def selftest() -> bool:
    ok = True
    rng = random.Random(10120301)

    def check(name: str, cond: bool, detail: str = "") -> None:
        nonlocal ok
        ok &= bool(cond)
        print(f"  [{'PASS' if cond else 'FAIL'}] {name} {detail}", flush=True)

    check("frozen preregistration block hashes to the committed value", prereg_hash() == FROZEN_PREREG_HASH)
    setup()
    idx = _G["index"]
    eng = idx.engine
    warm()

    # G3. stage arithmetic: equals the reference stage map, and reproduces K3 exactly
    bad = 0
    for _ in range(400):
        w = rng.randint(2, 20)
        seq = rng.sample(range(w), w)
        up = rng.random() < 0.5
        out = np.zeros(L, dtype=np.int64)
        stage_full(L, w, np.array(seq, dtype=np.int64), up, out)
        bad += tuple(out.tolist()) != T.stage_map(w, tuple(seq), "up" if up else "down", L)
    check("kernel stage map == reference stage map (400 random stages, widths 2-20)", bad == 0, f"mismatches={bad}")
    import importlib.util
    spec = importlib.util.spec_from_file_location("panel_cribs", os.path.join(_ROOT, "kryptosbot", "panel_cribs.py"))
    pc = importlib.util.module_from_spec(spec)
    sys.modules["panel_cribs"] = pc
    spec.loader.exec_module(pc)
    n3 = len(pc._K3_PT)
    m1, m2 = np.zeros(n3, dtype=np.int64), np.zeros(n3, dtype=np.int64)
    stage_full(n3, 42, np.arange(42, dtype=np.int64), True, m1)
    stage_full(n3, 14, np.arange(14, dtype=np.int64), True, m2)
    k3 = [""] * n3
    for q in range(n3):
        k3[m2[m1[q]]] = pc._K3_PT[q]
    check("K3: stage (42, identity, up) then (14, identity, up) maps plaintext to ciphertext, 336 of 336",
          "".join(k3) == pc._K3_CT)

    # G1/G2. K1 and K2 through the same solve + screen path used for every emitted system
    for name, ct_, pt_, gate, want in (("K1", pc._K1_CT, pc._K1_PT, "k1_gate_positions", "PALIMPSEST"),
                                       ("K2", pc._K2_CT, pc._K2_PT, "k2_gate_positions", "ABSCISSA")):
        cribs = {q: pt_[q] for q in PREREG[gate]}
        t = next(T.iter_f0(len(ct_)))
        solved = solve(build_equations(ct_, cribs, t, (("before", len(want)),)), 1)
        hits = screen_one(eng, len(want), solved.values, True)
        check(f"{name}: identity, one layer, returns {want} at phase 0", solved.consistent and (want, 0, 0) in hits,
              f"hits={hits[:3]}")

    # kernel vs reference engine on whole blocks of shuffled text: consistent counts per (cell, system), survivors
    text = world_text(BENCH_WORLD)
    bad = total = n_sur = 0
    for w1, up1, o1i in ((2, 1, 1), (4, 0, 17), (5, 1, 63)):
        res = run_task((BENCH_WORLD, (w1, up1, o1i), (2, 3, 4), (0, 1), False, None))
        for ci, (w2, up2) in enumerate(itertools.product((2, 3, 4), (0, 1))):
            ref = run_sweep(text, dict(CRIB_DICT), UNIVERSE, eng, _G["motivated"],
                            T.iter_f1k_block(L, w1, "up" if up1 else "down", o1i, w2, "up" if up2 else "down"))
            by_sys = defaultdict(int)
            for cid, cell in ref["cells"].items():
                by_sys[cid.rsplit("|", 1)[1]] += cell["n_consistent_raw"]
            for s, system in enumerate(SYSTEMS):
                total += 1
                bad += by_sys[system_str(system)] != int(res["cons"][ci, s])
            n_sur += len(ref["survivors"])
        bad += res["engine_disagree"] + (len(res["survivors"]) != n_sur)
    check("kernel consistent counts == reference engine, per (cell, system), 3 blocks x 6 cells x 849 systems",
          bad == 0, f"cells compared={total} mismatches={bad} reference survivors={n_sur}")

    # layer rejection is sound and, where the index applies, exact: reduced-crib random systems vs the reference
    arrays = idx.arrays()
    sc = [np.zeros(64, dtype=np.int64) for _ in range(10)]
    out = np.zeros(4, dtype=np.int64)
    unsound = inexact = n_cons = n_pos = n_exact = n_same = 0
    for trial in range(6000):
        p1, p2 = rng.randint(3, 15), rng.randint(3, 15)
        n = rng.randint(5, 14)
        ra = [rng.randrange(p1) for _ in range(n)]
        rb = [rng.randrange(p2) for _ in range(n)]
        if trial % 3 == 0:                                   # planted word pair: must never be rejected
            wa, wb = rng.choice(eng.words[p1]), rng.choice(eng.words[p2])
            r1, r2, tt = rng.randrange(p1), rng.randrange(p2), rng.randrange(26)
            d = [(KA_IDX[wa[(a + r1) % p1]] + KA_IDX[wb[(b + r2) % p2]] - tt) % 26 for a, b in zip(ra, rb)]
        else:                                                # random consistent potentials
            al, be = [rng.randrange(26) for _ in range(p1)], [rng.randrange(26) for _ in range(p2)]
            d = [(al[a] + be[b]) % 26 for a, b in zip(ra, rb)]
        code = two_layer(np.array(ra), np.array(rb), np.array(d), n, p1, p2, False, True, sc[0], sc[1], sc[2], sc[3],
                         sc[4], *arrays, sc[5], sc[6], sc[7], sc[8], sc[9], out)
        solved = solve(list(zip(ra, rb, d)), 2)
        if not solved.consistent or code == 0:
            unsound += solved.consistent != (code != 0)
            continue
        n_cons += 1
        mem1, mem2 = defaultdict(list), defaultdict(list)
        for r, (c, a) in sorted(solved.nodes_a.items()):
            mem1[c].append((r, a))
        for r, (c, a) in sorted(solved.nodes_b.items()):
            mem2[c].append((r, a))
        has1 = ref_layer_exists(eng, p1, mem1, +1)
        has2 = ref_layer_exists(eng, p2, mem2, -1)
        if trial < 600:                                      # the short form above == the reference function itself
            small = sum(len(v) - 1 for v in mem1.values()) >= 4 and sum(len(v) - 1 for v in mem2.values()) >= 4
            if small:
                n_same += 1
                unsound += has1 != bool(_layer_candidates(eng, p1, mem1, +1, True))
                unsound += has2 != bool(_layer_candidates(eng, p2, mem2, -1, True))
        ref_pass = has1 and has2
        n_pos += ref_pass
        unsound += ref_pass and code != 2                    # a true candidate pair was rejected
        big1 = max(len(v) for v in mem1.values()) >= 3
        big2 = max(len(v) for v in mem2.values()) >= 3
        if big1 and big2:                                    # both layers decided by the index: must agree exactly
            n_exact += 1
            inexact += ref_pass != (code == 2)
    check("layer rejection never drops a system the reference keeps (6,000 reduced-crib systems)", unsound == 0,
          f"consistent={n_cons} reference-pass={n_pos} unsound={unsound} cross-checked against _layer_candidates={n_same}")
    check("where both layers have a 3-letter group, kernel verdict == reference layer candidates", inexact == 0,
          f"compared={n_exact} mismatches={inexact}")

    # on whole shuffled-text tasks: a random sample of systems the kernel rejected, re-decided by the reference engine
    n_rej = n_checked = wrong = 0
    t0 = time.perf_counter()
    for task, w2l in (((6, 1, 311), (5, 6)), ((7, 0, 4021), (4, 7)), ((3, 0, 2), (7,))):
        rej = rejected_systems(BENCH_WORLD, task, w2l)
        n_rej += len(rej)
        for w2, up2, rank2, si in rng.sample(rej, min(700, len(rej))):
            okay, found = confirm(world_text(BENCH_WORLD), dict(CRIB_DICT), task[0], task[1], unrank_lex(task[2], task[0]),
                                  w2, up2, rank2, si)
            n_checked += 1
            wrong += (not okay) or bool(found)
    check("kernel-rejected systems: the reference engine agrees they are consistent and finds no word pair",
          wrong == 0 and n_checked > 0, f"rejected={n_rej} sampled={n_checked} wrong={wrong} "
          f"({time.perf_counter() - t0:.0f} s)")

    # G4. planted recovery end to end through run_task
    cats: dict[str, int] = defaultdict(int)
    fails = []
    plants = []
    forced = [((("between", 9),), None), ((("after", 8),), None), ((("before", 10),), None),
              ((("before", 3), ("after", 9)), None), ((("between", 7), ("between", 7)), None),
              ((("before", 15), ("between", 15)), None), ((("after", 4), ("after", 11)), None),
              ((("between", 25),), None), ((("before", 13), ("after", 14)), None),
              ((("before", 13), ("between", 4)), None), ((("before", 3), ("between", 8)), None)]
    pool = [s for s in SYSTEMS if len(s) == 2 or s[0][1] >= 8]
    for i in range(40):
        system = forced[i][0] if i < len(forced) else rng.choice(pool)
        plants.append(system)
    assert all(system in SYSTEMS for system in plants)
    for system in plants:
        w1, w2 = rng.choice(WIDTHS[1:]), rng.choice(WIDTHS[1:5])
        up1, up2 = rng.randrange(2), rng.randrange(2)
        o1i, r2 = rng.randrange(ORDERS_PER_WIDTH[w1]), rng.randrange(ORDERS_PER_WIDTH[w2])
        o1, o2 = unrank_lex(o1i, w1), unrank_lex(r2, w2)
        d1, d2 = ("up" if up1 else "down"), ("up" if up2 else "down")
        m1 = T.stage_map(w1, o1, d1, L)
        j = T.compose(m1, T.stage_map(w2, o2, d2, L))
        layers = [Layer(rng.choice(eng.words[p]), pl, phase=rng.randrange(p), indicator=rng.choice(KA))
                  for pl, p in system]
        pt = [rng.choice("ETAOINSHRDLUCMFWYPGB") for _ in range(L)]
        for q, ch in CRIB_DICT.items():
            pt[q] = ch
        text = encrypt_model("".join(pt), j, m1, layers)
        res = run_task((0, (w1, up1, o1i), (w2,), (up2,), False, text))
        tt = sum(KA_IDX[lay.indicator] for lay in layers) % 26
        want = sorted((lay.word, lay.phase) for lay in layers)
        hit = [r for r in res["survivors"]
               if r["params"] == [w1, list(o1), d1, w2, list(o2), d2] and r["system"] == system_str(system)
               and sorted(zip(r["words"], r["rotations"])) == want and r["T"] == tt and r["verified"]]
        solved = solve(build_equations(text, dict(CRIB_DICT), T.Trans("F1k", (), j, m1), system), len(system))
        cats[f"{len(system)} layer"] += 1
        for pl, p in system:
            cats["placement " + pl] += 1
            cats["period 3 or 4"] += p in (3, 4)
        cats["T != 0"] += tt != 0
        cats["rotated key"] += any(lay.phase for lay in layers)
        cats["two layers, components >= 2"] += len(system) == 2 and solved.n_components >= 2
        cats["wildcard residues"] += (len(solved.values) < system[0][1] if len(system) == 1 else
                                      len(solved.nodes_a) < system[0][1] or len(solved.nodes_b) < system[1][1])
        if not hit or res["engine_disagree"]:
            fails.append((system_str(system), [lay.word for lay in layers]))
    need = ("1 layer", "2 layer", "placement before", "placement between", "placement after", "period 3 or 4",
            "T != 0", "rotated key", "two layers, components >= 2", "wildcard residues")
    check("planted keys recovered end to end with the right words, rotations and T", not fails,
          f"{len(plants) - len(fails)}/{len(plants)} fails={fails[:3]}")
    check("plants cover every category of gate 4", all(cats[k] > 0 for k in need), str({k: cats[k] for k in need}))

    # G6. determinism: the same task twice, and a split run, give identical arrays
    a = run_task((BENCH_WORLD, (3, 1, 4), None, None, False, None))
    b = run_task((BENCH_WORLD, (3, 1, 4), None, None, False, None))
    check("same task twice gives identical counts", np.array_equal(a["cons"], b["cons"])
          and np.array_equal(a["passed"], b["passed"]) and a["n_emit"] == b["n_emit"] and a["n_trans"] == N_ORDERS * 2,
          f"transpositions per task={a['n_trans']}")
    print("SELFTEST", "PASS" if ok else "FAIL", flush=True)
    return ok


# ═══════════════════════════════════ execution ═══════════════════════════════════

class Accumulator:
    """Integer sums, order-independent. cons/passed[w1, up1, w2, up2, system]."""

    def __init__(self) -> None:
        self.cons = np.zeros((6, 2, 6, 2, NS), dtype=np.int64)
        self.passed = np.zeros_like(self.cons)
        self.done: set[str] = set()
        self.n_trans = self.n_emit = self.engine_disagree = 0
        self.kernel_s = self.confirm_s = 0.0
        self.survivors: list[dict] = []

    def add(self, key: str, res: dict[str, Any]) -> None:
        w1, up1, _ = res["task"]
        self.cons[w1 - 2, up1] += res["cons"].reshape(6, 2, NS)
        self.passed[w1 - 2, up1] += res["passed"].reshape(6, 2, NS)
        self.done.add(key)
        self.n_trans += res["n_trans"]
        self.n_emit += res["n_emit"]
        self.engine_disagree += res["engine_disagree"]
        self.kernel_s += res["kernel_s"]
        self.confirm_s += res["confirm_s"]
        self.survivors.extend({**s, "world": res["world"]} for s in res["survivors"])

    def save(self, path: str, meta: dict[str, Any]) -> None:
        tmp = path + ".tmp.npz"
        np.savez_compressed(tmp, cons=self.cons, passed=self.passed, done=np.array(sorted(self.done)),
                            meta=json.dumps({**meta, "n_trans": self.n_trans, "n_emit": self.n_emit,
                                             "engine_disagree": self.engine_disagree, "kernel_s": self.kernel_s,
                                             "confirm_s": self.confirm_s, "survivors": self.survivors}))
        os.replace(tmp, path)

    @classmethod
    def load(cls, path: str, code_hash: str) -> "Accumulator":
        acc = cls()
        if not os.path.exists(path):
            return acc
        z = np.load(path, allow_pickle=False)
        meta = json.loads(str(z["meta"]))
        if meta.get("code_sha256") != code_hash:
            raise SystemExit(f"checkpoint {path} was written by different code; move it aside to start over")
        acc.cons, acc.passed = z["cons"], z["passed"]
        acc.done = set(z["done"].tolist())
        acc.n_trans, acc.n_emit, acc.engine_disagree = meta["n_trans"], meta["n_emit"], meta["engine_disagree"]
        acc.kernel_s, acc.confirm_s, acc.survivors = meta["kernel_s"], meta["confirm_s"], meta["survivors"]
        return acc


def code_hash() -> str:
    return hashlib.sha256(open(os.path.abspath(__file__), "rb").read()).hexdigest()


def env_report(workers: int, affinity: str) -> dict[str, Any]:
    import numba
    flags = ""
    try:
        with open("/proc/cpuinfo") as fh:
            for line in fh:
                if line.startswith("flags"):
                    have = set(line.split(":", 1)[1].split())
                    flags = " ".join(f for f in ("sse4_2", "popcnt", "avx", "avx2", "bmi2", "avx512f", "avx512bw") if f in have)
                    break
    except OSError:
        pass
    return {"python": platform.python_version(), "numpy": np.__version__, "numba": numba.__version__,
            "cpu_flags_subset": flags, "usable_cpus": len(os.sched_getaffinity(0)), "workers": workers,
            "affinity": affinity, "native_threads": {v: os.environ.get(v) for v in
                                                     ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS",
                                                      "NUMEXPR_NUM_THREADS", "NUMBA_NUM_THREADS")}}


def execute(jobs: list[tuple], tag: str, workers: int, batch: int, affinity: str, quiet: bool = False) -> Accumulator:
    """jobs = [(world, task)]. Checkpointed every 400 tasks and on Ctrl-C; a re-run resumes."""
    os.makedirs(OUT_DIR, exist_ok=True)
    ck = os.path.join(OUT_DIR, f"{tag}.npz")
    ch = code_hash()
    acc = Accumulator.load(ck, ch)
    meta = {"tag": tag, "code_sha256": ch, "prereg_hash": prereg_hash(), "env": env_report(workers, affinity),
            "dictionary_sha256": PREREG["dictionary_sha256"]}
    todo = [(w, t, None, None, False, None) for w, t in jobs if f"{w}|{task_id(t)}" not in acc.done]
    if not quiet:
        LOG.info("%s: %d jobs, %d already done, %d to run, %d workers", tag, len(jobs), len(jobs) - len(todo),
                 len(todo), workers)
    setup()
    warm()
    t0 = time.perf_counter()
    last = t0
    pool = get_context("fork").Pool(workers, initializer=init_worker, initargs=(affinity,))
    try:
        for n, res in enumerate(pool.imap_unordered(run_task, todo, chunksize=batch), 1):
            acc.add(f"{res['world']}|{task_id(res['task'])}", res)
            if res["survivors"]:
                LOG.warning("SURVIVOR(S) in world %d task %s: %d", res["world"], task_id(res["task"]), len(res["survivors"]))
            now = time.perf_counter()
            if n % 400 == 0 or now - last > 60:
                acc.save(ck, meta)
                last = now
                if not quiet:
                    rate = n / (now - t0)
                    LOG.info("%s: %d/%d tasks, %.1f tasks/s, eta %.0f s, emitted %d, survivors %d", tag, n, len(todo),
                             rate, (len(todo) - n) / rate, acc.n_emit, len(acc.survivors))
        pool.close()
    except KeyboardInterrupt:
        LOG.warning("interrupted: saving checkpoint, re-run the same command to resume")
        pool.terminate()
        acc.save(ck, meta)
        raise SystemExit(130)
    finally:
        pool.join()
    acc.save(ck, {**meta, "wall_s_this_run": time.perf_counter() - t0})
    return acc


def summarize(acc: Accumulator, label: str, n_jobs: int) -> dict[str, Any]:
    one = SYS_N == 1
    out = {"label": label, "tasks_done": len(acc.done), "tasks_expected": n_jobs, "transpositions": acc.n_trans,
           "systems": acc.n_trans * NS, "consistent": int(acc.cons.sum()),
           "consistent_one_layer": int(acc.cons[..., one].sum()),
           "not_rejected_by_kernel": int(acc.passed.sum()), "sent_to_reference_engine": acc.n_emit,
           "reference_engine_disagreed_on_consistency": acc.engine_disagree, "survivors": len(acc.survivors),
           "verified_survivors": sum(bool(s["verified"]) for s in acc.survivors),
           "kernel_cpu_s": round(acc.kernel_s, 1), "reference_cpu_s": round(acc.confirm_s, 1)}
    print(json.dumps(out, indent=1), flush=True)
    for s in acc.survivors[:20]:
        print("  SURVIVOR", json.dumps(s), flush=True)
    return out


def null_jobs() -> list[tuple[int, tuple]]:
    rng = random.Random(NULL_SAMPLE_SEED)
    sample = []
    for w1 in WIDTHS:
        for up1 in (0, 1):
            n = ORDERS_PER_WIDTH[w1]
            sample += [(w1, up1, o1) for o1 in sorted(rng.sample(range(n), math.ceil(NULL_FRACTION * n)))]
    return [(world, t) for world in range(1, NULL_WORLDS + 1) for t in sample]


def benchmark(affinity: str) -> int:
    """Shuffled text only. Throughput at 14, 20 and 22 workers on the same 66 tasks, plus obs/expected consistency."""
    setup()
    warm()
    tasks = all_tasks()
    sample = random.Random(PREREG["bench_seed"]).sample(tasks, 66)
    print(json.dumps(env_report(0, affinity)), flush=True)
    rows = []
    for workers in (14, 20, 22):
        t0 = time.perf_counter()
        with get_context("fork").Pool(workers, initializer=init_worker, initargs=(affinity,)) as pool:
            res = pool.map(run_task, [(BENCH_WORLD, t, None, None, False, None) for t in sample], chunksize=1)
        wall = time.perf_counter() - t0
        cpu = sum(r["kernel_s"] + r["confirm_s"] for r in res)
        n_trans = sum(r["n_trans"] for r in res)
        proj = len(tasks) / len(sample) * wall
        rows.append((workers, wall, cpu, proj))
        print(f"workers {workers}: {len(sample)} tasks, {n_trans:,} transpositions, wall {wall:.1f} s, "
              f"cpu {cpu:.1f} s ({cpu / len(sample):.2f} s/task), {n_trans * NS / wall:,.0f} systems/s; "
              f"projected full pass {proj / 60:.1f} min wall, {len(tasks) * cpu / len(sample) / 3600:.2f} CPU-hours; "
              f"consistent {sum(int(r['cons'].sum()) for r in res):,}, to reference engine "
              f"{sum(r['n_emit'] for r in res)}, reference seconds {sum(r['confirm_s'] for r in res):.2f}, "
              f"survivors {sum(len(r['survivors']) for r in res)}", flush=True)
    # observed vs expected consistency (bug detector): expected = sum over systems of 26^-checks
    full = [run_task((BENCH_WORLD, t, None, None, True, None)) for t in sample[:4]]
    obs = sum(int(r["cons"].sum()) for r in full)
    hist = sum(r["hist"] for r in full)
    exp = float(sum(hist[:, k].sum() * 26.0 ** -k for k in range(26)))
    print(f"consistency on 4 tasks with full rank accounting: observed {obs:,}, expected {exp:,.1f}, "
          f"ratio {obs / exp:.4f}; systems {int(hist.sum()):,}", flush=True)
    best = min(rows, key=lambda r: r[1])
    print(f"fastest: {best[0]} workers", flush=True)
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = ap.add_mutually_exclusive_group(required=True)
    for m in ("selftest", "benchmark", "run", "null", "report"):
        mode.add_argument("--" + m, action="store_true")
    ap.add_argument("--workers", type=int, default=min(WORKER_CAP, max(1, len(os.sched_getaffinity(0)) - 2)))
    ap.add_argument("--batch-size", type=int, default=1, help="tasks per pool message (a task is 11,824 transpositions)")
    ap.add_argument("--affinity", choices=("auto", "none", "pin"), default="auto", help="auto = none")
    ap.add_argument("--limit", type=int, default=0, help="--run/--null: only the first N jobs (smoke test)")
    vq = ap.add_mutually_exclusive_group()
    vq.add_argument("-v", "--verbose", action="store_true")
    vq.add_argument("-q", "--quiet", action="store_true")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.WARNING if args.quiet else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s", datefmt="%H:%M:%S")
    workers = max(1, min(args.workers, WORKER_CAP))
    affinity = "none" if args.affinity == "auto" else args.affinity
    if args.selftest:
        return 0 if selftest() else 1
    if args.benchmark:
        return benchmark(affinity)
    if args.run or args.null:
        jobs = [(0, t) for t in all_tasks()] if args.run else null_jobs()
        tag = "k4" if args.run else "null"
        if args.limit:
            jobs, tag = jobs[: args.limit], f"{tag}_limit{args.limit}"
        acc = execute(jobs, tag, workers, args.batch_size, affinity, args.quiet)
        out = summarize(acc, tag, len(jobs))
        with open(os.path.join(OUT_DIR, f"{tag}_summary.json"), "w") as fh:
            json.dump({**out, "survivor_records": acc.survivors}, fh, indent=1)
        return 0
    ch = code_hash()
    for tag, n in (("k4", len(all_tasks())), ("null", len(null_jobs()))):
        path = os.path.join(OUT_DIR, f"{tag}.npz")
        if os.path.exists(path):
            summarize(Accumulator.load(path, ch), tag, n)
    return 0


if __name__ == "__main__":
    sys.exit(main())
