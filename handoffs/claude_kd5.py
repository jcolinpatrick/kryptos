#!/usr/bin/env python3
"""Turn 13: table-convention closure of the F1k universe (double keyed columnar, widths 2..7).

Turn 11 (handoffs/claude_kd4.py) closed one way of using the table: Vigenere sign, Kryptos alphabet for text
and key. This script keeps the transpositions, the 849 keyword systems, the cribs and the dictionary, and
changes only how a keyword letter is applied. Every convention below is the linear system

    a(C[j[q]]) - s * b(P[q]) = sigma1 * c1(w1[...]) + sigma2 * c2(w2[...]) - T      (mod 26)

  a, b   index alphabets of ciphertext and plaintext letters (KA = Kryptos alphabet, AZ = standard);
  s      +1 if an even number of layers is Beaufort (C = K - P), -1 if odd;
  sigma  sign of each keyword's contribution; c = the alphabet on which the key letter is read.

Two-keyword systems need a = b (otherwise the two layers do not add). One-keyword systems also get a != b,
which are the mixed-table readings (plaintext on the standard header, ciphertext in the Kryptos body, and the
reverse). Named conventions: 9 mode pairs x 2 text alphabets x 4 key-alphabet pairs = 72 for two keywords,
3 modes x 4 text-alphabet pairs x 2 key alphabets = 24 for one keyword. They reduce to 56 + 24 equation
conventions in 8 consistency classes; one of each was run in turn 11 and is re-run here as a regression.

Engine: the turn 11 kernel, with the dictionary rejection evaluated for four key variants per layer
(alphabet x sign). Everything the kernel cannot reject goes to the UNCHANGED reference engine through a
relabelling: text, cribs and words are mapped letter by letter so that the convention becomes the reference
engine's own KA/Vigenere equations. A survivor must also decrypt 24 of 24 through a separate stage-by-stage
model of the named convention (physical()).

    PYTHONPATH=src python3 -u handoffs/claude_kd5.py --selftest
    PYTHONPATH=src python3 -u handoffs/claude_kd5.py --benchmark            # shuffled text only
    PYTHONPATH=src python3 -u handoffs/claude_kd5.py --run  --workers 22     # carved K4, resumable
    PYTHONPATH=src python3 -u handoffs/claude_kd5.py --null --workers 22     # 20 shuffles x 5% of tasks
    PYTHONPATH=src python3 -u handoffs/claude_kd5.py --report
"""
from __future__ import annotations

import argparse
import hashlib
import itertools
import json
import logging
import os
import random
import string
import sys
import time
from collections import defaultdict
from multiprocessing import get_context
from typing import Any, Optional, Sequence

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import claude_kd4 as B  # noqa: E402  (sets the native-thread environment and the import paths)
import numpy as np  # noqa: E402
from numba import njit  # noqa: E402

from claude_kd4 import (BENCH_WORLD, CRIB_Q, L, N_ORDERS, NS, ORDERS_PER_WIDTH, SYS_N, SYS_P, SYS_PL, SYSTEMS,  # noqa: E402
                        UNIVERSE, WIDTHS, WORKER_CAP, all_tasks, env_report, init_worker, next_perm, null_jobs,
                        one_layer, ref_layer_exists, stage_apply, stage_prepare, task_id, unrank_lex, world_text)
from kryptos.kernel.constants import CRIB_DICT, CT  # noqa: E402
from keydisc import transpo as T  # noqa: E402
from keydisc.cipher import Layer, encrypt_model  # noqa: E402
from keydisc.prereg import FROZEN_PREREG_HASH, KA, KA_IDX, PREREG, build_dictionary, prereg_hash  # noqa: E402
from keydisc.screen import DictIndex, _layer_candidates, screen_one, screen_two  # noqa: E402
from keydisc.solver import build_equations, solve  # noqa: E402
from keydisc.sweep import make_layers, run_sweep, system_str  # noqa: E402
from keydisc.verify_path import verify_survivor  # noqa: E402

LOG = logging.getLogger("kd5")
AZ = string.ascii_uppercase
ALPH = {"KA": KA, "AZ": AZ}
IDX = {name: {ch: i for i, ch in enumerate(alpha)} for name, alpha in ALPH.items()}
N_ONE = int((SYS_N == 1).sum())
assert N_ONE == 69 and bool((SYS_N[:N_ONE] == 1).all()) and bool((SYS_N[N_ONE:] == 2).all())

# Consistency classes: (ciphertext alphabet a, plaintext alphabet b, s, systems in scope)
CLASSES = (("KA", "KA", +1, "all"), ("KA", "KA", -1, "all"), ("AZ", "AZ", +1, "all"), ("AZ", "AZ", -1, "all"),
           ("KA", "AZ", +1, "one"), ("KA", "AZ", -1, "one"), ("AZ", "KA", +1, "one"), ("AZ", "KA", -1, "one"))
NC = len(CLASSES)
# Key variants of one layer: (alphabet the key letter is read on, sigma). Variant id v = 2 * alphabet + (sigma < 0).
VARIANTS = (("KA", +1), ("KA", -1), ("AZ", +1), ("AZ", -1))
MODES = ("V", "VB", "B")                      # C = P + K,  C = P - K,  C = K - P
# Canonical named modes for each equation convention (s, sigma...), layer 1 applied before layer 2.
MODES2 = {(+1, +1, +1): ("V", "V"), (+1, +1, -1): ("V", "VB"), (+1, -1, +1): ("VB", "V"), (+1, -1, -1): ("VB", "VB"),
          (-1, +1, +1): ("B", "V"), (-1, +1, -1): ("B", "VB"), (-1, -1, +1): ("V", "B")}
MODES1 = {(+1, +1): "V", (+1, -1): "VB", (-1, +1): "B"}
OUT_DIR = os.path.join(_HERE, "claude_kd5_out")
KD4_K4 = os.path.join(_HERE, "claude_kd4_out", "k4.npz")
EMIT_CAP = 8192


def class_of_modes(modes: Sequence[str]) -> tuple:
    """(s, sigma1[, sigma2]) of a named mode assignment."""
    if len(modes) == 1:
        return (-1 if modes[0] == "B" else +1, -1 if modes[0] == "VB" else +1)
    m1, m2 = modes
    s = -1 if (m1 == "B") != (m2 == "B") else +1
    return (s, (-1 if m1 == "VB" else +1) * (-1 if m2 == "B" else +1), -1 if m2 == "VB" else +1)


def allow_masks(s: int) -> tuple[int, int]:
    """(4-bit mask of one-layer variants, 16-bit mask of two-layer variant pairs v1 * 4 + v2) realisable at sign s."""
    one = sum(1 << v for v in range(4) if (s, VARIANTS[v][1]) in MODES1)
    two = sum(1 << (v1 * 4 + v2) for v1 in range(4) for v2 in range(4)
              if (s, VARIANTS[v1][1], VARIANTS[v2][1]) in MODES2)
    return one, two


N_CONVENTIONS = sum((bin(allow_masks(s)[0]).count("1") + (bin(allow_masks(s)[1]).count("1") if scope == "all" else 0))
                    for _a, _b, s, scope in CLASSES)
assert N_CONVENTIONS == 80


# ═══════════════════════════════════ compiled kernel ═══════════════════════════════════

@njit(cache=True)
def layer_best(p, base, touched, root, cnt):
    """Size of the largest linked group of this layer's key letters."""
    for x in range(base, base + p):
        if touched[x]:
            cnt[root[x]] = 0
    best = 0
    for x in range(base, base + p):
        if touched[x]:
            cnt[root[x]] += 1
            if cnt[root[x]] > best:
                best = cnt[root[x]]
    return best


@njit(cache=True)
def layer_flags(p, base, sign, need, touched, root, acc, vals2, woff, wcnt, tri_ids2, tri_off2, tri_lookup,
                quad_ids2, quad_off2, quad_lookup, first, cnt, cx, cref, cdel):
    """4-bit mask over key variants: bit v is CLEAR only if no dictionary word of length p, at any rotation, read
    on alphabet v >> 1 with sign (v & 1 ? -1 : +1), satisfies this layer's in-group letter differences.

    Same logic as claude_kd4.layer_has_candidate, with the set-up done once, the index walked per variant, and a
    four-position index (three letter differences) used when the largest group has four or more letters. Every
    listed word is still checked against ALL in-group differences, so the index only chooses what to list."""
    if wcnt[p] == 0:
        return 0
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
        return need
    r0 = r1 = r2 = r3 = -1
    for r in range(p):
        x = base + r
        if touched[x] and root[x] == best_root:
            if r0 < 0:
                r0 = r
            elif r1 < 0:
                r1 = r
            elif r2 < 0:
                r2 = r
            else:
                r3 = r
                break
    use4 = r3 >= 0
    w0 = woff[p]
    flags = 0
    for v in range(4):
        if not (need >> v) & 1:
            continue
        neg = v & 1
        al = v >> 1
        t0 = (sign * acc[base + r0]) % 26
        t1 = (sign * acc[base + r1]) % 26
        t2 = (sign * acc[base + r2]) % 26
        t3 = (sign * acc[base + r3]) % 26 if use4 else 0
        if neg:
            t0, t1, t2, t3 = (26 - t0) % 26, (26 - t1) % 26, (26 - t2) % 26, (26 - t3) % 26
        found = False
        for rho in range(p):
            a, ta = (r0 + rho) % p, t0
            b, tb = (r1 + rho) % p, t1
            c, tc = (r2 + rho) % p, t2
            if use4:
                e, te = (r3 + rho) % p, t3
                if a > b:
                    a, b, ta, tb = b, a, tb, ta
                if c > e:
                    c, e, tc, te = e, c, te, tc
                if a > c:
                    a, c, ta, tc = c, a, tc, ta
                if b > e:
                    b, e, tb, te = e, b, te, tb
                if b > c:
                    b, c, tb, tc = c, b, tc, tb
                t = quad_lookup[p, a, b, c, e]
                key = ((tb - ta) % 26) * 676 + ((tc - ta) % 26) * 26 + (te - ta) % 26
                lo = quad_off2[al, t, key]
                hi = quad_off2[al, t, key + 1]
            else:
                if a > b:
                    a, b, ta, tb = b, a, tb, ta
                if b > c:
                    b, c, tb, tc = c, b, tc, tb
                if a > b:
                    a, b, ta, tb = b, a, tb, ta
                t = tri_lookup[p, a, b, c]
                key = ((tb - ta) % 26) * 26 + (tc - ta) % 26
                lo = tri_off2[al, t, key]
                hi = tri_off2[al, t, key + 1]
            for idx in range(lo, hi):
                wid = quad_ids2[al, idx] if use4 else tri_ids2[al, idx]
                row = w0 + wid * p
                ok = True
                for k in range(ncon):
                    dl = cdel[k]
                    if neg:
                        dl = (26 - dl) % 26
                    if (vals2[al, row + (cx[k] + rho) % p] - vals2[al, row + (cref[k] + rho) % p] - dl) % 26 != 0:
                        ok = False
                        break
                if ok:
                    found = True
                    break
            if found:
                break
        if found:
            flags |= 1 << v
    return flags


@njit(cache=True)
def two_layer_multi(ra, rb, d, n, p1, p2, full_rank, allow, parent, pot, touched, root, acc,
                    vals2, woff, wcnt, tri_ids2, tri_off2, tri_lookup, quad_ids2, quad_off2, quad_lookup,
                    first, cnt, cx, cref, cdel, out):
    """alpha[ra] + beta[rb] = d for every crib (same union-find as turn 11).

    Returns 0 if inconsistent, else 1. out[0] = rank. out[3] = 16-bit mask of variant pairs (v1 * 4 + v2) in
    `allow` that could NOT be rejected."""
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
    out[3] = 0
    if not ok:
        return 0
    for x in range(nn):
        if touched[x]:
            y = x
            s = 0
            while parent[y] != y:
                s += pot[y]
                y = parent[y]
            root[x] = y
            acc[x] = s % 26
    need1 = 0
    need2 = 0
    for v1 in range(4):
        for v2 in range(4):
            if (allow >> (v1 * 4 + v2)) & 1:
                need1 |= 1 << v1
                need2 |= 1 << v2
    # list the cheaper layer first: rows to read ~ rotations x words / index buckets; a layer whose largest
    # group has fewer than three letters cannot reject anything and goes last. The verdict does not depend on order.
    b1 = layer_best(p1, 0, touched, root, cnt)
    b2 = layer_best(p2, p1, touched, root, cnt)
    c1 = p1 * wcnt[p1] // (17576 if b1 >= 4 else 676) if b1 >= 3 else 1 << 60
    c2 = p2 * wcnt[p2] // (17576 if b2 >= 4 else 676) if b2 >= 3 else 1 << 60
    if c1 <= c2:
        f1 = layer_flags(p1, 0, 1, need1, touched, root, acc, vals2, woff, wcnt, tri_ids2, tri_off2, tri_lookup,
                         quad_ids2, quad_off2, quad_lookup, first, cnt, cx, cref, cdel)
        if f1 == 0:
            return 1
        f2 = layer_flags(p2, p1, -1, need2, touched, root, acc, vals2, woff, wcnt, tri_ids2, tri_off2, tri_lookup,
                         quad_ids2, quad_off2, quad_lookup, first, cnt, cx, cref, cdel)
    else:
        f2 = layer_flags(p2, p1, -1, need2, touched, root, acc, vals2, woff, wcnt, tri_ids2, tri_off2, tri_lookup,
                         quad_ids2, quad_off2, quad_lookup, first, cnt, cx, cref, cdel)
        if f2 == 0:
            return 1
        f1 = layer_flags(p1, 0, 1, need1, touched, root, acc, vals2, woff, wcnt, tri_ids2, tri_off2, tri_lookup,
                         quad_ids2, quad_off2, quad_lookup, first, cnt, cx, cref, cdel)
    mask = 0
    for v1 in range(4):
        if (f1 >> v1) & 1:
            for v2 in range(4):
                if (f2 >> v2) & 1 and (allow >> (v1 * 4 + v2)) & 1:
                    mask |= 1 << (v1 * 4 + v2)
    out[3] = mask
    return 1


@njit(cache=True)
def scan_multi(ctk, cq, cp, length, w1, up1, seq1, w2_list, up2_list, sysn, spl, sp, full_rank, allow1, allow2,
               emit_mode, vals2, woff, wcnt, tri_ids2, tri_off2, tri_lookup, quad_ids2, quad_off2, quad_lookup,
               cons, passed, combo, hist, emit):
    """Every stage-2 order for the given stage 1, one consistency class (ctk, cp carry the class).

    cons[cell, system] consistent; passed[cell, system] consistent with at least one variant not rejected;
    combo[k] two-layer systems not rejected at variant pair k. emit rows (w2, up2, rank2, system, mask):
    emit_mode 0 = the not-rejected mask of every system that has one; 1 = the REJECTED mask (audit only)."""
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
                        mask = allow1
                        allow = allow1
                    else:
                        code = two_layer_multi(res[spl[s, 0], sp[s, 0]], res[spl[s, 1], sp[s, 1]], d, n,
                                               sp[s, 0], sp[s, 1], full_rank, allow2, parent, pot, touched, root, acc,
                                               vals2, woff, wcnt, tri_ids2, tri_off2, tri_lookup,
                                               quad_ids2, quad_off2, quad_lookup, first, cnt, cx, cref, cdel, out)
                        mask = out[3]
                        allow = allow2
                    if full_rank:
                        hist[s, n - out[0]] += 1
                    if code:
                        cons[cell, s] += 1
                        if mask:
                            passed[cell, s] += 1
                            if sysn[s] == 2:
                                for k in range(16):
                                    if (mask >> k) & 1:
                                        combo[k] += 1
                        em = mask if emit_mode == 0 else (allow & ~mask)
                        if em:
                            if n_emit < cap:
                                emit[n_emit, 0] = w2
                                emit[n_emit, 1] = up2
                                emit[n_emit, 2] = rank2
                                emit[n_emit, 3] = s
                                emit[n_emit, 4] = em
                            n_emit += 1
                n_trans += 1
                rank2 += 1
                if not next_perm(seq2, w2):
                    break
            cell += 1
    return n_emit, n_trans


# ═══════════════════════════════════ relabelling and indexes ═══════════════════════════════════

def word_table(v: int) -> dict:
    """Translate table sending a word to its relabelled form: KA(w'[i]) = sigma * c(w[i])."""
    alpha, sigma = VARIANTS[v]
    return str.maketrans({ch: KA[(sigma * IDX[alpha][ch]) % 26] for ch in AZ})


def word_back(v: int, relabelled: str) -> str:
    alpha, sigma = VARIANTS[v]
    return "".join(ALPH[alpha][(sigma * KA_IDX[ch]) % 26] for ch in relabelled)


def relabel_text(text: str, cls: int) -> str:
    """KA(text'[i]) = a(text[i])."""
    a = CLASSES[cls][0]
    return "".join(KA[IDX[a][ch]] for ch in text)


def relabel_cribs(cribs: dict[int, str], cls: int) -> dict[int, str]:
    """KA(crib'[q]) = s * b(crib[q])."""
    _a, b, s, _scope = CLASSES[cls]
    return {q: KA[(s * IDX[b][ch]) % 26] for q, ch in cribs.items()}


def plain_back(pt_relabelled: str, cls: int) -> str:
    _a, b, s, _scope = CLASSES[cls]
    return "".join(ALPH[b][(s * KA_IDX[ch]) % 26] for ch in pt_relabelled)


class _Vals:
    def __init__(self, vals: dict):
        self.vals = vals


def build_quads(vals_by_p: dict) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """For lengths 4..15, every position quadruple (i<j<k<l) keyed by three letter differences from position i.

    Returns (word ids grouped by key, offsets[table, 17577], lookup[p, i, j, k, l] -> table)."""
    lookup = np.full((16, 16, 16, 16, 16), -1, dtype=np.int32)
    ids, offs, base, t = [], [], 0, 0
    for p in range(4, B.TRI_MAX_P + 1):
        v = vals_by_p[p].astype(np.int16)
        for i, j, k, m in itertools.combinations(range(p), 4):
            key = (((v[:, j] - v[:, i]) % 26) * 676 + ((v[:, k] - v[:, i]) % 26) * 26 + (v[:, m] - v[:, i]) % 26)
            key = key.astype(np.int16)
            ids.append(np.argsort(key, kind="stable").astype(np.int32))
            row = np.empty(17577, dtype=np.int64)
            row[0] = base
            row[1:] = base + np.cumsum(np.bincount(key, minlength=17576))
            offs.append(row)
            base += len(key)
            lookup[p, i, j, k, m] = t
            t += 1
    return np.concatenate(ids), np.vstack(offs), lookup


_G: dict[str, Any] = {}


def setup(words: Optional[Sequence[str]] = None) -> None:
    """Reference indexes for the four relabelled dictionaries, kernel triple index for both alphabets.

    Built once in the parent; fork workers inherit them."""
    if "eng" in _G and words is None:
        return
    t0 = time.perf_counter()
    if words is None:
        full, motivated = build_dictionary()              # verifies both frozen sha256 values
        assert len(full) == PREREG["dictionary_size"]
        _G["motivated"] = motivated
        words = full
    words = sorted(words)
    eng = []
    for v in range(4):
        e = DictIndex([w.translate(word_table(v)) for w in words])
        e.build_all()
        assert sum(len(x) for x in e.words.values()) == len(words)
        eng.append(e)
    assert all(eng[0].words[p] == [w for w in words if len(w) == p] for p in eng[0].words)
    ka = B.Index(eng[0])
    lut = np.array([IDX["AZ"][ch] for ch in KA], dtype=np.int8)        # KA index -> AZ index of the same letter
    az = B.Index(_Vals({p: lut[v] for p, v in eng[0].vals.items()}))
    assert np.array_equal(ka.woff, az.woff) and np.array_equal(ka.tri_lookup, az.tri_lookup)
    _G["eng"] = eng
    qk = build_quads(eng[0].vals)
    qa = build_quads({p: lut[v] for p, v in eng[0].vals.items()})
    assert np.array_equal(qk[2], qa[2]) and len(qk[0]) == len(qa[0])
    _G["arrays"] = (np.stack([ka.vals, az.vals]), ka.woff, ka.wcnt, np.stack([ka.tri_ids, az.tri_ids]),
                    np.stack([ka.tri_off, az.tri_off]), ka.tri_lookup,
                    np.stack([qk[0], qa[0]]), np.stack([qk[1], qa[1]]), qk[2])
    LOG.info("indexes built in %.1f s: %d words, 4 reference indexes, 2 x %d triple-index and 2 x %d "
             "quadruple-index entries", time.perf_counter() - t0, len(words), len(ka.tri_ids), len(qk[0]))


# ═══════════════════════════════════ stage-by-stage model of a named convention ═══════════════════════════════════

def physical(text: str, m1: Sequence[int], m2: Sequence[int], layers: Sequence[dict], a: str, b: str,
             decrypt: bool = False) -> str:
    """Apply (or undo) the layers and the two stage maps letter by letter.

    layers, in order of application: {"placement", "mode", "word", "rho", "key_alpha", "ind"}. A layer reads its
    input letter on alphabet b and writes its output letter on alphabet a (a == b for two-layer conventions).
    Stage maps are scatter maps: out[m[x]] = in[x]."""
    frames = ("before", "between", "after")
    maps = (m1, m2)
    cur = list(text)
    for f in (range(2, -1, -1) if decrypt else range(3)):
        here = [lay for lay in layers if lay["placement"] == frames[f]]
        for lay in (reversed(here) if decrypt else here):
            w, p = lay["word"], len(lay["word"])
            for x in range(len(cur)):
                k = (IDX[lay["key_alpha"]][w[(x + lay["rho"]) % p]] - lay["ind"]) % 26
                if decrypt:
                    i = IDX[a][cur[x]]
                    o = {"V": i - k, "VB": i + k, "B": k - i}[lay["mode"]]
                    cur[x] = ALPH[b][o % 26]
                else:
                    i = IDX[b][cur[x]]
                    o = {"V": i + k, "VB": i - k, "B": k - i}[lay["mode"]]
                    cur[x] = ALPH[a][o % 26]
        if decrypt and f > 0:
            m = maps[f - 1]
            cur = [cur[m[x]] for x in range(len(cur))]
        elif not decrypt and f < 2:
            m = maps[f]
            nxt = [""] * len(cur)
            for x in range(len(cur)):
                nxt[m[x]] = cur[x]
            cur = nxt
    return "".join(cur)


def named_layers(system: tuple, cls: int, variants: Sequence[int], words: Sequence[str], rhos: Sequence[int],
                 tt: int) -> list[dict]:
    """The canonical named convention of an equation convention, with T carried by layer 1's indicator."""
    s = CLASSES[cls][2]
    sig = tuple(VARIANTS[v][1] for v in variants)
    modes = (MODES1[(s, sig[0])],) if len(system) == 1 else MODES2[(s, sig[0], sig[1])]
    return [{"placement": pl, "mode": modes[i], "word": words[i], "rho": rhos[i], "key_alpha": VARIANTS[variants[i]][0],
             "ind": (sig[0] * tt) % 26 if i == 0 else 0} for i, (pl, _p) in enumerate(system)]


# ═══════════════════════════════════ reference engine on one emitted system ═══════════════════════════════════

def screen_two_mixed(e1: DictIndex, e2: DictIndex, p1: int, p2: int, solved, rotations: bool) -> list[tuple]:
    """keydisc.screen.screen_two with a separate relabelled dictionary per layer (same candidates, same join)."""
    if e1.size(p1) == 0 or e2.size(p2) == 0 or not solved.nodes_a:
        return []
    mem1: dict[int, list] = defaultdict(list)
    mem2: dict[int, list] = defaultdict(list)
    for r, (c, acc) in sorted(solved.nodes_a.items()):
        mem1[c].append((r, acc))
    for r, (c, acc) in sorted(solved.nodes_b.items()):
        mem2[c].append((r, acc))
    cand1 = _layer_candidates(e1, p1, mem1, +1, rotations)
    if not cand1:
        return []
    cand2 = _layer_candidates(e2, p2, mem2, -1, rotations)
    if not cand2:
        return []
    table: dict[tuple, list] = defaultdict(list)
    for k2, rho2, s2 in cand2:
        table[tuple((-(x - s2[0])) % 26 for x in s2)].append((k2, rho2, s2[0]))
    out = []
    for k1, rho1, s1 in cand1:
        for k2, rho2, s20 in table.get(tuple((x - s1[0]) % 26 for x in s1), ()):
            out.append((e1.words[p1][k1], rho1, e2.words[p2][k2], rho2, (s1[0] + s20) % 26))
    return out


def decode_mask(n_layers: int, mask: int) -> list[tuple[int, ...]]:
    if n_layers == 1:
        return [(v,) for v in range(4) if (mask >> v) & 1]
    return [(k >> 2, k & 3) for k in range(16) if (mask >> k) & 1]


def confirm(text: str, cribs: dict[int, str], cls: int, w1: int, up1: int, o1: tuple, w2: int, up2: int, rank2: int,
            s: int, mask: int) -> tuple[bool, list[dict], int]:
    """Reference engine on one system, for every variant (pair) in mask.

    Returns (reference says consistent, survivor records, variant pairs screened)."""
    d1, d2 = ("up" if up1 else "down"), ("up" if up2 else "down")
    o2 = unrank_lex(rank2, w2)
    m1 = T.stage_map(w1, tuple(o1), d1, len(text))
    m2 = T.stage_map(w2, o2, d2, len(text))
    t = T.Trans("F1k", (w1, tuple(o1), d1, w2, o2, d2), T.compose(m1, m2), m1)
    system = SYSTEMS[s]
    text_r, cribs_r = relabel_text(text, cls), relabel_cribs(cribs, cls)
    solved = solve(build_equations(text_r, cribs_r, t, system), len(system))
    if not solved.consistent:
        return False, [], 0
    eng = _G["eng"]
    a, b, sgn, _scope = CLASSES[cls]
    out, n = [], 0
    for variants in decode_mask(len(system), mask):
        n += 1
        if len(system) == 1:
            hits = [((w,), (rho,), tt) for w, rho, tt in
                    screen_one(eng[variants[0]], system[0][1], solved.values, UNIVERSE.rotations)]
        else:
            (pl1, p1), (pl2, p2) = system
            if variants[0] == variants[1]:
                found = screen_two(eng[variants[0]], p1, p2, solved, UNIVERSE.rotations,
                                   symmetric=(pl1 == pl2 and p1 == p2))
            else:
                found = screen_two_mixed(eng[variants[0]], eng[variants[1]], p1, p2, solved, UNIVERSE.rotations)
            hits = [((wa, wb), (ra, rb), tt) for wa, ra, wb, rb, tt in found]
        for words_r, rhos, tt in hits:
            ref = verify_survivor(text_r, cribs_r, "F1k", t.params, make_layers(system, words_r, rhos, tt))
            words = [word_back(v, w) for v, w in zip(variants, words_r)]
            layers = named_layers(system, cls, variants, words, rhos, tt)
            pt = physical(text, m1, m2, layers, a, b, decrypt=True)
            phys_ok = (all(pt[q] == ch for q, ch in cribs.items())
                       and physical(pt, m1, m2, layers, a, b) == text and plain_back(ref["plaintext"], cls) == pt)
            lang_ok, _reason, sc = T.typo_engine().language_gate(pt, sorted(cribs))
            out.append({"class": list(CLASSES[cls][:3]), "params": [w1, list(o1), d1, w2, list(o2), d2],
                        "system": system_str(system), "variants": [list(VARIANTS[v]) for v in variants],
                        "modes": [lay["mode"] for lay in layers], "words": words, "rotations": list(rhos), "T": tt,
                        "rank": solved.rank, "checks": solved.checks, "components": solved.n_components,
                        "verified": bool(ref["ok"] and phys_ok), "reference_ok": bool(ref["ok"]),
                        "physical_ok": bool(phys_ok), "plaintext": pt, "language_pass": bool(lang_ok),
                        "language_mean": sc.get("mean")})
    return True, out, n


def class_arrays(text: str, cls: int) -> tuple:
    a, b, s, scope = CLASSES[cls]
    ctk = np.array([IDX[a][c] for c in text], dtype=np.int64)
    cp = np.array([(s * IDX[b][CRIB_DICT[int(q)]]) % 26 for q in CRIB_Q], dtype=np.int64)
    ns = NS if scope == "all" else N_ONE
    allow1, allow2 = allow_masks(s)
    return ctk, cp, ns, allow1, allow2


def kernel_scan(text: str, cls: int, task: tuple[int, int, int], w2_list: Optional[Sequence[int]],
                up2_list: Optional[Sequence[int]], full_rank: bool, emit_mode: int = 0) -> dict[str, Any]:
    """Kernel only, one (class, stage-1 descriptor). emit rows are (w2, up2, rank2, system, mask)."""
    w1, up1, o1i = task
    w2s = np.array(w2_list if w2_list else WIDTHS, dtype=np.int64)
    ups = np.array(up2_list if up2_list else (0, 1), dtype=np.int64)
    ctk, cp, ns, allow1, allow2 = class_arrays(text, cls)
    cap = EMIT_CAP
    while True:
        cons = np.zeros((len(w2s) * len(ups), NS), dtype=np.int64)
        passed = np.zeros_like(cons)
        combo = np.zeros(16, dtype=np.int64)
        hist = np.zeros((NS, 26), dtype=np.int64)
        emit = np.zeros((cap, 5), dtype=np.int64)
        n_emit, n_trans = scan_multi(ctk, CRIB_Q, cp, L, w1, bool(up1), np.array(unrank_lex(o1i, w1), dtype=np.int64),
                                     w2s, ups, SYS_N[:ns], SYS_PL[:ns], SYS_P[:ns], bool(full_rank), allow1, allow2,
                                     emit_mode, *_G["arrays"], cons, passed, combo, hist, emit)
        if n_emit <= cap:
            break
        cap = int(n_emit)
    return {"cons": cons, "passed": passed, "combo": combo, "hist": hist, "emit": emit[:n_emit].tolist(),
            "n_trans": int(n_trans), "n_systems": int(n_trans) * ns}


def run_task(args: tuple) -> dict[str, Any]:
    """One (world, class, stage-1 descriptor). Optional restriction to some (w2, up2), full-rank accounting."""
    world, cls, task, w2_list, up2_list, full_rank, text_override = args
    w1, up1, o1i = task
    text = text_override if text_override is not None else world_text(world)
    cribs = dict(CRIB_DICT)
    o1 = unrank_lex(o1i, w1)
    t0 = time.perf_counter()
    k = kernel_scan(text, cls, task, w2_list, up2_list, full_rank)
    t1 = time.perf_counter()
    survivors, engine_disagree, n_screened = [], 0, 0
    for w2, up2, rank2, s, mask in k["emit"]:
        okay, found, n = confirm(text, cribs, cls, w1, up1, o1, w2, up2, rank2, s, mask)
        engine_disagree += not okay
        n_screened += n
        survivors.extend(found)
    return {"world": world, "cls": cls, "task": task, "n_trans": k["n_trans"], "n_systems": k["n_systems"],
            "cons": k["cons"], "passed": k["passed"], "combo": k["combo"], "hist": k["hist"] if full_rank else None,
            "n_emit": len(k["emit"]), "n_screened": n_screened, "engine_disagree": engine_disagree,
            "survivors": survivors, "kernel_s": t1 - t0, "confirm_s": time.perf_counter() - t1}


def rejected_systems(world: int, cls: int, task: tuple[int, int, int], w2_list: Sequence[int]) -> list[list[int]]:
    """Audit only: (w2, up2, rank2, system, REJECTED mask) for every consistent system with a rejected variant pair."""
    return kernel_scan(world_text(world), cls, task, w2_list, None, False, emit_mode=1)["emit"]


def is_twin(s: int) -> bool:
    """Two keywords, same placement, same period: no constraint inside either keyword once consistent."""
    system = SYSTEMS[s]
    return len(system) == 2 and system[0] == system[1]


def warm() -> None:
    """Compile in the parent so forked workers start hot."""
    run_task((BENCH_WORLD, 0, (2, 0, 0), (2,), (0,), False, None))
    run_task((BENCH_WORLD, 4, (2, 0, 0), (2,), (0,), False, None))


# ═══════════════════════════════════ gates ═══════════════════════════════════

def all_named() -> list[tuple]:
    """Every named convention: (n_layers, a, b, modes, key alphabets). 72 two-keyword + 24 one-keyword."""
    out = []
    for alpha in ("KA", "AZ"):
        for modes in itertools.product(MODES, repeat=2):
            for keys in itertools.product(("KA", "AZ"), repeat=2):
                out.append((2, alpha, alpha, modes, keys))
    for a, b in itertools.product(("KA", "AZ"), repeat=2):
        for mode in MODES:
            for key in ("KA", "AZ"):
                out.append((1, a, b, (mode,), (key,)))
    return out


def selftest() -> bool:
    ok = True
    rng = random.Random(13120401)

    def check(name: str, cond: bool, detail: str = "") -> None:
        nonlocal ok
        ok &= bool(cond)
        print(f"  [{'PASS' if cond else 'FAIL'}] {name} {detail}", flush=True)

    check("frozen preregistration block hashes to the committed value", prereg_hash() == FROZEN_PREREG_HASH)
    setup()
    eng = _G["eng"]
    arrays = _G["arrays"]
    warm()
    ident = tuple(range(L))

    # G1. the stage-by-stage model against oracles that are not mine
    from kryptos.kernel.transforms import vigenere as KV
    from kryptos.kernel.transforms.quagmire import quagmire_encrypt
    import importlib.util
    spec = importlib.util.spec_from_file_location("panel_cribs", os.path.join(B._ROOT, "kryptosbot", "panel_cribs.py"))
    pc = importlib.util.module_from_spec(spec)
    sys.modules["panel_cribs"] = pc
    spec.loader.exec_module(pc)
    bad = 0
    for _ in range(300):
        pt = "".join(rng.choice(AZ) for _ in range(L))
        word = rng.choice(eng[0].words[rng.randint(3, 12)])
        for mode, fn in (("V", KV.vig_encrypt), ("VB", KV.varbeau_encrypt), ("B", KV.beau_encrypt)):
            want = "".join(AZ[fn(IDX["AZ"][ch], IDX["AZ"][word[i % len(word)]])] for i, ch in enumerate(pt))
            lay = [{"placement": "before", "mode": mode, "word": word, "rho": 0, "key_alpha": "AZ", "ind": 0}]
            got = physical(pt, ident, ident, lay, "AZ", "AZ")
            bad += got != want or physical(got, ident, ident, lay, "AZ", "AZ", decrypt=True) != pt
        for a, b in itertools.product(("KA", "AZ"), repeat=2):      # the four table types, key read on the CT alphabet
            want = quagmire_encrypt(pt, word, indicator=ALPH[a][0], ct_alphabet_keyword="KRYPTOS" if a == "KA" else "",
                                    pt_alphabet_keyword="KRYPTOS" if b == "KA" else "")
            lay = [{"placement": "after", "mode": "V", "word": word, "rho": 0, "key_alpha": a, "ind": 0}]
            bad += physical(pt, ident, ident, lay, a, b) != want
    check("stage-by-stage model == kernel Vigenere / Beaufort / variant Beaufort and == kernel Quagmire I-IV shapes",
          bad == 0, f"300 texts x 7 oracles, mismatches={bad}")
    k1 = [{"placement": "before", "mode": "V", "word": "PALIMPSEST", "rho": 0, "key_alpha": "KA", "ind": 0}]
    k2 = [{"placement": "before", "mode": "V", "word": "ABSCISSA", "rho": 0, "key_alpha": "KA", "ind": 0}]
    i1, i2 = tuple(range(len(pc._K1_CT))), tuple(range(len(pc._K2_CT)))
    g1 = physical(pc._K1_CT, i1, i1, k1, "KA", "KA", decrypt=True)
    g2 = physical(pc._K2_CT, i2, i2, k2, "KA", "KA", decrypt=True)
    n1 = sum(x == y for x, y in zip(g1, pc._K1_PT))
    n2 = sum(x == y for x, y in zip(g2, pc._K2_PT))
    check("stage-by-stage model decrypts K1 with PALIMPSEST and K2 with ABSCISSA", n1 >= len(g1) - 1 and n2 >= len(g2) - 4,
          f"K1 {n1}/{len(g1)} K2 {n2}/{len(g2)} letters equal to the repo plaintexts")
    bad = 0
    for _ in range(200):                                           # base convention == the reference model, with stages
        w1, w2 = rng.choice(WIDTHS), rng.choice(WIDTHS)
        m1 = T.stage_map(w1, tuple(rng.sample(range(w1), w1)), rng.choice(("up", "down")), L)
        m2 = T.stage_map(w2, tuple(rng.sample(range(w2), w2)), rng.choice(("up", "down")), L)
        system = rng.choice(SYSTEMS)
        lays = [Layer(rng.choice(eng[0].words[p]), pl, phase=rng.randrange(p), indicator=rng.choice(KA)) for pl, p in system]
        pt = "".join(rng.choice(AZ) for _ in range(L))
        mine = [{"placement": lay.placement, "mode": "V", "word": lay.word, "rho": lay.phase, "key_alpha": "KA",
                 "ind": KA_IDX[lay.indicator]} for lay in lays]
        bad += physical(pt, m1, m2, mine, "KA", "KA") != encrypt_model(pt, T.compose(m1, m2), m1, lays)
    check("stage-by-stage model == reference encrypt_model for the turn 11 convention, 200 random routes", bad == 0,
          f"mismatches={bad}")

    # G2. class 0, variant pair (KA+, KA+) reproduces the turn 11 kernel exactly on whole shuffled tasks
    bad = n_cmp = 0
    for task in ((3, 1, 4), (5, 0, 77), (6, 1, 500)):
        new = run_task((BENCH_WORLD, 0, task, (3, 5, 6), None, False, None))
        B._G["index"] = B._G.get("index") or B.Index(eng[0])
        old = B.run_task((BENCH_WORLD, task, (3, 5, 6), None, False, None))
        n_cmp += old["cons"].size
        bad += not np.array_equal(new["cons"], old["cons"])
        bad += int(new["combo"][0]) != int(old["passed"][:, N_ONE:].sum())
        bad += len(new["survivors"]) + len(old["survivors"]) + new["engine_disagree"]
    check("class 0 consistent counts and (KA+, KA+) not-rejected counts == turn 11 kernel on 3 whole tasks",
          bad == 0, f"cells compared={n_cmp} mismatches={bad}")

    # G3. consistent counts per class == the unchanged reference engine run on the relabelled text
    bad = total = n_sur = 0
    for cls in range(NC):
        ns = NS if CLASSES[cls][3] == "all" else N_ONE
        text = world_text(BENCH_WORLD)
        w1, up1, o1i = (4, cls % 2, 5 + cls)
        res = run_task((BENCH_WORLD, cls, (w1, up1, o1i), (3, 4), (0, 1), False, None))
        for ci, (w2, up2) in enumerate(itertools.product((3, 4), (0, 1))):
            ref = run_sweep(relabel_text(text, cls), relabel_cribs(dict(CRIB_DICT), cls), UNIVERSE, eng[0],
                            _G["motivated"],
                            T.iter_f1k_block(L, w1, "up" if up1 else "down", o1i, w2, "up" if up2 else "down"))
            by_sys = defaultdict(int)
            for cid, cell in ref["cells"].items():
                by_sys[cid.rsplit("|", 1)[1]] += cell["n_consistent_raw"]
            for s in range(ns):
                total += 1
                bad += by_sys[system_str(SYSTEMS[s])] != int(res["cons"][ci, s])
            n_sur += len(ref["survivors"])
        bad += res["engine_disagree"] + len(res["survivors"])
    check("kernel consistent counts == reference engine on relabelled text, 8 classes x 4 cells", bad == 0,
          f"(cell, system) compared={total} mismatches={bad} reference survivors={n_sur}")

    # G4. variant flags against the reference layer candidates on the relabelled dictionaries
    sc = [np.zeros(64, dtype=np.int64) for _ in range(10)]
    out = np.zeros(4, dtype=np.int64)
    unsound = inexact = n_cons = n_bits = n_exact = n_pos = n_same = 0
    for trial in range(6000):
        p1, p2 = rng.randint(3, 15), rng.randint(3, 15)
        n = rng.randint(5, 14)
        ra = [rng.randrange(p1) for _ in range(n)]
        rb = [rng.randrange(p2) for _ in range(n)]
        allow = allow_masks(rng.choice((+1, -1)))[1]
        planted = None
        if trial % 3 == 0:                                   # planted word pair under a random variant pair
            v1, v2 = rng.randrange(4), rng.randrange(4)
            wa, wb = rng.choice(eng[v1].words[p1]), rng.choice(eng[v2].words[p2])     # relabelled words
            r1, r2, tt = rng.randrange(p1), rng.randrange(p2), rng.randrange(26)
            d = [(KA_IDX[wa[(x + r1) % p1]] + KA_IDX[wb[(y + r2) % p2]] - tt) % 26 for x, y in zip(ra, rb)]
            planted = v1 * 4 + v2
        else:
            al, be = [rng.randrange(26) for _ in range(p1)], [rng.randrange(26) for _ in range(p2)]
            d = [(al[x] + be[y]) % 26 for x, y in zip(ra, rb)]
        code = two_layer_multi(np.array(ra), np.array(rb), np.array(d), n, p1, p2, False, allow, sc[0], sc[1], sc[2],
                               sc[3], sc[4], *arrays, sc[5], sc[6], sc[7], sc[8], sc[9], out)
        mask = int(out[3])
        solved = solve(list(zip(ra, rb, d)), 2)
        if not solved.consistent or code == 0:
            unsound += solved.consistent != (code != 0)
            continue
        n_cons += 1
        mem1, mem2 = defaultdict(list), defaultdict(list)
        for r, (c, a_) in sorted(solved.nodes_a.items()):
            mem1[c].append((r, a_))
        for r, (c, a_) in sorted(solved.nodes_b.items()):
            mem2[c].append((r, a_))
        has1 = [ref_layer_exists(eng[v], p1, mem1, +1) for v in range(4)]
        has2 = [ref_layer_exists(eng[v], p2, mem2, -1) for v in range(4)]
        if trial < 400 and sum(len(v) - 1 for v in mem1.values()) >= 4 and sum(len(v) - 1 for v in mem2.values()) >= 4:
            n_same += 1
            for v in range(4):
                unsound += has1[v] != bool(_layer_candidates(eng[v], p1, mem1, +1, True))
                unsound += has2[v] != bool(_layer_candidates(eng[v], p2, mem2, -1, True))
        exact = max(len(v) for v in mem1.values()) >= 3 and max(len(v) for v in mem2.values()) >= 3
        if planted is not None and (allow >> planted) & 1:
            unsound += not (mask >> planted) & 1
        for k in range(16):
            if not (allow >> k) & 1:
                unsound += (mask >> k) & 1                    # never report a pair outside the allowed set
                continue
            n_bits += 1
            ref_pass = has1[k >> 2] and has2[k & 3]
            n_pos += ref_pass
            unsound += ref_pass and not (mask >> k) & 1       # a true candidate pair was rejected
            if exact:
                n_exact += 1
                inexact += ref_pass != bool((mask >> k) & 1)
    check("variant rejection never drops a pair the reference keeps (6,000 reduced-crib systems, all variant pairs)",
          unsound == 0, f"consistent={n_cons} variant pairs={n_bits} reference-pass={n_pos} unsound={unsound} "
          f"cross-checked against _layer_candidates={n_same}")
    check("where both layers have a 3-letter group, kernel verdict == reference, per variant pair", inexact == 0,
          f"compared={n_exact} mismatches={inexact}")

    # G5. whole shuffled tasks: a sample of kernel-rejected (system, variant pair), re-decided by the reference
    n_rej = n_checked = wrong = 0
    t0 = time.perf_counter()
    text = world_text(BENCH_WORLD)
    for cls, task, w2l in ((0, (6, 1, 311), (5, 6)), (1, (7, 0, 4021), (4, 7)), (2, (5, 1, 40), (7,)),
                           (3, (7, 1, 2222), (6,))):
        rej = rejected_systems(BENCH_WORLD, cls, task, w2l)
        n_rej += sum(bin(r[4]).count("1") for r in rej)
        for w2, up2, rank2, si, mask in rng.sample(rej, min(120, len(rej))):
            okay, found, n = confirm(text, dict(CRIB_DICT), cls, task[0], task[1], unrank_lex(task[2], task[0]),
                                     w2, up2, rank2, si, mask)
            n_checked += n
            wrong += (not okay) or bool(found)
    check("kernel-rejected variant pairs: the reference engine agrees they are consistent and finds no word pair",
          wrong == 0 and n_checked > 0, f"rejected pairs={n_rej} re-decided={n_checked} wrong={wrong} "
          f"({time.perf_counter() - t0:.0f} s)")

    # G5b. the two-dictionary join against brute force on toy dictionaries (includes twin systems)
    toy = rng.sample(sorted(w for ws in eng[0].words.values() for w in ws if len(w) <= 6), 120) + ["AAA", "KKKK"]
    toy_eng = [DictIndex([w.translate(word_table(v)) for w in toy]) for v in range(4)]
    bad = n_hits = n_cases = 0
    for trial in range(240):
        v1, v2 = rng.randrange(4), rng.randrange(4)
        p1 = rng.choice(sorted(toy_eng[v1].words))
        p2 = p1 if trial % 4 == 0 else rng.choice(sorted(toy_eng[v2].words))
        n = rng.randint(3, 9)
        if trial % 4 == 0:
            ra = [rng.randrange(p1) for _ in range(n)]
            rb = list(ra)                                    # twin: same key index on both layers
        else:
            ra, rb = [rng.randrange(p1) for _ in range(n)], [rng.randrange(p2) for _ in range(n)]
        wa, wb = rng.choice(toy_eng[v1].words[p1]), rng.choice(toy_eng[v2].words[p2])
        r1, r2, tt = rng.randrange(p1), rng.randrange(p2), rng.randrange(26)
        eqs = [(x, y, (KA_IDX[wa[(x + r1) % p1]] + KA_IDX[wb[(y + r2) % p2]] - tt) % 26) for x, y in zip(ra, rb)]
        solved = solve(eqs, 2)
        got = sorted(screen_two_mixed(toy_eng[v1], toy_eng[v2], p1, p2, solved, True))
        brute = []
        for u1 in toy_eng[v1].words[p1]:
            for s1 in range(p1):
                for u2 in toy_eng[v2].words[p2]:
                    for s2 in range(p2):
                        ts = {(KA_IDX[u1[(x + s1) % p1]] + KA_IDX[u2[(y + s2) % p2]] - dd) % 26 for x, y, dd in eqs}
                        if len(ts) == 1:
                            brute.append((u1, s1, u2, s2, ts.pop()))
        n_cases += 1
        n_hits += len(brute)
        bad += got != sorted(brute) or (wa, r1, wb, r2, tt) not in got
        if v1 == v2:
            bad += got != sorted(screen_two(toy_eng[v1], p1, p2, solved, True, symmetric=False))
    check("two-dictionary join == brute force on toy dictionaries, and == screen_two when both variants agree",
          bad == 0, f"cases={n_cases} word pairs found={n_hits} mismatches={bad}")

    # G6. every named convention planted and recovered end to end through run_task
    fails, cats = [], defaultdict(int)
    named = all_named()
    redraws = 0
    for n_layers, a, b, modes, keys in named:
        cls_sig = class_of_modes(modes)
        cls = next(i for i, (ca, cb, cs, scope) in enumerate(CLASSES)
                   if (ca, cb, cs) == (a, b, cls_sig[0]) and (scope == "all" or n_layers == 1))
        while True:
            if n_layers == 1:
                system = rng.choice([s for s in SYSTEMS if len(s) == 1 and s[0][1] >= 16])
            else:
                system = rng.choice([s for s in SYSTEMS if len(s) == 2 and s[0] != s[1]])
            w1, w2 = rng.choice(WIDTHS[1:]), rng.choice(WIDTHS[1:5])
            up1, up2 = rng.randrange(2), rng.randrange(2)
            o1i, r2 = rng.randrange(ORDERS_PER_WIDTH[w1]), rng.randrange(ORDERS_PER_WIDTH[w2])
            o1, o2 = unrank_lex(o1i, w1), unrank_lex(r2, w2)
            d1, d2 = ("up" if up1 else "down"), ("up" if up2 else "down")
            m1, m2 = T.stage_map(w1, o1, d1, L), T.stage_map(w2, o2, d2, L)
            layers = [{"placement": pl, "mode": modes[i], "word": rng.choice(eng[0].words[p]), "rho": rng.randrange(p),
                       "key_alpha": keys[i], "ind": rng.randrange(26)} for i, (pl, p) in enumerate(system)]
            pt = [rng.choice("ETAOINSHRDLUCMFWYPGB") for _ in range(L)]
            for q, ch in CRIB_DICT.items():
                pt[q] = ch
            text = physical("".join(pt), m1, m2, layers, a, b)
            # a planted text that also satisfies a twin system makes the reference list every word pair of that
            # period for 16 variant pairs (minutes); redraw. Chance twins need a consistent one-keyword system of
            # period 15 or less, which turn 11 saw 0 times in 139,806,976 transpositions.
            if not any(is_twin(r[3]) for r in kernel_scan(text, cls, (w1, up1, o1i), (w2,), (up2,), False)["emit"]):
                break
            redraws += 1
        res = run_task((0, cls, (w1, up1, o1i), (w2,), (up2,), False, text))
        variants = [[keys[i], cls_sig[1 + i]] for i in range(n_layers)]
        tt = sum(cls_sig[1 + i] * lay["ind"] for i, lay in enumerate(layers)) % 26
        want = sorted((lay["word"], lay["rho"], tuple(v)) for lay, v in zip(layers, variants))
        hit = [r for r in res["survivors"]
               if r["params"] == [w1, list(o1), d1, w2, list(o2), d2] and r["system"] == system_str(system)
               and sorted((w, rho, tuple(v)) for w, rho, v in zip(r["words"], r["rotations"], r["variants"])) == want
               and r["T"] == tt and r["verified"] and r["plaintext"] == "".join(pt)]
        cats[f"{n_layers} keyword"] += 1
        cats["T != 0"] += tt != 0
        cats["rotated key"] += any(lay["rho"] for lay in layers)
        cats["period 3 or 4"] += any(p in (3, 4) for _pl, p in system)
        for pl, _p in system:
            cats["placement " + pl] += 1
        if not hit or res["engine_disagree"]:
            fails.append((a, b, modes, keys, system_str(system), len(res["survivors"])))
    need = ("1 keyword", "2 keyword", "T != 0", "rotated key", "period 3 or 4", "placement before", "placement between",
            "placement after")
    check("every named convention planted, recovered with the right words, rotations, variants, T and all 97 letters",
          not fails, f"{len(named) - len(fails)}/{len(named)} fails={fails[:3]} redrawn for a twin system={redraws}")
    check("plants cover every category", len(named) == 96 and all(cats[k] > 0 for k in need),
          str({k: cats[k] for k in need}))

    # G7. determinism
    x = run_task((BENCH_WORLD, 3, (3, 1, 4), None, None, False, None))
    y = run_task((BENCH_WORLD, 3, (3, 1, 4), None, None, False, None))
    check("same task twice gives identical counts", np.array_equal(x["cons"], y["cons"])
          and np.array_equal(x["passed"], y["passed"]) and np.array_equal(x["combo"], y["combo"])
          and x["n_emit"] == y["n_emit"] and x["n_trans"] == N_ORDERS * 2, f"transpositions per task={x['n_trans']}")
    print("SELFTEST", "PASS" if ok else "FAIL", flush=True)
    return ok


# ═══════════════════════════════════ execution ═══════════════════════════════════

class Accumulator:
    """Integer sums, order-independent. cons/passed[class, w1, up1, w2, up2, system]; combo[class, variant pair]."""

    FIELDS = ("n_trans", "n_systems", "n_emit", "n_screened", "engine_disagree")

    def __init__(self) -> None:
        self.cons = np.zeros((NC, 6, 2, 6, 2, NS), dtype=np.int64)
        self.passed = np.zeros_like(self.cons)
        self.combo = np.zeros((NC, 16), dtype=np.int64)
        self.done: set[str] = set()
        self.stat = {k: [0] * NC for k in self.FIELDS}
        self.kernel_s = [0.0] * NC
        self.confirm_s = [0.0] * NC
        self.survivors: list[dict] = []

    def add(self, key: str, res: dict[str, Any]) -> None:
        w1, up1, _ = res["task"]
        c = res["cls"]
        self.cons[c, w1 - 2, up1] += res["cons"].reshape(6, 2, NS)
        self.passed[c, w1 - 2, up1] += res["passed"].reshape(6, 2, NS)
        self.combo[c] += res["combo"]
        self.done.add(key)
        for k in self.FIELDS:
            self.stat[k][c] += res[k]
        self.kernel_s[c] += res["kernel_s"]
        self.confirm_s[c] += res["confirm_s"]
        self.survivors.extend({**s, "world": res["world"]} for s in res["survivors"])

    def save(self, path: str, meta: dict[str, Any]) -> None:
        tmp = path + ".tmp.npz"
        np.savez_compressed(tmp, cons=self.cons, passed=self.passed, combo=self.combo, done=np.array(sorted(self.done)),
                            meta=json.dumps({**meta, "stat": self.stat, "kernel_s": self.kernel_s,
                                             "confirm_s": self.confirm_s, "survivors": self.survivors}))
        os.replace(tmp, path)

    @classmethod
    def load(cls, path: str, code: str) -> "Accumulator":
        acc = cls()
        if not os.path.exists(path):
            return acc
        z = np.load(path, allow_pickle=False)
        meta = json.loads(str(z["meta"]))
        if meta.get("code_sha256") != code:
            raise SystemExit(f"checkpoint {path} was written by different code; move it aside to start over")
        acc.cons, acc.passed, acc.combo = z["cons"], z["passed"], z["combo"]
        acc.done = set(z["done"].tolist())
        acc.stat, acc.kernel_s, acc.confirm_s = meta["stat"], meta["kernel_s"], meta["confirm_s"]
        acc.survivors = meta["survivors"]
        return acc


def code_hash() -> str:
    h = hashlib.sha256()
    for path in (os.path.abspath(__file__), os.path.abspath(B.__file__)):
        h.update(open(path, "rb").read())
    return h.hexdigest()


def job_key(world: int, cls: int, task: tuple) -> str:
    return f"{world}|{cls}|{task_id(task)}"


def execute(jobs: list[tuple], tag: str, workers: int, batch: int, affinity: str, quiet: bool = False) -> Accumulator:
    """jobs = [(world, class, task)]. Checkpointed every 400 jobs or 60 s and on Ctrl-C; a re-run resumes."""
    os.makedirs(OUT_DIR, exist_ok=True)
    ck = os.path.join(OUT_DIR, f"{tag}.npz")
    ch = code_hash()
    acc = Accumulator.load(ck, ch)
    meta = {"tag": tag, "code_sha256": ch, "prereg_hash": prereg_hash(), "env": env_report(workers, affinity),
            "dictionary_sha256": PREREG["dictionary_sha256"], "classes": [list(c) for c in CLASSES]}
    todo = [(w, c, t, None, None, False, None) for w, c, t in jobs if job_key(w, c, t) not in acc.done]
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
            acc.add(job_key(res["world"], res["cls"], res["task"]), res)
            if res["survivors"]:
                LOG.warning("SURVIVOR(S) in world %d class %d task %s: %d", res["world"], res["cls"],
                            task_id(res["task"]), len(res["survivors"]))
            now = time.perf_counter()
            if n % 400 == 0 or now - last > 60:
                acc.save(ck, meta)
                last = now
                if not quiet:
                    rate = n / (now - t0)
                    LOG.info("%s: %d/%d jobs, %.2f jobs/s, class %d, emitted %d, screened %d, survivors %d", tag, n,
                             len(todo), rate, res["cls"], sum(acc.stat["n_emit"]), sum(acc.stat["n_screened"]),
                             len(acc.survivors))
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


def k4_jobs() -> list[tuple]:
    return [(0, c, t) for c in range(NC) for t in all_tasks()]


def null_jobs5() -> list[tuple]:
    """The turn 11 null sample (20 frozen shuffles x stratified 5% of stage-1 orders), every class."""
    return [(world, c, t) for c in range(NC) for world, t in null_jobs()]


def summarize(acc: Accumulator, label: str, jobs: list[tuple]) -> dict[str, Any]:
    per = []
    for c, (a, b, s, scope) in enumerate(CLASSES):
        expect = sum(1 for _w, cc, _t in jobs if cc == c)
        done = sum(1 for k in acc.done if k.split("|")[1] == str(c))
        allow1, allow2 = allow_masks(s)
        per.append({"class": c, "ct_alphabet": a, "pt_alphabet": b, "s": s, "systems_in_scope": scope,
                    "equation_conventions": bin(allow1).count("1") + (bin(allow2).count("1") if scope == "all" else 0),
                    "jobs_done": done, "jobs_expected": expect, "transpositions": acc.stat["n_trans"][c],
                    "systems": acc.stat["n_systems"][c], "consistent": int(acc.cons[c].sum()),
                    "consistent_one_keyword": int(acc.cons[c][..., :N_ONE].sum()),
                    "two_keyword_not_rejected_any_variant": int(acc.passed[c][..., N_ONE:].sum()),
                    "two_keyword_not_rejected_by_variant_pair": {
                        f"{VARIANTS[k >> 2][0]}{'+' if VARIANTS[k >> 2][1] > 0 else '-'},"
                        f"{VARIANTS[k & 3][0]}{'+' if VARIANTS[k & 3][1] > 0 else '-'}": int(acc.combo[c, k])
                        for k in range(16) if (allow2 >> k) & 1 and scope == "all"},
                    "systems_sent_to_reference": acc.stat["n_emit"][c],
                    "variant_screens_by_reference": acc.stat["n_screened"][c],
                    "reference_disagreed_on_consistency": acc.stat["engine_disagree"][c],
                    "kernel_cpu_s": round(acc.kernel_s[c], 1), "reference_cpu_s": round(acc.confirm_s[c], 1)})
    out = {"label": label, "jobs_done": len(acc.done), "jobs_expected": len(jobs),
           "systems": sum(acc.stat["n_systems"]),
           "system_conventions": sum(
               p["transpositions"] * (N_ONE * bin(allow_masks(p["s"])[0]).count("1")
                                      + ((NS - N_ONE) * bin(allow_masks(p["s"])[1]).count("1")
                                         if p["systems_in_scope"] == "all" else 0)) for p in per),
           "consistent": int(acc.cons.sum()), "systems_sent_to_reference": sum(acc.stat["n_emit"]),
           "variant_screens_by_reference": sum(acc.stat["n_screened"]),
           "reference_disagreed_on_consistency": sum(acc.stat["engine_disagree"]),
           "survivors": len(acc.survivors), "verified_survivors": sum(bool(s["verified"]) for s in acc.survivors),
           "kernel_cpu_s": round(sum(acc.kernel_s), 1), "reference_cpu_s": round(sum(acc.confirm_s), 1),
           "per_class": per}
    if label == "k4" and os.path.exists(KD4_K4):
        old = np.load(KD4_K4, allow_pickle=False)
        full = len(acc.done) == len(jobs)
        out["regression_vs_turn_11"] = {
            "class_0_complete": full,
            "class_0_consistent_array_equals_turn_11": bool(np.array_equal(acc.cons[0], old["cons"])),
            "class_0_KA+KA+_not_rejected": int(acc.combo[0, 0]),
            "turn_11_two_keyword_not_rejected": int(old["passed"][..., N_ONE:].sum()),
            "class_0_width_2_to_4_slice_sha256": hashlib.sha256(acc.cons[0][0:3].astype("<i8").tobytes()).hexdigest()}
    print(json.dumps(out, indent=1), flush=True)
    for s in acc.survivors[:20]:
        print("  SURVIVOR", json.dumps(s), flush=True)
    return out


def benchmark(affinity: str) -> int:
    """Shuffled text only. Throughput at 14, 20 and 22 workers on the same sample; per-class cost; obs/expected."""
    setup()
    warm()
    tasks = all_tasks()
    sample = random.Random(PREREG["bench_seed"]).sample(tasks, 22)
    print(json.dumps(env_report(0, affinity)), flush=True)
    jobs = [(BENCH_WORLD, c, t, None, None, False, None) for c in range(NC) for t in sample]
    rows = []
    for workers in (14, 20, 22):
        t0 = time.perf_counter()
        with get_context("fork").Pool(workers, initializer=init_worker, initargs=(affinity,)) as pool:
            res = pool.map(run_task, jobs, chunksize=1)
        wall = time.perf_counter() - t0
        cpu = sum(r["kernel_s"] + r["confirm_s"] for r in res)
        n_sys = sum(r["n_systems"] for r in res)
        proj = len(tasks) / len(sample) * wall
        rows.append((workers, wall))
        print(f"workers {workers}: {len(jobs)} jobs ({len(sample)} tasks x {NC} classes), {n_sys:,} systems, "
              f"wall {wall:.1f} s, cpu {cpu:.1f} s, {n_sys / wall:,.0f} systems/s; projected full pass "
              f"{proj / 60:.1f} min wall, {len(tasks) * cpu / len(sample) / 3600:.1f} CPU-hours; "
              f"to reference {sum(r['n_emit'] for r in res)} systems / {sum(r['n_screened'] for r in res)} variant "
              f"screens, reference seconds {sum(r['confirm_s'] for r in res):.1f}, "
              f"survivors {sum(len(r['survivors']) for r in res)}", flush=True)
        if workers == 22:
            for c in range(NC):
                rc = [r for r in res if r["cls"] == c]
                print(f"  class {c} {CLASSES[c]}: kernel {sum(r['kernel_s'] for r in rc) / len(rc):.2f} s/task, "
                      f"reference {sum(r['confirm_s'] for r in rc) / len(rc):.3f} s/task, consistent "
                      f"{sum(int(r['cons'].sum()) for r in rc):,}, not rejected two-keyword "
                      f"{sum(int(r['passed'][:, N_ONE:].sum()) for r in rc):,}", flush=True)
    for c in (1, 2):
        full = [run_task((BENCH_WORLD, c, t, None, None, True, None)) for t in sample[:2]]
        obs = sum(int(r["cons"].sum()) for r in full)
        hist = sum(r["hist"] for r in full)
        exp = float(sum(hist[:, k].sum() * 26.0 ** -k for k in range(26)))
        print(f"class {c}: consistency on 2 tasks with full rank accounting: observed {obs:,}, expected {exp:,.1f}, "
              f"ratio {obs / exp:.4f}", flush=True)
    print(f"fastest: {min(rows, key=lambda r: r[1])[0]} workers", flush=True)
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = ap.add_mutually_exclusive_group(required=True)
    for m in ("selftest", "benchmark", "run", "null", "report"):
        mode.add_argument("--" + m, action="store_true")
    ap.add_argument("--workers", type=int, default=min(WORKER_CAP, max(1, len(os.sched_getaffinity(0)) - 2)))
    ap.add_argument("--batch-size", type=int, default=1, help="jobs per pool message (a job is 11,824 transpositions)")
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
        jobs = k4_jobs() if args.run else null_jobs5()
        tag = "k4" if args.run else "null"
        if args.limit:
            jobs, tag = jobs[: args.limit], f"{tag}_limit{args.limit}"
        acc = execute(jobs, tag, workers, args.batch_size, affinity, args.quiet)
        out = summarize(acc, tag, jobs)
        with open(os.path.join(OUT_DIR, f"{tag}_summary.json"), "w") as fh:
            json.dump({**out, "survivor_records": acc.survivors}, fh, indent=1)
        return 0
    ch = code_hash()
    for tag, jobs in (("k4", k4_jobs()), ("null", null_jobs5())):
        path = os.path.join(OUT_DIR, f"{tag}.npz")
        if os.path.exists(path):
            summarize(Accumulator.load(path, ch), tag, jobs)
    return 0


if __name__ == "__main__":
    sys.exit(main())
