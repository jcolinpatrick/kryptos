#!/usr/bin/env python3
"""Turn 15: co-linear K4, key = sum of two dictionary keywords (+ optional progressive slope), one alphabet secret.

No transposition: carved letter i encrypts plaintext letter i. The keystream is

    k_i = a*i + s1*c1(w1[(i + r1) mod p1]) + s2*c2(w2[(i + r2) mod p2])      (mod 26)

  w1, w2  words of the frozen E-KEYDISC-01 dictionary D, lengths 3..25, every rotation r;
  c       alphabet on which a key letter is read (AZ or KA); s = +1 or -1; a = 0..25.
  The one-keyword case (w2 absent) is run as its own tier.

Two frames, each with the text numbered on AZ or on KA:

  M   num(C_i) = pi(P_i) + k_i     pi ANY one-to-one map (secret plaintext alphabet)
  D   C_i = sigma(num(P_i) + k_i)  sigma ANY one-to-one map (secret cipher alphabet)

Two crib positions with the same plaintext letter (M) or the same cipher letter (D) give one equation on k that does
not involve the secret map: 11 equations in M, 10 in D on K4. Because every sign pair and every slope is enumerated,
the forms C = pi(P) - k, C = k - pi(P), sigma(P - k) and sigma(k - P) are the same set of tests.

Engine: exact meet in the middle. Every (word, rotation, key alphabet) is reduced to its vector of key differences on
the equation pairs, packed into one integer; all vectors go into one hash table; for every vector, sign pair and slope
the complement is looked up. Every hit is re-derived in plain Python from the words (all 24 crib letters), checked for
a one-to-one secret map, and read: the letters the cribs do not fix are completed by a fixed hill-climb and the
97-letter plaintext is scored on quadgrams (statistic Z, threshold frozen in the preregistration before the K4 run).

    PYTHONPATH=src python3 -u handoffs/claude_cl2k.py --selftest
    PYTHONPATH=src python3 -u handoffs/claude_cl2k.py --calibrate            # plants and constructed chance fits
    PYTHONPATH=src python3 -u handoffs/claude_cl2k.py --benchmark            # shuffled text only
    PYTHONPATH=src python3 -u handoffs/claude_cl2k.py --run --workers 22     # K4 (AZ, KA) + 20 null numberings
    PYTHONPATH=src python3 -u handoffs/claude_cl2k.py --report
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import logging
import os
import platform
import random
import signal
import string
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
from keydisc.prereg import FROZEN_PREREG_HASH, KA, PREREG, build_dictionary, prereg_hash  # noqa: E402

LOG = logging.getLogger("cl2k")
AZ = string.ascii_uppercase
L = len(CT)
KEY_ALPHABETS = (AZ, KA)                      # c = 0 (AZ), 1 (KA)
KEY_ALPHABET_NAMES = ("AZ", "KA")
FRAMES = ("M", "D")
P_MIN, P_MAX = 3, 25
SLOPES = 26
NULL_WORLDS = PREREG["null_shuffles"]         # 20; null numbering n = random.Random(n - 1).sample(AZ, 26)
BENCH_SEED = PREREG["bench_seed"]             # 1000003; benchmark and calibration never touch K4
WORKER_CAP = 22
MAX_KEY_EQ = 12                               # equations packed in the hash key (5 bits each); the rest are re-checked
MULT = -7046029254386353131                   # 0x9E3779B97F4A7C15 as int64
OUT_DIR = os.path.join(_HERE, "claude_cl2k_out")
PREREG_FILE = os.path.join(_HERE, "claude_cl2k_prereg.md")
CALIB_FILE = os.path.join(OUT_DIR, "calibration.json")
CLIMB_RESTARTS = 40
CLIMB_SEED = 20261204
Z_THRESHOLD_KEY = "z_threshold"               # read from calibration.json, which the preregistration hashes


# ═══════════════════════════════════ compiled kernel ═══════════════════════════════════

@njit(cache=True)
def build_keys(wflat, woff, wlen, cvals, pi, pj, nk, out):
    """Packed key-difference vector of every (key alphabet, word, rotation). Entry id = c * R + woff[word] + rotation."""
    total = wflat.shape[0]
    for c in range(2):
        for w in range(woff.shape[0]):
            p = wlen[w]
            o = woff[w]
            for rho in range(p):
                key = 0
                for e in range(nk):
                    d = (cvals[c, wflat[o + (pj[e] + rho) % p]] - cvals[c, wflat[o + (pi[e] + rho) % p]]) % 26
                    key |= d << (5 * e)
                out[c * total + o + rho] = key


@njit(cache=True)
def table_build(ukeys, tkeys, tvals, shift, mask):
    for g in range(ukeys.shape[0]):
        key = ukeys[g]
        h = ((key * MULT) >> shift) & mask
        while tkeys[h] != -1:
            h = (h + 1) & mask
        tkeys[h] = key
        tvals[h] = g


@njit(cache=True)
def table_get(key, tkeys, tvals, shift, mask):
    h = ((key * MULT) >> shift) & mask
    while True:
        k = tkeys[h]
        if k == key:
            return tvals[h]
        if k == -1:
            return -1
        h = (h + 1) & mask


@njit(cache=True)
def probe(ukeys, lo, hi, nk, tgt, tkeys, tvals, shift, mask, out):
    """For groups lo..hi-1, every slope and sign pair: is the complement vector in the table?

    Condition s1 * d1 + s2 * d2 = tgt[a] on the nk packed equations. out rows (g1, g2, a, sign index);
    sign index 0 (+,+), 1 (+,-), 2 (-,+), 3 (-,-). Returns the number of hits (may exceed the capacity)."""
    cap = out.shape[0]
    n = 0
    d = np.zeros(MAX_KEY_EQ, dtype=np.int64)
    for g in range(lo, hi):
        key = ukeys[g]
        for e in range(nk):
            d[e] = (key >> (5 * e)) & 31
        for a in range(SLOPES):
            for si in range(4):
                s1 = 1 if si < 2 else -1
                s2 = 1 if si % 2 == 0 else -1
                need = 0
                for e in range(nk):
                    need |= ((s2 * (tgt[a, e] - s1 * d[e])) % 26) << (5 * e)
                g2 = table_get(need, tkeys, tvals, shift, mask)
                if g2 >= 0:
                    if n < cap:
                        out[n, 0] = g
                        out[n, 1] = g2
                        out[n, 2] = a
                        out[n, 3] = si
                    n += 1
    return n


@njit(cache=True)
def _score(slot, sub, outmap, assign, quad, pt):
    n = slot.shape[0]
    for i in range(n):
        pt[i] = outmap[(assign[slot[i]] - sub[i]) % 26]
    tot = 0.0
    for i in range(n - 3):
        tot += quad[((pt[i] * 26 + pt[i + 1]) * 26 + pt[i + 2]) * 26 + pt[i + 3]]
    return tot


@njit(cache=True)
def climb(slot, sub, outmap, assign0, free_slots, quad, restarts, seed):
    """Best total quadgram log10 over assignments of the free values to the free slots (pairwise-swap hill-climb)."""
    np.random.seed(seed)
    n = slot.shape[0]
    nf = free_slots.shape[0]
    pt = np.zeros(n, dtype=np.int64)
    assign = assign0.copy()
    best_assign = assign0.copy()
    best = _score(slot, sub, outmap, assign, quad, pt)
    if nf < 2:
        return best, best_assign
    vals = np.zeros(nf, dtype=np.int64)
    for j in range(nf):
        vals[j] = assign0[free_slots[j]]
    for _r in range(restarts):
        perm = np.random.permutation(nf)
        for j in range(nf):
            assign[free_slots[j]] = vals[perm[j]]
        cur = _score(slot, sub, outmap, assign, quad, pt)
        improved = True
        while improved:
            improved = False
            for x in range(nf - 1):
                for y in range(x + 1, nf):
                    fx, fy = free_slots[x], free_slots[y]
                    assign[fx], assign[fy] = assign[fy], assign[fx]
                    sc = _score(slot, sub, outmap, assign, quad, pt)
                    if sc > cur + 1e-9:
                        cur = sc
                        improved = True
                    else:
                        assign[fx], assign[fy] = assign[fy], assign[fx]
        if cur > best:
            best = cur
            best_assign[:] = assign
    return best, best_assign


# ═══════════════════════════════════ dictionary and tables ═══════════════════════════════════

_G: dict[str, Any] = {}


def setup(words: Optional[Sequence[str]] = None) -> None:
    """Word arrays (frozen dictionary unless a toy list is given) and the quadgram table."""
    if words is None:
        if prereg_hash() != FROZEN_PREREG_HASH:
            raise SystemExit("frozen preregistration hash mismatch")
        full, _motivated = build_dictionary()          # verifies the dictionary sha256
        words = full
    ws = sorted(w for w in words if P_MIN <= len(w) <= P_MAX)
    wlen = np.array([len(w) for w in ws], dtype=np.int64)
    woff = np.concatenate(([0], np.cumsum(wlen)[:-1])).astype(np.int64)
    wflat = np.frombuffer("".join(ws).encode(), dtype=np.uint8).astype(np.int64) - 65
    cvals = np.array([[alpha.index(ch) for ch in AZ] for alpha in KEY_ALPHABETS], dtype=np.int64)
    for stale in [k for k in _G if isinstance(k, tuple)]:
        del _G[stale]
    _G.update(words=ws, wlen=wlen, woff=woff, wflat=wflat, cvals=cvals, total=int(wflat.shape[0]), tables={})
    if "quad" not in _G:
        sc = T.typo_engine()._scorer()
        quad = np.full(26 ** 4, sc._floor, dtype=np.float64)
        for gram, lp in sc.log_probs.items():
            if len(gram) == 4 and gram.isalpha() and gram.isupper():
                i = ((ord(gram[0]) - 65) * 26 + ord(gram[1]) - 65) * 26 + ord(gram[2]) - 65
                quad[i * 26 + ord(gram[3]) - 65] = lp
        _G["quad"] = quad


def equations(frame: str, text: str, cribs: dict[int, str], num: str) -> tuple[list[tuple[int, int]], list[int]]:
    """Pairs (q0, q) and right-hand sides: k[q] - k[q0] = rhs, free of the secret map."""
    idx = {ch: i for i, ch in enumerate(num)}
    groups: dict[str, list[int]] = defaultdict(list)
    for q in sorted(cribs):
        groups[cribs[q] if frame == "M" else text[q]].append(q)
    pairs, rhs = [], []
    for key in sorted(groups, key=lambda g: groups[g][0]):
        qs = groups[key]
        for q in qs[1:]:
            pairs.append((qs[0], q))
            if frame == "M":
                rhs.append((idx[text[q]] - idx[text[qs[0]]]) % 26)
            else:
                rhs.append((idx[cribs[qs[0]]] - idx[cribs[q]]) % 26)
    return pairs, rhs


def get_table(pairs: Sequence[tuple[int, int]]) -> dict[str, Any]:
    """Hash table of all key-difference vectors for one set of equation pairs (cached; at most two kept)."""
    key = tuple(pairs)
    tabs = _G["tables"]
    if key in tabs:
        return tabs[key]
    t0 = time.perf_counter()
    nk = min(len(pairs), MAX_KEY_EQ)
    pi = np.array([p[0] for p in pairs[:nk]] + [0], dtype=np.int64)
    pj = np.array([p[1] for p in pairs[:nk]] + [0], dtype=np.int64)
    keys = np.zeros(2 * _G["total"], dtype=np.int64)
    build_keys(_G["wflat"], _G["woff"], _G["wlen"], _G["cvals"], pi, pj, nk, keys)
    order = np.argsort(keys, kind="stable")
    sk = keys[order]
    starts = np.flatnonzero(np.concatenate(([True], sk[1:] != sk[:-1])))
    ukeys = np.ascontiguousarray(sk[starts])
    goff = np.concatenate((starts, [sk.shape[0]])).astype(np.int64)
    bits = max(8, int(np.ceil(np.log2(max(2, ukeys.shape[0]) * 2.2))))
    tkeys = np.full(1 << bits, -1, dtype=np.int64)
    tvals = np.zeros(1 << bits, dtype=np.int32)
    table_build(ukeys, tkeys, tvals, 64 - bits, (1 << bits) - 1)
    tab = {"nk": nk, "order": order, "ukeys": ukeys, "goff": goff, "tkeys": tkeys, "tvals": tvals,
           "shift": 64 - bits, "mask": (1 << bits) - 1, "entries": int(keys.shape[0]), "groups": int(ukeys.shape[0]),
           "build_s": time.perf_counter() - t0}
    while len(tabs) >= 2:
        tabs.pop(next(iter(tabs)))
    tabs[key] = tab
    return tab


def entry(eid: int) -> tuple[int, str, int]:
    """(key alphabet index, word, rotation) of an entry id."""
    c, pos = divmod(int(eid), _G["total"])
    w = int(np.searchsorted(_G["woff"], pos, side="right")) - 1
    return c, _G["words"][w], pos - int(_G["woff"][w])


def targets(pairs: Sequence[tuple[int, int]], rhs: Sequence[int], nk: int) -> np.ndarray:
    tgt = np.zeros((SLOPES, MAX_KEY_EQ), dtype=np.int64)
    for a in range(SLOPES):
        for e in range(nk):
            tgt[a, e] = (rhs[e] - a * (pairs[e][1] - pairs[e][0])) % 26
    return tgt


# ═══════════════════════════════════ plain-Python model (independent of the kernel) ═══════════════════════════════════

def keystream(sol: dict[str, Any], n: int = L) -> list[int]:
    """k_i for i < n. sol: slope a, layers [(key alphabet name, sign, word, rotation), ...] (one or two)."""
    out = []
    for i in range(n):
        k = sol["a"] * i
        for cname, s, w, rho in sol["layers"]:
            k += s * KEY_ALPHABETS[KEY_ALPHABET_NAMES.index(cname)].index(w[(i + rho) % len(w)])
        out.append(k % 26)
    return out


def encrypt(frame: str, plaintext: str, num: str, sol: dict[str, Any], secret: Sequence[int]) -> str:
    """Forward model. secret[x] = pi(letter with AZ index x) in M; sigma(value x) as an AZ index in D."""
    k = keystream(sol, len(plaintext))
    idx = {ch: i for i, ch in enumerate(num)}
    out = []
    for i, ch in enumerate(plaintext):
        if frame == "M":
            out.append(num[(secret[ord(ch) - 65] + k[i]) % 26])
        else:
            out.append(AZ[secret[(idx[ch] + k[i]) % 26]])
    return "".join(out)


def evaluate(frame: str, text: str, cribs: dict[int, str], num: str, sol: dict[str, Any]) -> dict[str, Any]:
    """Re-derive one solution from its words: consistent on all 24 crib letters, one-to-one, decoded, scored."""
    k = keystream(sol, len(text))
    idx = {ch: i for i, ch in enumerate(num)}
    known: dict[Any, int] = {}
    consistent = True
    for q in sorted(cribs):
        if frame == "M":
            slot, v = cribs[q], (idx[text[q]] - k[q]) % 26          # pi(P) = num(C) - k
        else:
            slot, v = text[q], (idx[cribs[q]] + k[q]) % 26          # sigma^-1(C) = num(P) + k
        if known.setdefault(slot, v) != v:
            consistent = False
    res: dict[str, Any] = {"consistent": consistent, "one_to_one": False}
    if not consistent:
        return res
    res["one_to_one"] = len(set(known.values())) == len(known)
    if not res["one_to_one"]:
        return res
    n = len(text)
    if frame == "M":
        slot_arr = np.array([(idx[text[i]] - k[i]) % 26 for i in range(n)], dtype=np.int64)   # x_i = pi(P_i)
        sub = np.zeros(n, dtype=np.int64)
        outmap = np.arange(26, dtype=np.int64)
        fixed = {v: ord(letter) - 65 for letter, v in known.items()}                           # value -> letter
        free_slots = [x for x in range(26) if x not in fixed]
        free_vals = [x for x in range(26) if x not in set(fixed.values())]
    else:
        slot_arr = np.array([ord(ch) - 65 for ch in text], dtype=np.int64)                     # cipher letter
        sub = np.array(k, dtype=np.int64)
        outmap = np.array([ord(ch) - 65 for ch in num], dtype=np.int64)
        fixed = {ord(letter) - 65: v for letter, v in known.items()}                           # cipher letter -> value
        free_slots = [x for x in range(26) if x not in fixed]
        free_vals = [x for x in range(26) if x not in set(fixed.values())]
    assign0 = np.zeros(26, dtype=np.int64)
    for s, v in fixed.items():
        assign0[s] = v
    for s, v in zip(free_slots, free_vals):
        assign0[s] = v
    fs = np.array(free_slots, dtype=np.int64)
    best, best_assign = climb(slot_arr, sub, outmap, assign0, fs, _G["quad"], CLIMB_RESTARTS, CLIMB_SEED)
    fixed_set = set(fixed)
    partial = "".join(AZ[outmap[(assign0[slot_arr[i]] - sub[i]) % 26]] if int(slot_arr[i]) in fixed_set else "?"
                      for i in range(n))
    full = "".join(AZ[outmap[(best_assign[slot_arr[i]] - sub[i]) % 26]] for i in range(n))
    res["cribs_ok"] = all(partial[q] == ch for q, ch in cribs.items())
    lang_ok, _why, sc = T.typo_engine().language_gate(partial, sorted(cribs))
    res.update(partial=partial, completed=full, z=float(best) / (n - 3), determined=sum(ch != "?" for ch in partial),
               gate_pass=bool(lang_ok), gate_chars=int(sc["n_chars"]), gate_mean=sc["mean"])
    return res


def canonical(sol: dict[str, Any]) -> tuple:
    return (sol["a"], tuple(sorted(tuple(layer) for layer in sol["layers"])))


# ═══════════════════════════════════ one cell = (frame, text, numbering) ═══════════════════════════════════

def _probe_job(args: tuple) -> tuple[list, float]:
    pairs, tgt, lo, hi = args
    tab = _G["tables"][tuple(pairs)]
    t0 = time.process_time()
    cap = 4096
    while True:
        out = np.zeros((cap, 4), dtype=np.int64)
        n = probe(tab["ukeys"], lo, hi, tab["nk"], tgt, tab["tkeys"], tab["tvals"], tab["shift"], tab["mask"], out)
        if n <= cap:
            break
        cap = int(n)
    return out[:n].tolist(), time.process_time() - t0


def init_worker(affinity: str) -> None:
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    if affinity == "pin" and hasattr(os, "sched_setaffinity"):
        cpus = sorted(os.sched_getaffinity(0))
        ident = get_context("fork").current_process()._identity
        os.sched_setaffinity(0, {cpus[(ident[0] - 1) % len(cpus)] if ident else cpus[0]})


MAX_EXPAND = 2_000_000


def solve_cells(frame: str, text: str, cribs: dict[int, str], nums: dict[str, str], workers: int, batch: int,
                affinity: str, done: Optional[dict[str, Any]] = None, save=None) -> dict[str, Any]:
    """All numberings of one (frame, text): shared table (the equation pairs do not depend on the numbering)."""
    done = done if done is not None else {}
    pairs0, _ = equations(frame, text, cribs, AZ)
    tab = get_table(pairs0)
    todo = [label for label in nums if label not in done]
    if not todo:
        return done
    ngroups = tab["groups"]
    pool = get_context("fork").Pool(workers, initializer=init_worker, initargs=(affinity,)) if workers > 1 else None
    try:
        for label in todo:
            num = nums[label]
            pairs, rhs = equations(frame, text, cribs, num)
            assert pairs == pairs0
            tgt = targets(pairs, rhs, tab["nk"])
            t0 = time.perf_counter()
            jobs = [(tuple(pairs), tgt, lo, min(lo + batch, ngroups)) for lo in range(0, ngroups, batch)]
            results = pool.imap_unordered(_probe_job, jobs) if pool else map(_probe_job, jobs)
            hits, cpu = [], 0.0
            for rows, c in results:
                hits.extend(rows)
                cpu += c
            done[label] = finish_cell(frame, text, cribs, num, label, pairs, rhs, tab, hits)
            done[label].update(probe_wall_s=time.perf_counter() - t0, probe_cpu_s=cpu, table_build_s=tab["build_s"])
            LOG.info("%s %s: %d equations, %d two-keyword and %d one-keyword solutions, %d one-to-one, %d promoted "
                     "(%.1f s)", frame, label, len(pairs), done[label]["two_keyword_solutions"],
                     done[label]["one_keyword_solutions"], done[label]["one_to_one"], done[label]["promoted"],
                     time.perf_counter() - t0)
            if save:
                save(done)
    except BaseException:
        if pool:
            pool.terminate()
        raise
    if pool:
        pool.close()
        pool.join()
    return done


def finish_cell(frame: str, text: str, cribs: dict[int, str], num: str, label: str, pairs, rhs, tab,
                hits: list) -> dict[str, Any]:
    """Expand table hits to word pairs, add the one-keyword tier, re-derive every solution in plain Python."""
    order, goff, nk = tab["order"], tab["goff"], tab["nk"]
    signs = ((1, 1), (1, -1), (-1, 1), (-1, -1))
    sols: dict[tuple, dict[str, Any]] = {}
    raw_rows = len(hits)
    expand = sum(int(goff[g1 + 1] - goff[g1]) * int(goff[g2 + 1] - goff[g2]) for g1, g2, _a, _si in hits)
    if expand > MAX_EXPAND:
        raise SystemExit(f"{frame} {label}: {expand} word pairs to expand; raise MAX_EXPAND deliberately")
    for g1, g2, a, si in hits:
        s1, s2 = signs[si]
        for e1 in order[goff[g1]:goff[g1 + 1]]:
            c1, w1, r1 = entry(e1)
            for e2 in order[goff[g2]:goff[g2 + 1]]:
                c2, w2, r2 = entry(e2)
                sol = {"a": int(a), "layers": sorted([(KEY_ALPHABET_NAMES[c1], s1, w1, r1),
                                                      (KEY_ALPHABET_NAMES[c2], s2, w2, r2)])}
                sols.setdefault(canonical(sol), sol)
    # one-keyword tier: s * d = tgt[a]
    tgt = targets(pairs, rhs, nk)
    one: dict[tuple, dict[str, Any]] = {}
    for a in range(SLOPES):
        for s in (1, -1):
            need = 0
            for e in range(nk):
                need |= int((s * tgt[a, e]) % 26) << (5 * e)
            g = table_get(need, tab["tkeys"], tab["tvals"], tab["shift"], tab["mask"])
            if g >= 0:
                for e1 in order[goff[g]:goff[g + 1]]:
                    c1, w1, r1 = entry(e1)
                    sol = {"a": a, "layers": [(KEY_ALPHABET_NAMES[c1], s, w1, r1)]}
                    one.setdefault(canonical(sol), sol)
    records, n_two, n_one, n_inj, n_prom = [], 0, 0, 0, 0
    thr = z_threshold()
    if len(sols) + len(one) > 20000:
        LOG.warning("%s %s: %d solutions to re-derive and read (a short-period key fits; every split of it into "
                    "two words is a solution)", frame, label, len(sols) + len(one))
    for tier, group in (("two", sols), ("one", one)):
        for key in sorted(group):
            sol = group[key]
            ev = evaluate(frame, text, cribs, num, sol)
            if not ev["consistent"]:
                if len(pairs) <= MAX_KEY_EQ:
                    raise AssertionError(f"kernel hit fails the plain-Python model: {frame} {label} {sol}")
                continue                                   # only possible when equations beyond MAX_KEY_EQ exist
            n_two += tier == "two"
            n_one += tier == "one"
            rec = {"tier": tier, "a": sol["a"], "layers": [list(x) for x in sol["layers"]], "one_to_one": ev["one_to_one"]}
            if ev["one_to_one"]:
                n_inj += 1
                promoted = bool(thr is not None and ev["z"] >= thr and ev["cribs_ok"])
                n_prom += promoted
                rec.update(z=ev["z"], promoted=promoted, cribs_ok=ev["cribs_ok"], determined=ev["determined"],
                           partial=ev["partial"], completed=ev["completed"], gate_pass=ev["gate_pass"],
                           gate_chars=ev["gate_chars"], gate_mean=ev["gate_mean"])
            records.append(rec)
    return {"frame": frame, "numbering": label, "alphabet": num, "equations": len(pairs), "pairs": [list(p) for p in pairs],
            "rhs": list(rhs), "table_entries": tab["entries"], "table_groups": tab["groups"], "table_hit_rows": raw_rows,
            "two_keyword_solutions": n_two, "one_keyword_solutions": n_one, "one_to_one": n_inj, "promoted": n_prom,
            "z_threshold": thr, "solutions": records}


def z_threshold() -> Optional[float]:
    if "thr" not in _G:
        _G["thr"] = json.load(open(CALIB_FILE))[Z_THRESHOLD_KEY] if os.path.exists(CALIB_FILE) else None
    return _G["thr"]


def universe_counts() -> dict[str, int]:
    n = 2 * 2 * _G["total"]                                  # signed (key alphabet, word, rotation)
    return {"words": len(_G["words"]), "word_rotations": _G["total"], "signed_keys": n,
            "two_keyword_configs_per_cell": n * (n + 1) // 2 * SLOPES, "one_keyword_configs_per_cell": n * SLOPES}


# ═══════════════════════════════════ worlds, plants, constructed chance fits ═══════════════════════════════════

def null_numbering(n: int) -> str:
    """Null world n in 1..20: a random numbering of the 26 letters replaces AZ / KA for the text (frozen seeds 0-19)."""
    return "".join(random.Random(n - 1).sample(AZ, 26))


def bench_text() -> str:
    letters = list(CT)
    random.Random(BENCH_SEED).shuffle(letters)
    return "".join(letters)


def english_windows() -> list[str]:
    spec = importlib.util.spec_from_file_location("panel_cribs_cl2k", os.path.join(_ROOT, "kryptosbot", "panel_cribs.py"))
    pc = importlib.util.module_from_spec(spec)
    sys.modules["panel_cribs_cl2k"] = pc
    spec.loader.exec_module(pc)
    out = []
    for src in (pc._K2_PT, pc._K3_PT):
        src = "".join(ch for ch in src.upper() if ch.isalpha())
        out += [src[i:i + L] for i in range(0, len(src) - L + 1)]
    return out


def paste_cribs(pt: str) -> str:
    s = list(pt)
    for q, ch in CRIB_DICT.items():
        s[q] = ch
    return "".join(s)


def random_solution(rng: random.Random, n_layers: int = 2, min_len: int = P_MIN) -> dict[str, Any]:
    """Random member of the family. min_len > P_MIN also forces distinct word lengths (see the plant gate)."""
    ws = _G["words"] if min_len <= P_MIN else _G.setdefault(("long", min_len), [w for w in _G["words"] if len(w) >= min_len])
    layers: list[tuple] = []
    while len(layers) < n_layers:
        w = rng.choice(ws)
        if min_len > P_MIN and any(len(w) == len(x[2]) for x in layers):
            continue
        layers.append((rng.choice(KEY_ALPHABET_NAMES), rng.choice((1, -1)), w, rng.randrange(len(w))))
    return {"a": rng.randrange(SLOPES), "layers": layers}


def plant(rng: random.Random, frame: str, num: str, n_layers: int = 2, min_len: int = P_MIN) -> tuple[str, str, dict[str, Any]]:
    """(ciphertext, plaintext, solution): English window with the cribs pasted, random secret alphabet."""
    pt = paste_cribs(rng.choice(_G.setdefault("english", english_windows())))
    sol = random_solution(rng, n_layers, min_len)
    secret = rng.sample(range(26), 26)
    return encrypt(frame, pt, num, sol, secret), pt, sol


def chance_fit(rng: random.Random, frame: str, num: str) -> tuple[str, dict[str, Any]]:
    """A solution that fits the cribs by construction and nothing else: random key, random one-to-one secret map,
    crib letters enciphered with them, every other ciphertext letter drawn from K4's non-crib letters."""
    sol = random_solution(rng)
    secret = rng.sample(range(26), 26)
    filler = [CT[i] for i in range(L) if i not in CRIB_DICT]
    rng.shuffle(filler)
    pt = paste_cribs("A" * L)
    ct = list(encrypt(frame, pt, num, sol, secret))
    it = iter(filler)
    for i in range(L):
        if i not in CRIB_DICT:
            ct[i] = next(it)
    return "".join(ct), sol


def calibrate(n: int = 2000) -> int:
    """Z of planted truths and of constructed chance fits; writes calibration.json with the frozen threshold."""
    setup()
    rng = random.Random(BENCH_SEED)
    cribs = dict(CRIB_DICT)
    out: dict[str, Any] = {"n_per_cell": n, "seed": BENCH_SEED, "climb_restarts": CLIMB_RESTARTS, "cells": {}}
    all_truth, all_chance = [], []
    for frame in FRAMES:
        for label, num in (("AZ", AZ), ("KA", KA)):
            truth, chance, exact, gate_t, gate_c = [], [], 0, 0, 0
            for _ in range(n):
                ct, pt, sol = plant(rng, frame, num)
                ev = evaluate(frame, ct, cribs, num, sol)
                assert ev["consistent"] and ev["one_to_one"] and ev["cribs_ok"]
                assert all(a == b or a == "?" for a, b in zip(ev["partial"], pt))
                truth.append(ev["z"])
                exact += ev["completed"] == pt
                gate_t += ev["gate_pass"]
                ct, sol = chance_fit(rng, frame, num)
                ev = evaluate(frame, ct, cribs, num, sol)
                assert ev["consistent"] and ev["one_to_one"] and ev["cribs_ok"]
                chance.append(ev["z"])
                gate_c += ev["gate_pass"]
            truth.sort()
            chance.sort()
            out["cells"][f"{frame}_{label}"] = {
                "truth_min": truth[0], "truth_p01": truth[n // 100], "truth_median": truth[n // 2], "truth_max": truth[-1],
                "chance_min": chance[0], "chance_median": chance[n // 2], "chance_p99": chance[-(n // 100) - 1],
                "chance_max": chance[-1], "truth_completed_exactly": exact, "truth_frozen_gate_pass": gate_t,
                "chance_frozen_gate_pass": gate_c}
            all_truth += truth
            all_chance += chance
            print(f"{frame}_{label}: truth Z min {truth[0]:.3f} median {truth[n // 2]:.3f}; chance Z median "
                  f"{chance[n // 2]:.3f} max {chance[-1]:.3f}; completed exactly {exact}/{n}; frozen gate passes "
                  f"truth {gate_t}/{n}, chance {gate_c}/{n}", flush=True)
    lo, hi = max(all_chance), min(all_truth)
    out["chance_max"], out["truth_min"], out["separated"] = lo, hi, bool(hi > lo)
    out[Z_THRESHOLD_KEY] = (lo + hi) / 2 if hi > lo else None
    if hi > lo:
        out["truth_above_threshold"] = sum(z >= out[Z_THRESHOLD_KEY] for z in all_truth)
        out["chance_above_threshold"] = sum(z >= out[Z_THRESHOLD_KEY] for z in all_chance)
    os.makedirs(OUT_DIR, exist_ok=True)
    with open(CALIB_FILE, "w") as fh:
        json.dump(out, fh, indent=1)
    print(f"chance max {lo:.4f}, truth min {hi:.4f}, separated {hi > lo}, threshold {out[Z_THRESHOLD_KEY]}")
    return 0 if hi > lo else 1


# ═══════════════════════════════════ gates ═══════════════════════════════════

def brute(frame: str, text: str, cribs: dict[int, str], num: str, words: Sequence[str]) -> tuple[set, set]:
    """Every one- and two-keyword solution by direct enumeration, straight from the definition (toy lists only)."""
    idx = {ch: i for i, ch in enumerate(num)}
    qs = sorted(cribs)

    slots = [cribs[q] if frame == "M" else text[q] for q in qs]
    base = [idx[text[q]] if frame == "M" else idx[cribs[q]] for q in qs]
    sgn = -1 if frame == "M" else 1

    def fits(k: list[int]) -> bool:                      # k on the crib positions only
        known: dict[str, int] = {}
        for j, slot in enumerate(slots):
            if known.setdefault(slot, (base[j] + sgn * k[j]) % 26) != (base[j] + sgn * k[j]) % 26:
                return False
        return True

    keys = [(cn, s, w, r) for cn in KEY_ALPHABET_NAMES for s in (1, -1) for w in words for r in range(len(w))]
    streams = {}
    for key in keys:
        full = keystream({"a": 0, "layers": [key]})
        streams[key] = [full[q] for q in qs]
    one, two = set(), set()
    for a in range(SLOPES):
        ramp = [(a * q) % 26 for q in qs]
        for x, kx in enumerate(keys):
            sx = [u + v for u, v in zip(ramp, streams[kx])]
            if fits(sx):
                one.add((a, (kx,)))
            for ky in keys[x:]:
                if fits([u + v for u, v in zip(sx, streams[ky])]):
                    two.add((a, tuple(sorted((kx, ky)))))
    return one, two


def selftest() -> bool:
    ok = True

    def gate(name: str, cond: bool, detail: str = "") -> None:
        nonlocal ok
        ok &= bool(cond)
        print(f"  [{'PASS' if cond else 'FAIL'}] {name} {detail}", flush=True)

    cribs = dict(CRIB_DICT)
    gate("frozen preregistration block hashes to the committed value", prereg_hash() == FROZEN_PREREG_HASH)
    pm, _ = equations("M", CT, cribs, AZ)
    pd, _ = equations("D", CT, cribs, AZ)
    gate("K4 gives 11 equations in M and 10 in D", len(pm) == 11 and len(pd) == 10, f"M={len(pm)} D={len(pd)}")

    # forward model against the repo kernel for the known-alphabet special cases (one keyword, no slope)
    from kryptos.kernel.transforms.vigenere import beau_encrypt, varbeau_encrypt, vig_encrypt
    from kryptos.kernel.transforms.quagmire import quagmire_encrypt
    rng = random.Random(7)
    mism = n = 0
    for _ in range(200):
        pt = "".join(rng.choice(AZ) for _ in range(L))
        w = "".join(rng.choice(AZ) for _ in range(rng.randint(3, 12)))
        ident = list(range(26))
        def per(fn) -> str:
            return "".join(AZ[fn(ord(ch) - 65, ord(w[i % len(w)]) - 65)] for i, ch in enumerate(pt))

        cases = [
            (encrypt("M", pt, AZ, {"a": 0, "layers": [("AZ", 1, w, 0)]}, ident), per(vig_encrypt)),
            (encrypt("M", pt, AZ, {"a": 0, "layers": [("AZ", -1, w, 0)]}, ident), per(varbeau_encrypt)),
            (encrypt("M", pt, AZ, {"a": 0, "layers": [("AZ", 1, w, 0)]}, [(-x) % 26 for x in ident]), per(beau_encrypt)),
            (encrypt("M", pt, KA, {"a": 0, "layers": [("KA", 1, w, 0)]}, [KA.index(ch) for ch in AZ]),
             quagmire_encrypt(pt, w, "K", "KRYPTOS", "KRYPTOS")),
            (encrypt("D", pt, KA, {"a": 0, "layers": [("KA", 1, w, 0)]}, [ord(ch) - 65 for ch in KA]),
             quagmire_encrypt(pt, w, "K", "KRYPTOS", "KRYPTOS")),
        ]
        for got, want in cases:
            n += 1
            mism += got != want
    gate("forward model == repo kernel Vigenere, variant Beaufort, Beaufort and K1/K2 Quagmire III", mism == 0,
         f"{n} texts, mismatches={mism}")
    spec = importlib.util.spec_from_file_location("panel_cribs_cl2k", os.path.join(_ROOT, "kryptosbot", "panel_cribs.py"))
    pc = importlib.util.module_from_spec(spec)
    sys.modules["panel_cribs_cl2k"] = pc
    spec.loader.exec_module(pc)
    ka_secret = [KA.index(ch) for ch in AZ]
    k1 = encrypt("M", pc._K1_PT, KA, {"a": 0, "layers": [("KA", 1, "PALIMPSEST", 0)]}, ka_secret)
    k2 = encrypt("M", pc._K2_PT, KA, {"a": 0, "layers": [("KA", 1, "ABSCISSA", 0)]}, ka_secret)
    gate("forward model enciphers K1 with PALIMPSEST and K2 with ABSCISSA", k1 == pc._K1_CT and k2 == pc._K2_CT,
         f"K1 {sum(a == b for a, b in zip(k1, pc._K1_CT))}/{len(k1)} K2 {sum(a == b for a, b in zip(k2, pc._K2_CT))}/{len(k2)}")

    # exact join against brute force on toy dictionaries, planted so that solutions exist
    setup_words = None
    cases = found = mism = 0
    rng = random.Random(11)
    for trial in range(24):
        frame = FRAMES[trial % 2]
        num = (AZ, KA, null_numbering(1 + trial % 20))[trial % 3]
        words = sorted({"".join(rng.choice("ABCDE" if trial % 4 else AZ) for _ in range(rng.randint(3, 7))) for _ in range(7)})
        setup(words)
        setup_words = words
        ct, _pt, _sol = plant(rng, frame, num, n_layers=1 + trial % 2)
        if trial % 6 == 5:                                      # a text with no planted solution
            ct = bench_text()
        cell = solve_cells(frame, ct, cribs, {"x": num}, 1, 1 << 20, "none")["x"]
        got_one = {(r["a"], tuple(sorted(tuple(x) for x in r["layers"]))) for r in cell["solutions"] if r["tier"] == "one"}
        got_two = {(r["a"], tuple(sorted(tuple(x) for x in r["layers"]))) for r in cell["solutions"] if r["tier"] == "two"}
        want_one, want_two = brute(frame, ct, cribs, num, words)
        cases += 1
        found += len(want_one) + len(want_two)
        mism += (got_one != want_one) + (got_two != want_two)
    gate("meet-in-the-middle == brute force from the definition on toy dictionaries", mism == 0 and found > 0,
         f"cases={cases} solutions={found} mismatching cells={mism} (last toy list {len(setup_words)} words)")

    # hash table against numpy on the full dictionary
    setup()
    tab = get_table(pm)
    sample = np.random.default_rng(5).integers(0, tab["groups"], 20000)
    hit = all(table_get(int(tab["ukeys"][g]), tab["tkeys"], tab["tvals"], tab["shift"], tab["mask"]) == g for g in sample)
    absent = [int(x) for x in np.random.default_rng(6).integers(0, 1 << 55, 20000)]
    present = set(np.intersect1d(np.array(absent, dtype=np.int64), tab["ukeys"]).tolist())
    miss = all((table_get(x, tab["tkeys"], tab["tvals"], tab["shift"], tab["mask"]) >= 0) == (x in present) for x in absent)
    eids = np.random.default_rng(8).integers(0, tab["entries"], 2000)
    back = 0
    for eid in eids:
        c, w, r = entry(eid)
        d = [(KEY_ALPHABETS[c].index(w[(q + r) % len(w)]) - KEY_ALPHABETS[c].index(w[(q0 + r) % len(w)])) % 26 for q0, q in pm]
        key = sum(v << (5 * e) for e, v in enumerate(d))
        g = table_get(key, tab["tkeys"], tab["tvals"], tab["shift"], tab["mask"])
        back += g >= 0 and int(eid) in set(tab["order"][tab["goff"][g]:tab["goff"][g + 1]].tolist())
    gate("hash table: every sampled vector found in its own group, absent vectors absent, entries decode to their words",
         hit and miss and back == len(eids), f"entries={tab['entries']:,} groups={tab['groups']:,} decoded={back}/{len(eids)}")

    # full-dictionary plants, end to end, every frame x numbering x tier; a null numbering as a third numbering
    rng = random.Random(13)
    total = rec = promoted = redrawn = 0
    fails = []
    for frame in FRAMES:
        need = len(equations(frame, CT, cribs, AZ)[0])           # as many equations as K4 gives in this frame
        for label, num in (("AZ", AZ), ("KA", KA), ("N07", null_numbering(7))):
            for n_layers in (2, 2, 1):
                while True:
                    ct, pt, sol = plant(rng, frame, num, n_layers, min_len=9)
                    if len(equations(frame, ct, cribs, AZ)[0]) >= need:
                        break
                    redrawn += 1
                cell = solve_cells(frame, ct, cribs, {label: num}, _G.get("st_workers", 1), 200_000, "none")[label]
                want = canonical({"a": sol["a"], "layers": [tuple(x) for x in sol["layers"]]})
                hit = [r for r in cell["solutions"]
                       if (r["a"], tuple(sorted(tuple(x) for x in r["layers"]))) == want and r["one_to_one"]]
                total += 1
                good = bool(hit) and all(a == b or a == "?" for a, b in zip(hit[0]["partial"], pt))
                rec += good
                promoted += bool(hit) and hit[0]["promoted"]
                if not good:
                    fails.append((frame, label, n_layers, sol))
    gate("full-dictionary plants (word lengths 9+, rotated keys, random slope, random secret alphabet) recovered",
         rec == total and promoted == total,
         f"{rec}/{total} recovered, {promoted}/{total} promoted by the frozen Z threshold, fails={fails}; "
         f"{redrawn} D-frame plants redrawn for having fewer equations than K4's 10")

    # determinism
    a = solve_cells("M", bench_text(), cribs, {"AZ": AZ}, 1, 500_000, "none")["AZ"]
    b = solve_cells("M", bench_text(), cribs, {"AZ": AZ}, _G.get("st_workers", 1), 200_000, "none")["AZ"]
    strip = lambda c: {k: v for k, v in c.items() if not k.endswith("_s")}      # noqa: E731
    gate("same cell twice (different chunking) gives identical output", strip(a) == strip(b),
         f"two-keyword solutions={a['two_keyword_solutions']}")
    print("SELFTEST", "PASS" if ok else "FAIL")
    return ok


# ═══════════════════════════════════ runs ═══════════════════════════════════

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


def run(workers: int, batch: int, affinity: str) -> int:
    """K4 under AZ and KA, then the 20 null numberings, both frames. Resumable per cell."""
    if z_threshold() is None:
        raise SystemExit("no frozen Z threshold: run --calibrate and freeze the preregistration first")
    setup()
    os.makedirs(OUT_DIR, exist_ok=True)
    path = os.path.join(OUT_DIR, "cells.json")
    meta = {"code_sha256": code_hash(), "calibration_sha256": hashlib.sha256(open(CALIB_FILE, "rb").read()).hexdigest(),
            "dictionary_sha256": PREREG["dictionary_sha256"], "prereg_hash": prereg_hash()}
    state: dict[str, Any] = {"meta": meta, "cells": {f: {} for f in FRAMES}}
    if os.path.exists(path):
        old = json.load(open(path))
        if old.get("meta") == meta:
            state = old
            LOG.info("resuming: %d cells done", sum(len(v) for v in state["cells"].values()))
        else:
            raise SystemExit(f"{path} was written by different code or calibration; move it aside to start again")
    nums = {"AZ": AZ, "KA": KA}
    nums.update({f"N{n:02d}": null_numbering(n) for n in range(1, NULL_WORLDS + 1)})
    cribs = dict(CRIB_DICT)
    t0 = time.perf_counter()

    def save_factory(frame: str):
        def save(done: dict[str, Any]) -> None:
            state["cells"][frame] = done
            tmp = path + ".tmp"
            with open(tmp, "w") as fh:
                json.dump(state, fh)
            os.replace(tmp, path)
        return save

    try:
        for frame in FRAMES:
            solve_cells(frame, CT, cribs, nums, workers, batch, affinity, state["cells"][frame], save_factory(frame))
    except KeyboardInterrupt:
        LOG.warning("interrupted; finished cells are saved in %s", path)
        return 130
    summary = summarize(state, env_report(workers, affinity), time.perf_counter() - t0)
    with open(os.path.join(OUT_DIR, "summary.json"), "w") as fh:
        json.dump(summary, fh, indent=1)
    print(json.dumps({k: v for k, v in summary.items() if k != "k4_solutions"}, indent=1))
    return 0


def summarize(state: dict[str, Any], env: dict[str, Any], wall: float) -> dict[str, Any]:
    rows, k4_solutions = [], []
    for frame in FRAMES:
        for label, cell in state["cells"][frame].items():
            inj = [r for r in cell["solutions"] if r["one_to_one"]]
            rows.append({"frame": frame, "numbering": label, "world": "K4" if label in ("AZ", "KA") else "null",
                         "equations": cell["equations"], "two_keyword_solutions": cell["two_keyword_solutions"],
                         "one_keyword_solutions": cell["one_keyword_solutions"], "one_to_one": cell["one_to_one"],
                         "promoted": cell["promoted"], "best_z": max((r["z"] for r in inj), default=None),
                         "probe_cpu_s": round(cell.get("probe_cpu_s", 0.0), 1)})
            if label in ("AZ", "KA"):
                k4_solutions += [dict(r, frame=frame, numbering=label) for r in cell["solutions"]]
    k4 = [r for r in rows if r["world"] == "K4"]
    null = [r for r in rows if r["world"] == "null"]
    tot = lambda rs, key: sum(r[key] for r in rs)       # noqa: E731
    return {"meta": state["meta"], "env": env, "wall_s": round(wall, 1), "universe": universe_counts(),
            "cells_done": len(rows), "cells_expected": len(FRAMES) * (2 + NULL_WORLDS), "z_threshold": z_threshold(),
            "k4": {key: tot(k4, key) for key in ("two_keyword_solutions", "one_keyword_solutions", "one_to_one", "promoted")},
            "null": {key: tot(null, key) for key in ("two_keyword_solutions", "one_keyword_solutions", "one_to_one", "promoted")},
            "probe_cpu_s": round(tot(rows, "probe_cpu_s"), 1), "rows": rows, "k4_solutions": k4_solutions}


def benchmark(affinity: str, batch: int) -> int:
    """Shuffled text only: the M-frame probe of one numbering at 14, 20 and 22 workers."""
    setup()
    text, cribs = bench_text(), dict(CRIB_DICT)
    print(json.dumps(env_report(0, affinity)))
    print(json.dumps(universe_counts()))
    expected = {}
    best = None
    for workers in (14, 20, 22):
        t0 = time.perf_counter()
        cell = solve_cells("M", text, cribs, {"AZ": AZ}, workers, batch, affinity)["AZ"]
        wall = time.perf_counter() - t0
        lookups = cell["table_groups"] * SLOPES * 4
        expected = {"M": universe_counts()["two_keyword_configs_per_cell"] / 26 ** cell["equations"]}
        print(f"workers {workers}: table {cell['table_entries']:,} entries / {cell['table_groups']:,} distinct vectors "
              f"(built in {cell['table_build_s']:.1f} s), {lookups:,} lookups, probe wall {cell['probe_wall_s']:.1f} s, "
              f"cpu {cell['probe_cpu_s']:.1f} s, {lookups / cell['probe_wall_s']:,.0f} lookups/s; "
              f"two-keyword solutions {cell['two_keyword_solutions']}, one-to-one {cell['one_to_one']}, "
              f"promoted {cell['promoted']}; wall incl. table {wall:.1f} s", flush=True)
        if best is None or cell["probe_wall_s"] < best[1]:
            best = (workers, cell["probe_wall_s"])
    print(f"expected chance two-keyword solutions in this cell if the equations were independent: {expected['M']:.2f}")
    print(f"fastest: {best[0]} workers; projected full run (44 cells): {44 * best[1] / 60:.1f} min of probing")
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = ap.add_mutually_exclusive_group(required=True)
    for flag in ("selftest", "calibrate", "benchmark", "run", "report"):
        mode.add_argument(f"--{flag}", action="store_true")
    ap.add_argument("--workers", type=int, default=min(WORKER_CAP, max(1, (os.cpu_count() or 2) - 2)))
    ap.add_argument("--batch-size", type=int, default=100_000, help="distinct key vectors per probe job")
    ap.add_argument("--affinity", choices=("auto", "none", "pin"), default="auto")
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("-q", "--quiet", action="store_true")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.WARNING if args.quiet else logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s", datefmt="%H:%M:%S")
    workers = max(1, min(args.workers, WORKER_CAP))
    affinity = "none" if args.affinity == "auto" else args.affinity
    if args.selftest:
        _G["st_workers"] = workers
        return 0 if selftest() else 1
    if args.calibrate:
        return calibrate()
    if args.benchmark:
        return benchmark(affinity, args.batch_size)
    if args.run:
        return run(workers, args.batch_size, affinity)
    path = os.path.join(OUT_DIR, "summary.json")
    if not os.path.exists(path):
        print("no summary yet; run --run first")
        return 1
    s = json.load(open(path))
    print(json.dumps({k: v for k, v in s.items() if k != "k4_solutions"}, indent=1))
    for r in s["k4_solutions"]:
        print(json.dumps(r))
    return 0


if __name__ == "__main__":
    sys.exit(main())
