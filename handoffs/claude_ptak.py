#!/usr/bin/env python3
"""claude_ptak.py  -  relay turn 16 (Claude), 2026-12-05.  Preregistration: handoffs/claude_ptak_prereg.md

Plaintext autokey through ONE SECRET ALPHABET, carved letter i enciphering plaintext letter i (no transposition):

    num(C_i) = pi(P_i) + s * pi(P_(i-L)) + a*i + c   (mod 26)      for i >= L        (first L key letters: free primer)

    pi : any one-to-one numbering of the 26 letters (secret, the same for the plaintext letter and the key letter)
    L  : lag (primer length) 1..23       s : +1 (Vigenere form) or -1 (Beaufort and variant Beaufort forms)
    a  : slope 0..25                     c : constant 0..25       num : AZ or KA

Write x_i = pi(P_i).  Along a residue class mod L the x_i are a chain; two crib letters in one class give one
linear equation mod 26 on the 13 crib-letter values and c.  The engine solves the system exactly (mod 2 and
mod 13), enumerates EVERY solution, keeps those one-to-one on the 13 crib letters, decodes every reached position
and scores the reduced text (13 crib letters, '*' = one of the other 13 letters, '?' = position not reached) on
the quadgram table marginalised to that 15-symbol alphabet, as a log10 likelihood ratio against uniform letters.
Statistic T = sum over the 94 windows, in integer millionths.  No hill-climb, no sampling: every one-to-one solution is scored.

    PYTHONPATH=src python3 -u handoffs/claude_ptak.py --selftest
    PYTHONPATH=src python3 -u handoffs/claude_ptak.py --benchmark
    PYTHONPATH=src python3 -u handoffs/claude_ptak.py --calibrate --workers 22     # 20 null worlds + 24 plants per lag
    PYTHONPATH=src python3 -u handoffs/claude_ptak.py --freeze
    PYTHONPATH=src python3 -u handoffs/claude_ptak.py --run --workers 22           # K4 on AZ and KA
    PYTHONPATH=src python3 -u handoffs/claude_ptak.py --report
    PYTHONPATH=src python3 -u handoffs/claude_ptak.py --sidecheck                  # Codex turn 16 ask, bound form
"""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import logging
import os
import platform
import random
import re
import signal
import string
import subprocess
import sys
import time
from functools import lru_cache
from multiprocessing import get_context
from typing import Any, Optional, Sequence

for _v in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS", "NUMEXPR_NUM_THREADS", "NUMBA_NUM_THREADS"):
    os.environ.setdefault(_v, "1")            # processes are the outer parallel layer; no nested native threads

import numpy as np  # noqa: E402

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
for _p in (os.path.join(_ROOT, "src"), os.path.join(_ROOT, "scripts", "campaigns")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from kryptos.kernel.constants import CRIB_DICT, CT  # noqa: E402
from kryptos.kernel.transforms.autokey import autokey_encrypt  # noqa: E402
from keydisc import transpo as T  # noqa: E402
from keydisc.prereg import KA  # noqa: E402

LOG = logging.getLogger("ptak")
AZ = string.ascii_uppercase
N_TEXT = len(CT)
LAGS = tuple(range(1, 24))
NULL_WORLDS = 20                              # null world k: num = random.Random(k - 1).sample(AZ, 26), as in turn 15
PLANTS_PER_LAG = 24                           # even j: Carter, odd j: Kahn
MARGIN = 3_000_000                            # 3.0 in log10, integer millionths
TOPK = 8
HIST_LO, HIST_W, HIST_NB = -300_000_000, 2_000_000, 350
WORKER_CAP = 22
DEFAULT_BATCH = 200_000_000                   # enumerated solutions per task
OUT_DIR = os.path.join(_HERE, "claude_ptak_out")
KERNEL_SRC = os.path.join(_HERE, "claude_ptak_kernel.c")
PREREG_FILE = os.path.join(_HERE, "claude_ptak_prereg.md")
CALIB_FILE = os.path.join(OUT_DIR, "calibration.json")
FROZEN_FILE = os.path.join(OUT_DIR, "frozen_hashes.txt")
RUN_FILE = os.path.join(OUT_DIR, "k4_cells.json")
CARTER = os.path.join(_ROOT, "reference", "carter_vol1.txt")
KAHN = os.path.join(_ROOT, "reference", "running_key_texts", "kahn_codebreakers_1967.txt")
CL2K_CALIB = os.path.join(_HERE, "claude_cl2k_out", "calibration.json")

# Curator's size table (analysis_runs/k4_goal_20261202/curate/autokey_sizes.log, 2026-12-02): consistent (s, a) cells
# of 52 and distinct decrypts, lags 1-23.  Gate 2 reproduces it with this file's independent equation builder.
CURATOR_CELLS = {"AZ": {10: 2, 12: 2, 13: 52, 14: 4, 15: 52, 16: 52, 17: 14, 18: 52, 19: 14, 20: 52, 21: 2, 23: 52},
                 "KA": {10: 2, 11: 4, 12: 2, 13: 52, 14: 4, 15: 52, 16: 52, 17: 14, 18: 52, 19: 14, 20: 52, 21: 2,
                        23: 52}}
CURATOR_DECRYPTS = {"AZ": {10: 2, 12: 1.35e3, 13: 3.52e4, 14: 7.03e4, 15: 2.38e7, 16: 6.18e8, 17: 1.61e10,
                           18: 1.61e10, 19: 2.38e7, 20: 3.52e4, 21: 3.52e4, 23: 1.61e10},
                    "KA": {10: 2, 11: 104, 12: 1.35e3, 13: 3.52e4, 14: 7.03e4, 15: 2.38e7, 16: 6.18e8, 17: 1.61e10,
                           18: 1.61e10, 19: 2.38e7, 20: 3.52e4, 21: 3.52e4, 23: 1.61e10}}

_G: dict[str, Any] = {"geoms": {}}


# ═══════════════════════════════════ tables ═══════════════════════════════════

def quad_table() -> np.ndarray:
    """The frozen quadgram table of turn 15 (log10 probabilities, floor for unseen grams), shape 26^4."""
    if "quad" not in _G:
        sc = T.typo_engine()._scorer()
        quad = np.full(26 ** 4, sc._floor, dtype=np.float64)
        for gram, lp in sc.log_probs.items():
            if len(gram) == 4 and gram.isalpha() and gram.isupper():
                i = ((ord(gram[0]) - 65) * 26 + ord(gram[1]) - 65) * 26 + ord(gram[2]) - 65
                quad[i * 26 + ord(gram[3]) - 65] = lp
        _G["quad"] = quad
    return _G["quad"]


def reduced_table(letters: str) -> np.ndarray:
    """Log10 likelihood ratio, English against uniform letters, of a window over the reduced alphabet:
    each letter of `letters`, '*' (any other letter), '?' (any letter).  English: the quadgram table summed over
    the letters each symbol stands for.  Uniform: (number of letters the symbol stands for) / 26 per symbol.
    Without the denominator a wrong key that decodes mostly to '*' outscores true English (gate 5 caught this)."""
    nlet = len(letters)
    member = np.zeros((nlet + 2, 26))
    for k, ch in enumerate(letters):
        member[k, ord(ch) - 65] = 1.0
    member[nlet, [i for i in range(26) if AZ[i] not in letters]] = 1.0
    member[nlet + 1, :] = 1.0
    prob = (10.0 ** quad_table()).reshape(26, 26, 26, 26)
    red = np.einsum("ai,bj,ck,dl,ijkl->abcd", member, member, member, member, prob, optimize=True)
    chance = np.log10(member.sum(axis=1) / 26.0)                 # a wrong key decodes a reached position uniformly
    ratio = np.log10(red) - (chance[:, None, None, None] + chance[None, :, None, None]
                             + chance[None, None, :, None] + chance[None, None, None, :])
    return np.round(1e6 * ratio).astype(np.int32).ravel()


def register_geometry(name: str, cribs: dict[int, str]) -> None:
    letters = "".join(sorted(set(cribs.values())))
    _G["geoms"][name] = {"cribs": dict(cribs), "letters": letters, "R": reduced_table(letters)}


# ═══════════════════════════════════ compiled kernel ═══════════════════════════════════

def sha256_file(path: str) -> str:
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def kernel_path() -> str:
    os.makedirs(OUT_DIR, exist_ok=True)
    so = os.path.join(OUT_DIR, f"kernel_{sha256_file(KERNEL_SRC)[:16]}.so")
    if not os.path.exists(so):
        tmp = so + f".{os.getpid()}.tmp"
        subprocess.run(["gcc", "-O3", "-march=native", "-fPIC", "-shared", "-o", tmp, KERNEL_SRC], check=True)
        os.replace(tmp, so)
    return so


def kernel() -> Any:
    if "lib" not in _G:
        lib = ctypes.CDLL(kernel_path())
        p8, p32, p64 = (ctypes.POINTER(t) for t in (ctypes.c_int8, ctypes.c_int32, ctypes.c_int64))
        lib.ptak_enum.restype = ctypes.c_int64
        lib.ptak_enum.argtypes = [ctypes.c_int, ctypes.c_int, p8, p8, p8, p8, p8, ctypes.c_int, p8, p8, ctypes.c_int,
                                  p8, p8, ctypes.c_int64, ctypes.c_int64, p32, ctypes.c_int, p64, p8, ctypes.c_int64,
                                  ctypes.c_int64, ctypes.c_int, p64, p64]
        _G["lib"] = lib
    return _G["lib"]


# ═══════════════════════════════════ the model: equations and decode program ═══════════════════════════════════

def solve_mod(rows: Sequence[Sequence[int]], rhs: Sequence[int], p: int) -> Optional[tuple[list[int], list[list[int]]]]:
    """All solutions of rows * v = rhs over GF(p): (one solution, basis of the homogeneous solutions) or None."""
    nv = len(rows[0])
    m = [[x % p for x in r] + [b % p] for r, b in zip(rows, rhs)]
    piv: list[int] = []
    r = 0
    for col in range(nv):
        pr = next((i for i in range(r, len(m)) if m[i][col]), None)
        if pr is None:
            continue
        m[r], m[pr] = m[pr], m[r]
        inv = pow(m[r][col], -1, p)
        m[r] = [(x * inv) % p for x in m[r]]
        for i in range(len(m)):
            if i != r and m[i][col]:
                f = m[i][col]
                m[i] = [(x - f * y) % p for x, y in zip(m[i], m[r])]
        piv.append(col)
        r += 1
    if any(row[nv] for row in m[r:]):
        return None
    part = [0] * nv
    for i, col in enumerate(piv):
        part[col] = m[i][nv]
    basis = []
    for f in (c for c in range(nv) if c not in piv):
        v = [0] * nv
        v[f] = 1
        for i, col in enumerate(piv):
            v[col] = (-m[i][f]) % p
        basis.append(v)
    return part, basis


@lru_cache(maxsize=4096)
def build_cell(geom: str, n: tuple[int, ...], lag: int, s: int, a: int) -> Optional[dict[str, Any]]:
    """Equations and decode program of one (lag, sign, slope) cell; None when the equations are inconsistent.

    x_p is carried as sgn * u[anc] + kc + gc * c from the first crib position of its residue class:
        forward   x_(i+L) = nA_(i+L) - c - s * x_i          backward   x_(i-L) = s * (nA_i - c - x_i)
    with nA_i = num(C_i) - a*i.  Gauge: u[first crib letter] = 0 (pi -> pi + t is absorbed by c when s = +1 and
    changes nothing when s = -1; the decoded text is the same).
    """
    g = _G["geoms"][geom]
    cribs, letters = g["cribs"], g["letters"]
    nlet, npos = len(letters), len(n)
    li = {ch: k for k, ch in enumerate(letters)}
    na = [(n[i] - a * i) % 26 for i in range(npos)]
    anc, sgn, kc, gc = [-1] * npos, [0] * npos, [0] * npos, [0] * npos
    rows, rhs = [], []
    for r0 in range(lag):
        cp = [p for p in range(r0, npos, lag) if p in cribs]
        if not cp:
            continue
        q0 = cp[0]
        form = {q0: (li[cribs[q0]], 1, 0, 0)}
        i, cur = q0, form[q0]
        while i + lag < npos:
            letter, sg, k, gg = cur
            cur = (letter, -s * sg, (na[i + lag] - s * k) % 26, (-1 - s * gg) % 26)
            i += lag
            form[i] = cur
        i, cur = q0, form[q0]
        while i - lag >= 0:
            letter, sg, k, gg = cur
            cur = (letter, -s * sg, (s * (na[i] - k)) % 26, (s * (-1 - gg)) % 26)
            i -= lag
            form[i] = cur
        for p, (letter, sg, k, gg) in form.items():
            anc[p], sgn[p], kc[p], gc[p] = letter, sg, k, gg
        for j in cp[1:]:
            letter, sg, k, gg = form[j]
            row = [0] * (nlet + 1)
            row[letter] += sg
            row[li[cribs[j]]] -= 1
            row[nlet] += gg
            rows.append(row)
            rhs.append(-k)
    n_eq = len(rows)
    gauge = [0] * (nlet + 1)
    gauge[0] = 1
    rows.append(gauge)
    rhs.append(0)
    s2, s13 = solve_mod(rows, rhs, 2), solve_mod(rows, rhs, 13)
    if s2 is None or s13 is None:
        return {"consistent": False, "equations": n_eq}
    crib = [li[cribs[p]] if p in cribs else -1 for p in range(npos)]
    a8 = lambda v: np.ascontiguousarray(np.array(v, dtype=np.int8).ravel())  # noqa: E731
    return {"consistent": True, "equations": n_eq, "d2": len(s2[1]), "d13": len(s13[1]),
            "solutions": 2 ** len(s2[1]) * 13 ** len(s13[1]), "reached": sum(1 for p in range(npos) if anc[p] >= 0),
            "arr": tuple(a8(v) for v in (anc, sgn, kc, gc, crib, s13[0], s13[1] or [0] * (nlet + 1), s2[0],
                                          s2[1] or [0] * (nlet + 1)))}


def _ptr(arr: np.ndarray, ctype: Any) -> Any:
    return arr.ctypes.data_as(ctypes.POINTER(ctype))


def run_task(task: tuple) -> dict[str, Any]:
    """One index range of the mod-13 solution space of one cell.  Compact descriptor in, compact summary out."""
    wid, geom, n, lag, s, a, lo, hi, topk = task
    cell = build_cell(geom, n, lag, s, a)
    g = _G["geoms"][geom]
    nlet = len(g["letters"])
    anc, sgn, kc, gc, crib, b13, basis13, b2, basis2 = cell["arr"]
    top_t = np.zeros(max(topk, 1), dtype=np.int64)
    top_v = np.zeros(max(topk, 1) * (nlet + 1), dtype=np.int8)
    hist = np.zeros(HIST_NB, dtype=np.int64)
    stats = np.zeros(4, dtype=np.int64)
    t0 = time.process_time()
    filled = kernel().ptak_enum(len(n), nlet, _ptr(anc, ctypes.c_int8), _ptr(sgn, ctypes.c_int8),
                                _ptr(kc, ctypes.c_int8), _ptr(gc, ctypes.c_int8), _ptr(crib, ctypes.c_int8),
                                cell["d13"], _ptr(b13, ctypes.c_int8), _ptr(basis13, ctypes.c_int8),
                                cell["d2"], _ptr(b2, ctypes.c_int8), _ptr(basis2, ctypes.c_int8), lo, hi,
                                _ptr(g["R"], ctypes.c_int32), topk, _ptr(top_t, ctypes.c_int64),
                                _ptr(top_v, ctypes.c_int8), HIST_LO, HIST_W, HIST_NB, _ptr(hist, ctypes.c_int64),
                                _ptr(stats, ctypes.c_int64))
    if filled < 0:
        raise RuntimeError("kernel refused the cell (size limits)")
    top = [(int(top_t[k]), s, a, tuple(int(x) for x in top_v[k * (nlet + 1):(k + 1) * (nlet + 1)]))
           for k in range(filled)]
    return {"wid": wid, "lag": lag, "n_enum": int(stats[0]), "n_inj": int(stats[1]), "n_bad": int(stats[2]),
            "max_t": int(stats[3]) if stats[1] > stats[2] else None, "top": top, "hist": hist,
            "cpu": time.process_time() - t0}


def init_worker(affinity: str) -> None:
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    if affinity == "pin" and hasattr(os, "sched_setaffinity"):
        cpus = sorted(os.sched_getaffinity(0))
        ident = get_context("fork").current_process()._identity
        os.sched_setaffinity(0, {cpus[(ident[0] - 1) % len(cpus)] if ident else cpus[0]})


def solve_worlds(worlds: dict[str, tuple[str, tuple[int, ...], Sequence[int]]], workers: int, batch: int,
                 affinity: str = "none", topk: int = TOPK, keep: int = TOPK) -> dict[str, dict[int, dict[str, Any]]]:
    """worlds: id -> (geometry, numbers of the ciphertext, lags).  Returns id -> lag -> summary."""
    out: dict[str, dict[int, dict[str, Any]]] = {}
    tasks = []
    for wid, (geom, n, lags) in worlds.items():
        out[wid] = {}
        for lag in lags:
            acc = {"equations": None, "cells_consistent": 0, "solutions": 0, "n_enum": 0, "n_inj": 0, "n_bad": 0,
                   "max_t": None, "top": [], "hist": np.zeros(HIST_NB, dtype=np.int64), "reached": None, "cpu": 0.0}
            for s in (1, -1):
                for a in range(26):
                    cell = build_cell(geom, n, lag, s, a)
                    acc["equations"] = cell["equations"]
                    if not cell["consistent"]:
                        continue
                    acc["cells_consistent"] += 1
                    acc["solutions"] += cell["solutions"]
                    acc["reached"] = cell["reached"]
                    total13 = 13 ** cell["d13"]
                    step = max(1, batch >> cell["d2"])
                    for lo in range(0, total13, step):
                        hi = min(total13, lo + step)
                        tasks.append(((hi - lo) << cell["d2"], (wid, geom, n, lag, s, a, lo, hi, topk)))
            out[wid][lag] = acc
    tasks.sort(key=lambda t: -t[0])
    jobs = [t[1] for t in tasks]

    def absorb(res: dict[str, Any]) -> None:
        acc = out[res["wid"]][res["lag"]]
        for k in ("n_enum", "n_inj", "n_bad", "cpu"):
            acc[k] += res[k]
        acc["hist"] += res["hist"]
        if res["max_t"] is not None and (acc["max_t"] is None or res["max_t"] > acc["max_t"]):
            acc["max_t"] = res["max_t"]
        acc["top"] = sorted(acc["top"] + res["top"], key=lambda t: (-t[0], t[1:]))[:keep]

    if workers <= 1 or len(jobs) <= 1:
        for job in jobs:
            absorb(run_task(job))
    else:
        pool = get_context("fork").Pool(min(workers, len(jobs)), initializer=init_worker, initargs=(affinity,))
        try:
            for res in pool.imap_unordered(run_task, jobs, chunksize=1):
                absorb(res)
            pool.close()
        except KeyboardInterrupt:
            pool.terminate()
            raise
        finally:
            pool.join()
    for wid in out:
        for lag, acc in out[wid].items():
            if acc["n_enum"] != acc["solutions"]:
                raise RuntimeError(f"{wid} lag {lag}: enumerated {acc['n_enum']} of {acc['solutions']} solutions")
    return out


# ═══════════════════════════════════ reference model (plain Python, from the definition) ═══════════════════════════════════

def decode_ref(n: Sequence[int], cribs: dict[int, str], lag: int, s: int, a: int, c: int,
               u: dict[str, int]) -> Optional[list[Optional[int]]]:
    """x_i = pi(P_i) wherever the definition forces it from the crib letters; None if the cribs contradict."""
    npos = len(n)
    x: list[Optional[int]] = [None] * npos
    for p, ch in cribs.items():
        x[p] = u[ch]
    changed = True
    while changed:
        changed = False
        for i in range(lag, npos):
            z = (n[i] - a * i - c) % 26
            if x[i - lag] is not None and x[i] is None:
                x[i] = (z - s * x[i - lag]) % 26
                changed = True
            elif x[i] is not None and x[i - lag] is None:
                x[i - lag] = (s * (z - x[i])) % 26
                changed = True
    for i in range(lag, npos):
        if x[i] is not None and x[i - lag] is not None and (x[i] + s * x[i - lag] + a * i + c - n[i]) % 26:
            return None
    return x


def reduced_text(x: Sequence[Optional[int]], u: dict[str, int]) -> str:
    inv = {v: ch for ch, v in u.items()}
    return "".join("?" if v is None else inv.get(v, "*") for v in x)


def t_ref(red: str, geom: str) -> int:
    g = _G["geoms"][geom]
    sym = {ch: k for k, ch in enumerate(g["letters"])}
    sym["*"], sym["?"] = len(sym), len(sym) + 1
    size = len(g["letters"]) + 2
    tot = 0
    for w in range(len(red) - 3):
        idx = 0
        for ch in red[w:w + 4]:
            idx = idx * size + sym[ch]
        tot += int(g["R"][idx])
    return tot


def candidate(geom: str, n: Sequence[int], lag: int, top: tuple) -> dict[str, Any]:
    """Re-derive one kernel candidate from the definition: reduced text, T, one-to-one, cribs reproduced."""
    g = _G["geoms"][geom]
    t, s, a, vals = top
    u = dict(zip(g["letters"], vals[:-1]))
    x = decode_ref(n, g["cribs"], lag, s, a, vals[-1], u)
    red = reduced_text(x, u) if x is not None else None
    ok = (x is not None and len(set(u.values())) == len(u)
          and all(red[p] == ch for p, ch in g["cribs"].items()) and t_ref(red, geom) == t)
    return {"T": t, "lag": lag, "s": s, "a": a, "c": vals[-1], "alphabet_values": u, "reduced": red, "verified": ok}


# ═══════════════════════════════════ worlds ═══════════════════════════════════

def numbers(text: str, numbering: str) -> tuple[int, ...]:
    return tuple(numbering.index(ch) for ch in text)


def null_numbering(k: int) -> str:
    return "".join(random.Random(k - 1).sample(AZ, 26))


def letters_only(path: str) -> str:
    key = "txt:" + path
    if key not in _G:
        _G[key] = re.sub("[^A-Z]", "", open(path, errors="ignore").read().upper())
    return _G[key]


def paste_cribs(pt: str) -> str:
    out = list(pt)
    for q, ch in CRIB_DICT.items():
        out[q] = ch
    return "".join(out)


def passage(source: str, k: int) -> tuple[str, int]:
    """Nonoverlapping 97-letter passage k of 276 from Carter or Kahn (letters only), evenly spread."""
    txt = letters_only(CARTER if source == "carter" else KAHN)
    npass = len(txt) // N_TEXT
    idx = 20 + (k % 276) * ((npass - 40) // 276)
    return txt[idx * N_TEXT:(idx + 1) * N_TEXT], idx


def encipher(pt: str, pi: Sequence[int], lag: int, s: int, a: int, c: int, primer: Sequence[int]) -> tuple[int, ...]:
    """The forward model from the definition; primer = the first L key values."""
    return tuple((pi[ord(pt[i]) - 65] + s * (primer[i] if i < lag else pi[ord(pt[i - lag]) - 65]) + a * i + c) % 26
                 for i in range(len(pt)))


def plant(lag: int, j: int) -> dict[str, Any]:
    """Plant j of lag L: genuine English with the two cribs pasted, random secret alphabet, sign, slope, constant."""
    rng = random.Random(f"ptak-plant-{lag}-{j}")
    source = "carter" if j % 2 == 0 else "kahn"
    text, idx = passage(source, (lag - 1) * 12 + j // 2)
    pt = paste_cribs(text)
    pi = rng.sample(range(26), 26)
    s, a, c = rng.choice((1, -1)), rng.randrange(26), rng.randrange(26)
    primer = [rng.randrange(26) for _ in range(lag)]
    n = encipher(pt, pi, lag, s, a, c, primer)
    letters = _G["geoms"]["k4"]["letters"]
    t = pi[ord(letters[0]) - 65]                                   # gauge shift: pi -> pi - t
    vals = tuple((pi[ord(ch) - 65] - t) % 26 for ch in letters) + ((c + 2 * t) % 26 if s == 1 else c,)
    reach = build_cell("k4", n, lag, s, a)["arr"][0]
    red = "".join("?" if reach[p] < 0 else (ch if ch in letters else "*") for p, ch in enumerate(pt))
    return {"n": n, "s": s, "a": a, "vals": vals, "pt": pt, "source": source, "passage": idx, "reduced": red,
            "T": t_ref(red, "k4")}


# ═══════════════════════════════════ gates ═══════════════════════════════════

def brute_toy(n: Sequence[int], cribs: dict[int, str], letters: str, lag: int, s: int, a: int) -> set[tuple]:
    """Every (u, c) in 26^(letters+1), no gauge, checked from the chain definition with numpy.  One-to-one only."""
    nlet = len(letters)
    grid = np.indices((26,) * (nlet + 1), dtype=np.int16)
    li = {ch: k for k, ch in enumerate(letters)}
    cc = grid[nlet]
    ok = np.ones(grid[0].shape, dtype=bool)
    for r0 in range(lag):
        cp = [p for p in range(r0, len(n), lag) if p in cribs]
        if not cp:
            continue
        x = grid[li[cribs[cp[0]]]].copy()
        i = cp[0]
        while i + lag < len(n):
            i += lag
            x = ((n[i] - a * i) - cc - s * x) % 26
            if i in cribs:
                ok &= x == grid[li[cribs[i]]]
    for p in range(nlet):
        for q in range(p + 1, nlet):
            ok &= grid[p] != grid[q]
    return {tuple(int(v) for v in row) for row in np.argwhere(ok)}


def selftest(workers: int) -> bool:
    results: list[tuple[str, bool, str]] = []

    def gate(name: str, cond: bool, detail: str = "") -> None:
        results.append((name, bool(cond), detail))
        LOG.info("gate %-58s %s  %s", name, "pass" if cond else "FAIL", detail)

    rng = random.Random(20261205)
    letters = _G["geoms"]["k4"]["letters"]
    red_tab, quad = _G["geoms"]["k4"]["R"], quad_table()
    size = len(letters) + 2

    # 1. reduced table against direct sums of the 26^4 table
    def ridx(word: str) -> int:
        sym = {ch: k for k, ch in enumerate(letters)}
        sym["*"], sym["?"] = len(letters), len(letters) + 1
        i = 0
        for ch in word:
            i = i * size + sym[ch]
        return i

    def direct(word: str) -> int:
        cls = [[ch] if ch in letters else ([x for x in AZ if x not in letters] if ch == "*" else list(AZ)) for ch in word]
        tot = sum(10.0 ** quad[((ord(p) - 65) * 26 + ord(q) - 65) * 676 + (ord(r) - 65) * 26 + ord(t) - 65]
                  for p in cls[0] for q in cls[1] for r in cls[2] for t in cls[3])
        return int(round(1e6 * (np.log10(tot) - sum(np.log10(len(c) / 26.0) for c in cls))))
    words = ["EAST", "TION", "E*AT", "*HE*", "??TH", "S?*E", "****", "N??T"] + \
            ["".join(rng.choice(letters + "*?") for _ in range(4)) for _ in range(40)]
    bad = sum(1 for w in words if abs(direct(w) - int(red_tab[ridx(w)])) > 1)
    gate("1 reduced likelihood-ratio table equals direct sums", bad == 0, f"{len(words)} entries, {bad} off")

    # 2. curator's size table, K4 on AZ and KA (equations only; nothing is decoded or scored)
    mism, detail = 0, []
    for name, numbering in (("AZ", AZ), ("KA", KA)):
        n = numbers(CT, numbering)
        for lag in LAGS:
            cells = [build_cell("k4", n, lag, s, a) for s in (1, -1) for a in range(26)]
            cons = sum(1 for c in cells if c["consistent"])
            sols = sum(c["solutions"] for c in cells if c["consistent"])
            want_c, want_s = CURATOR_CELLS[name].get(lag, 0), CURATOR_DECRYPTS[name].get(lag, 0)
            if cons != want_c or (want_s == 0) != (sols == 0) or (want_s and abs(sols / want_s - 1) > 0.01):
                mism += 1
                detail.append(f"{name} L{lag}: {cons}/{sols} vs {want_c}/{want_s}")
            classes = len({p % lag for p in CRIB_DICT})
            if cells[0]["equations"] != 24 - classes:
                mism += 1
                detail.append(f"{name} L{lag}: equations {cells[0]['equations']}")
    gate("2 K4 equations, consistent cells, solution counts = curator", mism == 0, "; ".join(detail) or "46 rows")

    # 3. forward model equals the repo kernel's autokey on the standard alphabet
    ident = list(range(26))
    neg = [(-v) % 26 for v in ident]
    bad = 0
    for _ in range(1000):
        pt = "".join(rng.choice(AZ) for _ in range(N_TEXT))
        lag = rng.randrange(1, 24)
        primer = "".join(rng.choice(AZ) for _ in range(lag))
        pv = [ord(ch) - 65 for ch in primer]
        vig = "".join(AZ[v] for v in encipher(pt, ident, lag, 1, 0, 0, pv))
        vbf = "".join(AZ[v] for v in encipher(pt, ident, lag, -1, 0, 0, pv))
        bft = "".join(AZ[v] for v in encipher(pt, neg, lag, -1, 0, 0, [(-v) % 26 for v in pv]))
        bad += (vig != autokey_encrypt(pt, primer, "vigenere")) + (vbf != autokey_encrypt(pt, primer, "var_beaufort")) \
            + (bft != autokey_encrypt(pt, primer, "beaufort"))
    gate("3 forward model = kernel autokey (Vigenere, variant Beaufort, Beaufort)", bad == 0, f"3,000 texts, {bad} off")

    # 4. kernel against brute force from the definition on toy worlds (4 crib letters, 26^5 keys, no gauge)
    toy_cribs = {4: "S", 5: "E", 6: "A", 7: "T", 20: "T", 21: "E", 22: "A", 23: "S", 24: "E"}
    register_geometry("toy", toy_cribs)
    tl = _G["geoms"]["toy"]["letters"]
    cells = mism = sols_total = unverified = 0
    for trial in range(6):
        lag, s, a, c = rng.choice((3, 4, 5, 6, 7, 8, 9)), rng.choice((1, -1)), rng.randrange(26), rng.randrange(26)
        pt = list("".join(rng.choice(AZ) for _ in range(40)))
        for p, ch in toy_cribs.items():
            pt[p] = ch
        pi = rng.sample(range(26), 26)
        n = encipher("".join(pt), pi, lag, s, a, c, [rng.randrange(26) for _ in range(lag)])
        tests = [(lag, s, a)] + [(rng.choice((5, 6, 7, 8, 9)), rng.choice((1, -1)), rng.randrange(26)) for _ in range(3)]
        for (l2, s2, a2) in tests:
            cells += 1
            brute = brute_toy(n, toy_cribs, tl, l2, s2, a2)
            gauged = {t for t in brute if t[0] == 0}
            cell = build_cell("toy", n, l2, s2, a2)
            mine: set[tuple] = set()
            if cell["consistent"]:
                res = run_task(("toy", "toy", n, l2, s2, a2, 0, 13 ** cell["d13"], 500_000))
                mine = {t[3] for t in res["top"]}
                if res["n_inj"] != len(mine) or res["n_bad"]:
                    mism += 1
                for top in res["top"]:
                    unverified += not candidate("toy", n, l2, top)["verified"]
            sols_total += len(mine)
            if mine != gauged or len(brute) != 26 * len(gauged):
                mism += 1
    gate("4 kernel = brute force from the definition (toy, gauge orbits)", mism == 0 and unverified == 0 and sols_total > 0,
         f"{cells} cells, {sols_total} one-to-one solutions, {mism} mismatching cells, {unverified} unverified")

    # 5. K4-geometry plants: the planted key is enumerated, with the T computed from the true plaintext
    found = total = unver = n_bad = 0
    for lag in (2, 5, 9, 11, 13, 14, 16, 20):
        pl = plant(lag, 100 + lag)                               # j >= 100: never a calibration plant
        res = solve_worlds({"p": ("k4", pl["n"], (lag,))}, workers, DEFAULT_BATCH, topk=64, keep=64)["p"][lag]
        total += 1
        n_bad += res["n_bad"]
        found += (pl["T"], pl["s"], pl["a"], pl["vals"]) in res["top"]
        unver += sum(1 for top in res["top"] if not candidate("k4", pl["n"], lag, top)["verified"])
    gate("5 planted keys enumerated with the reference T; top lists verified", found == total and unver == 0 and n_bad == 0,
         f"{found} of {total} plants, {unver} unverified candidates, {n_bad} kernel crib failures")

    # 6. chunking invariance
    pl = plant(16, 200)
    r1 = solve_worlds({"p": ("k4", pl["n"], (16,))}, workers, DEFAULT_BATCH)["p"][16]
    r2 = solve_worlds({"p": ("k4", pl["n"], (16,))}, workers, 3_000_000)["p"][16]
    same = all(r1[k] == r2[k] for k in ("n_enum", "n_inj", "max_t", "solutions")) and bool((r1["hist"] == r2["hist"]).all()) \
        and r1["top"][0] == r2["top"][0]
    gate("6 same world, different chunking", same, f"{r1['n_enum']:,} solutions, {r1['n_inj']:,} one-to-one")
    ok = all(r[1] for r in results)
    LOG.info("selftest %s (%d gates)", "PASSED" if ok else "FAILED", len(results))
    return ok


# ═══════════════════════════════════ calibration, freeze, run, report ═══════════════════════════════════

def slim(acc: dict[str, Any]) -> dict[str, Any]:
    return {k: acc[k] for k in ("equations", "cells_consistent", "solutions", "n_inj", "n_bad", "max_t", "reached")}


def calibrate(workers: int, batch: int, affinity: str, lags: Sequence[int]) -> int:
    os.makedirs(OUT_DIR, exist_ok=True)
    part_file = os.path.join(OUT_DIR, "calibration_parts.json")
    parts = json.load(open(part_file)) if os.path.exists(part_file) else {}
    nulls = {k: numbers(CT, null_numbering(k)) for k in range(1, NULL_WORLDS + 1)}
    order = sorted(lags, key=lambda lag: (sum(build_cell("k4", nulls[1], lag, s, a).get("solutions", 0)
                                              for s in (1, -1) for a in range(26)), lag))
    for lag in order:
        if str(lag) in parts:
            continue
        t0 = time.perf_counter()
        plants = [plant(lag, j) for j in range(PLANTS_PER_LAG)]
        worlds = {f"null{k}": ("k4", n, (lag,)) for k, n in nulls.items()}
        worlds.update({f"plant{j}": ("k4", pl["n"], (lag,)) for j, pl in enumerate(plants)})
        res = solve_worlds(worlds, workers, batch, affinity)
        rec = {"null": [slim(res[f"null{k}"][lag]) for k in nulls], "plant": []}
        for j, pl in enumerate(plants):
            acc = res[f"plant{j}"][lag]
            rec["plant"].append({**slim(acc), "truth_T": pl["T"], "truth_is_top": acc["max_t"] == pl["T"],
                                 "truth_listed": (pl["T"], pl["s"], pl["a"], pl["vals"]) in acc["top"],
                                 "source": pl["source"], "passage": pl["passage"], "s": pl["s"], "a": pl["a"]})
        parts[str(lag)] = rec
        tmp = part_file + ".tmp"
        with open(tmp, "w") as fh:
            json.dump(parts, fh, sort_keys=True)
        os.replace(tmp, part_file)
        LOG.info("calibrated lag %2d in %.1f s", lag, time.perf_counter() - t0)
    if any(str(lag) not in parts for lag in LAGS):
        LOG.info("calibration incomplete: %d of %d lags", len(parts), len(LAGS))
        return 1
    out: dict[str, Any] = {"margin": MARGIN, "lags": {}}
    for lag in LAGS:
        rec = parts[str(lag)]
        null_max = [w["max_t"] for w in rec["null"] if w["max_t"] is not None]
        n_l = max(null_max) if null_max else None
        p_l = min(p["truth_T"] for p in rec["plant"])
        r_l = sum(1 for p in rec["plant"] if p["truth_is_top"])
        bad = sum(w["n_bad"] for w in rec["null"] + rec["plant"])
        if n_l is None:
            gap_ok, tau = True, p_l - MARGIN
        else:
            gap_ok, tau = p_l - n_l >= MARGIN, (p_l + n_l) // 2
        decisive = gap_ok                                   # preregistration amendment 1 (before the freeze)
        original = gap_ok and r_l == PLANTS_PER_LAG         # the rule as first written
        out["lags"][str(lag)] = {"null_max": n_l, "null_worlds_with_solution": len(null_max),
                                 "null_one_to_one_total": sum(w["n_inj"] for w in rec["null"]),
                                 "null_maxima": sorted(null_max),
                                 "plant_truth_min": p_l, "plant_truth_median": sorted(p["truth_T"] for p in rec["plant"])[12],
                                 "plants_truth_top": r_l, "kernel_crib_failures": bad, "decisive": bool(decisive),
                                 "decisive_original_rule": bool(original), "tau": tau if decisive else None, "reached": rec["plant"][0]["reached"],
                                 "equations": rec["plant"][0]["equations"]}
    with open(CALIB_FILE, "w") as fh:
        json.dump(out, fh, sort_keys=True, indent=1)
    LOG.info("calibration written: %s  sha256 %s", CALIB_FILE, sha256_file(CALIB_FILE)[:16])
    return 0


def frozen_now() -> dict[str, str]:
    return {os.path.basename(p): sha256_file(p) for p in (os.path.abspath(__file__), KERNEL_SRC, PREREG_FILE, CALIB_FILE)}


def freeze() -> int:
    with open(FROZEN_FILE, "w") as fh:
        fh.write(f"frozen {time.strftime('%Y-%m-%d %H:%M:%S %Z')}\n")
        for name, digest in frozen_now().items():
            fh.write(f"{digest}  {name}\n")
    LOG.info("frozen: %s", FROZEN_FILE)
    return 0


def check_frozen() -> None:
    if not os.path.exists(FROZEN_FILE):
        raise SystemExit("not frozen: run --freeze after --calibrate and before --run")
    have = dict(line.split()[::-1] for line in open(FROZEN_FILE).read().splitlines()[1:])
    for name, digest in frozen_now().items():
        if have.get(name) != digest:
            raise SystemExit(f"{name} changed after the freeze")


def env_report(workers: int, affinity: str) -> dict[str, Any]:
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
    gcc = subprocess.run(["gcc", "--version"], capture_output=True, text=True).stdout.splitlines()[0]
    return {"python": platform.python_version(), "numpy": np.__version__, "gcc": gcc, "cpu_flags_subset": flags,
            "usable_cpus": len(os.sched_getaffinity(0)), "workers": workers, "affinity": affinity,
            "native_threads": {v: os.environ.get(v) for v in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS")}}


def run(workers: int, batch: int, affinity: str) -> int:
    check_frozen()
    state = json.load(open(RUN_FILE)) if os.path.exists(RUN_FILE) else {"cells": {}, "wall": 0.0}
    k4 = {"AZ": numbers(CT, AZ), "KA": numbers(CT, KA)}
    order = sorted(LAGS, key=lambda lag: (sum(build_cell("k4", k4["AZ"], lag, s, a).get("solutions", 0)
                                              for s in (1, -1) for a in range(26)), lag))
    for lag in order:
        if str(lag) in state["cells"]:
            continue
        t0 = time.perf_counter()
        res = solve_worlds({name: ("k4", n, (lag,)) for name, n in k4.items()}, workers, batch, affinity)
        rec = {}
        for name, n in k4.items():
            acc = res[name][lag]
            rec[name] = {**slim(acc), "cpu": round(acc["cpu"], 1),
                         "top": [candidate("k4", n, lag, top) for top in acc["top"]]}
        state["cells"][str(lag)] = rec
        state["wall"] += time.perf_counter() - t0
        state["env"] = env_report(workers, affinity)
        state["frozen"] = frozen_now()
        tmp = RUN_FILE + ".tmp"
        with open(tmp, "w") as fh:
            json.dump(state, fh, sort_keys=True, indent=1)
        os.replace(tmp, RUN_FILE)
        LOG.info("K4 lag %2d done in %.1f s: one-to-one AZ %s KA %s", lag, time.perf_counter() - t0,
                 f"{rec['AZ']['n_inj']:,}", f"{rec['KA']['n_inj']:,}")
    return report()


def fmt(t: Optional[int]) -> str:
    return "" if t is None else f"{t / 1e6:.2f}"


def report() -> int:
    cal = json.load(open(CALIB_FILE))["lags"]
    state = json.load(open(RUN_FILE)) if os.path.exists(RUN_FILE) else None
    print("lag | eq | reached | null: worlds with a one-to-one solution, max T | plants: truth top, min T | decisive | tau"
          + (" || K4 AZ: cells, solutions, one-to-one, max T | K4 KA: same | promoted" if state else ""))
    promoted, unverified, bad = [], 0, 0
    for lag in LAGS:
        c = cal[str(lag)]
        line = (f"{lag:3d} | {c['equations']:2d} | {c['reached']:2d} | {c['null_worlds_with_solution']:2d} {fmt(c['null_max']):>8} | "
                f"{c['plants_truth_top']:2d}/{PLANTS_PER_LAG} {fmt(c['plant_truth_min']):>8} | "
                f"{'yes' if c['decisive'] else 'no ':3}{'' if c['decisive_original_rule'] == c['decisive'] else '(orig: no)'} | {fmt(c['tau']):>8}")
        if state and str(lag) in state["cells"]:
            rec, prom = state["cells"][str(lag)], 0
            for name in ("AZ", "KA"):
                r = rec[name]
                line += f" || {r['cells_consistent']:2d} {r['solutions']:>14,} {r['n_inj']:>12,} {fmt(r['max_t']):>8}"
                bad += r["n_bad"]
                for cand in r["top"]:
                    unverified += not cand["verified"]
                    if c["decisive"] and cand["T"] >= c["tau"]:
                        prom += 1
                        promoted.append((name, cand))
            line += f" | {prom}"
        print(line)
    if state:
        done = len(state["cells"])
        print(f"\nK4 lags done {done} of {len(LAGS)}; wall {state['wall']:.0f} s; kernel crib failures {bad}; "
              f"unverified top candidates {unverified}; PROMOTED {len(promoted)}")
        for lag in LAGS:
            for name in ("AZ", "KA"):
                top = state["cells"].get(str(lag), {}).get(name, {}).get("top", [])
                if top:
                    b = top[0]
                    print(f"  best L{lag:2d} {name} s={b['s']:+d} a={b['a']:2d} c={b['c']:2d} T={fmt(b['T'])}  {b['reduced']}")
        for name, cand in promoted:
            print("PROMOTED (candidate for validation, not a solution):", name, json.dumps(cand, sort_keys=True))
    return 0


def benchmark(batch: int) -> int:
    n = numbers(CT, null_numbering(1))
    print(json.dumps(env_report(0, "none"), sort_keys=True))
    for affinity, counts in (("none", (14, 20, 22)), ("pin", (22,))):
        for workers in counts:
            t0 = time.perf_counter()
            acc = solve_worlds({"b": ("k4", n, (18,))}, workers, batch, affinity)["b"][18]
            wall = time.perf_counter() - t0
            print(f"null world 1, lag 18, workers {workers:2d}, affinity {affinity}: {acc['n_enum']:,} solutions, "
                  f"{acc['n_inj']:,} one-to-one, wall {wall:.2f} s, {acc['n_enum'] / wall:,.0f} solutions/s, "
                  f"max T {fmt(acc['max_t'])}, kernel crib failures {acc['n_bad']}")
    return 0


def sidecheck() -> int:
    """Codex turn 16 ask in bound form: the exact maximum of the turn-15 score over the 12 free alphabet values is
    at least the score of the true plaintext, so a genuine passage scoring at or above the frozen threshold cannot
    be a false negative of the turn-15 reading, whatever the secret alphabet and keystream."""
    quad = quad_table()
    thr = json.load(open(CL2K_CALIB))["z_threshold"]

    def z(pt: str) -> float:
        v = [ord(ch) - 65 for ch in pt]
        return float(sum(quad[((v[i] * 26 + v[i + 1]) * 26 + v[i + 2]) * 26 + v[i + 3]] for i in range(len(v) - 3))) / (len(v) - 3)
    out = {"threshold": thr}
    for source in ("carter", "kahn"):
        txt = letters_only(CARTER if source == "carter" else KAHN)
        npass = len(txt) // N_TEXT
        allz = [z(paste_cribs(txt[k * N_TEXT:(k + 1) * N_TEXT])) for k in range(npass)]
        pick = random.Random(f"ptak-side-{source}").sample(range(npass), 32)
        sub = [allz[k] for k in pick]
        out[source] = {"preregistered_32": {"min": min(sub), "median": sorted(sub)[16], "below_threshold": int(sum(v < thr for v in sub)),
                                            "passages": sorted(pick)},
                       "all_nonoverlapping": {"n": npass, "min": min(allz), "below_threshold": int(sum(v < thr for v in allz)),
                                              "below_best_k4_exact_maximum_-5.358594": int(sum(v < -5.358594 for v in allz)),
                                              "lowest_passages": sorted(range(npass), key=lambda k: allz[k])[:5]}}
    with open(os.path.join(OUT_DIR, "sidecheck.json"), "w") as fh:
        json.dump(out, fh, sort_keys=True, indent=1)
    print(json.dumps(out, sort_keys=True, indent=1))
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    for flag in ("selftest", "benchmark", "calibrate", "freeze", "run", "report", "sidecheck", "profile"):
        ap.add_argument(f"--{flag}", action="store_true")
    ap.add_argument("--workers", type=int, default=min(WORKER_CAP, max(1, len(os.sched_getaffinity(0)) - 2)))
    ap.add_argument("--batch-size", type=int, default=DEFAULT_BATCH, help="enumerated solutions per task")
    ap.add_argument("--affinity", choices=("auto", "none", "pin"), default="auto", help="auto = none (benchmarked)")
    ap.add_argument("--lags", type=str, default="", help="comma list; calibration only, for partial runs")
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("-q", "--quiet", action="store_true")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.WARNING if args.quiet else logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(message)s", datefmt="%H:%M:%S")
    workers = max(1, min(args.workers, WORKER_CAP))
    affinity = "none" if args.affinity == "auto" else args.affinity
    register_geometry("k4", dict(CRIB_DICT))
    kernel()
    if args.selftest:
        return 0 if selftest(workers) else 1
    if args.benchmark or args.profile:
        return benchmark(args.batch_size)
    if args.calibrate:
        lags = [int(x) for x in args.lags.split(",")] if args.lags else list(LAGS)
        return calibrate(workers, args.batch_size, affinity, lags)
    if args.freeze:
        return freeze()
    if args.run:
        return run(workers, args.batch_size, affinity)
    if args.report:
        return report()
    if args.sidecheck:
        return sidecheck()
    ap.print_help()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        LOG.warning("interrupted; finished lags are saved, rerun the same command to resume")
        sys.exit(130)
