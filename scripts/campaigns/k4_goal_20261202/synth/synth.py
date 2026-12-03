#!/usr/bin/env python3
"""synth.py - bottom-up program-synthesis search for the K4 keystream under model class M.

Model class M (BRIEF section 2):  C_i = pi(P_i) + k_i  or  C_i = pi(P_i) - k_i  (mod 26, A=0..Z=25),
pi ANY fixed letter map, k_i = f(i) mod 26 for an integer-valued function f of the 0-indexed letter
position i. The test is the alphabet-independent filter pfree.survivors in both additive forms.

What is enumerated (semantics in grammar.py, hot loop in kern.c):
  P0..P4  operand pools, built once with exact deduplication on the full 97-long integer vector;
  S1..S9  top-level shapes over those pools (see grammar.STAGE_SHAPES);
  R10/R26 linear recurrences k_i = a*k_{i-1} + b*k_{i-2} + c mod m with all a, b, c and seeds;
  R10L/R26L the same plus slope*i, slope 1..25 (extension, reported separately).
Every candidate is tested against 256 "worlds" at once: the real K4 cribs, planted positive controls
(random grammar functions under a random secret alphabet, pfree.planted_pairs), matched nulls
(pfree.null_pairs) and parity-matched nulls. The real cribs are ALSO tested by a literal call to
pfree.survivors on every batch and the two results must agree.

Usage:
  python3 -u synth.py --selftest
  python3 -u synth.py --benchmark
  python3 -u synth.py --workers 2            # full run, writes results.json
"""
from __future__ import annotations

import os

for _v in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS", "NUMEXPR_NUM_THREADS"):
    os.environ.setdefault(_v, "1")          # processes are the outer parallel layer

import argparse
import ctypes
import json
import logging
import mmap
import multiprocessing as mp
import platform
import signal
import subprocess
import sys
import time
from ctypes import POINTER, byref, c_int32, c_int64, c_uint8, c_uint64, c_void_p
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))

import grammar as G  # noqa: E402
from k4base import AZ, C, CRIB, CT, POS  # noqa: E402
from pfree import REAL_PAIRS, n_match, null_pairs, planted_pairs, survivors  # noqa: E402

LOG = logging.getLogger("synth")
N = G.N
MAXW, NP_, NC, HIST_MIN = 256, 11, 24, 5
M64 = (1 << 64) - 1
SUB = 32768                                  # rows per literal pfree.survivors call
GRAMMAR_STAGES = ["P0", "P1", "P2k", "P2", "P3", "P4", "P5", "P6", "S1", "S2", "S3", "S4", "S5", "S6", "S7", "S8",
                  "S9", "S10"]
REC_STAGES = ["R10", "R26", "R10L", "R26L"]
RUN_ORDER = ["R10", "R26", "S1", "S3", "S7", "S2", "S4", "S5", "S10", "S6", "S8", "S9", "R10L", "R26L"]
NULL_KINDS = ("null", "pnull", "snull")   # uniform (pfree.null_pairs) | parity-matched | parity + unit-slope matched
SLOPES = (1, 14)        # extension slopes 1..13; slope s and 26-s are sign-equivalent (the negated recurrence is enumerated too)


# ------------------------------------------------------------------ ctypes mirror of kern.c
class Ctx(ctypes.Structure):
    _fields_ = [("W", c_int32), ("Wpad", c_int32), ("pos", c_int32 * NC), ("pm", c_int32 * NP_), ("pn", c_int32 * NP_),
                ("tpos", (c_uint8 * MAXW) * NP_), ("tneg", (c_uint8 * MAXW) * NP_), ("evthr", c_uint8 * MAXW),
                ("evall", c_uint8 * MAXW),
                ("want", c_uint64 * MAXW), ("wantneg", c_uint64 * MAXW), ("hmul", c_uint64 * N),
                ("pow26", c_uint64 * NP_), ("tab", c_void_p), ("tabmask", c_uint64), ("sig", c_void_p),
                ("sigmask", c_uint64)]


class Acc(ctypes.Structure):
    _fields_ = [(n, c_uint64) for n in ("n_cand", "n_skip", "n_new", "n_signew", "n_big", "n_ev", "ev_over", "err")] \
        + [("hist", (c_uint64 * 12) * MAXW), ("found", c_uint8 * MAXW)]


class Bufs(ctypes.Structure):
    _fields_ = [("out_hash", c_void_p), ("out_vec", c_void_p), ("out_ok", c_void_p), ("out_k24", c_void_p),
                ("ncap", c_int64), ("ev_cand", c_void_p), ("ev_world", c_void_p), ("ev_nm", c_void_p),
                ("ev_sign", c_void_p), ("ev_hash", c_void_p), ("ev_cap", c_int64), ("do_test", c_int32),
                ("do_insert", c_int32)]


def build_kernel(rebuild: bool = False) -> ctypes.CDLL:
    src, so = HERE / "kern.c", HERE / "kern.so"
    if rebuild or not so.exists() or so.stat().st_mtime < src.stat().st_mtime:
        cmd = ["gcc", "-O3", "-march=native", "-funroll-loops", "-fPIC", "-shared", "-o", str(so), str(src)]
        LOG.info("building kernel: %s", " ".join(cmd))
        subprocess.run(cmd, check=True)
    lib = ctypes.CDLL(str(so))
    for fn in ("sizeof_ctx", "sizeof_acc", "sizeof_bufs"):
        getattr(lib, fn).restype = c_uint64
    assert lib.sizeof_ctx() == ctypes.sizeof(Ctx) and lib.sizeof_acc() == ctypes.sizeof(Acc)
    assert lib.sizeof_bufs() == ctypes.sizeof(Bufs)
    head = [POINTER(Ctx), POINTER(Bufs), POINTER(Acc)]
    lib.run_unary.restype = c_int64
    lib.run_unary.argtypes = head + [c_void_p, c_void_p, c_void_p, c_int64, c_void_p, c_int32]
    lib.run_binary.restype = c_int64
    lib.run_binary.argtypes = head + [c_void_p, c_void_p, c_int64, c_void_p, c_int64, c_void_p, c_int32, c_int32, c_int64]
    lib.run_rec.restype = c_int64
    lib.run_rec.argtypes = head + [c_int32] * 7
    lib.run_raw.restype = c_int64
    lib.run_raw.argtypes = head + [c_void_p, c_int64]
    return lib


def fmix64(h: int) -> int:
    h ^= h >> 33
    h = (h * 0xFF51AFD7ED558CCD) & M64
    h ^= h >> 33
    h = (h * 0xC4CEB9FE1A85EC53) & M64
    h ^= h >> 33
    return h


def py_hash(v: Sequence[int], hmul: Sequence[int]) -> int:
    """Python mirror of the kern.c vector hash (v: exact Python ints)."""
    h = 0
    for x, m in zip(v, hmul):
        h = (h + (int(x) & M64) * int(m)) & M64
    return fmix64(h)


# ------------------------------------------------------------------ process-global state (fork-inherited)
class Glob:
    lib: ctypes.CDLL | None = None
    ctx: Ctx | None = None
    store: "Store | None" = None
    stages: list["Stage"] = []
    work: "Work | None" = None
    hmul: list[int] = []
    pin_cpus: list[int] | None = None
    keep: list = []                        # keeps mmaps / arrays alive


GL = Glob()


class Work:
    """Per-process output buffers for one kernel call."""

    def __init__(self, ncap: int, ev_cap: int = 1 << 16, want_vec: bool = False) -> None:
        self.ncap, self.ev_cap = ncap, ev_cap
        self.ok = np.zeros(ncap, np.uint8)
        self.k24 = np.zeros((NC, ncap), np.uint8)
        self.k24s = self.k24.view(np.int8)
        self.ev_cand = np.zeros(ev_cap, np.uint64)
        self.ev_world = np.zeros(ev_cap, np.uint16)
        self.ev_nm = np.zeros(ev_cap, np.uint8)
        self.ev_sign = np.zeros(ev_cap, np.uint8)
        self.ev_hash = np.zeros(ev_cap, np.uint64)
        self.hash = np.zeros(ncap, np.uint64) if want_vec else None
        self.vec = np.zeros((ncap, N), np.int32) if want_vec else None
        b = Bufs()
        b.out_hash = self.hash.ctypes.data if want_vec else None
        b.out_vec = self.vec.ctypes.data if want_vec else None
        b.out_ok, b.out_k24, b.ncap = self.ok.ctypes.data, self.k24.ctypes.data, ncap
        b.ev_cand, b.ev_world, b.ev_nm = self.ev_cand.ctypes.data, self.ev_world.ctypes.data, self.ev_nm.ctypes.data
        b.ev_sign, b.ev_hash, b.ev_cap = self.ev_sign.ctypes.data, self.ev_hash.ctypes.data, ev_cap
        b.do_test, b.do_insert = 1, 1
        self.bufs = b


class Store:
    """Operand pool: distinct int32 97-vectors with provenance. kind 0 terminal (op = named terminal
    index), 1 unary (op, a), 2 binary (op, a, b)."""

    def __init__(self, cap: int = 1 << 16) -> None:
        self.cap, self.n = cap, 0
        self.vecs = np.zeros((cap, N), np.int32)
        self.maxabs = np.zeros(cap, np.int64)
        self.kind = np.zeros(cap, np.int8)
        self.op = np.zeros(cap, np.int32)
        self.a = np.full(cap, -1, np.int32)
        self.b = np.full(cap, -1, np.int32)
        self.index: dict[int, int] = {}

    def _grow(self, need: int) -> None:
        if need <= self.cap:
            return
        cap = max(need, self.cap * 2)
        for name in ("vecs", "maxabs", "kind", "op", "a", "b"):
            old = getattr(self, name)
            new = np.zeros((cap,) + old.shape[1:], old.dtype)
            new[: self.n] = old[: self.n]
            setattr(self, name, new)
        self.cap = cap

    def add_bulk(self, vecs: np.ndarray, kind: int, op: np.ndarray, a: np.ndarray, b: np.ndarray) -> None:
        k = len(vecs)
        self._grow(self.n + k)
        s = slice(self.n, self.n + k)
        self.vecs[s] = vecs
        self.maxabs[s] = np.abs(vecs.astype(np.int64)).max(axis=1)
        self.kind[s], self.op[s], self.a[s], self.b[s] = kind, op, a, b
        self.n += k

    def expr(self, idx: int) -> G.Expr:
        k = int(self.kind[idx])
        if k == 0:
            return ("t", int(self.op[idx]))
        if k == 1:
            return ("u", int(self.op[idx]), self.expr(int(self.a[idx])))
        return ("b", int(self.op[idx]), self.expr(int(self.a[idx])), self.expr(int(self.b[idx])))


@dataclass
class Stage:
    name: str
    kind: str                         # raw | unary | rect | tri | rec
    desc: str = ""
    A: np.ndarray | None = None       # int32 store indices
    B: np.ndarray | None = None
    ops: np.ndarray | None = None     # int32 op codes
    raw: np.ndarray | None = None     # int64 [n][97]
    m: int = 0
    s_lo: int = 0
    s_hi: int = 1

    @property
    def nops(self) -> int:
        return 0 if self.ops is None else len(self.ops)

    def n_units(self) -> int:
        if self.kind == "raw":
            return len(self.raw)
        if self.kind == "rec":
            return self.m * self.m
        return len(self.A)

    def count(self, lo: int, hi: int) -> int:
        k = hi - lo
        if self.kind == "raw":
            return k
        if self.kind == "unary":
            return k * self.nops
        if self.kind == "rect":
            return k * len(self.B) * self.nops
        if self.kind == "tri":
            return self.nops * (k * len(self.A) - (lo + hi - 1) * k // 2)
        return k * self.m ** 3 * (self.s_hi - self.s_lo)

    def total(self) -> int:
        return self.count(0, self.n_units())

    def batches(self, batch: int) -> list[tuple[int, int]]:
        n = self.n_units()
        if self.kind == "tri":
            cum = np.cumsum((len(self.A) - np.arange(n, dtype=np.int64)) * self.nops)
            out, lo = [], 0
            while lo < n:
                base = int(cum[lo - 1]) if lo else 0
                hi = min(n, max(lo + 1, int(np.searchsorted(cum, base + batch, side="right"))))
                out.append((lo, hi))
                lo = hi
            return out
        step = 1 if self.kind == "rec" else (n if self.kind == "raw" else max(1, batch // self.count(0, 1)))
        return [(lo, min(lo + step, n)) for lo in range(0, n, step)]

    def decode(self, lo: int, cand: np.ndarray) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
        """Batch-local candidate index -> (a, b, op). rec: a = ra*m+rb, b = (rc*m+k0)*m+k1, op = slope."""
        cand = np.asarray(cand, dtype=np.int64)
        if self.kind == "raw":
            return lo + cand, np.full(len(cand), -1), np.full(len(cand), -1)
        if self.kind == "unary":
            return self.A[lo + cand // self.nops], np.full(len(cand), -1), self.ops[cand % self.nops]
        if self.kind == "rect":
            per = len(self.B) * self.nops
            rem = cand % per
            return self.A[lo + cand // per], self.B[rem // self.nops], self.ops[rem % self.nops]
        if self.kind == "tri":
            n = len(self.A)
            cum = np.concatenate([[0], np.cumsum((n - np.arange(lo, n, dtype=np.int64)) * self.nops)])
            ia = np.searchsorted(cum, cand, side="right") - 1
            rem = cand - cum[ia]
            p = lo + ia
            return self.A[p], self.A[p + rem // self.nops], self.ops[rem % self.nops]
        ns = self.s_hi - self.s_lo
        return np.full(len(cand), lo), cand // ns, self.s_lo + cand % ns


def render_event(st: Stage, a: int, b: int, op: int, tnames: Sequence[str]) -> tuple[str, G.Expr | tuple]:
    """Human-readable formula and an evaluable description for one decoded candidate."""
    if st.kind == "rec":
        ra, rb = divmod(a, st.m)
        rest, k1 = divmod(b, st.m)
        rc, k0 = divmod(rest, st.m)
        s = f"rec(m={st.m},a={ra},b={rb},c={rc},k0={k0},k1={k1})" + (f"+{op}*i" if op else "")
        return s, ("rec", st.m, ra, rb, rc, k0, k1, op)
    if st.kind == "raw":
        e: G.Expr = ("t", a)
    elif st.kind == "unary":
        e = ("u", op, GL.store.expr(a))
    else:
        e = ("b", op, GL.store.expr(a), GL.store.expr(b))
    return G.render(e, tnames), e


def eval_desc(e: tuple, tvecs: Sequence[G.Vec]) -> G.Vec | None:
    if e[0] == "rec":
        return G.recurrence(*e[1:])
    return G.evaluate(e, tvecs)


# ------------------------------------------------------------------ one batch
def run_batch(st: Stage, lo: int, hi: int, wk: Work, test: bool = True) -> dict:
    """Run the kernel on units [lo, hi) of a stage; apply the literal pfree.survivors filter."""
    lib, ctx, store = GL.lib, GL.ctx, GL.store
    n_exp = st.count(lo, hi)
    if n_exp > wk.ncap:
        raise RuntimeError(f"batch of {n_exp} candidates exceeds buffer {wk.ncap}")
    acc = Acc()
    wk.bufs.do_test = 1 if test else 0
    head = (byref(ctx), byref(wk.bufs), byref(acc))
    if st.kind == "raw":
        r = np.ascontiguousarray(st.raw[lo:hi])
        n = lib.run_raw(*head, r.ctypes.data, hi - lo)
    elif st.kind == "unary":
        a = st.A[lo:hi]
        n = lib.run_unary(*head, store.vecs.ctypes.data, store.maxabs.ctypes.data, a.ctypes.data, hi - lo,
                          st.ops.ctypes.data, st.nops)
    elif st.kind == "rect":
        a = st.A[lo:hi]
        n = lib.run_binary(*head, store.vecs.ctypes.data, a.ctypes.data, hi - lo, st.B.ctypes.data, len(st.B),
                           st.ops.ctypes.data, st.nops, 0, 0)
    elif st.kind == "tri":
        a = st.A[lo:hi]
        n = lib.run_binary(*head, store.vecs.ctypes.data, a.ctypes.data, hi - lo, st.A.ctypes.data, len(st.A),
                           st.ops.ctypes.data, st.nops, 1, lo)
    else:
        ra, rb = divmod(lo, st.m)
        n = lib.run_rec(*head, st.m, ra, rb, 0, st.m, st.s_lo, st.s_hi)
    if n != n_exp:
        raise RuntimeError(f"kernel returned {n} candidates, expected {n_exp}")
    if acc.err:
        raise RuntimeError("fingerprint table full")
    ne = int(acc.n_ev)
    ev_c, ev_w = wk.ev_cand[:ne].astype(np.int64), wk.ev_world[:ne].astype(np.int64)
    ev_n, ev_s, ev_h = wk.ev_nm[:ne].copy(), wk.ev_sign[:ne].copy(), wk.ev_hash[:ne].copy()
    res = {"n": n, "n_cand": int(acc.n_cand), "n_skip": int(acc.n_skip), "n_new": int(acc.n_new),
           "n_signew": int(acc.n_signew), "n_big": int(acc.n_big), "ev_over": int(acc.ev_over),
           "hist": np.ctypeslib.as_array(acc.hist).copy(), "found": np.frombuffer(acc.found, np.uint8).copy(),
           "pf": []}
    if test:
        kmat = wk.k24s[:, :n].T                       # (n, 24) int8, columns contiguous
        ok = wk.ok[:n]
        pf: list[tuple[int, int]] = []
        for j0 in range(0, n, SUB):
            kv = kmat[j0:j0 + SUB]
            for sign in (1, -1):
                msk = survivors(kv, REAL_PAIRS, sign)   # the session's filter, called literally
                if msk.any():
                    pf.extend((j0 + int(j), sign) for j in np.nonzero(msk)[0] if ok[j0 + int(j)])
        if acc.ev_over == 0:
            sel = (ev_w == 0) & (ev_n == NP_)
            kset = {(int(c_), 1) for c_, s_ in zip(ev_c[sel], ev_s[sel]) if s_ & 1}
            kset |= {(int(c_), -1) for c_, s_ in zip(ev_c[sel], ev_s[sel]) if s_ & 2}
            if kset != set(pf):
                raise RuntimeError(f"kernel and pfree.survivors disagree: {sorted(kset)[:5]} vs {pf[:5]}")
        if pf:
            pc = np.array([p[0] for p in pf])
            a_, b_, o_ = st.decode(lo, pc)
            res["pf"] = [(int(x), int(y), int(z), s_) for x, y, z, (_, s_) in zip(a_, b_, o_, pf)]
        # keep at most 32 events per world per batch (highest n_match first); world 0 keeps all
        if ne:
            order = np.lexsort((-ev_n.astype(np.int64), ev_w))
            w_sorted = ev_w[order]
            first = np.searchsorted(w_sorted, w_sorted, side="left")
            keep = order[(np.arange(ne) - first < 32) | (w_sorted == 0)]
            a_, b_, o_ = st.decode(lo, ev_c[keep])
            res["ev"] = (a_.astype(np.int64), np.asarray(b_, np.int64), np.asarray(o_, np.int64), ev_w[keep],
                         ev_n[keep], ev_s[keep], ev_h[keep])
    return res


def _worker_init(ncap: int) -> None:
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    GL.work = Work(ncap)
    if GL.pin_cpus:
        ident = mp.current_process()._identity
        cpu = GL.pin_cpus[(ident[0] - 1) % len(GL.pin_cpus)] if ident else GL.pin_cpus[0]
        try:
            os.sched_setaffinity(0, {cpu})
        except (AttributeError, OSError) as exc:      # degrade gracefully
            LOG.warning("affinity not applied: %s", exc)


def _worker(desc: tuple[int, int, int, bool]) -> dict:
    si, lo, hi, test = desc
    res = run_batch(GL.stages[si], lo, hi, GL.work, test)
    res["si"], res["lo"], res["pid_cpu"] = si, lo, (os.getpid(), sorted(os.sched_getaffinity(0))[:3])
    return res


# ------------------------------------------------------------------ aggregation
class Agg:
    def __init__(self, n_stages: int) -> None:
        self.stats = [dict(n_cand=0, n_skip=0, n_new=0, n_signew=0, n_big=0, ev_over=0, seconds=0.0, batches=0,
                           complete=False) for _ in range(n_stages)]
        self.hist = np.zeros((n_stages, MAXW, 12), np.uint64)
        self.found = np.zeros(MAXW, np.uint8)
        self.events: dict[int, list[tuple]] = {w: [] for w in range(MAXW)}   # (nm, si, a, b, op, sign, hash)
        self.pf: list[tuple] = []                                           # (si, a, b, op, sign)
        self.keep_all = {w for w in range(MAXW) if GL.ctx is not None and GL.ctx.evall[w]}

    def add(self, si: int, res: dict) -> None:
        s = self.stats[si]
        for k in ("n_cand", "n_skip", "n_new", "n_signew", "n_big", "ev_over"):
            s[k] += res[k]
        s["batches"] += 1
        self.hist[si] += res["hist"]
        self.found |= res["found"]
        self.pf.extend((si,) + p for p in res["pf"])
        if "ev" in res:
            a, b, o, w, nm, sg, hs = res["ev"]
            for j in range(len(a)):
                lst = self.events[int(w[j])]
                lst.append((int(nm[j]), si, int(a[j]), int(b[j]), int(o[j]), int(sg[j]), int(hs[j])))
            for wv in set(int(x) for x in w):
                lst = self.events[wv]
                cap = 400000 if wv in self.keep_all else 3000
                if len(lst) > 2 * cap:
                    lst.sort(key=lambda t: (-t[0], t[1]))
                    del lst[cap:]


# ------------------------------------------------------------------ setup
def alloc_table(log2: int) -> np.ndarray:
    mm = mmap.mmap(-1, 4 << log2)             # MAP_SHARED | MAP_ANONYMOUS, zero filled, fork-inherited
    GL.keep.append(mm)
    return np.frombuffer(mm, dtype=np.uint32)


def pair_structure_ok(pairs: list[tuple[int, int, int]]) -> bool:
    return [(m, n) for m, n, _ in pairs] == [(m, n) for m, n, _ in REAL_PAIRS]


def make_plants(seed: int, tnames: list[str], tvecs: list[G.Vec], n_k: int, n_m: int, per_stage: int) -> list[dict]:
    """Planted controls drawn from the reference grammar (grammar.py), NOT from the enumerator."""
    rng = np.random.default_rng(seed)
    plants: list[dict] = []
    for stage in GRAMMAR_STAGES + REC_STAGES:
        got = 0
        while got < per_stage:
            if stage in REC_STAGES:
                m = 10 if stage.startswith("R10") else 26
                p = [int(x) for x in rng.integers(0, m, size=5)]
                slope = int(rng.integers(SLOPES[0], SLOPES[1])) if stage.endswith("L") else 0
                desc: tuple = ("rec", m, *p, slope)
                name = f"rec(m={m},a={p[0]},b={p[1]},c={p[2]},k0={p[3]},k1={p[4]})" + (f"+{slope}*i" if slope else "")
                v = G.recurrence(m, *p, slope)
                need = 5 if m == 10 else 8
            else:
                desc = G.sample_expr(stage, rng, n_k, n_m, len(tnames))
                v = G.evaluate(desc, tvecs)
                name = G.render(desc, tnames)
                need = 8
            if v is None or len({x % 26 for x in (v[p_] for p_ in POS)}) < need:
                continue                        # excluded by a magnitude rule, or degenerate on the cribs
            form = 1 if len(plants) % 2 == 0 else -1    # +1: C = pi(P) + k ; -1: C = pi(P) - k (alternating)
            kv = np.array([(form * v[p_]) % 26 for p_ in POS])
            pairs = planted_pairs(kv, rng)      # random secret alphabet
            assert pair_structure_ok(pairs)
            plants.append({"stage": stage, "form": form, "expr": name, "desc": desc, "vec": v,
                           "d": [d for _, _, d in pairs]})
            got += 1
    return plants


def make_worlds(seed: int, plants: list[dict]) -> tuple[np.ndarray, list[str]]:
    """Target differences (11, 256): world 0 real, then plants, then uniform / parity / parity+slope nulls."""
    rng = np.random.default_rng(seed + 1)
    tgt = np.full((NP_, MAXW), 255, np.uint8)
    kinds = ["real"]
    tgt[:, 0] = [d for _, _, d in REAL_PAIRS]
    for w, p in enumerate(plants, start=1):
        tgt[:, w] = p["d"]
        kinds.append("plant")
    n_null = MAXW - 1 - len(plants)
    n_uni = (n_null * 3 + 7) // 8                # 3/8 uniform, the rest split between the two conditional nulls
    n_par = (n_null - n_uni) // 2
    real_d = np.array([d for _, _, d in REAL_PAIRS])
    gap = np.array([POS[n] - POS[m] for m, n, _ in REAL_PAIRS])
    unit = ((real_d - gap) % 26 == 0) | ((real_d + gap) % 26 == 0)      # the "unit slope" pairs (BRIEF section 3)
    assert int(unit.sum()) == 4 and ((real_d - gap) % 2 == 0).all()
    for w in range(1 + len(plants), MAXW):
        k = w - 1 - len(plants)
        if k < n_uni:
            pairs = null_pairs(rng)             # matched null: random letters at the crib slots
            assert pair_structure_ok(pairs)
            tgt[:, w] = [d for _, _, d in pairs]
            kinds.append("null")
        else:                                   # conditional nulls: keep what is already known about K4
            d = (real_d % 2 + 2 * rng.integers(0, 13, size=NP_)) % 26   # same parities as the real differences
            if k < n_uni + n_par:
                kinds.append("pnull")           # parity-matched
            else:
                d[unit] = real_d[unit]          # parity-matched AND the 4 unit-slope differences kept
                kinds.append("snull")
            tgt[:, w] = d
    assert len(kinds) == MAXW and (tgt < 26).all()
    return tgt, kinds


def make_worlds_slope(seed: int, plants: list[dict]) -> tuple[np.ndarray, list[str], list[str], list[int]]:
    """Slope-closure layout: a "family" is a base difference vector d0 and its 26 worlds d0 - s*gap, s = 0..25.
    A candidate g that matches world s with sign +1 means key = g + s*i fits form C = pi(P) + k; with sign -1
    it means key = -g + s*i fits the same form (equivalently g - s*i in form C = pi(P) - k). So one family
    tests {+-g + s*i : all 26 slopes} for every enumerated g. Families: the real cribs, 2 uniform nulls
    (pfree.null_pairs), 2 parity-matched nulls, 4 parity+unit-slope-matched nulls. Each planted control is
    g + s*i for a random slope s under a random secret alphabet and gets the single world of its own slope."""
    rng = np.random.default_rng(seed + 2)
    real_d = np.array([d for _, _, d in REAL_PAIRS])
    gap = np.array([POS[n] - POS[m] for m, n, _ in REAL_PAIRS])
    unit = ((real_d - gap) % 26 == 0) | ((real_d + gap) % 26 == 0)
    tgt = np.full((NP_, MAXW), 255, np.uint8)
    kinds: list[str] = []
    fam: list[str] = []
    slope: list[int] = []

    def add_family(label: str, kind: str, base: np.ndarray) -> None:
        for s_ in range(26):
            tgt[:, len(kinds)] = (base - s_ * gap) % 26
            kinds.append(kind if s_ == 0 or kind != "real" else "real+s")
            fam.append(label)
            slope.append(s_)

    add_family("real", "real", real_d)
    for p in plants:
        s_ = int(rng.integers(0, 26))
        key = [x + s_ * i for i, x in enumerate(p["vec"])]
        pairs = planted_pairs(np.array([(p["form"] * key[q]) % 26 for q in POS]), rng)
        assert pair_structure_ok(pairs)
        d_pl = np.array([d for _, _, d in pairs])
        tgt[:, len(kinds)] = (d_pl - p["form"] * s_ * gap) % 26     # same de-sloping as add_family
        p["slope"], p["expr"] = s_, f"{p['expr']} + {s_}*i"
        kinds.append("plant")
        fam.append("plant")
        slope.append(p["form"] * s_ % 26)
    k = 0
    for kind, count in (("null", 2), ("pnull", 2), ("snull", 4)):
        for _ in range(count):
            if kind == "null":
                pairs = null_pairs(rng)
                assert pair_structure_ok(pairs)
                base = np.array([d for _, _, d in pairs])
            else:
                base = (real_d % 2 + 2 * rng.integers(0, 13, size=NP_)) % 26
                if kind == "snull":
                    base[unit] = real_d[unit]
            add_family(f"{kind}{k}", kind, base)
            k += 1
    assert len(kinds) == MAXW and (tgt < 26).all(), len(kinds)
    return tgt, kinds, fam, slope


def make_ctx(tgt: np.ndarray, kinds: list[str], plants: list[dict], hmul: list[int], tab: np.ndarray,
             sig: np.ndarray, real_thr: int, null_thr: int) -> Ctx:
    ctx = Ctx()
    ctx.W = ctx.Wpad = MAXW
    for j, p in enumerate(POS):
        ctx.pos[j] = p
    for j, (m, n, _) in enumerate(REAL_PAIRS):
        ctx.pm[j], ctx.pn[j] = m, n
        ctx.pow26[j] = 26 ** j
    tneg = ((26 - tgt.astype(np.int64)) % 26).astype(np.uint8)
    ctypes.memmove(ctypes.addressof(ctx.tpos), np.ascontiguousarray(tgt).ctypes.data, NP_ * MAXW)
    ctypes.memmove(ctypes.addressof(ctx.tneg), np.ascontiguousarray(tneg).ctypes.data, NP_ * MAXW)
    for w, k in enumerate(kinds):
        ctx.evthr[w] = {"real": real_thr, "plant": NP_, "real+s": max(real_thr, 8)}.get(k, null_thr)
        ctx.evall[w] = 1 if k in ("real", "real+s") else 0     # never drop an event on the real cribs
    plant_worlds = [w for w, k in enumerate(kinds) if k == "plant"]
    assert len(plant_worlds) == len(plants)
    for w, p in zip(plant_worlds, plants):
        ctx.want[w] = py_hash(p["vec"], hmul)
        ctx.wantneg[w] = py_hash([-x for x in p["vec"]], hmul)
    for i, m in enumerate(hmul):
        ctx.hmul[i] = m
    ctx.tab, ctx.tabmask = tab.ctypes.data, len(tab) - 1
    ctx.sig, ctx.sigmask = sig.ctypes.data, len(sig) - 1
    return ctx


def setup(args: argparse.Namespace) -> dict:
    """Kernel, terminals, plants, worlds, tables, context."""
    GL.lib = build_kernel(args.rebuild)
    tnames, tvecs, n_k, n_m = G.terminals()
    rng = np.random.default_rng(args.seed)
    GL.hmul = [int(x) for x in rng.integers(0, 2 ** 64, size=N, dtype=np.uint64)]
    plants = make_plants(args.seed + 7, tnames, tvecs, n_k, n_m, args.plants_per_stage)
    fam: list[str] = []
    slope: list[int] = []
    if getattr(args, "slope_run", False):
        tgt, kinds, fam, slope = make_worlds_slope(args.seed, plants)
    else:
        tgt, kinds = make_worlds(args.seed, plants)
    tab = alloc_table(args.table_log2)
    sig = alloc_table(max(16, args.table_log2 - 4))
    GL.ctx = make_ctx(tgt, kinds, plants, GL.hmul, tab, sig, args.real_thr, args.null_thr)
    GL.store = Store()
    return {"tnames": tnames, "tvecs": tvecs, "n_k": n_k, "n_m": n_m, "plants": plants, "tgt": tgt,
            "kinds": kinds, "tab": tab, "sig": sig, "fam": fam, "slope": slope}


def pool_stage(st: Stage, agg: Agg, si: int, wk: Work, batch: int) -> np.ndarray:
    """Run a pool-building stage in this process. Returns candidate -> store index (-1 = not pooled)."""
    store = GL.store
    kind = {"raw": 0, "unary": 1}.get(st.kind, 2)
    out = []
    t0 = time.perf_counter()
    for lo, hi in st.batches(batch):
        res = run_batch(st, lo, hi, wk, True)
        agg.add(si, res)
        n = res["n"]
        hl, okl = wk.hash[:n].tolist(), wk.ok[:n].tolist()
        gidx = np.full(n, -1, np.int64)
        newpos: list[int] = []
        base, index = store.n, store.index
        for j in range(n):
            if okl[j] != 1:
                continue
            g = index.get(hl[j])
            if g is None:
                g = base + len(newpos)
                index[hl[j]] = g
                newpos.append(j)
            gidx[j] = g
        if newpos:
            npos = np.array(newpos)
            a_, b_, o_ = st.decode(lo, npos)
            if st.kind == "raw":
                o_, a_ = a_, np.full(len(npos), -1)   # terminal: op field = named terminal index
            store.add_bulk(wk.vec[npos], kind, o_, a_, b_)
        out.append(gidx)
    agg.stats[si]["seconds"] = time.perf_counter() - t0
    agg.stats[si]["complete"] = True
    return np.concatenate(out)


def uniq(*arrs: np.ndarray) -> np.ndarray:
    x = np.concatenate([np.asarray(a).ravel() for a in arrs])
    return np.unique(x[x >= 0]).astype(np.int32)


def build_stages(env: dict, agg_holder: list, batch: int) -> list[Stage]:
    """Pool pass (P0..P4, in this process) and definition of the streaming stages."""
    tvecs, n_k, n_m = env["tvecs"], env["n_k"], env["n_m"]
    allu = np.arange(G.NU, dtype=np.int32)
    b6, b5 = np.array(G.B6, np.int32), np.array(G.B5, np.int32)
    sh = G.STAGE_SHAPES
    stages: list[Stage] = [Stage("P0", "raw", sh["P0"], raw=np.array(tvecs, dtype=np.int64))]
    names = GRAMMAR_STAGES + REC_STAGES
    agg = Agg(len(names))
    agg_holder.append(agg)
    wk = Work(max(batch, 1 << 16) + 4096, want_vec=True)
    GL.stages = stages

    def run_pool(st: Stage) -> np.ndarray:
        if st.name != "P0":
            stages.append(st)
        mp_ = pool_stage(st, agg, len(stages) - 1, wk, batch)
        LOG.info("pool %-3s %-70s cand %9d  store %8d", st.name, st.desc[:70], st.total(), GL.store.n)
        return mp_

    m0 = run_pool(stages[0])
    t_idx, k_idx, m_idx = uniq(m0), uniq(m0[:n_k]), uniq(m0[:n_m])
    assert (t_idx[:len(k_idx)] == k_idx).all() and (t_idx[:len(m_idx)] == m_idx).all()
    m1 = run_pool(Stage("P1", "unary", sh["P1"], A=t_idx, ops=allu)).reshape(len(t_idx), G.NU)
    xt, xm, xk = uniq(t_idx, m1), uniq(m_idx, m1[:len(m_idx)]), uniq(k_idx, m1[:len(k_idx)])
    bk = uniq(run_pool(Stage("P2k", "tri", sh["P2k"], A=k_idx, ops=b6)))
    d1k = uniq(xk, bk)
    bm = uniq(run_pool(Stage("P2", "tri", sh["P2"], A=m_idx, ops=b6)))
    d1m = uniq(xm, bm)
    wtk = uniq(run_pool(Stage("P3", "rect", sh["P3"], A=t_idx, B=k_idx, ops=b6)))
    zm = uniq(xm, run_pool(Stage("P4", "unary", sh["P4"], A=xm, ops=allu)))
    ud1k = uniq(run_pool(Stage("P5", "unary", sh["P5"], A=d1k, ops=allu)))
    d2k = uniq(d1k, ud1k, run_pool(Stage("P6", "tri", sh["P6"], A=d1k, ops=b6)))
    env["classes"] = {"K": len(k_idx), "M": len(m_idx), "T": len(t_idx), "XT": len(xt), "XM": len(xm),
                      "D1K": len(d1k), "BM": len(bm), "D1M": len(d1m), "WTK": len(wtk), "ZM": len(zm),
                      "D2K": len(d2k), "store": GL.store.n}
    stages += [
        Stage("S1", "tri", sh["S1"], A=t_idx, ops=b5),
        Stage("S2", "unary", sh["S2"], A=xt, ops=allu),
        Stage("S3", "unary", sh["S3"], A=d1m, ops=allu),
        Stage("S4", "unary", sh["S4"], A=wtk, ops=allu),
        Stage("S5", "rect", sh["S5"], A=xt, B=m_idx, ops=b5),
        Stage("S6", "tri", sh["S6"], A=xm, ops=b5),
        Stage("S7", "rect", sh["S7"], A=bm, B=m_idx, ops=b5),
        Stage("S8", "unary", sh["S8"], A=zm, ops=allu),
        Stage("S9", "unary", sh["S9"], A=d2k, ops=allu),
        Stage("S10", "rect", sh["S10"], A=zm, B=k_idx, ops=b5),
        Stage("R10", "rec", "k_i = a*k_{i-1} + b*k_{i-2} + c mod 10, all a,b,c,k0,k1", m=10),
        Stage("R26", "rec", "k_i = a*k_{i-1} + b*k_{i-2} + c mod 26, all a,b,c,k0,k1", m=26),
        Stage("R10L", "rec", "R10 + slope*i, slope 1..13 (extension)", m=10, s_lo=SLOPES[0], s_hi=SLOPES[1]),
        Stage("R26L", "rec", "R26 + slope*i, slope 1..13 (extension)", m=26, s_lo=SLOPES[0], s_hi=SLOPES[1]),
    ]
    assert [s.name for s in stages] == names
    return stages


# ------------------------------------------------------------------ environment / affinity
def cpu_topology() -> dict:
    info: dict = {"usable": sorted(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else []}
    nodes = {}
    for p in sorted(Path("/sys/devices/system/node").glob("node[0-9]*")):
        try:
            nodes[p.name] = (p / "cpulist").read_text().strip()
        except OSError:
            pass
    info["numa"] = nodes
    sib = set()
    for p in Path("/sys/devices/system/cpu").glob("cpu[0-9]*/topology/thread_siblings_list"):
        try:
            sib.add(p.read_text().strip())
        except OSError:
            pass
    info["smt"] = any("," in s or "-" in s for s in sib)
    return info


def pick_pin_cpus(k: int) -> list[int]:
    """The k least busy usable CPUs over a 0.3 s /proc/stat sample (ties: highest CPU id)."""
    def snap() -> dict[int, tuple[int, int]]:
        out = {}
        for line in Path("/proc/stat").read_text().splitlines():
            if line.startswith("cpu") and line[3].isdigit():
                f = line.split()
                vals = [int(x) for x in f[1:9]]
                out[int(f[0][3:])] = (sum(vals), vals[3] + vals[4])
        return out
    a = snap()
    time.sleep(0.3)
    b = snap()
    usable = sorted(os.sched_getaffinity(0))
    busy = {c: 1.0 - (b[c][1] - a[c][1]) / max(1, b[c][0] - a[c][0]) for c in usable if c in a}
    return sorted(busy, key=lambda c: (round(busy[c], 2), -c))[:k]


def env_report(args: argparse.Namespace) -> dict:
    flags = ""
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("flags"):
                flags = " ".join(f for f in line.split(":")[1].split() if f.startswith(("avx", "sse4", "bmi", "popcnt")))
                break
    except OSError:
        pass
    gcc = subprocess.run(["gcc", "--version"], capture_output=True, text=True).stdout.splitlines()[0]
    return {"python": platform.python_version(), "numpy": np.__version__, "gcc": gcc, "cpu_flags": flags,
            "workers": args.workers, "batch_size": args.batch_size, "affinity": args.affinity,
            "native_threads": {v: os.environ.get(v) for v in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS")},
            "topology": cpu_topology(), "table_log2": args.table_log2}


# ------------------------------------------------------------------ streaming pass
def run_streaming(args: argparse.Namespace, stages: list[Stage], agg: Agg, names_to_run: list[str],
                  ckpt: dict, t_start: float, slots: int) -> str:
    """Run the streaming stages with the worker pool. Returns 'complete' | 'timeout' | 'interrupted'."""
    idx = {s.name: i for i, s in enumerate(stages)}
    ncap = max(max(s.count(lo, hi) for lo, hi in s.batches(args.batch_size)) for s in stages if s.name in names_to_run)
    GL.pin_cpus = pick_pin_cpus(args.workers) if args.affinity == "pin" else None
    if GL.pin_cpus:
        LOG.info("affinity pin: workers -> CPUs %s", GL.pin_cpus)
    ctx = mp.get_context("fork")
    pool = ctx.Pool(args.workers, initializer=_worker_init, initargs=(ncap + 64,))
    status = "complete"
    try:
        for name in names_to_run:
            si = idx[name]
            st = stages[si]
            used = sum(s["n_new"] for s in agg.stats)
            if (used + st.total()) > 0.92 * slots:
                LOG.warning("stage %s skipped: %d candidates could exceed 92%% of the fingerprint table", name, st.total())
                continue
            replay = name in ckpt
            descs = [(si, lo, hi, not replay) for lo, hi in st.batches(args.batch_size)]
            t0 = time.perf_counter()
            last = t0
            done = 0
            tmp = Agg(len(stages)) if replay else agg
            for res in pool.imap_unordered(_worker, descs, chunksize=1):
                tmp.add(si, res)
                done += 1
                now = time.perf_counter()
                if now - last >= args.progress_secs:
                    last = now
                    c = tmp.stats[si]["n_cand"]
                    LOG.info("  %s %d/%d batches  %.3e cand  %.2f M/s  distinct so far %.4e", name, done, len(descs),
                             c, c / (now - t0) / 1e6, used + tmp.stats[si]["n_new"])
                if args.max_seconds and now - t_start > args.max_seconds:
                    status = "timeout"
                    break
            dt = time.perf_counter() - t0
            if replay:                           # table restored; reuse the checkpointed results
                saved = ckpt[name]
                assert saved["stats"]["n_new"] == tmp.stats[si]["n_new"], "replay distinct count mismatch"
                agg.stats[si] = saved["stats"]
                agg.hist[si] = saved["hist"]
                agg.found |= saved["found"]
                agg.pf.extend(saved["pf"])
                for w, lst in saved["events"].items():
                    agg.events[w].extend(lst)
                LOG.info("stage %-4s replayed from checkpoint (%.1f s)", name, dt)
                continue
            s = agg.stats[si]
            s["seconds"] = dt
            s["complete"] = status == "complete"
            LOG.info("stage %-4s %-58s cand %.4e new %.4e (%.1f%%) %.1f s %.2f M/s", name, st.desc[:58], s["n_cand"],
                     s["n_new"], 100.0 * s["n_new"] / max(1, s["n_cand"]), dt, s["n_cand"] / max(dt, 1e-9) / 1e6)
            if status != "complete":
                LOG.warning("wall-time cap reached in stage %s (%d/%d batches done)", name, done, len(descs))
                break
            ckpt[name] = {"stats": dict(s), "hist": agg.hist[si].copy(), "found": agg.found.copy(),
                          "pf": [p for p in agg.pf if p[0] == si],
                          "events": {w: [e for e in lst if e[1] == si] for w, lst in agg.events.items()}}
            save_ckpt(args, ckpt)
    except KeyboardInterrupt:
        status = "interrupted"
        LOG.warning("interrupted: terminating workers")
    finally:
        pool.terminate()
        pool.join()
    return status


def ckpt_key(args: argparse.Namespace) -> tuple:
    return (args.seed, args.plants_per_stage, args.real_thr, args.null_thr, args.batch_size, bool(args.slope_run))


def save_ckpt(args: argparse.Namespace, ckpt: dict) -> None:
    """Stage-level checkpoint as plain JSON (self-produced file; no pickle)."""
    ser = {name: {"stats": d["stats"], "hist": np.asarray(d["hist"]).tolist(), "found": np.asarray(d["found"]).tolist(),
                  "pf": [list(p) for p in d["pf"]],
                  "events": {str(w): [list(e) for e in lst] for w, lst in d["events"].items() if lst}}
           for name, d in ckpt.items()}
    tmp = Path(args.out).with_suffix(".ckpt.tmp")
    with open(tmp, "w") as fh:
        json.dump({"key": list(ckpt_key(args)), "stages": ser}, fh)
    tmp.replace(Path(args.out).with_suffix(".ckpt"))


def load_ckpt(args: argparse.Namespace) -> dict:
    p = Path(args.out).with_suffix(".ckpt")
    if not (args.resume and p.exists()):
        return {}
    with open(p) as fh:
        d = json.load(fh)
    if d.get("key") != list(ckpt_key(args)):
        LOG.warning("checkpoint ignored: parameters differ")
        return {}
    out = {name: {"stats": v["stats"], "hist": np.array(v["hist"], dtype=np.uint64),
                  "found": np.array(v["found"], dtype=np.uint8), "pf": [tuple(p_) for p_ in v["pf"]],
                  "events": {int(w): [tuple(e) for e in lst] for w, lst in v["events"].items()}}
           for name, v in d["stages"].items()}
    LOG.info("resuming: stages %s will be replayed without re-testing", sorted(out))
    return out


# ------------------------------------------------------------------ reporting
def world_pairs(tgt: np.ndarray, w: int) -> list[tuple[int, int, int]]:
    return [(m, n, int(tgt[j, w])) for j, (m, n, _) in enumerate(REAL_PAIRS)]


def verify_event(env: dict, stages: list[Stage], ev: tuple, w: int) -> dict:
    """Re-derive one event with the reference evaluator and pfree.n_match (independent of kern.c)."""
    nm, si, a, b, op, sign, hsh = ev
    text, desc = render_event(stages[si], a, b, op, env["tnames"])
    v = eval_desc(desc, env["tvecs"])
    out = {"expr": text, "stage": stages[si].name, "n_match": nm, "sign_bits": sign}
    if v is None:
        out["verified"] = False
        return out
    kv = np.array([[x % 26 for x in (v[p] for p in POS)]])
    pairs = world_pairs(env["tgt"], w)
    nmp, nmn = int(n_match(kv, pairs, 1)[0]), int(n_match(kv, pairs, -1)[0])
    out["pfree_n_match"] = {"+1": nmp, "-1": nmn}
    out["verified"] = (py_hash(v, GL.hmul) == hsh) and max(nmp, nmn) == nm
    best_sign = 1 if nmp >= nmn else -1
    out["failed_pairs"] = [f"{CRIB[POS[m]]}{POS[m]}->{POS[n]}" for m, n, d in pairs
                           if (best_sign * (int(kv[0, n]) - int(kv[0, m])) - d) % 26]
    out["_vec"] = v
    return out


def best_from_hist(h: np.ndarray) -> int:
    nz = np.nonzero(h)[0]
    return int(nz.max()) if len(nz) else HIST_MIN - 1      # 4 means "below 5"


def report(args: argparse.Namespace, env: dict, stages: list[Stage], agg: Agg, status: str, wall: float) -> dict:
    kinds, plants, tgt = env["kinds"], env["plants"], env["tgt"]
    tot_hist = agg.hist.sum(axis=0)
    best = np.array([best_from_hist(tot_hist[w]) for w in range(MAXW)])
    n_cand = sum(s["n_cand"] for s in agg.stats)
    n_new = sum(s["n_new"] for s in agg.stats)
    n_sig = 16 * sum(s["n_signew"] for s in agg.stats)
    occupied = int(np.count_nonzero(env["tab"])) if args.count_table else None
    out: dict = {
        "id": "synth", "status_run": status, "wall_seconds": round(wall, 1), "env": env_report(args),
        "seed": args.seed, "classes": env["classes"],
        "stages": [{"name": st.name, "shape": " ".join(st.desc.split()), "kind": st.kind, **agg.stats[i],
                    "real_best": best_from_hist(agg.hist[i, 0]),
                    **{f"{kd}_best_mean": float(np.mean([best_from_hist(agg.hist[i, w]) for w in range(MAXW) if kinds[w] == kd]))
                       for kd in NULL_KINDS}}
                   for i, st in enumerate(stages)],
        "totals": {"candidate_expressions": n_cand, "skipped_rule_R2": sum(s["n_skip"] for s in agg.stats),
                   "distinct_functions": n_new, "table_occupied_check": occupied,
                   "distinct_difference_signatures_est": n_sig,
                   "expected_chance_survivors_per_world": 2 * n_sig / 26.0 ** 11,
                   "event_overflow": sum(s["ev_over"] for s in agg.stats)},
    }
    # --- real cribs
    real_hist = {int(k): int(tot_hist[0, k]) for k in range(HIST_MIN, 12)}
    rb = int(best[0])
    evs = sorted(agg.events[0], key=lambda t: (-t[0], t[1], t[2], t[3], t[4]))
    seen: dict[int, dict] = {}
    for ev in evs:
        if ev[0] < max(args.real_thr, rb - 1) or len(seen) >= args.max_list:
            continue
        if ev[6] in seen:
            seen[ev[6]]["n_expressions"] += 1
            continue
        d = verify_event(env, stages, ev, 0)
        d.pop("_vec", None)
        d["n_expressions"] = 1
        seen[ev[6]] = d
    surv = []
    for si, a, b, op, sign in agg.pf:
        text, desc = render_event(stages[si], a, b, op, env["tnames"])
        surv.append({"stage": stages[si].name, "expr": text, "sign": sign, "_desc": desc})
    out["real"] = {"hist_n_match_ge5": real_hist, "best_n_match": rb, "top_near_misses": list(seen.values()),
                   "pfree_survivors": [{k: v for k, v in s.items() if k != "_desc"} for s in surv]}
    env["_survivors"] = surv
    # --- planted controls
    pl = []
    for w, p in enumerate(plants, start=1):
        f = int(agg.found[w])
        rec = {"world": w, "stage": p["stage"], "form": p["form"], "planted": p["expr"],
               "recovered_exact": bool(f & 1), "recovered_as_negation": bool(f & 2),
               "n_candidates_at_11": int(tot_hist[w, 11])}
        ev11 = [e for e in agg.events[w] if e[0] == NP_]
        if ev11:
            d = verify_event(env, stages, min(ev11, key=lambda t: (t[1], t[2], t[3], t[4])), w)
            rec["example_recovered"] = d["expr"]
            rec["example_verified_by_pfree"] = bool(d["verified"])
        pl.append(rec)
    out["planted"] = {"n": len(plants), "recovered": sum(1 for r in pl if r["recovered_exact"] or r["recovered_as_negation"]),
                      "recovered_any_11": sum(1 for r in pl if r["n_candidates_at_11"] > 0), "detail": pl}
    # --- nulls
    for kind in NULL_KINDS:
        ws = [w for w in range(MAXW) if kinds[w] == kind]
        bs = best[ws]
        dist = {int(k): int((bs == k).sum()) for k in sorted(set(bs.tolist()))}
        ge = int((bs >= rb).sum())
        ex = []
        for w in ws:
            for ev in sorted(agg.events[w], key=lambda t: -t[0])[:1]:
                if ev[0] >= 9 and len(ex) < 12:
                    d = verify_event(env, stages, ev, w)
                    ex.append({"world": w, "n_match": ev[0], "expr": d["expr"], "verified": bool(d["verified"])})
        cnt = tot_hist[ws].astype(np.float64)                 # candidates (with duplicates) at each n_match level
        tail = cnt[:, ::-1].cumsum(axis=1)[:, ::-1]           # ... at n_match >= k
        real_tail = tot_hist[0].astype(np.float64)[::-1].cumsum()[::-1]
        out[kind] = {"worlds": len(ws), "best_n_match_distribution": dist,
                     "worlds_with_full_survivor": int((bs == NP_).sum()),
                     "worlds_best_ge_real_best": ge, "p_value_best_ge_real": (1 + ge) / (1 + len(ws)),
                     "mean_count_by_n_match": {int(k): float(cnt[:, k].mean()) for k in range(HIST_MIN, 12)},
                     "count_ge_k": {int(k): {"real": int(real_tail[k]), "null_median": float(np.median(tail[:, k])),
                                             "null_max": int(tail[:, k].max()),
                                             "frac_null_worlds_ge_real": float((tail[:, k] >= real_tail[k]).mean())}
                                    for k in range(HIST_MIN, 12)},
                     "examples_best_ge9": ex}
    return out


def report_slope(args: argparse.Namespace, env: dict, stages: list[Stage], agg: Agg, status: str, wall: float) -> dict:
    """Report for --slope-run: families of 26 slope worlds (see make_worlds_slope)."""
    kinds, fam, slope, plants = env["kinds"], env["fam"], env["slope"], env["plants"]
    tot_hist = agg.hist.sum(axis=0)
    best = np.array([best_from_hist(tot_hist[w]) for w in range(MAXW)])
    n_sig = 16 * sum(s["n_signew"] for s in agg.stats)
    out: dict = {
        "id": "synth-slope", "status_run": status, "wall_seconds": round(wall, 1), "env": env_report(args),
        "seed": args.seed, "classes": env["classes"],
        "stages": [{"name": st.name, "shape": " ".join(st.desc.split()), "kind": st.kind, **agg.stats[i]}
                   for i, st in enumerate(stages)],
        "totals": {"candidate_expressions": sum(s["n_cand"] for s in agg.stats),
                   "distinct_functions": sum(s["n_new"] for s in agg.stats),
                   "distinct_difference_signatures_est": n_sig, "slopes_per_function": 26,
                   "event_overflow": sum(s["ev_over"] for s in agg.stats)},
    }
    fams: dict[str, dict] = {}
    for label in dict.fromkeys(f for f in fam if f != "plant"):
        ws = [w for w in range(MAXW) if fam[w] == label]
        fams[label] = {"kind": kinds[ws[0]].split("+")[0], "best_n_match": int(best[ws].max()),
                       "best_by_slope": [int(best[w]) for w in ws],
                       "count_ge_k": {int(k): int(tot_hist[ws][:, k:].sum()) for k in range(6, 12)},
                       "full_survivors": int(tot_hist[ws, 11].sum())}
    out["families"] = fams
    rb = fams["real"]["best_n_match"]
    for kind in NULL_KINDS:
        sel = [f for f in fams.values() if f["kind"] == kind]
        out[kind] = {"families": len(sel), "best_n_match": [f["best_n_match"] for f in sel],
                     "families_best_ge_real": sum(1 for f in sel if f["best_n_match"] >= rb),
                     "full_survivors": sum(f["full_survivors"] for f in sel),
                     "count_ge_real_best": [f["count_ge_k"].get(rb, 0) for f in sel]}
    # near-misses of the real family, re-derived with grammar.py + pfree on the REAL pairs with the slope put back
    rows = sorted(((ev, w) for w in range(26) for ev in agg.events[w]), key=lambda t: (-t[0][0], t[1], t[0][1:5]))
    seen: dict[tuple, dict] = {}
    surv = []
    for ev, w in rows:
        if ev[0] < max(8, rb - 1) or (len(seen) >= args.max_list and ev[0] < NP_):
            continue
        key = (ev[6], w)
        if key in seen:
            seen[key]["n_expressions"] += 1
            continue
        d = verify_event(env, stages, ev, w)
        v = d.pop("_vec", None)
        d["slope"], d["n_expressions"] = slope[w], 1
        if v is not None:
            direct = {}
            for bit, sg in ((1, 1), (2, -1)):
                if ev[5] & bit:
                    kv = np.array([[(sg * v[p] + slope[w] * p) % 26 for p in POS]])
                    direct[f"{'+' if sg > 0 else '-'}f+{slope[w]}*i"] = int(n_match(kv, REAL_PAIRS, 1)[0])
                    if ev[0] == NP_ and bool(survivors(kv, REAL_PAIRS, 1)[0]):
                        surv.append({"expr": d["expr"], "key": f"{'' if sg > 0 else '-'}({d['expr']}) + {slope[w]}*i",
                                     "sign": 1, "_key_vec": [sg * x + slope[w] * i for i, x in enumerate(v)]})
            d["direct_n_match_on_real_pairs"] = direct
            d["verified"] = bool(d["verified"]) and all(x == ev[0] for x in direct.values())
        seen[key] = d
    out["real"] = {"best_n_match": rb, "best_by_slope": fams["real"]["best_by_slope"],
                   "count_ge_k": fams["real"]["count_ge_k"], "full_survivors_hist": fams["real"]["full_survivors"],
                   "pfree_survivors_slope0": len(agg.pf), "top_near_misses": list(seen.values()),
                   "survivors": [{k: v for k, v in s_.items() if k != "_key_vec"} for s_ in surv]}
    env["_slope_survivors"] = surv
    pl = []
    for w in range(MAXW):
        if kinds[w] != "plant":
            continue
        p = plants[len(pl)]
        f = int(agg.found[w])
        pl.append({"world": w, "stage": p["stage"], "form": p["form"], "planted": p["expr"], "slope": p["slope"],
                   "recovered_exact": bool(f & 1), "recovered_as_negation": bool(f & 2),
                   "n_candidates_at_11": int(tot_hist[w, 11])})
    out["planted"] = {"n": len(pl), "recovered": sum(1 for r in pl if r["recovered_exact"] or r["recovered_as_negation"]),
                      "recovered_any_11": sum(1 for r in pl if r["n_candidates_at_11"] > 0), "detail": pl}
    return out


def complete_survivors(env: dict, out: dict, args: argparse.Namespace) -> None:
    """Requirement 4: for every full survivor solve pi on the crib letters and complete the plaintext."""
    import complete as CP
    quad = CP.load_quadgrams()
    done: dict[tuple, dict] = {}
    for s in env.get("_survivors", []):
        v = eval_desc(s["_desc"], env["tvecs"])
        key = (tuple(x % 26 for x in v), s["sign"])
        if key in done or len(done) >= args.max_list:
            continue
        done[key] = {"expr": s["expr"], "sign": s["sign"], **CP.complete_candidate(v, s["sign"], quad, seed=args.seed)}
    out["real"]["survivor_completions"] = list(done.values())


# ------------------------------------------------------------------ self-test
def selftest(args: argparse.Namespace) -> int:
    args.table_log2 = 24
    env = setup(args)
    lib, ctx, hmul = GL.lib, GL.ctx, GL.hmul
    tvecs, tnames = env["tvecs"], env["tnames"]
    rng = np.random.default_rng(99)
    fails = 0

    def check(name: str, cond: bool, extra: str = "") -> None:
        nonlocal fails
        fails += 0 if cond else 1
        print(f"  [{'PASS' if cond else 'FAIL'}] {name} {extra}")

    # operands: terminals, random small / signed / large vectors
    ops_vecs = [np.array(v, np.int64) for v in tvecs[:60]]
    for scale in (5, 60, 3000, 10 ** 6, 2 ** 20, 2 ** 31 - 1):
        for _ in range(12):
            ops_vecs.append(rng.integers(-scale, scale + 1, size=N))
    st = Store()
    st.add_bulk(np.array(ops_vecs).astype(np.int32), 0, np.arange(len(ops_vecs)), np.full(len(ops_vecs), -1),
                np.full(len(ops_vecs), -1))
    GL.store = st
    pyv = [[int(x) for x in v] for v in ops_vecs]
    na = len(pyv)
    wk = Work(max(na * G.NU, na * na * 6) + 64, want_vec=True)
    # 1. unary ops vs reference
    stage = Stage("u", "unary", A=np.arange(na, dtype=np.int32), ops=np.arange(G.NU, dtype=np.int32))
    res = run_batch(stage, 0, na, wk, True)
    bad = 0
    for ia in range(na):
        for op in range(G.NU):
            j = ia * G.NU + op
            ref = G.apply_unary(op, pyv[ia])
            if ref is None:
                bad += wk.ok[j] != 0
                continue
            fits = G.maxabs(ref) <= G.CAP_OPERAND
            bad += wk.ok[j] != (1 if fits else 2)
            bad += int(wk.hash[j]) != py_hash(ref, hmul)
            if fits:
                bad += not np.array_equal(wk.vec[j], np.array(ref, np.int64).astype(np.int32))
    check("unary ops: kern.c == grammar.py (vectors, hashes, rule R2)", bad == 0, f"({na * G.NU} cases, {res['n_skip']} skipped)")
    # 2. binary ops, rect and tri
    stage = Stage("b", "rect", A=np.arange(na, dtype=np.int32), B=np.arange(na, dtype=np.int32), ops=np.array(G.B6, np.int32))
    run_batch(stage, 0, na, wk, True)
    bad = 0
    for ia in range(0, na, 3):
        for ib in range(na):
            for io, op in enumerate(G.B6):
                j = (ia * na + ib) * 6 + io
                ref = G.apply_binary(op, pyv[ia], pyv[ib])
                bad += int(wk.hash[j]) != py_hash(ref, hmul)
    check("binary ops (rect): kern.c == grammar.py", bad == 0)
    stage = Stage("t", "tri", A=np.arange(na, dtype=np.int32), ops=np.array(G.B5, np.int32))
    bad = 0
    for lo, hi in stage.batches(5000):
        res = run_batch(stage, lo, hi, wk, True)
        cand = np.arange(res["n"])
        a_, b_, o_ = stage.decode(lo, cand)
        for j in range(0, res["n"], 7):
            ref = G.apply_binary(int(o_[j]), pyv[int(a_[j])], pyv[int(b_[j])])
            bad += int(wk.hash[j]) != py_hash(ref, hmul)
        bad += not ((a_ <= b_).all() and (a_ >= lo).all() and (a_ < hi).all())
    check("binary ops (tri): enumeration order and decode", bad == 0, f"({stage.total()} candidates)")
    # 3. world matching vs pfree.n_match / pfree.survivors on random + near-hit vectors
    nv = 60000
    raw = rng.integers(0, 26, size=(nv, N)).astype(np.int64)
    tgt = env["tgt"]
    for t in range(2000):                    # force matches: copy a world's differences into random rows
        w = 0 if t < 16 else int(rng.integers(0, MAXW))      # the first 16 rows are full matches on the real cribs
        sgn = 1 if t % 2 == 0 else -1
        nkeep = 11 if t < 16 else int(rng.integers(5, 12))
        for j in sorted(rng.permutation(NP_)[:nkeep]):   # chain order, so later pairs do not undo earlier ones
            m, n, _ = REAL_PAIRS[j]
            raw[t, POS[n]] = raw[t, POS[m]] + sgn * int(tgt[j, w])
    saved_thr, saved_all = bytes(ctx.evthr), bytes(ctx.evall)
    for w in range(MAXW):
        ctx.evthr[w] = HIST_MIN
        ctx.evall[w] = 1
    wk2 = Work(nv + 64, ev_cap=1 << 22)
    acc = Acc()
    n = lib.run_raw(byref(ctx), byref(wk2.bufs), byref(acc), raw.ctypes.data, nv)
    kmat = (raw[:, POS] % 26)
    hist = np.ctypeslib.as_array(acc.hist)
    bad = int(acc.ev_over) != 0
    evmap = {(int(c_), int(w_)): (int(nm_), int(s_)) for c_, w_, nm_, s_ in
             zip(wk2.ev_cand[:acc.n_ev], wk2.ev_world[:acc.n_ev], wk2.ev_nm[:acc.n_ev], wk2.ev_sign[:acc.n_ev])}
    nev = 0
    for w in range(MAXW):
        pairs = world_pairs(tgt, w)
        a_, b_ = n_match(kmat, pairs, 1), n_match(kmat, pairs, -1)
        mx = np.maximum(a_, b_)
        for k in range(HIST_MIN, 12):
            bad += int(hist[w, k]) != int((mx == k).sum())
        for j in np.nonzero(mx >= HIST_MIN)[0]:
            nev += 1
            want = (int(mx[j]), int(a_[j] == mx[j]) | (int(b_[j] == mx[j]) << 1))
            bad += evmap.get((int(j), w)) != want
        if w == 0:
            sv = survivors(kmat, pairs, 1) | survivors(kmat, pairs, -1)
            bad += int(sv.sum()) != int(hist[0, 11])
            bad += int(sv.sum()) < 16 or not (survivors(kmat[:16:2], pairs, 1).all() and survivors(kmat[1:16:2], pairs, -1).all())
    bad += nev != len(evmap)
    bad += not np.array_equal(wk2.k24[:, :n].T, kmat.astype(np.uint8))
    check("world matching: kern.c == pfree.n_match / pfree.survivors, 256 worlds, both signs", bad == 0,
          f"({nv} vectors, {nev} events, {int(hist[:, 11].sum())} full matches)")
    ctypes.memmove(ctypes.addressof(ctx.evthr), saved_thr, MAXW)
    ctypes.memmove(ctypes.addressof(ctx.evall), saved_all, MAXW)
    # 4. distinct counting vs numpy
    env["tab"][:] = 0
    env["sig"][:] = 0
    dup = np.concatenate([raw[:30000], raw[:30000], raw[10000:20000]])
    acc = Acc()
    wk3 = Work(len(dup) + 64, want_vec=True)
    lib.run_raw(byref(ctx), byref(wk3.bufs), byref(acc), np.ascontiguousarray(dup).ctypes.data, len(dup))
    check("fingerprint table: distinct count == numpy unique", int(acc.n_new) == 30000 == len(np.unique(wk3.hash[:len(dup)])),
          f"({int(acc.n_new)} of {len(dup)})")
    d = (kmat[:30000][:, [n for _, n, _ in REAL_PAIRS]] - kmat[:30000][:, [m for m, _, _ in REAL_PAIRS]]) % 26
    p26 = 26 ** np.arange(NP_, dtype=np.int64)
    canon = np.minimum(d @ p26, ((26 - d) % 26) @ p26)
    in_slice = sum(1 for cc in set(canon.tolist())
                   if fmix64((cc * 0x9E3779B97F4A7C15 + 0x632BE59BD9B4E019) & M64) >> 60 == 0)
    check("signature slice: 1/16 hash slice count == python", int(acc.n_signew) == in_slice, f"({in_slice} in slice)")
    # 5. recurrences vs reference
    stage = Stage("r", "rec", m=26, s_lo=0, s_hi=3)
    wk4 = Work(26 ** 3 * 3 + 64, want_vec=True)
    lo = 7 * 26 + 5
    res = run_batch(stage, lo, lo + 1, wk4, True)
    cand = rng.integers(0, res["n"], size=400)
    a_, b_, o_ = stage.decode(lo, cand)
    bad = 0
    for j, aa, bb, oo in zip(cand, a_, b_, o_):
        _, desc = render_event(stage, int(aa), int(bb), int(oo), tnames)
        bad += int(wk4.hash[j]) != py_hash(eval_desc(desc, tvecs), hmul)
    stage10 = Stage("r", "rec", m=10)
    res = run_batch(stage10, 11, 12, wk4, True)
    a_, b_, o_ = stage10.decode(11, np.arange(res["n"]))
    for j in range(0, res["n"], 9):
        _, desc = render_event(stage10, int(a_[j]), int(b_[j]), int(o_[j]), tnames)
        bad += int(wk4.hash[j]) != py_hash(eval_desc(desc, tvecs), hmul)
    check("recurrences: kern.c == grammar.py (m=26 with slopes, m=10)", bad == 0)
    # 6. completion pipeline on a synthetic plaintext (never a K4 claim)
    import complete as CP
    ok, msg = CP.selftest()
    check("completion: solve pi on crib letters + quadgram hill-climb on a planted synthetic text", ok, msg)
    print("SELFTEST", "PASS" if fails == 0 else f"FAIL ({fails})")
    return 0 if fails == 0 else 1


# ------------------------------------------------------------------ benchmark
def benchmark(args: argparse.Namespace) -> int:
    env = setup(args)
    holder: list = []
    t0 = time.perf_counter()
    stages = build_stages(env, holder, 1 << 16)
    LOG.info("pool pass %.1f s, classes %s", time.perf_counter() - t0, env["classes"])
    idx = {s.name: i for i, s in enumerate(stages)}
    rows = []
    unit_pos = {"S6": 0, "S8": 0}            # each configuration gets a fresh, disjoint slice of the stage

    def run_cfg(name: str, workers: int, affinity: str, batch: int, target: float) -> None:
        si = idx[name]
        st = stages[si]
        descs, tot = [], 0
        for lo, hi in st.batches(batch):
            if lo < unit_pos[name]:
                continue
            descs.append((si, lo, hi, True))
            tot += st.count(lo, hi)
            if tot >= target:
                break
        unit_pos[name] = descs[-1][2]
        GL.pin_cpus = pick_pin_cpus(workers) if affinity == "pin" else None
        ncap = max(st.count(lo, hi) for _, lo, hi, _ in descs) + 64
        pool = mp.get_context("fork").Pool(workers, initializer=_worker_init, initargs=(ncap,))
        try:
            t1 = time.perf_counter()
            n = new = 0
            for res in pool.imap_unordered(_worker, descs, chunksize=1):
                n += res["n_cand"]
                new += res["n_new"]
            dt = time.perf_counter() - t1
        finally:
            pool.terminate()
            pool.join()
        rows.append((name, workers, affinity, batch, n, dt, n / dt / 1e6, new / max(1, n)))
        LOG.info("bench %s workers=%d affinity=%-4s batch=%7d: %.3e cand in %.2f s = %.2f M cand/s (new %.0f%%) pin=%s",
                 name, workers, affinity, batch, n, dt, n / dt / 1e6, 100 * new / max(1, n), GL.pin_cpus)

    for name in ("S6", "S8"):
        for workers, affinity, batch in ((1, "none", 262144), (2, "none", 262144), (2, "pin", 262144),
                                         (2, "none", 65536), (2, "none", 1048576), (2, "none", 262144)):
            run_cfg(name, workers, affinity, batch, args.bench_cands)
    print(json.dumps({"env": env_report(args), "classes": env["classes"],
                      "rows": [dict(stage=r[0], workers=r[1], affinity=r[2], batch=r[3], cand=r[4], seconds=round(r[5], 3),
                                    mcand_per_s=round(r[6], 3), new_frac=round(r[7], 3)) for r in rows],
                      "correctness": "run --selftest"}, indent=1))
    return 0


# ------------------------------------------------------------------ main
def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--workers", type=int, default=2, help="worker processes (session cap: 2)")
    ap.add_argument("--batch-size", type=int, default=262144, help="candidates per batch")
    ap.add_argument("--affinity", choices=["auto", "none", "pin"], default="auto",
                    help="auto = none (shared box; see --benchmark)")
    ap.add_argument("--benchmark", action="store_true", help="throughput benchmark on a sample, then exit")
    ap.add_argument("--bench-cands", type=float, default=1.2e7, help="candidates per benchmark configuration")
    ap.add_argument("--selftest", action="store_true", help="kernel / reference / pfree cross-checks, then exit")
    ap.add_argument("--plan", action="store_true", help="build pools, print stage sizes, exit")
    ap.add_argument("--slope-run", action="store_true",
                    help="slope closure: test +-f + s*i for all 26 slopes s (families of 26 worlds); needs "
                         "--plants-per-stage 1 (22 plants + 9 families x 26 worlds = 256); use --out results_slope.json")
    ap.add_argument("--stages", default=",".join(RUN_ORDER), help="streaming stages to run, in order")
    ap.add_argument("--seed", type=int, default=20261202)
    ap.add_argument("--plants-per-stage", type=int, default=2)
    ap.add_argument("--table-log2", type=int, default=31, help="fingerprint table slots = 2^k (4 bytes each)")
    ap.add_argument("--real-thr", type=int, default=7, help="record real-crib events with n_match >= this")
    ap.add_argument("--null-thr", type=int, default=8, help="record null-world events with n_match >= this")
    ap.add_argument("--max-seconds", type=float, default=2400.0, help="wall-time cap for the whole run")
    ap.add_argument("--max-list", type=int, default=60, help="max near-misses / survivors listed")
    ap.add_argument("--progress-secs", type=float, default=20.0)
    ap.add_argument("--out", default=str(HERE / "results.json"))
    ap.add_argument("--resume", action="store_true", help="reuse results.ckpt (completed stages are replayed insert-only)")
    ap.add_argument("--rebuild", action="store_true", help="force a kernel rebuild")
    ap.add_argument("--no-count-table", dest="count_table", action="store_false",
                    help="skip the final occupancy cross-check of the fingerprint table")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--quiet", action="store_true")
    g.add_argument("--verbose", action="store_true")
    args = ap.parse_args()
    logging.basicConfig(level=logging.WARNING if args.quiet else (logging.DEBUG if args.verbose else logging.INFO),
                        format="%(asctime)s %(levelname)s %(message)s", datefmt="%H:%M:%S", stream=sys.stdout)
    if args.workers < 1 or args.workers > 2:
        ap.error("--workers must be 1 or 2 (session rule: at most 2 worker processes per agent)")
    if args.affinity == "auto":
        args.affinity = "none"
    if args.selftest:
        return selftest(args)
    if args.benchmark:
        return benchmark(args)

    t_start = time.perf_counter()
    env = setup(args)
    LOG.info("worlds%s: 1 real, %d planted, %d null, %d parity-null, %d parity+slope-null; table 2^%d slots (%.1f GB)",
             " (slope families of 26)" if args.slope_run else "",
             len(env["plants"]), env["kinds"].count("null"), env["kinds"].count("pnull"), env["kinds"].count("snull"),
             args.table_log2, 4 * 2 ** args.table_log2 / 2 ** 30)
    holder: list = []
    stages = build_stages(env, holder, 1 << 16)
    agg: Agg = holder[0]
    LOG.info("classes: %s", env["classes"])
    tot = 0
    for st in stages:
        tot += st.total()
        LOG.info("plan %-4s %-6s %14d candidates  %s", st.name, st.kind, st.total(), " ".join(st.desc.split()))
    LOG.info("plan total %.4e candidate expressions (pool pass took %.1f s)", tot, time.perf_counter() - t_start)
    if args.plan:
        return 0
    names = [s for s in args.stages.split(",") if s]
    ckpt = load_ckpt(args)
    status = run_streaming(args, stages, agg, names, ckpt, t_start, 2 ** args.table_log2)
    if args.slope_run:
        out = report_slope(args, env, stages, agg, status, time.perf_counter() - t_start)
        out["stages_requested"] = names
        if env.get("_slope_survivors"):                 # requirement 4 applies to slope survivors too
            import complete as CP
            quad = CP.load_quadgrams()
            out["real"]["survivor_completions"] = [
                {"key": s_["key"], **CP.complete_candidate(s_["_key_vec"], 1, quad, seed=args.seed)}
                for s_ in env["_slope_survivors"][:args.max_list]]
        with open(args.out, "w") as fh:
            json.dump(out, fh, indent=1)
        t = out["totals"]
        LOG.info("RESULT(slope) status=%s candidates=%.4e distinct_functions=%.4e x 26 slopes", status,
                 t["candidate_expressions"], t["distinct_functions"])
        LOG.info("RESULT(slope) real family: best n_match %d/11, by slope %s, count>=k %s, survivors %d", out["real"]["best_n_match"],
                 out["real"]["best_by_slope"], out["real"]["count_ge_k"], len(out["real"]["survivors"]))
        LOG.info("RESULT(slope) planted: %d/%d recovered", out["planted"]["recovered"], out["planted"]["n"])
        for kind in NULL_KINDS:
            LOG.info("RESULT(slope) %s families: best %s, count at >= real best %s, full survivors %d", kind,
                     out[kind]["best_n_match"], out[kind]["count_ge_real_best"], out[kind]["full_survivors"])
        LOG.info("wrote %s (%.1f s wall)", args.out, time.perf_counter() - t_start)
        return 0 if status == "complete" else (130 if status == "interrupted" else 2)
    out = report(args, env, stages, agg, status, time.perf_counter() - t_start)
    out["stages_requested"] = names
    if env.get("_survivors"):
        complete_survivors(env, out, args)
    with open(args.out, "w") as fh:
        json.dump(out, fh, indent=1)
    t = out["totals"]
    LOG.info("RESULT status=%s candidates=%.4e distinct_functions=%.4e distinct_signatures~%.4e", status,
             t["candidate_expressions"], t["distinct_functions"], t["distinct_difference_signatures_est"])
    LOG.info("RESULT real: best n_match %d/11, hist>=5 %s, pfree survivors %d", out["real"]["best_n_match"],
             out["real"]["hist_n_match_ge5"], len(out["real"]["pfree_survivors"]))
    LOG.info("RESULT planted: %d/%d recovered exactly (or as negation), %d/%d with any 11/11", out["planted"]["recovered"],
             out["planted"]["n"], out["planted"]["recovered_any_11"], out["planted"]["n"])
    for kind in NULL_KINDS:
        LOG.info("RESULT %s: best n_match distribution %s, worlds with a full survivor %d, p(best>=real) %.3f", kind,
                 out[kind]["best_n_match_distribution"], out[kind]["worlds_with_full_survivor"],
                 out[kind]["p_value_best_ge_real"])
    LOG.info("wrote %s (%.1f s wall)", args.out, time.perf_counter() - t_start)
    return 0 if status == "complete" else (130 if status == "interrupted" else 2)


if __name__ == "__main__":
    sys.exit(main())
