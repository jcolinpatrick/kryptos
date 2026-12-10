#!/usr/bin/env python3
"""
Cipher: periodic additive key read through a transposition (T, periodic key, T^-1; cribs stay in place)
Family: transposition
Status: exhausted
Keyspace: see PREREG (columnar every order x 4 geometries; E-TYPO-MATRIX-01 routes; K3-style double rotations) x 8 arithmetic cells x periods
Last run: 2026-10-03 (full_prereg_2026_10_03; result in docs/campaigns/ktr_keystream_transposition_prereg_2026_10_03.md section 13)
Best score: n/a (exact crib-consistency search; 0 promoted)

E-KTR-01: is K4 a periodic additive key read through a transposition (H-KTR)?

    PT -> T -> periodic key (period p) -> T^-1 -> CT

Every plaintext letter keeps its carved slot, so the 24 released cribs keep their
direct-frame key values. The cipher is CT[i] = E(PT[i], key[g[i] mod p]) with g the
position map of T. The searched families are closed under inversion, so both
directions are covered: "columnar on the plaintext, encrypt, undo" and "undo a
columnar on the plaintext, encrypt, redo" (E-SOLVE-12 tested only the second, at
periods mostly below the distinct-value bound; audit_ktr_prior_art_2026_10_02).

Pre-registration: docs/campaigns/ktr_keystream_transposition_prereg_2026_10_03.md
PROMOTED means "hand to red-team", never "solved".
"""
# ── DESIGN NOTES ──────────────────────────────────────────────
# ARITHMETIC (8 cells, as E-TYPO-MATRIX-01): ca_idx(C[q]) = sign * pa_idx(P[q]) + key[class]
#     ca, pa in {AZ, KA}, sign in {+1, -1}. Variant Beaufort is absorbed (key relabel).
#     The required key at crib q is t_q = (ca_idx(C[q]) - sign * pa_idx(P[q])) mod 26.
#     It does NOT depend on the transposition: only the class g[q] mod p does.
# CONSISTENCY: a configuration (g, cell, p) survives iff every residue class holds
#     cribs of one t value. Exact; no scoring in the search.
# ENGINE: the E-TYPO-MATRIX-01 exact branch-and-bound over column orders, driven by a
#     no-typo evaluator for this frame (EvColinear). Proof obligations (brute-force
#     equality, leaf multiplicities) are re-discharged in tests/test_ktr_keystream_transposition.py.
# PARALLELISM: CPU-bound pure-Python branch-and-bound; ProcessPoolExecutor over compact
#     task descriptors; no threads, no native thread pools (OMP/BLAS env forced to 1).
#
# Repro:
#     PYTHONPATH=src pytest tests/test_ktr_keystream_transposition.py -q
#     PYTHONPATH=src python3 -u scripts/transposition/e_ktr_01_keystream_transposition.py --plan
#     PYTHONPATH=src python3 -u scripts/transposition/e_ktr_01_keystream_transposition.py --self-test
#     PYTHONPATH=src python3 -u scripts/transposition/e_ktr_01_keystream_transposition.py --benchmark
#     PYTHONPATH=src python3 -u scripts/transposition/e_ktr_01_keystream_transposition.py --run --workers 26
from __future__ import annotations

import argparse
import cProfile
import csv
import hashlib
import importlib.util
import io
import json
import logging
import multiprocessing as mp
import os
import platform
import pstats
import random
import signal
import sys
import time
from collections import Counter
from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, wait
from dataclasses import asdict, dataclass
from typing import Any, Iterator, Optional, Sequence

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(os.path.dirname(_HERE))
if os.path.join(_ROOT, "src") not in sys.path:
    sys.path.insert(0, os.path.join(_ROOT, "src"))
if _ROOT not in sys.path:
    sys.path.insert(1, _ROOT)  # kryptosbot (planted-control plaintext)

from kryptos.kernel.constants import CRIB_DICT, CT  # noqa: E402
from kryptos.kernel.transforms.transposition import columnar_perm, invert_perm, validate_perm  # noqa: E402


def _load_typo_module() -> Any:
    path = os.path.join(_HERE, "e_typo_matrix_transposition_01.py")
    spec = importlib.util.spec_from_file_location("e_typo_matrix_transposition_01", path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules.setdefault("e_typo_matrix_transposition_01", mod)
    spec.loader.exec_module(mod)
    return mod


E = _load_typo_module()
LOG = logging.getLogger("e_ktr_01")
MOD = 26
L97 = 97

# ════════════════════════════════════════════════════════
# PREREG — frozen before any real-K4 run. Changing a value after the first real-K4
# run invalidates that run's claims; bump the campaign id instead. Mirrors
# docs/campaigns/ktr_keystream_transposition_prereg_2026_10_03.md.
# ════════════════════════════════════════════════════════
PREREG: dict[str, Any] = {
    "campaign_id": "E-KTR-01",
    "prereg_doc": "docs/campaigns/ktr_keystream_transposition_prereg_2026_10_03.md",
    "model": "CT[i] = E_cell(PT[i], key[g[i] mod p]); cribs at canonical direct-frame positions",
    "columnar_widths": (2, 20),
    "columnar_geometries": ("read_cols_down", "read_cols_up", "fill_cols_down", "fill_cols_up"),
    "route_families": ("e_typo_routes", "k3_double_rotation"),
    "k3_rotation_widths": (2, 48),
    "periods": (1, 26),
    "arith_cells": 8,
    "null_shuffles": 20,
    "null_seeds": "seeds 0..19; random.Random(seed).shuffle(list(CT)) (E-TYPO-MATRIX-01 ct_variant)",
    "discriminating_rule": (
        "a K4 cell with >= 1 survivor is DISCRIMINATING iff its K4 search completed and all 20 null "
        "runs completed uncapped with zero survivors"
    ),
    "null_scope": "K4 cells that completed with >= 1 survivor (a complete K4 zero is an exact ELIMINATED, null-invariant)",
    "saturation_orders": 1_000_000,
    "node_cap": 2_000_000,
    "example_cap": 50,
    "score_cap": 2_000,
    "promotion_min_mean_quadgram_log10": -5.40,
    "promotion_min_determined_noncrib_chars": 20,
    "promotion_min_run_length": 4,
    "promotion_meaning": "PROMOTED = hand to red-team; never 'solved'",
}
NODE_CAP: int = PREREG["node_cap"]
SATURATION: int = PREREG["saturation_orders"]
EXAMPLE_CAP: int = PREREG["example_cap"]
SCORE_CAP: int = PREREG["score_cap"]
NULL_VERIFY_CAP = 3  # engineering constant: null survivors re-verified from scratch per cell
# ════════════════════════════════ end PREREG ════════════════════

ARITH_CELLS: tuple[tuple[str, str, int], ...] = E.ARITH_CELLS
GEOMETRIES: tuple[str, ...] = E.GEOMETRIES
ALPHABETS: dict[str, str] = E.ALPHABETS
ROUTE_CHUNK = 1500


# ════════════════════════════════════════════════════════════════════════════
# Model
# ════════════════════════════════════════════════════════════════════════════

def arith_label(arith: tuple[str, str, int]) -> str:
    return E.arith_label(arith)


def crib_keys(carved: str, arith: tuple[str, str, int], cribs: Optional[dict[int, str]] = None) -> dict[int, int]:
    """Required key t_q at each crib slot (independent of the transposition)."""
    cr = CRIB_DICT if cribs is None else cribs
    return {q: E.required_key(carved[q], ch, arith) for q, ch in cr.items()}


def distinct_bound(carved: str, arith: tuple[str, str, int], cribs: Optional[dict[int, str]] = None) -> int:
    """[DERIVED FACT] smallest period any ordering can reach: the distinct t_q count."""
    return len(set(crib_keys(carved, arith, cribs).values()))


def ktr_encrypt(pt: str, g: Sequence[int], arith: tuple[str, str, int], key: Sequence[int]) -> str:
    """C[i] = ca[(sign * pa_idx(P[i]) + key[g[i] mod p]) mod 26] (class formula)."""
    ca, pa, s = arith
    a_c, pi = ALPHABETS[ca], {ch: i for i, ch in enumerate(ALPHABETS[pa])}
    p = len(key)
    return "".join(a_c[(s * pi[ch] + key[g[i] % p]) % MOD] for i, ch in enumerate(pt))


def ktr_encrypt_operational(pt: str, t_gather: Sequence[int], arith: tuple[str, str, int],
                            key: Sequence[int]) -> str:
    """Perform the operations: X = T(PT) (X[x] = PT[t_gather[x]]), periodic key on X, then T^-1."""
    ca, pa, s = arith
    a_c, pi = ALPHABETS[ca], {ch: i for i, ch in enumerate(ALPHABETS[pa])}
    p = len(key)
    x = [pt[t_gather[k]] for k in range(len(pt))]
    y = [a_c[(s * pi[ch] + key[k % p]) % MOD] for k, ch in enumerate(x)]
    out = [""] * len(pt)
    for k, ch in enumerate(y):
        out[t_gather[k]] = ch
    return "".join(out)


def verify_config(carved: str, g: Sequence[int], arith: tuple[str, str, int], p: int,
                  cribs: Optional[dict[int, str]] = None) -> tuple[bool, Optional[dict[int, int]], Optional[str]]:
    """From scratch: do all cribs fit? If so return the class keys and the partial plaintext ('.' = undetermined)."""
    cr = CRIB_DICT if cribs is None else cribs
    ca, pa, s = arith
    ci = {ch: i for i, ch in enumerate(ALPHABETS[ca])}
    a_p = ALPHABETS[pa]
    key: dict[int, int] = {}
    for q, t in crib_keys(carved, arith, cr).items():
        if key.setdefault(g[q] % p, t) != t:
            return False, None, None
    pt = "".join(a_p[(s * (ci[c] - key[g[i] % p])) % MOD] if g[i] % p in key else E.UNDET
                 for i, c in enumerate(carved))
    if any(pt[q] != ch for q, ch in cr.items()):
        raise AssertionError("verify_config: crib not reproduced, arithmetic bug")
    return True, key, pt


# ════════════════════════════════════════════════════════════════════════════
# Columnar engine: the E-TYPO-MATRIX-01 branch-and-bound with a co-linear evaluator
# ════════════════════════════════════════════════════════════════════════════

class EvColinear(E._EvBBudget):  # type: ignore[misc,name-defined]
    """Class from the gather (j % p); key value from the crib's OWN carved letter (cribs never move)."""

    def __init__(self, carved: str, crib_q: Sequence[int], crib_letters: Sequence[str],
                 arith: tuple[str, str, int], period: int) -> None:
        super().__init__(carved, crib_q, crib_letters, arith, "trans_then_key", period, 0)
        self.tq = [(self.cav[q] - self.sv[qi]) % MOD for qi, q in enumerate(crib_q)]

    def prepare(self, cells: Sequence[tuple[int, int]]) -> tuple:
        p, tq = self.p, self.tq
        return tuple((j % p, tq[qi], qi, j) for qi, j in cells)

    def typo_options(self) -> list:
        raise AssertionError("EvColinear runs at budget 0; a deficit-1 leaf is impossible")


def columnar_search(carved: str, width: int, geometry: str, arith: tuple[str, str, int], period: int, *,
                    cribs: Optional[dict[int, str]] = None, node_cap: int = NODE_CAP,
                    saturation: Optional[int] = SATURATION, leaf_cap: Optional[int] = SCORE_CAP) -> Any:
    """Exact search over every column order of one (width, geometry, arith, period) cell.

    Survivors are res.no_typo_orders (distinct full orders); res.leaves hold canonical leaves.
    """
    _cr, crib_q, cl = E._crib_items(cribs)
    L = len(carved)
    geo = E._make_geo(L, width, geometry)
    ev = EvColinear(carved, crib_q, cl, arith, period)
    coll = E._Collector(ev, "B", "S", cl, {}, saturation, leaf_cap, False, None)
    counter = [0]
    status = "complete"
    try:
        if geo.read:
            E._bnb_read(geo, crib_q, ev, coll.on_leaf, node_cap, counter, None)
        else:
            E._bnb_fill(geo, crib_q, ev, coll.on_leaf, node_cap, counter, None, None)
    except E._Capped:
        status = "capped"
    except E._Saturated:
        status = "saturated"
    res = coll.res
    if res.orders or res.multiplicity:
        raise AssertionError("EvColinear produced a typo survivor: engine bug")
    res.status = status
    res.nodes = counter[0]
    return res


def leaf_gathers(res: Any, width: int, geometry: str, L: int, cap: int) -> Iterator[tuple[list[int], list[int]]]:
    """(order, gather) for surviving full orders, expanded from canonical leaves, at most ``cap``."""
    n = 0
    for leaf in res.leaves:
        for seq in E.expand_skeleton(leaf.skel, leaf.trailing, width, L):
            yield list(seq), E.columnar_gather(seq, width, L, geometry)
            n += 1
            if n >= cap:
                return


# ════════════════════════════════════════════════════════════════════════════
# Route families (evaluated per permutation)
# ════════════════════════════════════════════════════════════════════════════

def k3_double_rotations(L: int, widths: tuple[int, int] = PREREG["k3_rotation_widths"]) -> list[tuple[str, tuple[int, ...]]]:
    """K3-style double rotation: two unkeyed columnar passes (identity or reversed order).

    The repo's K3 decomposition is columnar(w=14, reversed) then columnar(w=42, reversed)
    (kryptosbot/self_test.py, verify_known_answer_contained). Encryption gather:
    X1[i] = PT[p1[i]], X2[i] = X1[p2[i]] => CT[i] = PT[p1[p2[i]]]. Both the gather and its
    inverse are included; duplicates are dropped (first name wins).
    """
    lo, hi = widths
    base: list[tuple[str, list[int]]] = []
    for w in range(lo, min(hi, L - 1) + 1):
        for oname, order in (("id", list(range(w))), ("rev", list(range(w - 1, -1, -1)))):
            base.append((f"w{w}{oname}", columnar_perm(w, order, L)))
    out: list[tuple[str, tuple[int, ...]]] = []
    seen: set[tuple[int, ...]] = set()
    for n1, p1 in base:
        for n2, p2 in base:
            g = [p1[p2[i]] for i in range(L)]
            for d, gg in (("fwd", g), ("inv", invert_perm(g))):
                key = tuple(gg)
                if key in seen:
                    continue
                seen.add(key)
                out.append((f"k3|{n1}*{n2}|{d}", key))
    return out


_ROUTES: dict[str, list[tuple[str, tuple[int, ...]]]] = {}


def route_family(name: str, L: int = L97) -> list[tuple[str, tuple[int, ...]]]:
    cache_key = f"{name}:{L}"
    if cache_key not in _ROUTES:
        if name == "e_typo_routes":
            perms, _log = E.route_perms(L)
            _ROUTES[cache_key] = [(p.name, tuple(p.g)) for p in perms]
        elif name == "k3_double_rotation":
            _ROUTES[cache_key] = k3_double_rotations(L)
        else:
            raise ValueError(f"unknown route family {name!r}")
        for nm, g in _ROUTES[cache_key]:
            if not validate_perm(list(g), L):
                raise AssertionError(f"invalid route permutation {nm}")
    return _ROUTES[cache_key]


def route_survivors(carved: str, perms: Sequence[tuple[str, Sequence[int]]], arith: tuple[str, str, int],
                    period: int, cribs: Optional[dict[int, str]] = None) -> list[str]:
    """Names of the permutations whose classes fit every crib at this period."""
    tk = crib_keys(carved, arith, cribs)
    items = sorted(tk.items())
    out = []
    for name, g in perms:
        need: dict[int, int] = {}
        for q, t in items:
            if need.setdefault(g[q] % period, t) != t:
                break
        else:
            out.append(name)
    return out


# ════════════════════════════════════════════════════════════════════════════
# Tasks
# ════════════════════════════════════════════════════════════════════════════

@dataclass(frozen=True)
class Task:
    variant: str          # "k4" | "shuf:N" | "bench:N"
    family: str           # "columnar" | "e_typo_routes" | "k3_double_rotation"
    param: str            # columnar: width; routes: chunk index
    geometry: str         # columnar geometry; routes: "-"
    arith: int            # index into ARITH_CELLS
    periods: tuple[int, ...]
    full: bool = False    # phase 3: expand and score EVERY survivor (up to the saturation bound)

    @property
    def tid(self) -> str:
        base = f"{self.variant}|{self.family}|{self.param}|{self.geometry}|{self.arith}|{','.join(map(str, self.periods))}"
        return base + ("|full" if self.full else "")


def cell_key(family: str, param: str, geometry: str, arith: int, period: int) -> str:
    return f"{family}|{param}|{geometry}|{arith_label(ARITH_CELLS[arith])}|p={period}"


def all_periods() -> tuple[int, ...]:
    lo, hi = PREREG["periods"]
    return tuple(range(lo, hi + 1))


def build_k4_tasks(widths: Sequence[int], periods: Sequence[int], arith_idx: Sequence[int],
                   variant: str = "k4") -> list[Task]:
    tasks: list[Task] = []
    for a in arith_idx:
        for w in widths:
            for geo in GEOMETRIES:
                tasks.append(Task(variant, "columnar", str(w), geo, a, tuple(periods)))
        for fam in PREREG["route_families"]:
            n = len(route_family(fam))
            for ch in range(-(-n // ROUTE_CHUNK)):
                tasks.append(Task(variant, fam, str(ch), "-", a, tuple(periods)))
    return tasks


def _expand_examples(carved: str, task: Task, period: int, res: Any, cribs: Optional[dict[int, str]],
                     cap: int) -> list[dict[str, Any]]:
    arith = ARITH_CELLS[task.arith]
    w = int(task.param)
    out = []
    for order, g in leaf_gathers(res, w, task.geometry, len(carved), cap):
        ok, key, pt = verify_config(carved, g, arith, period, cribs)
        if not ok:
            raise AssertionError(f"engine survivor failed from-scratch verification: {task.tid} p={period} {order}")
        passed, reason, sc = E.language_gate(pt, sorted((CRIB_DICT if cribs is None else cribs)))
        out.append({"order": order, "plaintext": pt, "gate": passed, "gate_reason": reason,
                    "mean_quadgram": sc["mean"], "n_chars": sc["n_chars"], "class_keys": key})
    return out


def group_by_plaintext(ex: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Survivors with the same partial plaintext are observationally equivalent: keep one, count the rest."""
    groups: dict[str, dict[str, Any]] = {}
    for e in ex:
        g = groups.get(e["plaintext"])
        if g is None:
            groups[e["plaintext"]] = {**e, "n_equivalent": 1}
        else:
            g["n_equivalent"] += 1
    out = list(groups.values())
    out.sort(key=lambda e: (not e["gate"], -(e["mean_quadgram"] or -99.0)))
    return out


def run_task(task: Task, carved_override: Optional[str] = None,
             cribs: Optional[dict[int, str]] = None) -> dict[str, Any]:
    """Run one task; return per-period cell records. Survivors of K4/plants are expanded and scored."""
    carved = carved_override if carved_override is not None else E.ct_variant(task.variant)
    arith = ARITH_CELLS[task.arith]
    is_null = task.variant.startswith("shuf:") or task.variant.startswith("bench:")
    t0 = time.perf_counter()
    cells: list[dict[str, Any]] = []
    if task.family == "columnar":
        w = int(task.param)
        for p in task.periods:
            t1 = time.perf_counter()
            res = columnar_search(carved, w, task.geometry, arith, p, cribs=cribs,
                                  leaf_cap=None if task.full else SCORE_CAP)
            rec: dict[str, Any] = {"cell": cell_key(task.family, task.param, task.geometry, task.arith, p),
                                   "status": res.status, "survivors": res.no_typo_orders,
                                   "nodes": res.nodes, "seconds": round(time.perf_counter() - t1, 4),
                                   "leaves_truncated": res.leaves_truncated}
            if res.no_typo_orders:
                cap = NULL_VERIFY_CAP if is_null else (SATURATION if task.full else SCORE_CAP)
                ex = _expand_examples(carved, task, p, res, cribs, cap)
                rec["n_scored"] = len(ex)
                rec["n_gate_pass"] = sum(e["gate"] for e in ex)
                if not is_null:
                    grouped = group_by_plaintext(ex)
                    rec["n_distinct_plaintexts"] = len(grouped)
                    rec["n_distinct_gate_pass"] = sum(e["gate"] for e in grouped)
                    rec["examples"] = grouped[:EXAMPLE_CAP]
            cells.append(rec)
    else:
        perms_all = route_family(task.family, len(carved))
        ch = int(task.param)
        perms = perms_all[ch * ROUTE_CHUNK:(ch + 1) * ROUTE_CHUNK]
        by_name = dict(perms)
        for p in task.periods:
            names = route_survivors(carved, perms, arith, p, cribs)
            rec = {"cell": cell_key(task.family, "all", "-", task.arith, p), "chunk": ch, "status": "complete",
                   "survivors": len(names), "nodes": len(perms), "seconds": None}
            if names:
                ex = []
                for nm in names[: (NULL_VERIFY_CAP if is_null else (SATURATION if task.full else SCORE_CAP))]:
                    ok, key, pt = verify_config(carved, by_name[nm], arith, p, cribs)
                    if not ok:
                        raise AssertionError(f"route survivor failed verification: {nm} p={p}")
                    passed, reason, sc = E.language_gate(pt, sorted((CRIB_DICT if cribs is None else cribs)))
                    ex.append({"route": nm, "plaintext": pt, "gate": passed, "gate_reason": reason,
                               "mean_quadgram": sc["mean"], "n_chars": sc["n_chars"], "class_keys": key})
                rec["n_scored"] = len(ex)
                rec["n_gate_pass"] = sum(e["gate"] for e in ex)
                if not is_null:
                    grouped = group_by_plaintext(ex)
                    rec["n_distinct_plaintexts"] = len(grouped)
                    rec["n_distinct_gate_pass"] = sum(e["gate"] for e in grouped)
                    rec["examples"] = grouped[:EXAMPLE_CAP]
            cells.append(rec)
    return {"tid": task.tid, "task": asdict(task), "cells": cells, "seconds": round(time.perf_counter() - t0, 3)}


# ════════════════════════════════════════════════════════════════════════════
# Parallel execution with checkpoint / resume
# ════════════════════════════════════════════════════════════════════════════

_SLOT: Any = None


def _worker_init(affinity: str, plan: Optional[list[int]], slot: Any) -> None:
    for var in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS", "NUMEXPR_NUM_THREADS"):
        os.environ[var] = "1"
    signal.signal(signal.SIGINT, signal.SIG_IGN)  # the parent handles Ctrl-C
    if affinity == "pin" and plan and hasattr(os, "sched_setaffinity"):
        with slot.get_lock():
            k = slot.value
            slot.value += 1
        os.sched_setaffinity(0, {plan[k % len(plan)]})


def _run_batch(batch: list[Task]) -> list[dict[str, Any]]:
    return [run_task(t) for t in batch]


def universe_hash(tasks: Sequence[Task]) -> str:
    h = hashlib.sha256()
    h.update(json.dumps(PREREG, sort_keys=True, default=str).encode())
    for t in sorted(tasks, key=lambda x: x.tid):
        h.update(t.tid.encode())
        h.update(b"\n")
    return h.hexdigest()


def load_checkpoint(path: str, uhash: str) -> dict[str, dict[str, Any]]:
    done: dict[str, dict[str, Any]] = {}
    if not os.path.exists(path):
        return done
    with open(path, "rb") as fh:
        data = fh.read()
    if data and not data.endswith(b"\n"):  # partial last line from an interrupted write
        cut = data.rfind(b"\n") + 1
        with open(path, "r+b") as fh:
            fh.truncate(cut)
        LOG.warning("checkpoint: truncated a partial last line (%d bytes)", len(data) - cut)
        data = data[:cut]
    for i, line in enumerate(data.decode().splitlines()):
        rec = json.loads(line)
        if i == 0:
            if rec.get("universe_hash") != uhash:
                raise SystemExit(f"checkpoint universe hash {rec.get('universe_hash')} != {uhash}; refusing to resume")
            continue
        done[rec["tid"]] = rec
    return done


def execute(tasks: Sequence[Task], out_dir: str, uhash: str, workers: int, batch_size: int,
            affinity: str, header: dict[str, Any]) -> dict[str, dict[str, Any]]:
    os.makedirs(out_dir, exist_ok=True)
    ck = os.path.join(out_dir, "checkpoint.jsonl")
    done = load_checkpoint(ck, uhash)
    if not os.path.exists(ck) or os.path.getsize(ck) == 0:
        with open(ck, "w") as fh:
            fh.write(json.dumps({"universe_hash": uhash, **header}) + "\n")
    todo = [t for t in tasks if t.tid not in done]
    LOG.info("tasks: %d total, %d done, %d to run; workers=%d batch=%d affinity=%s",
             len(tasks), len(done), len(todo), workers, batch_size, affinity)
    if not todo:
        return done
    # Large tasks first (wide columnar) so the tail is short.
    todo.sort(key=lambda t: (t.family != "columnar", -int(t.param) if t.family == "columnar" else 0))
    batches = [todo[i:i + batch_size] for i in range(0, len(todo), batch_size)]
    topo = E.detect_topology()
    plan = E.pin_plan(workers, topo) if affinity == "pin" else None
    ctx = mp.get_context("forkserver")
    slot = ctx.Value("i", 0)  # same context as the pool (a default-context SemLock cannot cross to forkserver)
    ex = ProcessPoolExecutor(max_workers=workers, mp_context=ctx, initializer=_worker_init,
                             initargs=(affinity, plan, slot))
    t0 = time.time()
    n_done = 0
    last = t0
    pending = set()
    it = iter(batches)
    try:
        for _ in range(workers * 2):
            b = next(it, None)
            if b is None:
                break
            pending.add(ex.submit(_run_batch, b))
        with open(ck, "a") as fh:
            while pending:
                fin, pending = wait(pending, return_when=FIRST_COMPLETED)
                for f in fin:
                    for rec in f.result():
                        fh.write(json.dumps(rec) + "\n")
                        done[rec["tid"]] = rec
                        n_done += 1
                    fh.flush()
                    b = next(it, None)
                    if b is not None:
                        pending.add(ex.submit(_run_batch, b))
                if time.time() - last > 30:
                    last = time.time()
                    rate = n_done / max(1e-9, last - t0)
                    LOG.info("progress %d/%d tasks (%.1f/s, eta %.0f s)", n_done, len(todo), rate,
                             (len(todo) - n_done) / max(rate, 1e-9))
    except KeyboardInterrupt:
        LOG.warning("interrupted: %d tasks checkpointed; resume with --resume --out-dir %s", n_done, out_dir)
        for f in pending:
            f.cancel()
        ex.shutdown(wait=False, cancel_futures=True)
        E._terminate_pool(ex)
        raise
    ex.shutdown(wait=True)
    LOG.info("finished %d tasks in %.1f s", n_done, time.time() - t0)
    return done


# ════════════════════════════════════════════════════════════════════════════
# Aggregation, classification, promotion
# ════════════════════════════════════════════════════════════════════════════

def merge_cells(records: Sequence[dict[str, Any]], variant: str) -> dict[str, dict[str, Any]]:
    """Per cell: status (worst of chunks), survivors summed, examples kept."""
    out: dict[str, dict[str, Any]] = {}
    rank = {"complete": 0, "saturated": 1, "capped": 2}
    full_recs = [r for r in records if r["task"]["variant"] == variant and r["task"].get("full")]
    for rec in records:
        if rec["task"]["variant"] != variant or rec["task"].get("full"):
            continue
        for c in rec["cells"]:
            acc = out.setdefault(c["cell"], {"status": "complete", "survivors": 0, "nodes": 0,
                                             "examples": [], "n_gate_pass": 0, "n_scored": 0,
                                             "leaves_truncated": False})
            if rank[c["status"]] > rank[acc["status"]]:
                acc["status"] = c["status"]
            acc["survivors"] += c["survivors"]
            acc["nodes"] += c["nodes"] or 0
            acc["n_gate_pass"] += c.get("n_gate_pass", 0)
            acc["n_scored"] += c.get("n_scored", 0)
            acc["leaves_truncated"] = acc["leaves_truncated"] or c.get("leaves_truncated", False)
            acc["examples"].extend(c.get("examples", []))
            acc["n_distinct_gate_pass"] = acc.get("n_distinct_gate_pass", 0) + c.get("n_distinct_gate_pass", 0)
    rescored: dict[str, dict[str, Any]] = {}
    for rec in full_recs:  # route chunks of one cell arrive as several records
        for c in rec["cells"]:
            r = rescored.setdefault(c["cell"], {"examples": [], "n_scored": 0, "n_gate_pass": 0,
                                                "n_distinct_gate_pass": 0})
            r["examples"].extend(c.get("examples", []))
            r["n_scored"] += c.get("n_scored", 0)
            r["n_gate_pass"] += c.get("n_gate_pass", 0)
            r["n_distinct_gate_pass"] += c.get("n_distinct_gate_pass", 0)
    for cell, r in rescored.items():
        if cell in out:
            out[cell].update(examples=r["examples"], n_scored=r["n_scored"], n_gate_pass=r["n_gate_pass"],
                             n_distinct_gate_pass=r["n_distinct_gate_pass"], leaves_truncated=False,
                             full_expansion=True)
    for acc in out.values():
        acc["examples"].sort(key=lambda e: (not e["gate"], -(e["mean_quadgram"] or -99.0)))
        del acc["examples"][EXAMPLE_CAP:]
    return out


def classify(k4: dict[str, Any], nulls: list[Optional[dict[str, Any]]], below_bound: bool) -> str:
    """BELOW_BOUND and ELIMINATED are exact zeros and need no null; the null decides survivor cells."""
    if below_bound:
        return "BELOW_BOUND"
    if k4["status"] == "capped":
        return "CAPPED_INCONCLUSIVE"
    if k4["status"] == "saturated":
        return "SATURATED"
    if k4["survivors"] == 0:
        return "ELIMINATED"
    if len(nulls) < PREREG["null_shuffles"] or any(n is None or n["status"] != "complete" for n in nulls):
        return "NULL_INCOMPLETE"
    return "DISCRIMINATING" if all(n["survivors"] == 0 for n in nulls) else "UNDERDETERMINED"


def promote(ex: dict[str, Any], status: str, deviation: bool) -> tuple[bool, str]:
    if deviation:
        return False, "PREREG_DEVIATION run"
    if status != "DISCRIMINATING":
        return False, f"cell {status}"
    if not ex["gate"]:
        return False, ex["gate_reason"]
    return True, ex["gate_reason"]


def period_of(cell: str) -> int:
    return int(cell.rsplit("p=", 1)[1])


def arith_of(cell: str) -> tuple[str, str, int]:
    return E.parse_arith_label(cell.split("|")[3])


def aggregate(done: dict[str, dict[str, Any]], deviation: bool) -> dict[str, Any]:
    recs = list(done.values())
    k4 = merge_cells(recs, "k4")
    nulls = {f"shuf:{s}": merge_cells(recs, f"shuf:{s}") for s in range(PREREG["null_shuffles"])}
    bounds = {arith_label(a): distinct_bound(CT, a) for a in ARITH_CELLS}
    ledger = []
    promoted = []
    disc_survivors: list[dict[str, Any]] = []
    for cell, kc in sorted(k4.items()):
        a = arith_label(arith_of(cell))
        below = period_of(cell) < bounds[a]
        if below and kc["survivors"]:
            raise AssertionError(f"survivor below the distinct-value bound in {cell}: engine bug")
        nl = [nulls[v].get(cell) for v in nulls]
        status = classify(kc, nl, below)
        verdict = ("ZERO_SURVIVORS_EXACT" if kc["status"] == "complete" and kc["survivors"] == 0 else
                   "SURVIVORS_EXACT" if kc["status"] == "complete" else f"{kc['status'].upper()}_LOWER_BOUND")
        n_ok = [n for n in nl if n is not None]
        row = {"cell": cell, "status": status, "k4_verdict": verdict, "k4_survivors": kc["survivors"],
               "k4_nodes": kc["nodes"], "k4_gate_pass": kc["n_gate_pass"], "k4_scored": kc["n_scored"],
               "null_runs": len(n_ok), "null_with_survivors": sum(1 for n in n_ok if n["survivors"]),
               "null_max": max((n["survivors"] for n in n_ok), default=None)}
        if status == "DISCRIMINATING" and (kc["leaves_truncated"] or kc["n_scored"] < kc["survivors"]):
            row["flag"] = "PROMOTION_INCOMPLETE"
        elif status == "DISCRIMINATING" and kc.get("n_distinct_gate_pass", 0) > EXAMPLE_CAP:
            row["flag"] = "PROMOTED_PLAINTEXTS_EXCEED_DISPLAY"
        row["k4_promoted_by_rule"] = kc["n_gate_pass"] if status == "DISCRIMINATING" else 0
        ledger.append(row)
        if status == "DISCRIMINATING" and kc["survivors"]:
            disc_survivors.append({"cell": cell, "survivors": kc["survivors"], "scored": kc["n_scored"],
                                   "gate_pass": kc["n_gate_pass"], "best": kc["examples"][:3]})
        for ex in kc["examples"]:
            ok, why = promote(ex, status, deviation)
            if ok:
                promoted.append({"cell": cell, **ex, "promotion_reason": why})
    counts = Counter(r["status"] for r in ledger)
    verdicts = Counter(r["k4_verdict"] for r in ledger)
    return {"ledger": ledger, "promoted": promoted, "discriminating_survivors": disc_survivors,
            "status_counts": dict(counts),
            "verdict_counts": dict(verdicts), "bounds": bounds}


# ════════════════════════════════════════════════════════════════════════════
# Self-test (planted configurations), benchmark, environment
# ════════════════════════════════════════════════════════════════════════════

def planted_plaintext() -> str:
    """97 letters of public English (K3 plaintext) with the 24 cribs at their canonical slots."""
    from kryptosbot.self_test import _PANELS
    base = list(_PANELS["k3"].known_plaintext[:L97])
    for q, ch in CRIB_DICT.items():
        base[q] = ch
    return "".join(base)


def plant_specs(seed: int = 20261003) -> list[dict[str, Any]]:
    """Planted configurations across families, both directions, all 8 arithmetic cells."""
    rng = random.Random(seed)
    specs: list[dict[str, Any]] = []
    for k, geo in enumerate(GEOMETRIES * 2):
        w = rng.choice([5, 7, 9, 11, 13])
        order = rng.sample(range(w), w)
        specs.append({"family": "columnar", "width": w, "geometry": geo, "order": order,
                      "arith": k % len(ARITH_CELLS), "period": rng.randint(14, 20)})
    for fam in PREREG["route_families"]:
        perms = route_family(fam)
        for k in range(4):
            name, _g = perms[rng.randrange(len(perms))]
            specs.append({"family": fam, "route": name, "arith": rng.randrange(len(ARITH_CELLS)),
                          "period": rng.randint(14, 20)})
    for s in specs:
        s["key"] = [rng.randrange(MOD) for _ in range(s["period"])]
    return specs


def plant_gather(spec: dict[str, Any]) -> list[int]:
    if spec["family"] == "columnar":
        return E.columnar_gather(spec["order"], spec["width"], L97, spec["geometry"])
    return list(dict(route_family(spec["family"]))[spec["route"]])


def run_plant(spec: dict[str, Any], null_shuffles: int) -> dict[str, Any]:
    """Full pipeline on one planted text: search, shuffle null, classify, phase-3 expansion, promotion.

    found         the true configuration is among the engine's survivors (membership, any multiplicity)
    promotable    the true partial plaintext passes the language gate on its own (gate power)
    promoted      the true configuration is PROMOTED by the pre-registered rule
    """
    pt = planted_plaintext()
    arith = ARITH_CELLS[spec["arith"]]
    g = plant_gather(spec)
    carved = ktr_encrypt(pt, g, arith, spec["key"])
    p = spec["period"]
    ok, _key, true_pt = verify_config(carved, g, arith, p)
    if not ok or any(d != E.UNDET and d != c for c, d in zip(pt, true_pt)):
        raise AssertionError("planted configuration does not verify")
    promotable = E.language_gate(true_pt, sorted(CRIB_DICT))[0]
    if spec["family"] == "columnar":
        task = Task("plant", "columnar", str(spec["width"]), spec["geometry"], spec["arith"], (p,))
        res = columnar_search(carved, spec["width"], spec["geometry"], arith, p, leaf_cap=None)
        found = res.status == "complete" and any(
            gg == g for _o, gg in leaf_gathers(res, spec["width"], spec["geometry"], L97, SATURATION))
    else:
        idx = [n for n, _ in route_family(spec["family"])].index(spec["route"])
        task = Task("plant", spec["family"], str(idx // ROUTE_CHUNK), "-", spec["arith"], (p,))
        found = spec["route"] in route_survivors(carved, route_family(spec["family"]), arith, p)
    rec = run_task(task, carved_override=carved)["cells"][0]
    nulls = []
    for s in range(null_shuffles):
        letters = list(carved)
        random.Random(s).shuffle(letters)
        nulls.append(run_task(task, carved_override="".join(letters))["cells"][0])
    status = classify(rec, nulls, False)
    examples = rec.get("examples", [])
    if status == "DISCRIMINATING" and rec["survivors"] > rec.get("n_scored", 0):
        examples = run_task(Task(task.variant, task.family, task.param, task.geometry, task.arith, (p,), True),
                            carved_override=carved)["cells"][0].get("examples", [])

    def is_true(ex: dict[str, Any]) -> bool:
        return ex["plaintext"] == true_pt  # equivalent orders share it and cannot be told apart

    promoted = [ex for ex in examples if promote(ex, status, False)[0]]
    return {"spec": {k: v for k, v in spec.items() if k != "key"}, "survivors": rec["survivors"],
            "search_status": rec["status"], "cell_status": status, "true_config_found": found,
            "promotable": promotable, "promoted_count": len(promoted),
            "true_config_promoted": any(is_true(ex) for ex in promoted)}


def self_test(null_shuffles: int = PREREG["null_shuffles"]) -> dict[str, Any]:
    """Gate: every plant whose search completed is found; every promotable plant in a DISCRIMINATING
    cell is promoted. Capped or saturated plants are reported as coverage limits, not failures."""
    rows = [run_plant(s, null_shuffles) for s in plant_specs()]
    complete = [r for r in rows if r["search_status"] == "complete"]
    must_promote = [r for r in rows if r["cell_status"] == "DISCRIMINATING" and r["promotable"]]
    gate_found = all(r["true_config_found"] for r in complete)
    gate_promoted = all(r["true_config_promoted"] for r in must_promote)
    return {"plants": rows, "n": len(rows), "n_complete": len(complete),
            "n_capped_or_saturated": len(rows) - len(complete),
            "n_discriminating": sum(r["cell_status"] == "DISCRIMINATING" for r in rows),
            "n_promotable_discriminating": len(must_promote),
            "n_true_promoted": sum(r["true_config_promoted"] for r in rows),
            "all_complete_found": gate_found, "all_promotable_promoted": gate_promoted,
            "pass": gate_found and gate_promoted}


def language_calibration(n: int = 2000, seed: int = 12345) -> dict[str, Any]:
    """Gate scores of RANDOM plaintexts seen through this campaign's determination patterns.

    Each sample: a random columnar gather (width 2..20, random order and geometry) and period
    12..26; uniform random letters with the cribs pasted in; positions whose class holds no crib
    are undetermined. Never reads the real K4 text.
    """
    rng = random.Random(seed)
    alph = ALPHABETS["AZ"]
    means, chars, passes = [], [], 0
    for _ in range(n):
        w = rng.randint(2, 20)
        g = E.columnar_gather(rng.sample(range(w), w), w, L97, rng.choice(GEOMETRIES))
        p = rng.randint(12, 26)
        live = {g[q] % p for q in CRIB_DICT}
        pt = "".join(CRIB_DICT[i] if i in CRIB_DICT else (alph[rng.randrange(26)] if g[i] % p in live else E.UNDET)
                     for i in range(L97))
        ok, _r, sc = E.language_gate(pt, sorted(CRIB_DICT))
        passes += ok
        chars.append(sc["n_chars"])
        if sc["mean"] is not None and sc["n_chars"] >= PREREG["promotion_min_determined_noncrib_chars"]:
            means.append(sc["mean"])
    mu = sum(means) / len(means) if means else None
    sd = (sum((m - mu) ** 2 for m in means) / len(means)) ** 0.5 if means else None
    return {"n": n, "seed": seed, "gate_passes": passes, "n_scorable": len(means), "mean": mu, "sd": sd,
            "max": max(means) if means else None, "median_chars": sorted(chars)[len(chars) // 2],
            "threshold": PREREG["promotion_min_mean_quadgram_log10"]}


def env_report(workers: int, affinity: str) -> dict[str, Any]:
    flags = ""
    try:
        with open("/proc/cpuinfo") as fh:
            for line in fh:
                if line.startswith("flags"):
                    flags = line.split(":", 1)[1].strip()
                    break
    except OSError as exc:
        flags = f"unavailable: {exc}"
    return {"python": sys.version.split()[0], "platform": platform.platform(),
            "cpu_flags_avx512": [f for f in flags.split() if f.startswith("avx512")][:8],
            "workers": workers, "affinity": affinity, "usable_cpus": len(E.usable_cpus()),
            "native_threads": {v: os.environ.get(v, "unset (workers force 1)") for v in
                               ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS")},
            "libraries": "stdlib only (no numpy in the hot path)"}


def parallel_benchmark(worker_counts: Sequence[int], affinity: str, scratch: str) -> list[dict[str, Any]]:
    """Throughput of one fixed slice of shuffled-CT tasks ('bench:7') at several worker counts."""
    tasks = [Task("bench:7", "columnar", str(w), geo, a, (14, 16))
             for w in (14, 15) for geo in GEOMETRIES for a in range(len(ARITH_CELLS))]
    rows = []
    for n in worker_counts:
        out = os.path.join(scratch, f"pbench_w{n}_{affinity}_{int(time.time())}")
        t0 = time.perf_counter()
        execute(tasks, out, universe_hash(tasks), n, 1, affinity, {"benchmark": True})
        dt = time.perf_counter() - t0
        rows.append({"workers": n, "affinity": affinity, "tasks": len(tasks), "seconds": round(dt, 1),
                     "tasks_per_s": round(len(tasks) / dt, 3)})
        LOG.info("parallel benchmark: %s", rows[-1])
    return rows


def benchmark(widths: Sequence[int], periods: Sequence[int], arith_idx: Sequence[int], seed: int = 101) -> list[dict[str, Any]]:
    """Single-process cost per cell on a shuffled CT ('bench:<seed>'); never reads the real K4 text."""
    variant = f"bench:{seed}"
    rows = []
    for a in arith_idx:
        for w in widths:
            for geo in GEOMETRIES:
                for p in periods:
                    t0 = time.perf_counter()
                    res = columnar_search(E.ct_variant(variant), w, geo, ARITH_CELLS[a], p)
                    rows.append({"arith": arith_label(ARITH_CELLS[a]), "width": w, "geometry": geo, "period": p,
                                 "status": res.status, "survivors": res.no_typo_orders, "nodes": res.nodes,
                                 "seconds": round(time.perf_counter() - t0, 4)})
    return rows


# ════════════════════════════════════════════════════════════════════════════
# CLI
# ════════════════════════════════════════════════════════════════════════════

def phase3_tasks(ledger: Sequence[dict[str, Any]]) -> list[Task]:
    """Full expansion for every DISCRIMINATING cell whose K4 survivors were not all scored."""
    out: list[Task] = []
    for row in ledger:
        if row["status"] != "DISCRIMINATING" or row["k4_survivors"] <= row["k4_scored"]:
            continue
        fam, param, geo, alabel, pstr = row["cell"].split("|")
        a = ARITH_CELLS.index(E.parse_arith_label(alabel))
        p = int(pstr[2:])
        if fam == "columnar":
            out.append(Task("k4", fam, param, geo, a, (p,), True))
        else:
            for ch in range(-(-len(route_family(fam)) // ROUTE_CHUNK)):
                out.append(Task("k4", fam, str(ch), "-", a, (p,), True))
    return out


def frozen_widths() -> list[int]:
    lo, hi = PREREG["columnar_widths"]
    return list(range(lo, hi + 1))


def write_outputs(out_dir: str, agg: dict[str, Any], meta: dict[str, Any]) -> None:
    with open(os.path.join(out_dir, "results.json"), "w") as fh:
        json.dump({"meta": meta, **{k: v for k, v in agg.items() if k != "ledger"}}, fh, indent=1)
    with open(os.path.join(out_dir, "coverage_ledger.csv"), "w", newline="") as fh:
        cols = ["cell", "status", "k4_verdict", "k4_survivors", "k4_nodes", "k4_gate_pass", "k4_scored",
                "k4_promoted_by_rule", "null_runs", "null_with_survivors", "null_max", "flag"]
        wr = csv.DictWriter(fh, fieldnames=cols)
        wr.writeheader()
        for r in agg["ledger"]:
            wr.writerow({c: r.get(c, "") for c in cols})
    lines = [f"# E-KTR-01 run {meta['run_id']}", "", f"universe hash `{meta['universe_hash']}`",
             f"PREREG deviation: {meta['deviation']}", "", "## Status counts", ""]
    lines += [f"- {k}: {v}" for k, v in sorted(agg["status_counts"].items())]
    lines += ["", "## K4 verdict counts", ""] + [f"- {k}: {v}" for k, v in sorted(agg["verdict_counts"].items())]
    lines += ["", f"## K4 survivors in DISCRIMINATING cells: {len(agg['discriminating_survivors'])}", ""]
    lines += [f"- {d['cell']}: {d['survivors']} orders, {d['gate_pass']} of {d['scored']} scored pass the gate"
              for d in agg["discriminating_survivors"][:100]]
    lines += ["", f"## Promoted: {len(agg['promoted'])}", ""]
    lines += [f"- {p['cell']}: {p['promotion_reason']}" for p in agg["promoted"][:50]]
    lines += ["", "## Environment", "", "```", json.dumps(meta["env"], indent=1), "```"]
    with open(os.path.join(out_dir, "summary.md"), "w") as fh:
        fh.write("\n".join(lines) + "\n")


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[1] if __doc__ else None)
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--plan", action="store_true", help="print the universe and its hash")
    mode.add_argument("--self-test", action="store_true", help="planted configurations through the full pipeline")
    mode.add_argument("--benchmark", action="store_true", help="cost per cell on a shuffled CT (no real K4)")
    mode.add_argument("--run", action="store_true", help="the pre-registered real-K4 campaign plus its null")
    ap.add_argument("--workers", type=int, default=E.default_workers())
    ap.add_argument("--batch-size", type=int, default=1, help="tasks per worker submission")
    ap.add_argument("--affinity", choices=("auto", "none", "pin"), default="none",
                    help="auto = none (unpinned measured ~7%% faster on this VM)")
    ap.add_argument("--profile", action="store_true", help="cProfile the benchmark")
    ap.add_argument("--out-dir", default=None)
    ap.add_argument("--resume", action="store_true")
    ap.add_argument("--bench-widths", default="2,6,10,14,17,20")
    ap.add_argument("--bench-periods", default="12,14,16,18,20,22,24,26")
    ap.add_argument("--bench-arith", default="0")
    ap.add_argument("--plant-nulls", type=int, default=PREREG["null_shuffles"])
    ap.add_argument("--bench-workers", default=None, help="comma list: parallel throughput benchmark")
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("-q", "--quiet", action="store_true")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.WARNING if args.quiet else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")
    affinity = "none" if args.affinity == "auto" else args.affinity

    if args.plan:
        k4 = build_k4_tasks(frozen_widths(), all_periods(), range(len(ARITH_CELLS)))
        print(json.dumps({"campaign": PREREG["campaign_id"], "k4_tasks": len(k4),
                          "k4_cells": sum(len(t.periods) for t in k4),
                          "null_tasks_max": len(k4) * PREREG["null_shuffles"],
                          "route_sizes": {f: len(route_family(f)) for f in PREREG["route_families"]},
                          "bounds": {arith_label(a): distinct_bound(CT, a) for a in ARITH_CELLS},
                          "universe_hash": universe_hash(k4)}, indent=1))
        return 0
    if args.self_test:
        r = self_test(args.plant_nulls)
        print(json.dumps(r, indent=1, default=str))
        return 0 if r["pass"] else 1
    if args.benchmark and args.bench_workers:
        scratch = args.out_dir or os.path.join(_ROOT, "results", "e_ktr_01_keystream_transposition", "benchmark")
        rows = parallel_benchmark([int(x) for x in args.bench_workers.split(",")], affinity, scratch)
        print(json.dumps({"env": env_report(0, affinity), "rows": rows}, indent=1))
        return 0
    if args.benchmark:
        widths = [int(x) for x in args.bench_widths.split(",")]
        periods = [int(x) for x in args.bench_periods.split(",")]
        arith = [int(x) for x in args.bench_arith.split(",")]
        prof = cProfile.Profile() if args.profile else None
        if prof:
            prof.enable()
        rows = benchmark(widths, periods, arith)
        if prof:
            prof.disable()
            s = io.StringIO()
            pstats.Stats(prof, stream=s).sort_stats("cumulative").print_stats(15)
            print(s.getvalue())
        print(json.dumps({"env": env_report(1, "none"), "rows": rows}, indent=1))
        return 0

    # --run: phase 1 real K4; phase 2 null shuffles for completed, non-below-bound cells.
    run_id = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    k4_tasks = build_k4_tasks(frozen_widths(), all_periods(), range(len(ARITH_CELLS)))
    uhash = universe_hash(k4_tasks)
    out_dir = args.out_dir or os.path.join(_ROOT, "results", "e_ktr_01_keystream_transposition", f"{run_id}_{uhash[:8]}")
    if args.resume and not args.out_dir:
        raise SystemExit("--resume needs --out-dir")
    env = env_report(args.workers, affinity)
    header = {"campaign": PREREG["campaign_id"], "deviation": False, "env": env, "prereg": PREREG}
    done = execute(k4_tasks, out_dir, uhash, args.workers, args.batch_size, affinity, header)
    k4_cells = merge_cells(list(done.values()), "k4")
    bounds = {arith_label(a): distinct_bound(CT, a) for a in ARITH_CELLS}
    null_tasks: list[Task] = []
    for t in k4_tasks:
        a = arith_label(ARITH_CELLS[t.arith])
        need = []
        for p in t.periods:
            cell = cell_key(t.family, t.param if t.family == "columnar" else "all", t.geometry, t.arith, p)
            kc = k4_cells.get(cell)
            if kc is not None and kc["status"] == "complete" and kc["survivors"] > 0 and p >= bounds[a]:
                need.append(p)
        if need:
            for s in range(PREREG["null_shuffles"]):
                null_tasks.append(Task(f"shuf:{s}", t.family, t.param, t.geometry, t.arith, tuple(need)))
    LOG.info("phase 2: %d null tasks", len(null_tasks))
    done = execute(k4_tasks + null_tasks, out_dir, uhash, args.workers, args.batch_size, affinity, header)
    full_tasks = phase3_tasks(aggregate(done, deviation=False)["ledger"])
    LOG.info("phase 3: %d full-expansion tasks for DISCRIMINATING cells with unscored survivors", len(full_tasks))
    done = execute(k4_tasks + null_tasks + full_tasks, out_dir, uhash, args.workers, args.batch_size, affinity,
                   header)
    agg = aggregate(done, deviation=False)
    meta = {"run_id": os.path.basename(out_dir), "universe_hash": uhash, "deviation": False, "env": env,
            "k4_tasks": len(k4_tasks), "null_tasks": len(null_tasks), "full_tasks": len(full_tasks)}
    write_outputs(out_dir, agg, meta)
    print(json.dumps({"out_dir": out_dir, "status_counts": agg["status_counts"],
                      "verdict_counts": agg["verdict_counts"], "promoted": len(agg["promoted"])}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
