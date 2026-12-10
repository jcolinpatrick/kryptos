#!/usr/bin/env python3
"""E-CRIB-76: tableau-neighbour slips. Pre-registered exact test.

Pre-registration: docs/campaigns/tableau_neighbour_slip_prereg_2026_12_02.md

[HYPOTHESIS] K4 was enciphered by hand on a tableau whose body rows are
rotations of one alphabet, and the encipherer made at most K_MAX = 2 lookup
slips of one row or one column. Such a slip outputs the tableau-neighbour of the
correct letter: its index in the tableau alphabet moves by +1 or -1 (a slip along
the anti-diagonal outputs the same letter and is harmless). The carved text
therefore differs from the intended ciphertext C* at <= 2 positions, each by
+-1 in the cell's ciphertext alphabet.

Arithmetic follows E-TYPO-MATRIX-01 (8 cells, variant Beaufort absorbed):
    ca_idx(X[q]) = sign * pa_idx(P[q]) + key[class(q)]   (mod 26)
with X[q] = C*[g[q]] for the decryption gather g. A slip at carved position g[q]
shifts the required key t_q = ca_idx(C[g[q]]) - sign * pa_idx(crib[q]) by +-1.
Slips at non-crib positions cannot affect crib consistency.

Families:
    F1  direct positional (g = identity), periods 1..26.
    F2  keyed columnar, widths 2..W_MAX, 4 geometries, 2 layer orders, every
        column order (exhaustive), periods 1..13.

Phases (``--all`` runs them in this order and stops on any failure):
    self-test  gather oracle, brute-force deficit oracle, K2 known answer
    controls   planted synthetic texts with 0-2 slips; recovery must be 100%
    null       letter-preserving shuffles of the carved text
    real       the carved K4 text (run last)

Reproduce:
    PYTHONPATH=src python3 scripts/crib_analysis/e_crib_76_tableau_neighbour_slips.py --all --workers 20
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
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from typing import Any, Optional, Sequence

# Outer parallelism is Python processes: pin native thread pools to 1 before numpy.
for _v in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS", "NUMEXPR_NUM_THREADS"):
    os.environ.setdefault(_v, "1")

import numpy as np  # noqa: E402

_ROOT = os.path.dirname(os.path.abspath(__file__))
while not os.path.exists(os.path.join(_ROOT, "src")):
    _PARENT = os.path.dirname(_ROOT)
    if _PARENT == _ROOT:
        raise RuntimeError("could not locate the repo root (a directory containing src/)")
    _ROOT = _PARENT
for _p in (os.path.join(_ROOT, "src"), os.path.join(_ROOT, "scripts", "transposition")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import e_typo_matrix_transposition_01 as TM  # noqa: E402
from kryptos.kernel.constants import CRIB_DICT, CT  # noqa: E402

LOG = logging.getLogger("e_crib_76")

# ═════════════════════════════ PRE-REGISTERED ═════════════════════════════
PREREG_DOC = os.path.join(_ROOT, "docs", "campaigns", "tableau_neighbour_slip_prereg_2026_12_02.md")
L = 97
MOD = 26
K_MAX = 2
W_MAX = 9
F1_PERIODS = tuple(range(1, 27))
F2_PERIODS = tuple(range(1, 14))
F2_WIDTHS = tuple(range(2, W_MAX + 1))
N_NULL = 100
NULL_SEED0 = 760001
N_PLANTS = 306                                   # 6 passes over the 51-cell region: each (cell, k) twice
PLANT_SEED = 760000
ORACLE_SAMPLES = 3000
ORACLE_SEED = 769999
BUDGET_BITS = 0.5 * 24 * math.log2(26)          # 56.40, the arbiter's crib-only budget
SECONDARY_NULL_FRAC_MAX = 0.05                   # tier-2 F1 exclusion: <= 5% of null worlds may have a survivor
# ═══════════════════════════ end PRE-REGISTERED ═══════════════════════════

CELLS: tuple[tuple[str, str, int], ...] = TM.ARITH_CELLS
GEOMETRIES: tuple[str, ...] = TM.GEOMETRIES
LAYERS: tuple[str, ...] = TM.LAYER_ORDERS
ALPH = TM.ALPHABETS
CRIB_Q = np.array(sorted(CRIB_DICT), dtype=np.int64)
CRIB_LET = [CRIB_DICT[int(q)] for q in CRIB_Q]
N_CRIB = len(CRIB_Q)
N_SLIP_CONFIGS = 1 + 2 * N_CRIB + 4 * math.comb(N_CRIB, 2)   # 1153 crib-relevant slip patterns
BIG = 99
OUT_DIR = os.path.join(_ROOT, "results", "e_crib_76")


# ════════════════════════════ identification bits ═════════════════════════

def bits_f1(p: int) -> float:
    """Menu bits for an F1 configuration: family choice, cell, slips, key."""
    return 1 + math.log2(len(CELLS)) + math.log2(N_SLIP_CONFIGS) + p * math.log2(MOD)


def bits_f2(w: int, p: int) -> float:
    """Menu bits for an F2 configuration: family, layer, geometry, width, order, cell, slips, key."""
    return (1 + math.log2(len(LAYERS)) + math.log2(len(GEOMETRIES)) + math.log2(len(F2_WIDTHS))
            + math.log2(math.factorial(w)) + math.log2(len(CELLS)) + math.log2(N_SLIP_CONFIGS)
            + p * math.log2(MOD))


def identifiable_f1(p: int) -> bool:
    return bits_f1(p) <= BUDGET_BITS


def identifiable_f2(w: int, p: int) -> bool:
    return bits_f2(w, p) <= BUDGET_BITS


# F2 evaluates only identifiable periods: a survivor elsewhere could not be accepted.
F2_PMAX: dict[int, int] = {w: max([p for p in F2_PERIODS if identifiable_f2(w, p)], default=0) for w in F2_WIDTHS}


# ═══════════════════════════════ core engine ══════════════════════════════

def letter_indices(text: str) -> dict[str, np.ndarray]:
    """Index of every letter of ``text`` in each alphabet."""
    return {name: np.array([a.index(ch) for ch in text], dtype=np.int64) for name, a in ALPH.items()}


def crib_pidx(cribs: Sequence[str]) -> dict[str, np.ndarray]:
    return {name: np.array([a.index(ch) for ch in cribs], dtype=np.int64) for name, a in ALPH.items()}


def t_values(cidx: dict[str, np.ndarray], pidx: dict[str, np.ndarray], G: np.ndarray,
             cell: tuple[str, str, int]) -> np.ndarray:
    """Required key per crib: t = (ca_idx(C[g[q]]) - sign * pa_idx(crib[q])) mod 26, shape (n, 24)."""
    ca, pa, s = cell
    return (cidx[ca][G] - s * pidx[pa][None, :]) % MOD


def slip_deficit(t: np.ndarray, cls: np.ndarray, p: int) -> np.ndarray:
    """Minimum number of +-1 slips (one per position) making t constant on every class.

    Returns BIG-dominated values where no slip pattern works. Empty classes cost 0.
    """
    n = t.shape[0]
    if cls.ndim == 1:
        cls = np.broadcast_to(cls, t.shape)
    key = cls * MOD + t                                   # (n, 24), values < p * 26
    counts = np.zeros((n, p * MOD), dtype=np.uint8)       # max count 24 fits in uint8
    rows = np.arange(n)
    for j in range(key.shape[1]):                         # rows are unique within one j
        counts[rows, key[:, j]] += 1
    counts = counts.reshape(n, p, MOD)
    size = counts.sum(-1, dtype=np.uint8)[..., None]
    near = counts.copy()                                  # near[v] = c[v-1] + c[v] + c[v+1] (cyclic)
    near[..., 1:] += counts[..., :-1]
    near[..., 0] += counts[..., -1]
    near[..., :-1] += counts[..., 1:]
    near[..., -1] += counts[..., 0]
    cost = np.where(near == size, size - counts, np.uint8(BIG))
    return cost.min(-1).sum(-1, dtype=np.int64)


def crib_gathers(w: int, geometry: str, perms: np.ndarray) -> np.ndarray:
    """g[q] at the crib positions for every column order in ``perms`` (n, w); returns (n, 24).

    Vectorised form of TM.columnar_gather (oracle-tested in self-test).
    """
    lens = np.array(TM.column_lengths(L, w), dtype=np.int64)
    n = perms.shape[0]
    lens_seq = lens[perms]
    end_seq = np.cumsum(lens_seq, axis=1)
    start_seq = end_seq - lens_seq
    if geometry in ("read_cols_down", "read_cols_up"):
        start_by_col = np.empty((n, w), dtype=np.int64)
        np.put_along_axis(start_by_col, perms, start_seq, axis=1)
        r = CRIB_Q // w
        c = CRIB_Q % w
        base = start_by_col[:, c]
        return base + r if geometry == "read_cols_down" else base + lens[c] - 1 - r
    k = (end_seq[:, None, :] <= CRIB_Q[None, :, None]).sum(axis=2)          # (n, 24)
    c = np.take_along_axis(perms, k, axis=1)
    r = CRIB_Q[None, :] - np.take_along_axis(start_seq, k, axis=1)
    if geometry == "fill_cols_down":
        return r * w + c
    return (lens[c] - 1 - r) * w + c


def perms_slice(w: int, k0: int, k1: int) -> np.ndarray:
    return np.array(list(itertools.islice(itertools.permutations(range(w)), k0, k1)), dtype=np.int64)


# ═════════════════════════════ task execution ═════════════════════════════

_WORLDS: dict[int, str] = {}


def _init_worker(worlds: dict[int, str], affinity: str, cpu_plan: list[int], counter: Any) -> None:
    global _WORLDS
    _WORLDS = worlds
    if affinity == "pin" and cpu_plan and hasattr(os, "sched_setaffinity"):
        with counter.get_lock():
            idx = counter.value
            counter.value += 1
        cpu = cpu_plan[idx % len(cpu_plan)]
        os.sched_setaffinity(0, {cpu})


def eval_f1(carved: str) -> tuple[np.ndarray, list[dict[str, Any]]]:
    """F1 counts (8 cells, 26 periods, K_MAX+1) and identifiable survivors."""
    cidx, pidx = letter_indices(carved), crib_pidx(CRIB_LET)
    G = CRIB_Q[None, :]
    counts = np.zeros((len(CELLS), len(F1_PERIODS), K_MAX + 1), dtype=np.int64)
    surv: list[dict[str, Any]] = []
    for ci, cell in enumerate(CELLS):
        t = t_values(cidx, pidx, G, cell)
        for pi, p in enumerate(F1_PERIODS):
            d = int(slip_deficit(t, CRIB_Q % p, p)[0])
            if d <= K_MAX:
                counts[ci, pi, d] += 1
                if identifiable_f1(p):
                    surv.append({"family": "F1", "cell": TM.arith_label(cell), "p": p, "deficit": d})
    return counts, surv


def eval_f2_task(task: tuple[int, int, str, int, int, int]) -> dict[str, Any]:
    """One chunk of column orders for one world/width/geometry, all cells/layers/periods."""
    world, w, geometry, k0, k1, keep_surv = task
    carved = _WORLDS[world]
    cidx, pidx = letter_indices(carved), crib_pidx(CRIB_LET)
    perms = perms_slice(w, k0, k1)
    G = crib_gathers(w, geometry, perms)
    counts = np.zeros((len(CELLS), len(LAYERS), len(F2_PERIODS), K_MAX + 1), dtype=np.int64)
    surv: list[dict[str, Any]] = []
    for ci, cell in enumerate(CELLS):
        t = t_values(cidx, pidx, G, cell)
        for li, layer in enumerate(LAYERS):
            for pi, p in enumerate(F2_PERIODS[:F2_PMAX[w]]):
                cls = (CRIB_Q % p) if layer == "key_then_trans" else (G % p)
                d = slip_deficit(t, cls, p)
                ok = d <= K_MAX
                if ok.any():
                    counts[ci, li, pi] += np.bincount(d[ok], minlength=K_MAX + 1)
                    if keep_surv and identifiable_f2(w, p):
                        for row in np.flatnonzero(ok):
                            surv.append({"family": "F2", "w": w, "geometry": geometry, "layer": layer,
                                         "cell": TM.arith_label(cell), "p": p,
                                         "order": [int(x) for x in perms[row]], "deficit": int(d[row])})
    return {"world": world, "w": w, "geometry": geometry, "counts": counts, "surv": surv}


def f2_tasks(worlds: Sequence[int], batch: int, keep_surv: set[int]) -> list[tuple[int, int, str, int, int, int]]:
    tasks = []
    for world in worlds:
        for w in F2_WIDTHS:
            total = math.factorial(w)
            for geometry in GEOMETRIES:
                for k0 in range(0, total, batch):
                    tasks.append((world, w, geometry, k0, min(total, k0 + batch), int(world in keep_surv)))
    return tasks


def run_worlds(worlds: dict[int, str], keep_surv: set[int], workers: int, batch: int,
               affinity: str) -> dict[int, dict[str, Any]]:
    """Run F1 and F2 for every world; returns per-world counts and (where kept) survivors."""
    out: dict[int, dict[str, Any]] = {}
    for wid, carved in worlds.items():
        c1, s1 = eval_f1(carved)
        out[wid] = {"f1": c1, "f2": np.zeros((len(F2_WIDTHS), len(GEOMETRIES), len(CELLS), len(LAYERS),
                                               len(F2_PERIODS), K_MAX + 1), dtype=np.int64),
                    "surv": s1 if wid in keep_surv else [], "n_id_surv": len(s1)}
    tasks = f2_tasks(list(worlds), batch, keep_surv)
    cpu_plan = cpu_spread_plan() if affinity == "pin" else []
    import multiprocessing as mp
    counter = mp.Value("i", 0)
    t0 = time.perf_counter()
    with ProcessPoolExecutor(max_workers=workers, initializer=_init_worker,
                             initargs=(worlds, affinity, cpu_plan, counter)) as ex:
        done = 0
        for res in ex.map(eval_f2_task, tasks, chunksize=max(1, len(tasks) // (workers * 8))):
            wi = F2_WIDTHS.index(res["w"])
            gi = GEOMETRIES.index(res["geometry"])
            rec = out[res["world"]]
            rec["f2"][wi, gi] += res["counts"]
            rec["surv"].extend(res["surv"])
            # identifiable survivors are counted for every world (null included)
            done += 1
            if done % max(1, len(tasks) // 10) == 0:
                LOG.info("  %d/%d tasks (%.0fs)", done, len(tasks), time.perf_counter() - t0)
    for wid, rec in out.items():
        rec["n_id_surv"] = identifiable_count(rec)
    return out


def identifiable_count(rec: dict[str, Any]) -> int:
    """Survivors (deficit <= K_MAX) in the identifiable region, from the count arrays."""
    n = 0
    for pi, p in enumerate(F1_PERIODS):
        if identifiable_f1(p):
            n += int(rec["f1"][:, pi, :].sum())
    for wi, w in enumerate(F2_WIDTHS):
        for pi, p in enumerate(F2_PERIODS):
            if identifiable_f2(w, p):
                n += int(rec["f2"][wi, :, :, :, pi, :].sum())
    return n


def identifiable_low_deficit(rec: dict[str, Any]) -> int:
    """Identifiable survivors needing 0 or 1 slips. E-TYPO-MATRIX-01 (S class, a superset) found none."""
    n = 0
    for pi, p in enumerate(F1_PERIODS):
        if identifiable_f1(p):
            n += int(rec["f1"][:, pi, :2].sum())
    for wi, w in enumerate(F2_WIDTHS):
        for pi, p in enumerate(F2_PERIODS):
            if identifiable_f2(w, p):
                n += int(rec["f2"][wi, :, :, :, pi, :2].sum())
    return n


def resumable(name: str, ok_key: Optional[str]) -> bool:
    """True if results/e_crib_76/<name> exists from this exact script and prereg (and passed, if ok_key)."""
    path = os.path.join(OUT_DIR, name)
    if not os.path.exists(path):
        return False
    with open(path) as f:
        d = json.load(f)
    same = (d.get("script_sha256") == sha256_file(os.path.abspath(__file__))
            and d.get("prereg_sha256") == sha256_file(PREREG_DOC))
    if not same:
        LOG.warning("%s exists but was produced by a different script/prereg; recomputing", name)
        return False
    return ok_key is None or bool(d.get(ok_key, {}).get("passed"))


def secondary_f1(real_rc: dict[str, Any], null: dict[str, Any]) -> dict[str, Any]:
    """Tier 2 (descriptive exclusion, not acceptance-eligible): F1 periods outside the identifiable region.

    A period is excluded iff the real text has 0 survivors (<= K_MAX slips) there and at most
    SECONDARY_NULL_FRAC_MAX of the null worlds have any survivor there.
    """
    out: dict[str, Any] = {}
    worlds = null["per_world"]
    for p in F1_PERIODS:
        if identifiable_f1(p):
            continue
        frac = sum(1 for w in worlds.values() if sum(w["F1"][str(p)]) > 0) / len(worlds)
        real = sum(real_rc["F1"][str(p)])
        out[str(p)] = {"real_survivors": real, "null_frac_with_survivor": frac,
                       "excluded": real == 0 and frac <= SECONDARY_NULL_FRAC_MAX}
    return out


# ═════════════════════════ reference implementation ═══════════════════════

def ref_gather(family: str, w: int, geometry: str, order: Sequence[int]) -> list[int]:
    return list(range(L)) if family == "F1" else TM.columnar_gather(order, w, L, geometry)


def ref_classes(g: Sequence[int], layer: str, p: int) -> list[int]:
    return [(int(q) % p) if layer == "key_then_trans" else (g[int(q)] % p) for q in CRIB_Q]


def ref_min_slips(carved: str, g: Sequence[int], layer: str, cell: tuple[str, str, int], p: int) -> int:
    """Brute force: smallest k <= K_MAX such that some k-subset of cribs, each shifted +-1, gives deficit 0.

    Independent of slip_deficit: enumerates slip patterns and uses TM.deficit_of / TM.required_key.
    Returns BIG if none.
    """
    ca = cell[0]
    a = ALPH[ca]
    cls = ref_classes(g, layer, p)
    base = [TM.required_key(carved[g[int(q)]], CRIB_LET[i], cell) for i, q in enumerate(CRIB_Q)]
    for k in range(K_MAX + 1):
        for subset in itertools.combinations(range(N_CRIB), k):
            for signs in itertools.product((1, -1), repeat=k):
                t = list(base)
                for i, s in zip(subset, signs):
                    x = a[(a.index(carved[g[int(CRIB_Q[i])]]) + s) % MOD]
                    t[i] = TM.required_key(x, CRIB_LET[i], cell)
                if TM.deficit_of(list(zip(cls, t))) == 0:
                    return k
    return BIG


def repairs_for(carved: str, g: Sequence[int], layer: str, cell: tuple[str, str, int], p: int,
                k: int) -> list[dict[str, Any]]:
    """Every slip pattern of size k that makes the configuration crib-consistent, with its keys and plaintext."""
    a_ca, a_pa = ALPH[cell[0]], ALPH[cell[1]]
    s = cell[2]
    cls = ref_classes(g, layer, p)
    out = []
    for subset in itertools.combinations(range(N_CRIB), k):
        for signs in itertools.product((1, -1), repeat=k):
            cstar = list(carved)
            for i, sg in zip(subset, signs):
                pos = g[int(CRIB_Q[i])]
                cstar[pos] = a_ca[(a_ca.index(carved[pos]) + sg) % MOD]
            t = [TM.required_key(cstar[g[int(q)]], CRIB_LET[i], cell) for i, q in enumerate(CRIB_Q)]
            if TM.deficit_of(list(zip(cls, t))) != 0:
                continue
            key = {c: v for c, v in zip(cls, t)}
            pt = []
            for q in range(L):
                c = (q % p) if layer == "key_then_trans" else (g[q] % p)
                if c not in key:
                    pt.append(TM.UNDET)
                    continue
                pa_idx = ((a_ca.index(cstar[g[q]]) - key[c]) * s) % MOD
                pt.append(a_pa[pa_idx])
            out.append({"slips": [{"carved_pos": g[int(CRIB_Q[i])], "crib_q": int(CRIB_Q[i]), "sign": sg}
                                  for i, sg in zip(subset, signs)],
                        "key_by_class": {str(c): int(v) for c, v in sorted(key.items())},
                        "plaintext": "".join(pt)})
    return out


# ═══════════════════════════════ self-test ════════════════════════════════

K2_KEY = "ABSCISSA"


def k2_letters() -> tuple[str, str]:
    """First 97 letters of K2 (carved CT, letters only) and its plaintext, verified by e_crib_75."""
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "e75", os.path.join(_ROOT, "scripts", "crib_analysis", "e_crib_75_sculpture_running_key_verified.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)  # type: ignore[union-attr]
    t = m.verified_texts()
    ct = "".join(ch for ch in t["K2CT"] if ch.isalpha())[:L]
    pt = "".join(ch for ch in t["K2PT"] if ch.isalpha())[:L]
    return ct, pt


def self_test() -> dict[str, Any]:
    rng = random.Random(ORACLE_SEED)
    report: dict[str, Any] = {}
    # 1. gather oracle
    bad = 0
    n_g = 0
    for w in F2_WIDTHS:
        perms = list(itertools.permutations(range(w)))
        sample = perms if len(perms) <= 200 else rng.sample(perms, 200)
        arr = np.array(sample, dtype=np.int64)
        for geometry in GEOMETRIES:
            G = crib_gathers(w, geometry, arr)
            for row, order in enumerate(sample):
                g = TM.columnar_gather(order, w, L, geometry)
                n_g += 1
                if [g[int(q)] for q in CRIB_Q] != G[row].tolist():
                    bad += 1
    report["gather_oracle"] = {"checked": n_g, "mismatches": bad}
    # 2. deficit oracle vs brute force, on random texts and on texts near consistency
    mism = 0
    hits = {k: 0 for k in range(K_MAX + 1)}
    for i in range(ORACLE_SAMPLES):
        family = "F1" if i % 4 == 0 else "F2"
        w = rng.choice(F2_WIDTHS)
        geometry = rng.choice(GEOMETRIES)
        order = rng.sample(range(w), w)
        layer = rng.choice(LAYERS) if family == "F2" else "key_then_trans"
        cell = rng.choice(CELLS)
        p = rng.choice(F1_PERIODS if family == "F1" else F2_PERIODS)
        g = ref_gather(family, w, geometry, order)
        if i % 2 == 0:
            carved = "".join(rng.choice(TM.AZ.sequence) for _ in range(L))
        else:  # plant a consistent text, then 0..3 slips, so deficits 0..2 and BIG all occur
            carved = plant_text(rng, g, layer, cell, p, n_slips=rng.randint(0, 3))[0]
        ref = ref_min_slips(carved, g, layer, cell, p)
        Gq = np.array([[g[int(q)] for q in CRIB_Q]], dtype=np.int64)
        t = t_values(letter_indices(carved), crib_pidx(CRIB_LET), Gq, cell)
        cls = (CRIB_Q % p) if layer == "key_then_trans" else (Gq % p)
        fast = int(slip_deficit(t, cls, p)[0])
        fast = fast if fast <= K_MAX else BIG
        if fast != ref:
            mism += 1
        if ref <= K_MAX:
            hits[ref] += 1
    report["deficit_oracle"] = {"checked": ORACLE_SAMPLES, "mismatches": mism,
                                "ref_deficit_counts": {str(k): v for k, v in hits.items()}}
    # 3. K2 known answer: ABSCISSA, Quagmire III with KA (cell KA/KA/+1), period 8
    ct2, pt2 = k2_letters()
    cribs2 = {int(q): pt2[int(q)] for q in CRIB_Q}
    cell = ("KA", "KA", 1)
    k2 = {}
    for label, text in (("clean", ct2), ("two_slips", slip_text(ct2, cell[0], [(int(CRIB_Q[3]), 1),
                                                                               (int(CRIB_Q[17]), -1)]))):
        cidx = letter_indices(text)
        pidx = crib_pidx([cribs2[int(q)] for q in CRIB_Q])
        t = t_values(cidx, pidx, CRIB_Q[None, :], cell)
        k2[label] = {str(p): int(min(slip_deficit(t, CRIB_Q % p, p)[0], BIG)) for p in (7, 8, 9, 16)}
    k2["key_check"] = all(
        (ALPH["KA"].index(ct2[q]) - ALPH["KA"].index(pt2[q])) % MOD == ALPH["KA"].index(K2_KEY[q % 8])
        for q in range(L))
    report["k2_known_answer"] = k2
    report["passed"] = (bad == 0 and mism == 0 and k2["key_check"]
                        and k2["clean"]["8"] == 0 and k2["clean"]["16"] == 0
                        and k2["two_slips"]["8"] == 2 and k2["clean"]["7"] > K_MAX)
    return report


def slip_text(text: str, ca: str, slips: Sequence[tuple[int, int]]) -> str:
    a = ALPH[ca]
    out = list(text)
    for pos, s in slips:
        out[pos] = a[(a.index(out[pos]) + s) % MOD]
    return "".join(out)


def plant_text(rng: random.Random, g: Sequence[int], layer: str, cell: tuple[str, str, int], p: int,
               n_slips: int) -> tuple[str, list[tuple[int, int]], list[int]]:
    """Encrypt a random crib-bearing plaintext under the model, then apply n_slips crib-source slips."""
    a_ca, a_pa = ALPH[cell[0]], ALPH[cell[1]]
    s = cell[2]
    key = [rng.randrange(MOD) for _ in range(p)]
    pt = [CRIB_DICT.get(q, rng.choice(TM.AZ.sequence)) for q in range(L)]
    cstar = [""] * L
    for q in range(L):
        c = (q % p) if layer == "key_then_trans" else (g[q] % p)
        cstar[g[q]] = a_ca[(s * a_pa.index(pt[q]) + key[c]) % MOD]
    picks = rng.sample(range(N_CRIB), n_slips)
    slips = [(g[int(CRIB_Q[i])], rng.choice((1, -1))) for i in picks]
    return slip_text("".join(cstar), cell[0], slips), slips, key


# ═══════════════════════════════ controls ═════════════════════════════════

def identifiable_region() -> list[tuple[str, int, int]]:
    reg = [("F1", 0, p) for p in F1_PERIODS if identifiable_f1(p)]
    reg += [("F2", w, p) for w in F2_WIDTHS for p in F2_PERIODS if identifiable_f2(w, p)]
    return reg


def planted_controls(workers: int, batch: int, affinity: str) -> dict[str, Any]:
    """Plants across the identifiable region; each is searched exhaustively in its own world."""
    rng = random.Random(PLANT_SEED)
    region = identifiable_region()
    plants = []
    worlds: dict[int, str] = {}
    for i in range(N_PLANTS):
        fam, w, p = region[i % len(region)]
        geometry = rng.choice(GEOMETRIES)
        layer = rng.choice(LAYERS) if fam == "F2" else "key_then_trans"
        order = rng.sample(range(w), w) if fam == "F2" else []
        cell = rng.choice(CELLS)
        g = ref_gather(fam, w, geometry, order)
        k = (i // len(region)) % (K_MAX + 1)       # k advances per pass, so every cell sees k = 0, 1, 2
        text, slips, _ = plant_text(rng, g, layer, cell, p, k)
        wid = 10_000 + i
        worlds[wid] = text
        plants.append({"world": wid, "family": fam, "w": w, "p": p, "geometry": geometry, "layer": layer,
                       "order": order, "cell": TM.arith_label(cell), "k": k, "slips": slips,
                       "ref_min_slips": ref_min_slips(text, g, layer, cell, p)})
    res = run_worlds(worlds, set(worlds), workers, batch, affinity)
    found = 0
    exact_k = 0
    for pl in plants:
        surv = res[pl["world"]]["surv"]
        hit = [s for s in surv if s["family"] == pl["family"] and s["p"] == pl["p"] and s["cell"] == pl["cell"]
               and (pl["family"] == "F1" or (s["w"] == pl["w"] and s["geometry"] == pl["geometry"]
                                             and s["layer"] == pl["layer"] and s["order"] == pl["order"]))]
        pl["n_other_survivors"] = len(surv) - len(hit)
        pl["found"] = bool(hit)
        pl["found_deficit"] = hit[0]["deficit"] if hit else None
        found += pl["found"]
        exact_k += bool(hit) and hit[0]["deficit"] == pl["ref_min_slips"]
    return {"n_plants": len(plants), "found": found, "deficit_matches_reference": exact_k,
            "plants_with_other_survivors": sum(1 for pl in plants if pl["n_other_survivors"] > 0),
            "by_k": {str(k): sum(1 for pl in plants if pl["k"] == k and pl["found"]) for k in range(K_MAX + 1)},
            "power": found / len(plants), "passed": found == len(plants) and exact_k == len(plants),
            "plants": plants}


# ═══════════════════════════════ null / real ══════════════════════════════

def shuffle_worlds(n: int) -> dict[int, str]:
    worlds = {}
    for i in range(n):
        letters = list(CT)
        random.Random(NULL_SEED0 + i).shuffle(letters)
        worlds[1 + i] = "".join(letters)
    return worlds


def region_counts(rec: dict[str, Any]) -> dict[str, Any]:
    """Survivor counts (deficit <= K_MAX, and by deficit) per F1 period and per F2 (w, p)."""
    f1 = {str(p): rec["f1"][:, pi, :].sum(axis=0).tolist() for pi, p in enumerate(F1_PERIODS)}
    f2 = {f"{w}:{p}": rec["f2"][wi, :, :, :, pi, :].sum(axis=(0, 1, 2)).tolist()
          for wi, w in enumerate(F2_WIDTHS) for pi, p in enumerate(F2_PERIODS) if p <= F2_PMAX[w]}
    return {"F1": f1, "F2": f2, "identifiable_survivors": rec["n_id_surv"]}


def detail_survivor(carved: str, s: dict[str, Any]) -> dict[str, Any]:
    cell = TM.parse_arith_label(s["cell"])
    g = ref_gather(s["family"], s.get("w", 0), s.get("geometry", ""), s.get("order", []))
    layer = s.get("layer", "key_then_trans")
    reps = repairs_for(carved, g, layer, cell, s["p"], s["deficit"])
    for r in reps:
        ok, why, sc = TM.language_gate(r["plaintext"], [int(q) for q in CRIB_Q])
        r["language_gate"] = {"passed": ok, "reason": why, "mean": sc["mean"], "n_chars": sc["n_chars"]}
    return {**s, "bits": bits_f1(s["p"]) if s["family"] == "F1" else bits_f2(s["w"], s["p"]),
            "ref_min_slips": ref_min_slips(carved, g, layer, cell, s["p"]), "repairs": reps}


# ═══════════════════════════════ utilities ════════════════════════════════

def usable_cpus() -> list[int]:
    if hasattr(os, "sched_getaffinity"):
        return sorted(os.sched_getaffinity(0))
    return list(range(os.cpu_count() or 1))


def cpu_spread_plan() -> list[int]:
    """Alternate NUMA nodes when /sys exposes them; otherwise the usable CPU list."""
    cpus = set(usable_cpus())
    nodes = []
    base = "/sys/devices/system/node"
    try:
        for d in sorted(os.listdir(base)):
            if d.startswith("node") and d[4:].isdigit():
                with open(os.path.join(base, d, "cpulist")) as f:
                    nodes.append([c for c in parse_cpulist(f.read().strip()) if c in cpus])
    except OSError as e:
        LOG.warning("NUMA topology unavailable (%s); pinning in CPU order", e)
    if len(nodes) < 2:
        return sorted(cpus)
    plan = []
    for group in itertools.zip_longest(*nodes):
        plan.extend(c for c in group if c is not None)
    return plan


def parse_cpulist(s: str) -> list[int]:
    out: list[int] = []
    for part in s.split(","):
        if "-" in part:
            a, b = part.split("-")
            out.extend(range(int(a), int(b) + 1))
        elif part:
            out.append(int(part))
    return out


def sha256_file(path: str) -> Optional[str]:
    if not os.path.exists(path):
        return None
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def environment(workers: int, batch: int, affinity: str) -> dict[str, Any]:
    flags = ""
    try:
        with open("/proc/cpuinfo") as f:
            for line in f:
                if line.startswith("flags"):
                    fl = line.split(":", 1)[1].split()
                    flags = " ".join(x for x in fl if x.startswith(("avx", "sse4", "bmi", "popcnt")))
                    break
    except OSError as e:
        flags = f"unavailable: {e}"
    return {"python": platform.python_version(), "numpy": np.__version__, "cpu_flags": flags,
            "usable_cpus": len(usable_cpus()), "workers": workers, "batch_size": batch, "affinity": affinity,
            "native_threads": {v: os.environ.get(v) for v in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS",
                                                                "MKL_NUM_THREADS", "NUMEXPR_NUM_THREADS")}}


def to_jsonable(o: Any) -> Any:
    if isinstance(o, np.ndarray):
        return o.tolist()
    if isinstance(o, (np.integer,)):
        return int(o)
    if isinstance(o, dict):
        return {str(k): to_jsonable(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [to_jsonable(v) for v in o]
    return o


def write_json(name: str, obj: dict[str, Any]) -> str:
    os.makedirs(OUT_DIR, exist_ok=True)
    path = os.path.join(OUT_DIR, name)
    with open(path, "w") as f:
        json.dump(to_jsonable(obj), f, indent=1)
    return path


def universe_spec() -> dict[str, Any]:
    """Canonical description of every configuration tested (hashed into universe_hash)."""
    return {"ct": CT, "cribs": {str(int(q)): CRIB_DICT[int(q)] for q in CRIB_Q},
            "slip_model": "<= K_MAX positions of the intended CT shifted +-1 in the cell's ciphertext alphabet",
            "K_MAX": K_MAX, "cells": [TM.arith_label(c) for c in CELLS], "alphabets": ALPH,
            "F1": {"gather": "identity", "periods": list(F1_PERIODS)},
            "F2": {"family": "keyed columnar, every column order", "geometries": list(GEOMETRIES),
                   "layers": list(LAYERS), "periods_by_width": {str(w): list(range(1, F2_PMAX[w] + 1))
                                                                for w in F2_WIDTHS}},
            "budget_bits": BUDGET_BITS, "n_slip_configs": N_SLIP_CONFIGS}


def universe_hash() -> str:
    return hashlib.sha256(json.dumps(universe_spec(), sort_keys=True).encode()).hexdigest()


def header(cmd: str, workers: int, batch: int, affinity: str) -> dict[str, Any]:
    return {"experiment": "E-CRIB-76", "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "command": cmd,
            "universe_hash": universe_hash(), "universe_spec": universe_spec(),
            "ct": CT, "ct_sha256": hashlib.sha256(CT.encode()).hexdigest(),
            "prereg_sha256": sha256_file(PREREG_DOC), "script_sha256": sha256_file(os.path.abspath(__file__)),
            "params": {"K_MAX": K_MAX, "W_MAX": W_MAX, "F1_PERIODS": [F1_PERIODS[0], F1_PERIODS[-1]],
                       "F2_PMAX": F2_PMAX, "N_NULL": N_NULL, "NULL_SEED0": NULL_SEED0,
                       "N_PLANTS": N_PLANTS, "PLANT_SEED": PLANT_SEED, "BUDGET_BITS": BUDGET_BITS,
                       "N_SLIP_CONFIGS": N_SLIP_CONFIGS},
            "identifiable_region": identifiable_region(), "environment": environment(workers, batch, affinity)}


# ═══════════════════════════════════ main ═════════════════════════════════

def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--controls", action="store_true")
    ap.add_argument("--null", action="store_true")
    ap.add_argument("--real", action="store_true")
    ap.add_argument("--all", action="store_true", help="self-test, controls, null, real; stop on failure")
    ap.add_argument("--benchmark", action="store_true", help="time one shuffled world (no real K4)")
    ap.add_argument("--workers", type=int, default=min(20, len(usable_cpus())))
    ap.add_argument("--batch-size", type=int, default=2048, help="column orders per task (2048 keeps arrays in cache; benchmarked)")
    ap.add_argument("--affinity", choices=("auto", "none", "pin"), default="auto",
                    help="auto = none (no SMT on this VM; pinning only if benchmarked faster)")
    ap.add_argument("--resume", action="store_true",
                    help="skip a completed phase whose output came from this exact script and prereg")
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("-q", "--quiet", action="store_true")
    a = ap.parse_args(argv)
    logging.basicConfig(level=logging.WARNING if a.quiet else (logging.DEBUG if a.verbose else logging.INFO),
                        format="%(asctime)s %(levelname)s %(message)s")
    affinity = "none" if a.affinity == "auto" else a.affinity
    if a.workers > 22:
        LOG.error("workers capped at 22 on this workspace")
        return 2
    cmd = "PYTHONPATH=src python3 " + " ".join([os.path.relpath(__file__, _ROOT)] + list(argv or sys.argv[1:]))
    hdr = header(cmd, a.workers, a.batch_size, affinity)
    LOG.info("identifiable region: %s", hdr["identifiable_region"])

    if a.benchmark:
        t0 = time.perf_counter()
        run_worlds(shuffle_worlds(1), set(), a.workers, a.batch_size, affinity)
        dt = time.perf_counter() - t0
        LOG.info("benchmark: one shuffled world in %.1fs with %d workers (%s)", dt, a.workers, affinity)
        print(json.dumps({"seconds_per_world": round(dt, 2), **hdr["environment"]}))
        return 0

    if (a.all or a.self_test) and a.resume and resumable("self_test.json", "self_test"):
        LOG.info("self-test: resumed from existing output")
    elif a.all or a.self_test:
        st = self_test()
        path = write_json("self_test.json", {**hdr, "self_test": st})
        LOG.info("self-test passed=%s -> %s", st["passed"], path)
        if not st["passed"]:
            LOG.error("self-test FAILED; stopping. %s", json.dumps(to_jsonable(st))[:2000])
            return 1
    if (a.all or a.controls) and a.resume and resumable("controls.json", "controls"):
        LOG.info("controls: resumed from existing output")
    elif a.all or a.controls:
        t0 = time.perf_counter()
        pc = planted_controls(a.workers, a.batch_size, affinity)
        path = write_json("controls.json", {**hdr, "controls": pc, "seconds": time.perf_counter() - t0})
        LOG.info("controls: %d/%d found, power %.3f, passed=%s -> %s", pc["found"], pc["n_plants"],
                 pc["power"], pc["passed"], path)
        if not pc["passed"]:
            LOG.error("planted controls FAILED; stopping")
            return 1
    if (a.all or a.null) and a.resume and resumable("null.json", None):
        LOG.info("null: resumed from existing output")
    elif a.all or a.null:
        t0 = time.perf_counter()
        res = run_worlds(shuffle_worlds(N_NULL), set(), a.workers, a.batch_size, affinity)
        per_world = {wid: region_counts(rec) for wid, rec in res.items()}
        id_counts = [per_world[w]["identifiable_survivors"] for w in sorted(per_world)]
        path = write_json("null.json", {**hdr, "n_worlds": len(res), "identifiable_survivors": id_counts,
                                        "per_world": per_world, "seconds": time.perf_counter() - t0})
        LOG.info("null: identifiable survivors per world: mean %.3f, max %d -> %s",
                 sum(id_counts) / len(id_counts), max(id_counts), path)
    if a.all or a.real:
        null_path = os.path.join(OUT_DIR, "null.json")
        if not os.path.exists(null_path):
            LOG.error("real run requires the completed null (%s) first, per the prereg", null_path)
            return 1
        t0 = time.perf_counter()
        res = run_worlds({0: CT}, {0}, a.workers, a.batch_size, affinity)[0]
        rc = region_counts(res)
        surv = [detail_survivor(CT, s) for s in res["surv"]]
        with open(null_path) as f:
            null = json.load(f)
        null_id = null["identifiable_survivors"]
        p_emp = (1 + sum(1 for x in null_id if x >= rc["identifiable_survivors"])) / (1 + len(null_id))
        passes = [s for s in surv if any(r["language_gate"]["passed"] for r in s["repairs"])]
        low = identifiable_low_deficit(res)
        if low > 0:
            status, reason = "error", (f"{low} identifiable survivors need <= 1 slip, but E-TYPO-MATRIX-01's S class "
                                       "(a superset) found none in these cells: engine disagreement, audit before any reading")
        elif rc["identifiable_survivors"] == 0:
            status, reason = "disproved", "no configuration in the identifiable region is crib-consistent with <= 2 tableau-neighbour slips"
        elif not passes:
            status, reason = "disproved", "identifiable survivors exist, none passes the pre-registered language gate"
        else:
            status, reason = "inconclusive", "an identifiable survivor passes the language gate; flagged for independent review"
        tier2 = secondary_f1(rc, null)
        path = write_json("real.json", {**hdr, "status": status, "reason": reason, "region_counts": rc,
                                        "secondary_f1_exclusion": tier2,
                                        "replication_low_deficit_survivors": low,
                                        "identifiable_survivors": surv,
                                        "null_identifiable_mean": sum(null_id) / len(null_id),
                                        "empirical_p_identifiable": p_emp,
                                        "seconds": time.perf_counter() - t0})
        LOG.info("REAL: status=%s; identifiable survivors=%d (null mean %.3f, p_emp %.3f); language passes=%d -> %s",
                 status, rc["identifiable_survivors"], sum(null_id) / len(null_id), p_emp, len(passes), path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
