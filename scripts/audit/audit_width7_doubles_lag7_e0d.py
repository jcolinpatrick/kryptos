#!/usr/bin/env python3
"""Audit: width-7 doubled-letter alignment, lag-7 coincidences, and Bean's
reversed-KA mod-5 crib pattern (E0d), recalibrated for the search that found them.

Source: a Telegram post relayed by Colin on 2026-10-07. It makes three claims
about carved K4 under a "letters of K4 shuffled" null (10M trials):

  C1     At width 7, >=5 of K4's 6 doubled letters start in the same column
         (all five start at column index 4).                 claimed p ~ 6e-4
  C2     9 positions i have CT[i] == CT[i+7].                 claimed p ~ 5e-3
  C1+C2  both at once.                                        claimed p ~ 2.4e-6
  C3     (KArev(CT) - AZ(PT)) mod 26 is a multiple of 5 at 13 of the 24 crib
         positions.                                           claimed p ~ 7e-4
         C3 is Bean 2021 E0d (external/bean_k4testing/k4-five.c, ~1/1468).

Each claim fixes a width, lag, alphabet pair, operation or modulus after
looking at K4. This script reproduces the fixed-cell numbers, then reports
max-statistic (family-wise) p-values over the families below.

Null for every part: uniform random permutation of the 97 carved letters
(letter multiset fixed). For C3 the plaintext cribs stay at their positions,
so the null CT letters at the 24 crib positions are a without-replacement
draw from K4's multiset, the same null as k4-five.c.

Pre-registered families and verdict rule, fixed before the first run:
  W-families (C1, C2, C1+C2): widths = lags in 2..20 and in 2..48.
    A_w = max over r of #{doubles CT[i]==CT[i+1] with i = r mod w}
    L_w = #{i : CT[i] == CT[i+w]}
    per-width tails P(A_w>=a), P(L_w>=l), and joint P(A_w>=a, L_w>=l).
  E-families (C3): CT alphabet x PT alphabet in {AZ, AZrev, KA, KArev}^2,
    op in {c-p, p-c, c+p}, modulus m in 2..13.
      mod5_any_alphabet: 48 alphabet/op cells, m = 5, residue 0
      narrow:            48 x m 2..13, residue 0 ("multiples of m")
      broad:             48 x every (m, r)
  Family-wise p = P_null(min over the family of per-cell tail p <= observed
    min). Per-cell tails come from an independent calibration sample.
  Verdict: family-wise p > 0.05 not supported; 0.001..0.05 exploratory only;
    < 0.001 supported under the stated null.

Post-hoc sensitivity (added after the first smoke run, labelled SENS_*):
  V_w = #{i<j : CT[i]==CT[j] and CT[i+w]==CT[j+w]} (repeated vertical
  bigrams, the statistic behind the width-21 anomaly, Bean 2021 E0e).
  SENS_grid6_min takes the minimum over widths 2..48 of six per-width tails
  (A, L, V, A&L, A&V, L&V), modelling a scan of three common grid features.

Run:
  PYTHONPATH=src python3 -u scripts/audit/audit_width7_doubles_lag7_e0d.py
  PYTHONPATH=src python3 -u scripts/audit/audit_width7_doubles_lag7_e0d.py --benchmark
Output: results/audit/width7_doubles_lag7_e0d.json
"""

from __future__ import annotations

import os

# Python processes are the outer parallel layer; keep native pools single-threaded.
for _var in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS", "NUMEXPR_NUM_THREADS"):
    os.environ.setdefault(_var, "1")

import argparse  # noqa: E402
import json  # noqa: E402
import multiprocessing as mp  # noqa: E402
import platform  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402
from concurrent.futures import ProcessPoolExecutor  # noqa: E402
from pathlib import Path  # noqa: E402
from typing import Any  # noqa: E402

import numpy as np  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "src"))
from kryptos.kernel.constants import ALPH, CRIB_DICT, CT, KRYPTOS_ALPHABET  # noqa: E402

RESULT_PATH = REPO_ROOT / "results" / "audit" / "width7_doubles_lag7_e0d.json"

ALPHABETS = {"AZ": ALPH, "AZrev": ALPH[::-1], "KA": KRYPTOS_ALPHABET, "KArev": KRYPTOS_ALPHABET[::-1]}
OPS = ("c-p", "p-c", "c+p")
MODULI = tuple(range(2, 14))
WIDTHS = np.arange(2, 49)
WIDTH_FAMILIES = {"w2-20": WIDTHS <= 20, "w2-48": WIDTHS <= 48}
CAP = 32  # histogram cap for A_w, L_w, D; observed values sit far below it
FIXED_W = 7
PAIRS = {"AL": ("a", "l"), "AV": ("a", "v"), "LV": ("l", "v")}
FIXED_E0D = ("KArev", "AZ", "c-p", 5, 0)

CT_IDX = np.array([ALPH.index(c) for c in CT], dtype=np.int8)
CRIB_POS = np.array(sorted(CRIB_DICT), dtype=np.intp)
PT_CRIB = "".join(CRIB_DICT[p] for p in CRIB_POS)
N_CRIB = len(CRIB_POS)


# ── static layouts ──────────────────────────────────────────────────────────

def width_layout() -> tuple[np.ndarray, np.ndarray]:
    """One-hot (double start position i in 0..95) -> (w, i mod w) columns, plus block offsets."""
    pos = np.arange(len(CT) - 1)
    blocks = [pos[:, None] % w == np.arange(w)[None, :] for w in WIDTHS]
    starts = np.concatenate([[0], np.cumsum(WIDTHS)[:-1]])
    return np.concatenate(blocks, axis=1).astype(np.float32), starts


def e0d_layout() -> tuple[np.ndarray, np.ndarray, list[tuple[str, str, str, int, int]]]:
    """Value tables (combo, crib i, CT letter) -> 0..25, residue map (26, n_mr), and cell labels."""
    tables, combos = [], []
    for ct_name, ct_alph in ALPHABETS.items():
        c = np.array([ct_alph.index(ch) for ch in ALPH])[None, :]
        for pt_name, pt_alph in ALPHABETS.items():
            p = np.array([pt_alph.index(ch) for ch in PT_CRIB])[:, None]
            for op in OPS:
                v = {"c-p": c - p, "p-c": p - c, "c+p": c + p}[op] % 26
                tables.append(v)
                combos.append((ct_name, pt_name, op))
    mr = [(m, r) for m in MODULI for r in range(m)]
    resid = np.stack([np.arange(26) % m == r for m, r in mr], axis=1).astype(np.float32)
    labels = [(*combo, m, r) for combo in combos for m, r in mr]
    return np.stack(tables).astype(np.intp), resid, labels


W_ONEHOT, W_STARTS = width_layout()
E_TABLES, E_RESID, E_LABELS = e0d_layout()
N_CELLS = len(E_LABELS)
E_FAMILIES = {
    "fixed": np.array([E_LABELS.index(FIXED_E0D)]),
    "mod5_any_alphabet": np.array([k for k, l in enumerate(E_LABELS) if l[3] == 5 and l[4] == 0]),
    "narrow": np.array([k for k, l in enumerate(E_LABELS) if l[4] == 0]),
    "broad": np.arange(N_CELLS),
}


# ── per-sample statistics (batched) ─────────────────────────────────────────

def width_stats(x: np.ndarray) -> tuple[dict[str, np.ndarray], np.ndarray]:
    """Per-width A, L, V (each (B, nW)) and total doubles D (B,) for a batch of 97-letter texts."""
    eq1 = x[:, :-1] == x[:, 1:]
    per_col = eq1.astype(np.float32) @ W_ONEHOT
    a = np.maximum.reduceat(per_col, W_STARTS, axis=1).astype(np.int64)
    lag = np.stack([(x[:, :-w] == x[:, w:]).sum(1) for w in WIDTHS], axis=1)
    v = np.zeros_like(lag)
    for k, w in enumerate(WIDTHS):
        # In a sorted row, equal codes i < j sit d apart inside one run, so summing
        # equal pairs over every offset d counts each repeated pair exactly once.
        codes = np.sort(x[:, :-w].astype(np.int16) * 26 + x[:, w:], axis=1)
        for d in range(1, codes.shape[1]):
            same = codes[:, d:] == codes[:, :-d]
            if not same.any():
                break
            v[:, k] += same.sum(1)
    return {"a": a, "l": lag, "v": v}, eq1.sum(1)


def e0d_fixed_hits(xc: np.ndarray) -> np.ndarray:
    """(B, 24) bool: Bean's E0d condition at each crib position."""
    table = E_TABLES[E_LABELS.index(FIXED_E0D) // E_RESID.shape[1]]
    return table[np.arange(N_CRIB), xc] % 5 == 0


def e0d_counts(xc: np.ndarray) -> np.ndarray:
    """(B, N_CELLS) number of crib positions whose value lands in each (combo, m, r) cell."""
    b = xc.shape[0]
    n_mr = E_RESID.shape[1]
    out = np.empty((b, N_CELLS), dtype=np.int8)
    rows = np.arange(b)[:, None] * 26
    crib_i = np.arange(N_CRIB)
    for k, table in enumerate(E_TABLES):
        v = table[crib_i, xc]
        hist = np.bincount((v + rows).ravel(), minlength=26 * b).reshape(b, 26)
        out[:, k * n_mr:(k + 1) * n_mr] = np.rint(hist.astype(np.float32) @ E_RESID)
    return out


def shuffled_batch(seed: int, phase: int, index: int, size: int) -> np.ndarray:
    rng = np.random.default_rng(np.random.SeedSequence([seed, phase, index]))
    return rng.permuted(np.tile(CT_IDX, (size, 1)), axis=1)


# ── worker plumbing ─────────────────────────────────────────────────────────

_STATE: dict[str, Any] = {}


def _init_worker(payload: dict[str, Any], affinity: str, counter: Any, cpus: list[int]) -> None:
    _STATE.update(payload)
    if affinity == "pin" and hasattr(os, "sched_setaffinity"):
        with counter.get_lock():
            slot = counter.value
            counter.value += 1
        cpu = cpus[slot % len(cpus)]
        os.sched_setaffinity(0, {cpu})
        print(f"  [affinity] pid {os.getpid()} -> cpu {cpu}", flush=True)


def _batch_sizes(n: int, batch: int) -> list[int]:
    return [min(batch, n - i) for i in range(0, n, batch)]


def calibrate_chunk(task: tuple[int, int, list[int]]) -> dict[str, np.ndarray]:
    """Phase 1: accumulate null histograms for one contiguous chunk of batches."""
    seed, first, sizes = task
    nw = len(WIDTHS)
    joint = {name: np.zeros(nw * (CAP + 1) ** 2, dtype=np.int64) for name in PAIRS}
    d_a7 = np.zeros((CAP + 1) ** 2, dtype=np.int64)
    e_hist = np.zeros(N_CELLS * (N_CRIB + 1), dtype=np.int64)
    e_no65 = np.zeros(N_CRIB, dtype=np.int64)
    w7 = int(np.flatnonzero(WIDTHS == FIXED_W)[0])
    i65 = int(np.flatnonzero(CRIB_POS == 65)[0])
    w_off = np.arange(nw)[None, :] * (CAP + 1)
    cell_off = np.arange(N_CELLS)[None, :] * (N_CRIB + 1)
    for j, size in enumerate(sizes):
        x = shuffled_batch(seed, 1, first + j, size)
        stats, d = width_stats(x)
        stats = {k: np.minimum(v, CAP) for k, v in stats.items()}
        for name, (s1, s2) in PAIRS.items():
            idx = (w_off + stats[s1]) * (CAP + 1) + stats[s2]
            joint[name] += np.bincount(idx.ravel(), minlength=joint[name].size)
        d_a7 += np.bincount(np.minimum(d, CAP) * (CAP + 1) + stats["a"][:, w7], minlength=d_a7.size)
        xc = x[:, CRIB_POS]
        e_hist += np.bincount((cell_off + e0d_counts(xc)).ravel(), minlength=e_hist.size)
        hits = e0d_fixed_hits(xc)
        e_no65 += np.bincount(hits.sum(1) - hits[:, i65], minlength=N_CRIB)
    out = {f"joint_{name}": h.reshape(nw, CAP + 1, CAP + 1) for name, h in joint.items()}
    out.update({"d_a7": d_a7.reshape(CAP + 1, CAP + 1),
                "e_hist": e_hist.reshape(N_CELLS, N_CRIB + 1), "e_no65": e_no65})
    return out


def evaluate_chunk(task: tuple[int, int, list[int]]) -> dict[str, int]:
    """Phase 2: count null samples whose family-minimum tail p is <= the observed minimum."""
    seed, first, sizes = task
    s = _STATE
    w_idx = np.arange(len(WIDTHS))[None, :]
    cell_idx = np.arange(N_CELLS)[None, :]
    hits = {key: 0 for key in s["observed_min"]}
    for j, size in enumerate(sizes):
        x = shuffled_batch(seed, 2, first + j, size)
        stats, _ = width_stats(x)
        stats = {k: np.minimum(v, CAP) for k, v in stats.items()}
        per_stat = per_width_tails(s, stats, w_idx)
        for fam, mask in WIDTH_FAMILIES.items():
            for stat in PREREG_W_STATS:
                key = f"{stat}/{fam}"
                hits[key] += int((per_stat[stat][:, mask].min(1) <= s["observed_min"][key]).sum())
        grid6 = np.min([p for p in per_stat.values()], axis=0).min(1)
        hits["SENS_grid6_min/w2-48"] += int((grid6 <= s["observed_min"]["SENS_grid6_min/w2-48"]).sum())
        p_cells = s["p_e"][cell_idx, e0d_counts(x[:, CRIB_POS])]
        for fam, cols in E_FAMILIES.items():
            key = f"C3_e0d/{fam}"
            hits[key] += int((p_cells[:, cols].min(1) <= s["observed_min"][key]).sum())
    return hits


PREREG_W_STATS = ("C1_doubles_column", "C2_lag", "C1C2_joint")


def per_width_tails(t: dict[str, Any], st: dict[str, np.ndarray], w: np.ndarray) -> dict[str, np.ndarray]:
    """Tail p for each per-width statistic; the first three are pre-registered."""
    a, l, v = st["a"], st["l"], st["v"]
    return {
        "C1_doubles_column": t["p_a"][w, a],
        "C2_lag": t["p_l"][w, l],
        "C1C2_joint": t["p_AL"][w, a, l],
        "V_vbigram": t["p_v"][w, v],
        "AV_joint": t["p_AV"][w, a, v],
        "LV_joint": t["p_LV"][w, l, v],
    }


def run_pool(fn: Any, n: int, batch: int, seed: int, workers: int, affinity: str,
             payload: dict[str, Any]) -> list[Any]:
    """Run fn over deterministic batch chunks; results depend on seed and batch index only."""
    sizes = _batch_sizes(n, batch)
    n_chunks = min(len(sizes), 4 * workers)
    bounds = np.linspace(0, len(sizes), n_chunks + 1).astype(int)
    tasks = [(seed, int(lo), sizes[lo:hi]) for lo, hi in zip(bounds[:-1], bounds[1:]) if hi > lo]
    cpus = sorted(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else []
    ctx = mp.get_context("fork")
    counter = ctx.Value("i", 0)
    with ProcessPoolExecutor(workers, mp_context=ctx, initializer=_init_worker,
                             initargs=(payload, affinity, counter, cpus)) as pool:
        try:
            return list(pool.map(fn, tasks))
        except KeyboardInterrupt:
            pool.shutdown(wait=False, cancel_futures=True)
            raise


# ── tail tables and observed values ─────────────────────────────────────────

def survival_tables(cal: dict[str, np.ndarray], n: int) -> dict[str, np.ndarray]:
    """Raw upper-tail counts plus smoothed tails (k + 1) / (n + 1) for every per-cell statistic."""
    s2 = {}
    for name in PAIRS:
        joint = cal[f"joint_{name}"]
        s2[name] = np.zeros((joint.shape[0], CAP + 2, CAP + 2), dtype=np.int64)
        s2[name][:, :-1, :-1] = joint[:, ::-1, ::-1].cumsum(1).cumsum(2)[:, ::-1, ::-1]
    e = cal["e_hist"]
    s_e = np.zeros((N_CELLS, N_CRIB + 2), dtype=np.int64)
    s_e[:, :-1] = e[:, ::-1].cumsum(1)[:, ::-1]

    def smooth(k: np.ndarray) -> np.ndarray:
        return (k + 1.0) / (n + 1.0)

    return {
        "raw_AL": s2["AL"],
        "raw_e": s_e,
        "p_AL": smooth(s2["AL"]),
        "p_AV": smooth(s2["AV"]),
        "p_LV": smooth(s2["LV"]),
        "p_a": smooth(s2["AL"][:, :, 0]),
        "p_l": smooth(s2["AL"][:, 0, :]),
        "p_v": smooth(s2["AV"][:, 0, :]),
        "p_e": smooth(s_e),
    }


def observed_values() -> dict[str, Any]:
    stats, d = width_stats(CT_IDX[None, :])
    e = e0d_counts(CT_IDX[CRIB_POS][None, :])[0].astype(np.int64)
    return {**{k: v[0] for k, v in stats.items()}, "d": int(d[0]), "e": e}


def observed_minima(obs: dict[str, Any], tails: dict[str, np.ndarray]) -> dict[str, float]:
    w = np.arange(len(WIDTHS))
    per_stat = per_width_tails(tails, {k: np.minimum(obs[k], CAP) for k in "alv"}, w)
    out = {}
    for fam, mask in WIDTH_FAMILIES.items():
        for stat in PREREG_W_STATS:
            out[f"{stat}/{fam}"] = float(per_stat[stat][mask].min()) * (1 + 1e-9)
    out["SENS_grid6_min/w2-48"] = float(min(p.min() for p in per_stat.values())) * (1 + 1e-9)
    p_e = tails["p_e"][np.arange(N_CELLS), obs["e"]]
    for fam, cols in E_FAMILIES.items():
        out[f"C3_e0d/{fam}"] = float(p_e[cols].min()) * (1 + 1e-9)
    return out


def best_cells(obs: dict[str, Any], tails: dict[str, np.ndarray]) -> dict[str, Any]:
    w = np.arange(len(WIDTHS))
    pt = per_width_tails(tails, {k: np.minimum(obs[k], CAP) for k in "alv"}, w)
    p_e = tails["p_e"][np.arange(N_CELLS), obs["e"]]

    def row(k: int) -> dict[str, Any]:
        return {"w": int(WIDTHS[k]), "A_w": int(obs["a"][k]), "L_w": int(obs["l"][k]),
                "V_w": int(obs["v"][k]), **{name: float(p[k]) for name, p in pt.items()}}

    def top(name: str) -> list[dict[str, Any]]:
        return [row(int(k)) for k in np.argsort(pt[name], kind="stable")[:5]]

    return {
        "widths_by_joint_p": top("C1C2_joint"),
        "widths_by_lag_p": top("C2_lag"),
        "widths_by_doubles_p": top("C1_doubles_column"),
        "widths_by_vbigram_p": top("V_vbigram"),
        "e0d_cells_by_p": [{"cell": E_LABELS[int(k)], "count": int(obs["e"][k]), "p_cell": float(p_e[k])}
                           for k in np.argsort(p_e, kind="stable")[:10]],
        "e0d_cells_at_least_as_extreme_as_fixed": int(
            (p_e <= p_e[E_LABELS.index(FIXED_E0D)] * (1 + 1e-9)).sum()),
    }


# ── deterministic facts (no simulation) ─────────────────────────────────────

def periodic_conflicts(w: int) -> list[tuple[int, int]]:
    """Crib pairs in one residue class mod w that no monoalphabetic column can map
    (same PT with different CT, or same CT with different PT)."""
    pos = sorted(CRIB_DICT)
    return [(p, q) for i, p in enumerate(pos) for q in pos[i + 1:]
            if p % w == q % w and (CRIB_DICT[p] == CRIB_DICT[q]) != (CT[p] == CT[q])]


def deterministic_facts() -> dict[str, Any]:
    doubles = [i for i in range(len(CT) - 1) if CT[i] == CT[i + 1]]
    lag7 = [(i, i + FIXED_W, CT[i]) for i in range(len(CT) - FIXED_W) if CT[i] == CT[i + FIXED_W]]
    ka_rev = ALPHABETS["KArev"]
    e0d_rows = []
    for p in CRIB_POS:
        d = (ka_rev.index(CT[p]) - ALPH.index(CRIB_DICT[p])) % 26
        e0d_rows.append({"pos": int(p), "pt": CRIB_DICT[p], "ct": CT[p], "d": d, "hit": d % 5 == 0})
    hit_pairs = {(r["pt"], r["ct"]) for r in e0d_rows if r["hit"]}
    return {
        "grid_w7": [CT[i:i + 7] for i in range(0, len(CT), 7)],
        "doubles": [{"pos": i, "letters": CT[i] * 2, "col_w7": i % 7} for i in doubles],
        "lag7_pairs": lag7,
        "e0d_rows": e0d_rows,
        "e0d_hits": sum(r["hit"] for r in e0d_rows),
        "e0d_hits_distinct_pt_ct_pairs": len(hit_pairs),
        "vbigram_w21_pairs": [(i, j, CT[i] + CT[i + 21]) for i in range(76) for j in range(i + 1, 76)
                              if CT[i] == CT[j] and CT[i + 21] == CT[j + 21]],
        "vbigram_w21_pairs_made_by_doubles": [(i, i + 1) for i in doubles
                                              if i + 22 < len(CT) and CT[i + 21] == CT[i + 22]],
        "periodic_any_alphabet_conflicts_w7": periodic_conflicts(FIXED_W),
        "periods_2_26_without_conflict": [w for w in range(2, 27) if not periodic_conflicts(w)],
    }


def analytic_oracles() -> dict[str, float]:
    """Exact null means under the permutation null, used to check the simulator."""
    counts = np.bincount(CT_IDX, minlength=26)
    q = float((counts * (counts - 1)).sum()) / (97 * 96)
    table = E_TABLES[E_LABELS.index(FIXED_E0D) // E_RESID.shape[1]]
    hit = (table % 5 == 0).astype(float)
    return {"E[D]": 96 * q, "E[L_7]": (97 - FIXED_W) * q,
            "E[e0d fixed]": float((hit * counts[None, :]).sum() / 97)}


# ── reporting ───────────────────────────────────────────────────────────────

def environment(workers: int, affinity: str) -> dict[str, Any]:
    try:
        flags = next(l for l in Path("/proc/cpuinfo").read_text().splitlines() if l.startswith("flags"))
    except (OSError, StopIteration) as exc:
        flags = f"unavailable ({exc!r})"
    return {
        "python": platform.python_version(),
        "numpy": np.__version__,
        "avx512f": "avx512f" in flags,
        "usable_cpus": len(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else os.cpu_count(),
        "workers": workers,
        "affinity": affinity,
        "native_threads": {v: os.environ.get(v) for v in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS")},
    }


def fixed_cell_report(cal: dict[str, np.ndarray], tails: dict[str, np.ndarray], obs: dict[str, Any],
                      n: int) -> dict[str, Any]:
    w7 = int(np.flatnonzero(WIDTHS == FIXED_W)[0])
    a7, l7, d_obs = int(obs["a"][w7]), int(obs["l"][w7]), obs["d"]
    sj = tails["raw_AL"][w7]
    d_a7 = cal["d_a7"]
    cell = E_LABELS.index(FIXED_E0D)
    e_obs = int(obs["e"][cell])

    def mean_of(h: np.ndarray) -> float:
        return float((h * np.arange(h.size)).sum() / h.sum())

    return {
        "observed": {"A_7": a7, "L_7": l7, "D": d_obs, "e0d_fixed": e_obs},
        "P(A_7>=obs)": float(sj[a7, 0] / n),
        "P(L_7>=obs)": float(sj[0, l7] / n),
        "P(A_7>=obs and L_7>=obs)": float(sj[a7, l7] / n),
        "joint_count": int(sj[a7, l7]),
        "P(D>=obs)": float(d_a7[d_obs:].sum() / n),
        "P(A_7>=obs | D=obs)": float(d_a7[d_obs, a7:].sum() / max(1, d_a7[d_obs].sum())),
        "P(e0d_fixed>=obs)": float(tails["raw_e"][cell, e_obs] / n),
        "P(e0d_fixed without pos 65 >= obs-1)": float(cal["e_no65"][e_obs - 1:].sum() / n),
        "simulated_means": {
            "E[D]": mean_of(d_a7.sum(1)),
            "E[L_7]": mean_of(cal["joint_AL"][w7].sum(0)),
            "E[e0d fixed]": mean_of(cal["e_hist"][cell]),
        },
    }


def verdict(p: float) -> str:
    if p > 0.05:
        return "not supported"
    return "exploratory only" if p >= 0.001 else "supported under stated null"


def benchmark(args: argparse.Namespace) -> None:
    n = args.batch_size * 88
    print(f"benchmark: phase-1 calibration on {n:,} samples, affinity={args.affinity}")
    for workers in (14, 20, 22):
        t0 = time.perf_counter()
        run_pool(calibrate_chunk, n, args.batch_size, args.seed, workers, args.affinity, {})
        dt = time.perf_counter() - t0
        print(f"  workers={workers:2d}  {dt:6.2f}s  {n / dt:,.0f} samples/s", flush=True)


def main() -> None:
    usable = len(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else (os.cpu_count() or 1)
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--cal-samples", type=int, default=10_000_000)
    ap.add_argument("--eval-samples", type=int, default=2_000_000)
    ap.add_argument("--batch-size", type=int, default=4_000)
    ap.add_argument("--workers", type=int, default=min(22, max(1, usable - 2)))
    ap.add_argument("--affinity", choices=("auto", "none", "pin"), default="auto",
                    help="auto = none (pinning not benchmarked as faster for this job)")
    ap.add_argument("--seed", type=int, default=20261007)
    ap.add_argument("--benchmark", action="store_true")
    ap.add_argument("--out", type=Path, default=RESULT_PATH)
    args = ap.parse_args()
    if args.affinity == "auto":
        args.affinity = "none"
    if args.benchmark:
        benchmark(args)
        return

    facts = deterministic_facts()
    obs = observed_values()
    t0 = time.perf_counter()
    parts = run_pool(calibrate_chunk, args.cal_samples, args.batch_size, args.seed, args.workers,
                     args.affinity, {})
    cal = {k: sum(p[k] for p in parts) for k in parts[0]}
    t_cal = time.perf_counter() - t0
    print(f"calibration: {args.cal_samples:,} samples in {t_cal:.1f}s", flush=True)
    tails = survival_tables(cal, args.cal_samples)
    obs_min = observed_minima(obs, tails)

    t0 = time.perf_counter()
    payload = {k: v for k, v in tails.items() if k.startswith("p_")}
    payload["observed_min"] = obs_min
    hits_parts = run_pool(evaluate_chunk, args.eval_samples, args.batch_size, args.seed + 1,
                          args.workers, args.affinity, payload)
    t_eval = time.perf_counter() - t0
    print(f"evaluation: {args.eval_samples:,} samples in {t_eval:.1f}s", flush=True)
    family = {}
    for key, p_obs in obs_min.items():
        h = sum(part[key] for part in hits_parts)
        p_fw = (h + 1) / (args.eval_samples + 1)
        family[key] = {"observed_min_cell_p": p_obs, "null_hits": h, "familywise_p": p_fw,
                       "verdict": verdict(p_fw)}

    report = {
        "audit": "width7_doubles_lag7_e0d",
        "null": "uniform permutation of the 97 carved letters; cribs fixed at positions",
        "seed": args.seed,
        "cal_samples": args.cal_samples,
        "eval_samples": args.eval_samples,
        "env": environment(args.workers, args.affinity),
        "timing_s": {"calibration": round(t_cal, 1), "evaluation": round(t_eval, 1)},
        "deterministic": facts,
        "analytic_oracles": analytic_oracles(),
        "fixed_cells": fixed_cell_report(cal, tails, obs, args.cal_samples),
        "family_sizes": {"widths": {k: int(m.sum()) for k, m in WIDTH_FAMILIES.items()},
                         "e0d": {k: int(len(v)) for k, v in E_FAMILIES.items()}},
        "familywise": family,
        "best_cells": best_cells(obs, tails),
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2))
    print(json.dumps({k: report[k] for k in ("deterministic", "analytic_oracles", "fixed_cells",
                                              "family_sizes", "familywise", "best_cells")}, indent=1))
    print(f"\nwrote {args.out}")


if __name__ == "__main__":
    main()
