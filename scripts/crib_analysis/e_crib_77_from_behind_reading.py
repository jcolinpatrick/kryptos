#!/usr/bin/env python3
"""E-CRIB-77: K4 read from behind the cut-through copper. Pre-registered.

Pre-registration: docs/campaigns/from_behind_reading_prereg_2026_12_02.md

[HYPOTHESIS] The cipher panel is cut through the copper. Seen from behind, every carved row
reads right to left (rows stay top to bottom). K4's true ciphertext is the carved K4 letters
in that order: RKBO (the OBKR fragment ending the row that holds K3's tail), then each of the
three 31-letter rows reversed. Zero free parameters (row breaks sourced 2026-12-02 from the
CIA transcription, corroborated by IMG_1095).

Tests on that one reading (gather g, X[q] = C[g[q]]):
    T1  periodic additive key, 8 AZ/KA cells x 2 layer orders, exact crib consistency at
        periods 1-11; secondary: <= 2 tableau-neighbour slips at periods 1-8 (E-CRIB-76 model).
    T2  running-key keystream test: the 24 crib-derived key letters (12 cells: AZ/KA x AZ/KA x
        Vigenere/Beaufort/variant Beaufort; key indexed by plaintext or by ciphertext position)
        scored by English quadgrams; statistic = max over the 24 configurations.

Phase order (--all): self-test, null, controls (T2 power is measured against the null), real last.

Reproduce:
    PYTHONPATH=src python3 -u scripts/crib_analysis/e_crib_77_from_behind_reading.py --all
"""
from __future__ import annotations

import argparse
import hashlib
import json
import logging
import math
import os
import platform
import random
import sys
import time
from typing import Any, Optional, Sequence

for _v in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS", "NUMEXPR_NUM_THREADS"):
    os.environ.setdefault(_v, "1")

import numpy as np  # noqa: E402

_ROOT = os.path.dirname(os.path.abspath(__file__))
while not os.path.exists(os.path.join(_ROOT, "src")):
    _PARENT = os.path.dirname(_ROOT)
    if _PARENT == _ROOT:
        raise RuntimeError("could not locate the repo root (a directory containing src/)")
    _ROOT = _PARENT
for _p in (os.path.join(_ROOT, "src"), os.path.join(_ROOT, "scripts", "transposition"),
           os.path.join(_ROOT, "scripts", "crib_analysis")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import e_crib_76_tableau_neighbour_slips as E76  # noqa: E402  (frozen, verified engine)
import e_typo_matrix_transposition_01 as TM  # noqa: E402
from kryptos.kernel.constants import CRIB_DICT, CT  # noqa: E402
from kryptos.kernel.transforms.transposition import validate_perm  # noqa: E402

LOG = logging.getLogger("e_crib_77")

# ═════════════════════════════ PRE-REGISTERED ═════════════════════════════
PREREG_DOC = os.path.join(_ROOT, "docs", "campaigns", "from_behind_reading_prereg_2026_12_02.md")
L = 97
MOD = 26
CARVED_ROW_STARTS = (0, 4, 35, 66)            # K4 indices that begin a carved row
T1_EXACT_PERIODS = tuple(range(1, 12))        # menu 1 + 3 + 4.70p <= 56.41
T1_SLIP_PERIODS = tuple(range(1, 9))          # menu 1 + 3 + log2(1153) + 4.70p <= 56.41
K_MAX = 2
N_NULL = 1000
NULL_SEED0 = 770001
N_T1_PLANTS = 200
N_T2_PLANTS = 200
PLANT_SEED = 770000
ORACLE_SAMPLES = 500
ORACLE_SEED = 779999
T2_ALPHA = 0.01                                # flag threshold on the empirical p
T2_MIN_POWER = 0.80                            # T2 disproof needs measured power >= this
MIN_RUN = 4                                    # key runs shorter than this are not scored
# ═══════════════════════════ end PRE-REGISTERED ═══════════════════════════

CELLS = E76.CELLS
LAYERS = E76.LAYERS
ALPH = E76.ALPH
CRIB_Q = E76.CRIB_Q
CRIB_LET = E76.CRIB_LET
VARIANTS = ("vig", "beau", "varbeau")
KEY_ORDERS = ("pt_index", "ct_index")
OUT_DIR = os.path.join(_ROOT, "results", "e_crib_77")


def from_behind_gather() -> list[int]:
    """g[q] = carved K4 index read at position q when every carved row is read right to left."""
    bounds = list(CARVED_ROW_STARTS) + [L]
    g: list[int] = []
    for a, b in zip(bounds, bounds[1:]):
        g.extend(range(b - 1, a - 1, -1))
    return g


G_BEHIND = from_behind_gather()
G_IDENTITY = list(range(L))


# ══════════════════════════════════ T1 ════════════════════════════════════

def t1_min_slips(carved: str, g: Sequence[int]) -> dict[str, int]:
    """Minimum ±1 slips (E-CRIB-76 slip_deficit, capped at BIG) per cell|layer|p, p = 1..11."""
    cidx, pidx = E76.letter_indices(carved), E76.crib_pidx(CRIB_LET)
    G = np.array([[g[int(q)] for q in CRIB_Q]], dtype=np.int64)
    out: dict[str, int] = {}
    for cell in CELLS:
        t = E76.t_values(cidx, pidx, G, cell)
        for layer in LAYERS:
            for p in T1_EXACT_PERIODS:
                cls = (CRIB_Q % p) if layer == "key_then_trans" else (G % p)
                d = int(E76.slip_deficit(t, cls, p)[0])
                out[f"{TM.arith_label(cell)}|{layer}|{p}"] = d if d <= K_MAX else E76.BIG
    return out


def t1_survivors(ms: dict[str, int]) -> tuple[list[str], list[str]]:
    exact = [k for k, d in ms.items() if d == 0]
    slips = [k for k, d in ms.items() if d <= K_MAX and int(k.rsplit("|", 1)[1]) in T1_SLIP_PERIODS]
    return exact, slips


# ══════════════════════════════════ T2 ════════════════════════════════════

def key_value(c_idx: int, p_idx: int, variant: str) -> int:
    if variant == "vig":
        return (c_idx - p_idx) % MOD
    if variant == "beau":
        return (c_idx + p_idx) % MOD
    return (p_idx - c_idx) % MOD


def crib_keystream(carved: str, g: Sequence[int], ca: str, pa: str, variant: str,
                   order: str) -> list[tuple[int, str]]:
    """(key index, key letter in the ca alphabet) for the 24 cribs, sorted by key index."""
    a_ca, a_pa = ALPH[ca], ALPH[pa]
    pairs = []
    for i, q in enumerate(CRIB_Q):
        q = int(q)
        k = key_value(a_ca.index(carved[g[q]]), a_pa.index(CRIB_LET[i]), variant)
        pairs.append((q if order == "pt_index" else g[q], a_ca[k]))
    return sorted(pairs)


def runs_of(pairs: list[tuple[int, str]]) -> list[str]:
    runs, cur, last = [], "", None
    for idx, ch in pairs:
        if last is not None and idx == last + 1:
            cur += ch
        else:
            if cur:
                runs.append(cur)
            cur = ch
        last = idx
    if cur:
        runs.append(cur)
    return runs


def quadgram_mean(runs: list[str]) -> Optional[float]:
    sc = TM._scorer()
    tot, n = 0.0, 0
    for r in runs:
        if len(r) < MIN_RUN:
            continue
        for i in range(len(r) - 3):
            tot += sc.log_probs.get(r[i:i + 4], sc._floor)
            n += 1
    return tot / n if n else None


def t2_stat(carved: str, g: Sequence[int]) -> dict[str, Any]:
    best: dict[str, Any] = {"score": -1e9}
    for ca in ALPH:
        for pa in ALPH:
            for variant in VARIANTS:
                for order in KEY_ORDERS:
                    runs = runs_of(crib_keystream(carved, g, ca, pa, variant, order))
                    s = quadgram_mean(runs)
                    if s is not None and s > best["score"]:
                        best = {"score": s, "config": f"{ca}/{pa}/{variant}/{order}", "runs": runs}
    return best


# ═══════════════════════════════ self-test ════════════════════════════════

def self_test() -> dict[str, Any]:
    rep: dict[str, Any] = {}
    g = G_BEHIND
    reading = "".join(CT[i] for i in g)
    rep["perm"] = {"valid": validate_perm(g, L), "involution": all(g[g[i]] == i for i in range(L)),
                   "starts_RKBO": reading.startswith("RKBO"), "reading": reading,
                   "row_ends_match_IMG_1095": (CT[:4] == "OBKR" and CT[29:35] == "NGKSSO" and CT[63:66] == "NYP")}
    rng = random.Random(ORACLE_SEED)
    mism = 0
    for i in range(ORACLE_SAMPLES):
        cell, layer, p = rng.choice(CELLS), rng.choice(LAYERS), rng.choice(T1_EXACT_PERIODS)
        carved = (E76.plant_text(rng, g, layer, cell, p, rng.randint(0, 3))[0] if i % 2
                  else "".join(rng.choice(TM.AZ.sequence) for _ in range(L)))
        fast = t1_min_slips(carved, g)[f"{TM.arith_label(cell)}|{layer}|{p}"]
        if fast != E76.ref_min_slips(carved, g, layer, cell, p):
            mism += 1
    rep["t1_oracle"] = {"checked": ORACLE_SAMPLES, "mismatches": mism}
    text = english_key_text()
    pt = [CRIB_DICT.get(q, "E") for q in range(L)]
    carved = rk_encrypt(pt, text[:L], g, "KA", "KA", "vig", "pt_index")
    ks = crib_keystream(carved, g, "KA", "KA", "vig", "pt_index")
    rep["t2_keystream_roundtrip"] = all(ch == text[i] for i, ch in ks)
    rep["passed"] = (all(rep["perm"][k] for k in ("valid", "involution", "starts_RKBO", "row_ends_match_IMG_1095"))
                     and mism == 0 and rep["t2_keystream_roundtrip"])
    return rep


# ═══════════════════════════════ controls ═════════════════════════════════

def english_key_text() -> str:
    """K1-K3 plaintext letters (verified by e_crib_75), used only as an English running-key source for plants."""
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "e75", os.path.join(_ROOT, "scripts", "crib_analysis", "e_crib_75_sculpture_running_key_verified.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)  # type: ignore[union-attr]
    t = m.verified_texts()
    return "".join(ch for ch in t["K1PT"] + t["K2PT"] + t["K3PT"] if ch.isalpha())


def rk_encrypt(pt: Sequence[str], key: str, g: Sequence[int], ca: str, pa: str, variant: str,
               order: str) -> str:
    """Running-key encryption under the reading g; key[j] is used at key index j."""
    a_ca, a_pa = ALPH[ca], ALPH[pa]
    out = [""] * L
    for q in range(L):
        k = a_ca.index(key[q if order == "pt_index" else g[q]])
        p = a_pa.index(pt[q])
        c = {"vig": p + k, "beau": k - p, "varbeau": p - k}[variant] % MOD
        out[g[q]] = a_ca[c]
    return "".join(out)


def t1_controls() -> dict[str, Any]:
    rng = random.Random(PLANT_SEED)
    found, n = 0, 0
    detail = []
    for i in range(N_T1_PLANTS):
        if i < 110:
            k, p = 0, T1_EXACT_PERIODS[i % len(T1_EXACT_PERIODS)]
        else:
            j = i - 110
            k, p = 1 + j % 2, T1_SLIP_PERIODS[(j // 2) % len(T1_SLIP_PERIODS)]
        cell, layer = rng.choice(CELLS), rng.choice(LAYERS)
        text, slips, _ = E76.plant_text(rng, G_BEHIND, layer, cell, p, k)
        key = f"{TM.arith_label(cell)}|{layer}|{p}"
        exact, slip_s = t1_survivors(t1_min_slips(text, G_BEHIND))
        ref = E76.ref_min_slips(text, G_BEHIND, layer, cell, p)
        ok = (key in exact) if k == 0 else (key in slip_s and t1_min_slips(text, G_BEHIND)[key] == ref)
        found += ok
        n += 1
        detail.append({"i": i, "k": k, "p": p, "cell": TM.arith_label(cell), "layer": layer, "ref": ref, "found": ok})
    return {"n": n, "found": found, "passed": found == n, "plants": detail}


def t2_plant_scores() -> list[dict[str, Any]]:
    rng = random.Random(PLANT_SEED + 1)
    text = english_key_text()
    out = []
    for _ in range(N_T2_PLANTS):
        ca, pa = rng.choice(list(ALPH)), rng.choice(list(ALPH))
        variant, order = rng.choice(VARIANTS), rng.choice(KEY_ORDERS)
        o = rng.randrange(len(text) - L)
        pt = [CRIB_DICT.get(q, rng.choice(TM.AZ.sequence)) for q in range(L)]
        carved = rk_encrypt(pt, text[o:o + L], G_BEHIND, ca, pa, variant, order)
        st = t2_stat(carved, G_BEHIND)
        out.append({"config": f"{ca}/{pa}/{variant}/{order}", "offset": o, "score": st["score"],
                    "best_config": st["config"]})
    return out


def p_emp(score: float, null_scores: Sequence[float]) -> float:
    return (1 + sum(1 for x in null_scores if x >= score)) / (1 + len(null_scores))


# ══════════════════════════════ null / real ═══════════════════════════════

def shuffles(n: int) -> list[str]:
    out = []
    for i in range(n):
        letters = list(CT)
        random.Random(NULL_SEED0 + i).shuffle(letters)
        out.append("".join(letters))
    return out


def null_run() -> dict[str, Any]:
    t1_exact, t1_slip, t2 = [], [], []
    for s in shuffles(N_NULL):
        e, sl = t1_survivors(t1_min_slips(s, G_BEHIND))
        t1_exact.append(len(e))
        t1_slip.append(len(sl))
        t2.append(t2_stat(s, G_BEHIND)["score"])
    return {"t1_exact_survivors": t1_exact, "t1_slip_survivors": t1_slip, "t2_scores": t2}


def plaintext_for(carved: str, g: Sequence[int], key: str) -> list[dict[str, Any]]:
    cell_s, layer, p = key.split("|")
    cell, p = TM.parse_arith_label(cell_s), int(p)
    d = t1_min_slips(carved, g)[key]
    reps = E76.repairs_for(carved, g, layer, cell, p, d)
    for r in reps:
        ok, why, sc = TM.language_gate(r["plaintext"], [int(q) for q in CRIB_Q])
        r["language_gate"] = {"passed": ok, "reason": why, "mean": sc["mean"]}
    return reps


# ═══════════════════════════════ utilities ════════════════════════════════

def sha256_file(path: str) -> Optional[str]:
    if not os.path.exists(path):
        return None
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def universe_spec() -> dict[str, Any]:
    return {"ct": CT, "cribs": {str(int(q)): CRIB_DICT[int(q)] for q in CRIB_Q}, "gather": G_BEHIND,
            "carved_row_starts": list(CARVED_ROW_STARTS), "cells": [TM.arith_label(c) for c in CELLS],
            "layers": list(LAYERS), "t1_exact_periods": list(T1_EXACT_PERIODS),
            "t1_slip_periods": list(T1_SLIP_PERIODS), "k_max": K_MAX, "t2_variants": list(VARIANTS),
            "t2_key_orders": list(KEY_ORDERS), "t2_min_run": MIN_RUN}


def header(cmd: str) -> dict[str, Any]:
    spec = universe_spec()
    return {"experiment": "E-CRIB-77", "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "command": cmd,
            "ct_sha256": hashlib.sha256(CT.encode()).hexdigest(),
            "prereg_sha256": sha256_file(PREREG_DOC), "script_sha256": sha256_file(os.path.abspath(__file__)),
            "engine_sha256": sha256_file(os.path.abspath(E76.__file__)),
            "universe_hash": hashlib.sha256(json.dumps(spec, sort_keys=True).encode()).hexdigest(),
            "universe_spec": spec,
            "environment": {"python": platform.python_version(), "numpy": np.__version__, "workers": 1}}


def write_json(name: str, obj: dict[str, Any]) -> str:
    os.makedirs(OUT_DIR, exist_ok=True)
    path = os.path.join(OUT_DIR, name)
    with open(path, "w") as f:
        json.dump(E76.to_jsonable(obj), f, indent=1)
    return path


# ═══════════════════════════════════ main ═════════════════════════════════

def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--all", action="store_true", help="self-test, controls, null, real (stop on failure)")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--benchmark", action="store_true", help="time 100 null worlds (no real K4)")
    a = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    cmd = "PYTHONPATH=src python3 -u " + " ".join([os.path.relpath(__file__, _ROOT)] + list(argv or sys.argv[1:]))
    hdr = header(cmd)

    if a.benchmark:
        t0 = time.perf_counter()
        for s in shuffles(100):
            t1_min_slips(s, G_BEHIND)
            t2_stat(s, G_BEHIND)
        LOG.info("benchmark: 100 null worlds in %.2fs single-process", time.perf_counter() - t0)
        return 0

    st = self_test()
    write_json("self_test.json", {**hdr, "self_test": st})
    LOG.info("self-test passed=%s", st["passed"])
    if not st["passed"] or a.self_test:
        return 0 if st["passed"] else 1

    t0 = time.perf_counter()
    nul = null_run()
    write_json("null.json", {**hdr, **nul, "seconds": time.perf_counter() - t0})
    LOG.info("null: T1 exact survivors total %d, slip survivors total %d; T2 max %.3f",
             sum(nul["t1_exact_survivors"]), sum(nul["t1_slip_survivors"]), max(nul["t2_scores"]))

    c1 = t1_controls()
    t2p = t2_plant_scores()
    power = sum(1 for x in t2p if p_emp(x["score"], nul["t2_scores"]) <= T2_ALPHA) / len(t2p)
    write_json("controls.json", {**hdr, "t1": c1, "t2_plants": t2p, "t2_power": power})
    LOG.info("controls: T1 %d/%d found; T2 power %.3f", c1["found"], c1["n"], power)
    if not c1["passed"]:
        LOG.error("T1 planted controls FAILED; stopping before the real run")
        return 1

    # ── real (last) ──
    rep_exact, rep_slip = t1_survivors(t1_min_slips(CT, G_IDENTITY))
    ms = t1_min_slips(CT, G_BEHIND)
    exact, slip_s = t1_survivors(ms)
    detail = {k: plaintext_for(CT, G_BEHIND, k) for k in sorted(set(exact) | set(slip_s))}
    passes = [k for k, reps in detail.items() if any(r["language_gate"]["passed"] for r in reps)]
    t2 = t2_stat(CT, G_BEHIND)
    t2_p = p_emp(t2["score"], nul["t2_scores"])

    if rep_exact or rep_slip:
        status = "error"
        reason = f"direct-frame replication failed ({len(rep_exact)} exact, {len(rep_slip)} slip survivors; E-CRIB-76 F1 found 0)"
    else:
        t1_v = ("disproved" if not (exact or slip_s) or not passes else "inconclusive")
        if t2_p <= T2_ALPHA:
            t2_v = "inconclusive"
        elif power >= T2_MIN_POWER:
            t2_v = "disproved"
        else:
            t2_v = "inconclusive"
        status = "disproved" if (t1_v == "disproved" and t2_v == "disproved") else "inconclusive"
        reason = f"T1 {t1_v} ({len(exact)} exact, {len(slip_s)} slip survivors, {len(passes)} language passes); " \
                 f"T2 {t2_v} (score {t2['score']:.3f}, p_emp {t2_p:.4f}, power {power:.3f})"
    min_slip_hist = {str(v): sum(1 for d in ms.values() if d == v) for v in sorted(set(ms.values()))}
    write_json("real.json", {**hdr, "status": status, "reason": reason, "reading": "".join(CT[i] for i in G_BEHIND),
                             "t1_exact_survivors": exact, "t1_slip_survivors": slip_s, "t1_survivor_detail": detail,
                             "t1_min_slip_histogram": min_slip_hist,
                             "replication_direct_frame": {"exact": rep_exact, "slip": rep_slip},
                             "t2": {**t2, "p_emp": t2_p, "power": power,
                                    "null_max": max(nul["t2_scores"]),
                                    "null_mean": sum(nul["t2_scores"]) / len(nul["t2_scores"])}})
    LOG.info("REAL: status=%s; %s", status, reason)
    return 0


if __name__ == "__main__":
    sys.exit(main())
