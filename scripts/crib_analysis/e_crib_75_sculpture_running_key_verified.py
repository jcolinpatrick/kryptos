#!/usr/bin/env python3
"""
Cipher: running key drawn from the sculpture's own texts (K1-K3 plaintext and ciphertext, cipher panel, tableau, K0 Morse, K2 coordinates)
Family: crib_analysis
Status: exhausted
Keyspace: 31 verified texts x strip/consume x forward/reverse x every cyclic offset x 832 tableau conventions = 34,970,624 configurations (1,008,768 in the primary scope)
Last run: 2026-11-30 (docs/audits/sculpture_running_key_verified_2026_11_30.md)
Best score: 8/24 (at or below the level of both nulls)
"""
from __future__ import annotations

_DOC = """e_crib_75 -- sculpture-intrinsic running keys for K4, on VERIFIED texts.

PROVENANCE
----------
Imported 2026-11-30 from a 2026-09-29 clean-room session whose scripts were
never committed (texts.py, verify_texts.py, search.py, plant_test.py and the
tail checks). It replaces the evidence behind the "running key from K1-K3
texts" elimination, which had rested partly on scripts that embedded invented
K1-K3 texts (docs/audits/kryptos_text_integrity_audit_2026_09_29.md).
On import: K4 comes from kryptos.kernel.constants; the K1-K3 texts are checked
against kryptosbot/panel_cribs.py (the reference the text-integrity guard
uses) and are re-verified by decryption before any search; ciphertext and
cribs are explicit arguments; the tail statistics are computed inside the same
null runs as the maxima.

MODEL (direct frame)
--------------------
Key letter for K4 position i is T[(o + i) mod L] for a text T and offset o.
With P, C, A the alphabets for plaintext, ciphertext and key letter (each AZ
or KA) and a constant shift d:
    vig      C(c) =  P(p) + A(k) + d        beau     C(c) = -P(p) + A(k) + d
    varbeau  C(c) =  P(p) - A(k) - d        allplus  C(c) = -P(p) - A(k) + d
PRIMARY scope: vig / beau / varbeau, d = 0 (24 conventions).
EXTENDED scope: all four forms, d = 0..25 (832 conventions).
Text modes: "strip" drops non-letters; "consume" keeps them as key cells that
pass the cipher letter through unchanged. Directions: forward and reversed.
Score: number of the 24 crib letters reproduced.

NULLS (each repeats the whole search, so the maximum is compared like for like)
    shuffled_text  the letters of every text permuted; real K4 kept
    shuffled_ct    K4's letters permuted; real texts kept
Secondary, exploratory: the number of distinct (convention, key letters at the
crib slots) configurations scoring >= 6 and >= 7, per text group, against both
nulls; and an i.i.d.-key calculation showing how much of any excess is a
letter-frequency effect.

HOT PATH AND PARALLELISM
------------------------
One search is a dense matrix product (832 x 648 weights times a one-hot text
matrix), native and vectorised, about a second. The cost is the nulls: 400
independent repeats, run in a process pool with BLAS threads forced to 1.

USAGE
-----
    PYTHONPATH=src python3 -u scripts/crib_analysis/e_crib_75_sculpture_running_key_verified.py --selftest
    PYTHONPATH=src python3 -u scripts/crib_analysis/e_crib_75_sculpture_running_key_verified.py --workers 22
Needs numpy (pinned in requirements.txt). Writes results/e_crib_75/summary.json.
The whole run is a few minutes, so there is no checkpoint; re-run to repeat.
"""

import os

for _v in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS", "NUMEXPR_NUM_THREADS"):
    os.environ.setdefault(_v, "1")   # processes are the outer parallel layer

import argparse
import json
import multiprocessing as mp
import platform
import random
import signal
import sys
import time
from collections import Counter
from itertools import product
from pathlib import Path

import numpy as np

_ROOT = os.path.dirname(os.path.abspath(__file__))
while not os.path.exists(os.path.join(_ROOT, "src")):
    _ROOT = os.path.dirname(_ROOT)
sys.path.insert(0, os.path.join(_ROOT, "src"))
sys.path.insert(0, os.path.join(_ROOT, "kryptosbot"))

import panel_cribs as _pc  # noqa: E402  (reference texts only)
from kryptos.kernel.constants import CT as K4_CT, CRIB_DICT as K4_CRIBS  # noqa: E402

AZ = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
KA = "KRYPTOSABCDEFGHIJLMNQUVWXZ"
ALPH = {"AZ": AZ, "KA": KA}
VARIANTS = ("vig", "beau", "varbeau", "allplus")
N = 97
NV = 27   # 26 letters + one code for a non-letter key cell

# ---------------------------------------------------------------- texts

# The cipher panel as carved, row by row, with its four '?' marks.
CIPHER_PANEL_ROWS = [
    "EMUFPHZLRFAXYUSDJKZLDKRNSHGNFIV", "JYQTQUXQBQVYUVLLTREVJYQTMKYRDMFD", "VFPJUDEEHZWETZYVGWHKKQETGFQJNCE",
    "GGWHKK?DQMCPFQZDQMMIAGPFXHQRLG", "TIMVMZJANQLVKQEDAGDVFRPJUNGEUNA", "QZGZLECGYUXUEENJTBJLBQCRTBJDFHRR",
    "YIZETKZEMVDUFKSJHKFWHKUWQLSZFTI", "HHDDDUVH?DWKBFUFPWNTDFIYCUQZERE", "EVLDKFEZMOQQJLTTUGSYQPFEUNLAVIDX",
    "FLGGTEZ?FKZBSFDQVGOGIPUFXHHDRKF", "FHQNTGPUAECNUVPDJMQCLQUMUNEDFQ", "ELZZVRRGKFFVOEEXBDMVPNFQXEZLGRE",
    "DNQFMPNZGLFLPMRJQYALMGNUVPDXVKP", "DQUMEBEDMHDAFMJGZNUPLGEWJLLAETG", "ENDYAHROHNLSRHEOCPTEOIBIDYSHNAIA",
    "CHTNREYULDSLLSLLNOHSNOSMRWXMNE", "TPRNGATIHNRARPESLNNELEBLPIIACAE", "WMTWNDITEENRAHCTENEUDRETNHAEOE",
    "TFOLSEDTIWENHAEIOYTEYQHEENCTAYCR", "EIFTBRSPAMHHEWENATAMATEGYEERLB", "TEEFOASFIOTUETUAEOTOARMAEERTNRTI",
    "BSEDDNIAAHTTMSTEWPIEROAGRIEWFEB", "AECTDDHILCEIHSITEGOEAOSDDRYDLORIT", "RKLMLEHAGTDHARDPNEOHMGFMFEUHE",
    "ECDMRIPFEIMEHNLSSTTRTVDOHW?OBKR", "UOXOGHULBSOLIFBBWFLRVQQPRNGKSSO", "TWTQSJQSSEKZZWATJKLUDIAWINFBNYP",
    "VTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR",
]
# K0 Morse slabs. Uppercase = message letter, 'e' = an extra dit. Disputed readings are all tested.
K0_PANELS = ["eeVIRTUALLYeeeeeeINVISIBLE", "eDIGETALeeeINTERPRETATIU", "eeSHADOWeeFORCESeeeee", "LUCIDeeeMEMORYe",
             "TISYOURPOSITIONe", "SOS", "RQ"]


def dec_letter(c: str, k: str, variant: str, P: str, C: str, A: str, d: int = 0) -> str:
    ci, ki = ALPH[C].index(c), ALPH[A].index(k)
    pi = {"vig": ci - ki - d, "beau": ki + d - ci, "varbeau": ci + ki + d, "allplus": d - ki - ci}[variant]
    return ALPH[P][pi % 26]


def dec_periodic(ct: str, key: str) -> str:
    """Quagmire III with the KA alphabet (the K1/K2 method); non-letters pass through and do not use key."""
    out, j = [], 0
    for ch in ct:
        if ch.isalpha():
            out.append(dec_letter(ch, key[j % len(key)], "vig", "KA", "KA", "KA"))
            j += 1
        else:
            out.append(ch)
    return "".join(out)


def k3_untranspose(ct: str) -> str:
    """K3: 14x24 grid turned clockwise, re-gridded 8 wide, turned clockwise again."""
    def turn(s: str, ncols: int) -> str:
        nrows = len(s) // ncols
        g = [s[r * ncols:(r + 1) * ncols] for r in range(nrows)]
        return "".join(g[nrows - 1 - c][r] for r in range(ncols) for c in range(nrows))
    return turn(turn(ct, 24), 8)


def _letters(s: str) -> str:
    return "".join(ch for ch in s if ch.isalpha())


def verified_texts() -> dict[str, str]:
    """Base texts, each checked against the repo reference and by decryption. Raises on any mismatch."""
    panel = "".join(CIPHER_PANEL_ROWS)
    i2, i3, i4 = panel.index("VFPJUDEEHZ"), panel.index("ENDYAHROHN"), panel.index("OBKRUOXOGH")
    k1c, k2c_q, k3c = panel[:i2], panel[i2:i3], panel[i3:i4 - 1]
    assert panel[i4:] == K4_CT and panel[i4 - 1] == "?", "cipher panel does not end with ?K4"
    assert k1c == _pc._K1_CT and _letters(k2c_q) == _pc._K2_CT and k3c == _pc._K3_CT, "panel disagrees with panel_cribs"
    k1p = dec_periodic(k1c, "PALIMPSEST")
    k2p_q = dec_periodic(k2c_q, "ABSCISSA")
    assert k1p == _pc._K1_PT, "K1 does not decrypt to the reference plaintext"
    assert _letters(k2p_q) == _pc._K2_PT, "K2 does not decrypt to the reference plaintext"
    assert Counter(k3c) == Counter(_pc._K3_PT) and k3_untranspose(k3c) == _pc._K3_PT, "K3 transposition check failed"
    a, b = _pc._K2_PT.index("THIRTYEIGHT"), _pc._K2_PT.index("IDBYROWS")
    return {"panel": panel, "K1CT": k1c, "K2CT": k2c_q, "K3CT": k3c, "K1PT": k1p, "K2PT": k2p_q, "K3PT": _pc._K3_PT,
            "coords": _pc._K2_PT[a:b]}


def tableau_rows(extra_l: bool = True, extra_t: bool = False) -> list[str]:
    rows = [" " + AZ + "ABCD"]
    for r, lab in enumerate(AZ):
        row = lab + "".join(KA[(r + j) % 26] for j in range(30))
        row += "L" if (lab == "N" and extra_l) else ""
        row += "T" if (lab == "V" and extra_t) else ""
        rows.append(row)
    return rows + [" " + AZ + "ABCD"]


def k0_variant(mem: str = "MEMORY", tail: str = "TIU", keep_e: bool = False, corrected: bool = False) -> str:
    s = "".join(K0_PANELS).replace("MEMORY", mem).replace("INTERPRETATIU", "INTERPRETATI" + tail[-1])
    if corrected:
        s = s.replace("DIGETAL", "DIGITAL").replace("INTERPRETATI" + tail[-1], "INTERPRETATION")
    return s.upper() if keep_e else "".join(ch for ch in s if ch != "e")


def build_library() -> dict[str, str]:
    """{name: raw text}. Order is fixed: the shuffled-text null consumes random numbers in this order."""
    t = verified_texts()
    k1, k2, k3 = t["K1PT"], t["K2PT"], t["K3PT"]
    k1c = k1.replace("IQLUSION", "ILLUSION")
    k2c = k2.replace("UNDERGRUUND", "UNDERGROUND").replace("WESTIDBYROWS", "WESTXLAYERTWO")
    k3c = k3.replace("DESPARATLY", "DESPERATELY")
    rows = tableau_rows()
    colwise = "".join(r[c] for c in range(max(map(len, rows))) for r in rows if c < len(r))
    lib = {"K1PT_carved": k1, "K1PT_corr": k1c, "K2PT_carved": k2, "K2PT_corr": k2c,
           "K2PT_corr_noX": k2c.replace("X", ""), "K3PT_carved": k3, "K3PT_corr": k3c,
           "K123PT_carved": k1 + k2 + k3, "K123PT_corr": k1c + k2c + k3c, "K312PT_carved": k3 + k1 + k2,
           "K1CT": t["K1CT"], "K2CT": t["K2CT"], "K3CT": t["K3CT"], "CipherPanel_K1234": t["panel"],
           "Antipodes_K3K4K1K2": t["K3CT"] + "?" + K4_CT + t["K1CT"] + t["K2CT"],
           "Tab_full_rows_L": "".join(rows), "Tab_full_rows_noL": "".join(tableau_rows(False)),
           "Tab_full_rows_L_T": "".join(tableau_rows(True, True)),
           "Tab_body_rows_L": "".join(r[1:] for r in rows[1:-1]), "Tab_full_cols_L": colwise}
    for mem in ("MEMORY", "NEMORY"):
        for tail in ("TIU", "TIT"):
            lib[f"K0_msg_{mem}_{tail}"] = k0_variant(mem, tail)
            lib[f"K0_withE_{mem}_{tail}"] = k0_variant(mem, tail, keep_e=True)
    lib["K0_corrected"] = k0_variant(corrected=True)
    lib["K0_withE25_MEMORY_TIU"] = k0_variant(keep_e=True).replace("VIRTUALLYEEEEEEINVISIBLE", "VIRTUALLYEEEEEINVISIBLE", 1)
    lib["K2_coords_spelled"] = t["coords"]
    return lib


def group_of(name: str) -> str:
    if name.startswith("Tab"):
        return "tableau"
    if name.startswith("K0"):
        return "K0morse"
    if name.startswith("K2_coords"):
        return "coords"
    return "ciphertexts" if ("CT" in name or "Panel" in name or "Antipodes" in name) else "plaintexts"


# ---------------------------------------------------------------- engine

def build_patterns(ct: str, cribs: dict) -> tuple[list[tuple], np.ndarray, np.ndarray]:
    """labels, need[npat, 24] = AZ index of the key letter each convention requires, passthrough[24]."""
    pos = sorted(cribs)
    labels, needs = [], []
    for variant, P, C, A, d in product(VARIANTS, ("AZ", "KA"), ("AZ", "KA"), ("AZ", "KA"), range(26)):
        row = []
        for i in pos:
            ci, pi = ALPH[C].index(ct[i]), ALPH[P].index(cribs[i])
            ki = {"vig": ci - pi - d, "beau": ci + pi - d, "varbeau": pi - ci - d, "allplus": d - ci - pi}[variant]
            row.append(AZ.index(ALPH[A][ki % 26]))
        labels.append((variant, P, C, A, d))
        needs.append(row)
    passthrough = np.array([1.0 if ct[i] == cribs[i] else 0.0 for i in pos], dtype=np.float32)
    return labels, np.array(needs, dtype=np.int64), passthrough


def weight_matrix(need: np.ndarray, passthrough: np.ndarray) -> np.ndarray:
    npat, nc = need.shape
    w = np.zeros((npat, nc * NV), dtype=np.float32)
    w[np.repeat(np.arange(npat), nc), np.tile(np.arange(nc), npat) * NV + need.ravel()] = 1.0
    for i in range(nc):
        w[:, i * NV + 26] = passthrough[i]
    return w


def process_text(raw: str, mode: str, direction: str) -> np.ndarray:
    s = [ch for ch in raw if ch.isalpha()] if mode == "strip" else list(raw)
    if direction == "rev":
        s = s[::-1]
    return np.array([AZ.index(ch) if ch.isalpha() else 26 for ch in s], dtype=np.int64)


def score_text(t: np.ndarray, w: np.ndarray, pos: np.ndarray) -> np.ndarray:
    """scores[npat, L]: crib letters reproduced by each convention at each cyclic offset."""
    n_len, nc = len(t), len(pos)
    vals = t[(np.arange(n_len)[None, :] + pos[:, None]) % n_len]
    x = np.zeros((nc * NV, n_len), dtype=np.float32)
    x[(np.arange(nc)[:, None] * NV + vals).ravel(), np.tile(np.arange(n_len), nc)] = 1.0
    return w @ x


def text_units(lib: dict[str, str]) -> list[tuple[str, str, str]]:
    return [(name, mode, direction) for name, raw in lib.items()
            for mode in (["strip"] + (["consume"] if any(not ch.isalpha() for ch in raw) else []))
            for direction in ("fwd", "rev")]


def run_search(ct: str, cribs: dict, lib: dict[str, str], top_min: int = 99, tails: bool = True) -> tuple[dict, list]:
    """Per-scope maxima, histograms and (optionally) distinct-configuration tail counts; plus hits >= top_min."""
    labels, need, passthrough = build_patterns(ct, cribs)
    w = weight_matrix(need, passthrough)
    pos = np.array(sorted(cribs), dtype=np.int64)
    masks = {"primary": np.array([v != "allplus" and d == 0 for (v, _p, _c, _a, d) in labels]),
             "extended": np.ones(len(labels), dtype=bool)}
    out = {s: {"max_wrap": 0, "max_nowrap": 0, "hist_wrap": np.zeros(25, np.int64), "hist_nowrap": np.zeros(25, np.int64),
               "group_max_wrap": {}, "n_configs_wrap": 0, "n_configs_nowrap": 0} for s in masks}
    seen: dict[tuple, set] = {}
    hits = []
    for name, mode, direction in text_units(lib):
        t = process_text(lib[name], mode, direction)
        n_len = len(t)
        sc = score_text(t, w, pos).astype(np.int64)
        nowrap = np.arange(n_len) <= n_len - N
        g = group_of(name)
        for s, m in masks.items():
            ss, o = sc[m], out[s]
            o["hist_wrap"] += np.bincount(ss.ravel(), minlength=25)
            o["n_configs_wrap"] += ss.size
            o["max_wrap"] = max(o["max_wrap"], int(ss.max()))
            o["group_max_wrap"][g] = max(o["group_max_wrap"].get(g, 0), int(ss.max()))
            if nowrap.any():
                sn = ss[:, nowrap]
                o["hist_nowrap"] += np.bincount(sn.ravel(), minlength=25)
                o["n_configs_nowrap"] += sn.size
                o["max_nowrap"] = max(o["max_nowrap"], int(sn.max()))
        if tails:
            idx = (np.arange(n_len)[None, :] + pos[:, None]) % n_len
            pi, oi = np.nonzero(sc >= 6)
            for p_, o_ in zip(pi.tolist(), oi.tolist()):
                sig = (p_, t[idx[:, o_]].tobytes())
                for s, m in masks.items():
                    if m[p_]:
                        for k in ((6, 7) if sc[p_, o_] >= 7 else (6,)):
                            seen.setdefault((s, k, g), set()).add(sig)
                            seen.setdefault((s, k, "ALL"), set()).add(sig)
        if top_min <= 24:
            pi, oi = np.nonzero(sc >= top_min)
            hits += [{"text": name, "mode": mode, "dir": direction, "offset": o_, "wraps": bool(o_ > n_len - N),
                      "conv": list(labels[p_]), "primary": bool(masks["primary"][p_]), "score": int(sc[p_, o_])}
                     for p_, o_ in zip(pi.tolist(), oi.tolist())]
    for s in out:
        out[s]["hist_wrap"] = out[s]["hist_wrap"].tolist()
        out[s]["hist_nowrap"] = out[s]["hist_nowrap"].tolist()
        out[s]["distinct_tail"] = {f"{k}|{g}": len(v) for (ss_, k, g), v in seen.items() if ss_ == s}
    return out, hits


def apply_config(text: str, t: np.ndarray, offset: int, conv: tuple, encrypt: bool) -> str:
    variant, P, C, A, d = conv
    src, dst = (ALPH[P], ALPH[C]) if encrypt else (ALPH[C], ALPH[P])
    out = []
    for i, ch in enumerate(text):
        kv = int(t[(offset + i) % len(t)])
        if kv == 26:
            out.append(ch)
            continue
        ki, xi = ALPH[A].index(AZ[kv]), src.index(ch)
        if encrypt:
            yi = {"vig": xi + ki + d, "beau": ki + d - xi, "varbeau": xi - ki - d, "allplus": d - ki - xi}[variant]
        else:
            yi = {"vig": xi - ki - d, "beau": ki + d - xi, "varbeau": xi + ki + d, "allplus": d - ki - xi}[variant]
        out.append(dst[yi % 26])
    return "".join(out)


def crib_score(pt: str, cribs: dict) -> int:
    return sum(pt[p] == ch for p, ch in cribs.items())


def physical_overlays(ct: str, cribs: dict) -> list[dict]:
    """K4's cells on the cipher panel paired with the tableau cell at the same (row, column), or mirrored."""
    cells = [(r, c) for r, row in enumerate(CIPHER_PANEL_ROWS) for c in range(len(row))][-N:]
    labels, _, _ = build_patterns(ct, cribs)
    rows, res = tableau_rows(), []
    for kind in ("same_rc", "mirror_rc"):
        key = []
        for r, c in cells:
            cc = c if kind == "same_rc" else len(rows[r]) - 1 - c
            key.append(rows[r][cc] if 0 <= cc < len(rows[r]) else " ")
        t = np.array([AZ.index(ch) if ch.isalpha() else 26 for ch in key], dtype=np.int64)
        scores = [(crib_score(apply_config(ct, t, 0, lab, False), cribs), lab) for lab in labels]
        res.append({"overlay": kind, "best_extended": max(s for s, _ in scores),
                    "best_primary": max(s for s, lab in scores if lab[0] != "allplus" and lab[4] == 0)})
    return res


def unigram_tail(ct: str, cribs: dict, freq: np.ndarray, k: int = 6) -> dict:
    """Expected number of conventions scoring >= k at one offset if key letters were i.i.d. with `freq`."""
    labels, need, _ = build_patterns(ct, cribs)
    probs = freq[need]
    dist = np.zeros((need.shape[0], 25))
    dist[:, 0] = 1
    for i in range(need.shape[1]):
        q = probs[:, i:i + 1]
        new = dist * (1 - q)
        new[:, 1:] += dist[:, :-1] * q
        dist = new
    prim = np.array([v != "allplus" and d == 0 for (v, _p, _c, _a, d) in labels])
    return {"primary": float(dist[prim, k:].sum()), "extended": float(dist[:, k:].sum())}


# ---------------------------------------------------------------- nulls

def _init_worker(affinity: str, cpus: list[int], counter) -> None:
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    if affinity == "pin" and cpus and hasattr(os, "sched_setaffinity"):
        with counter.get_lock():
            slot = counter.value
            counter.value += 1
        try:
            os.sched_setaffinity(0, {cpus[slot % len(cpus)]})
        except OSError as exc:
            print(f"[affinity] pin failed: {exc}", file=sys.stderr, flush=True)


def null_batch(jobs: list[tuple[str, int]]) -> list[tuple[str, int, dict]]:
    out = []
    for kind, seed in jobs:
        rng = np.random.default_rng(seed)
        lib, ct = build_library(), K4_CT
        if kind == "shuffled_text":
            lib = {k: "".join(rng.permutation(list(v))) for k, v in lib.items()}
        else:
            ct = "".join(rng.permutation(list(K4_CT)))
        out.append((kind, seed, run_search(ct, K4_CRIBS, lib)[0]))
    return out


def compare(real: dict, reps: list[dict]) -> dict:
    """Real statistic against the same statistic from each null repeat; p = (1 + #null >= real) / (1 + n)."""
    comp = {}
    for s in ("primary", "extended"):
        for key in ("max_wrap", "max_nowrap"):
            arr = np.array([r[s][key] for r in reps])
            vals, counts = np.unique(arr, return_counts=True)
            comp[f"{s}|{key}"] = {"real": real[s][key], "null_distribution": {int(v): int(c) for v, c in zip(vals, counts)},
                                  "p": round((1 + int((arr >= real[s][key]).sum())) / (1 + len(arr)), 4)}
        for tk, rv in sorted(real[s]["distinct_tail"].items()):
            arr = np.array([r[s]["distinct_tail"].get(tk, 0) for r in reps])
            comp[f"{s}|distinct>={tk}"] = {"real": rv, "null_mean": round(float(arr.mean()), 1),
                                           "null_p95": round(float(np.percentile(arr, 95)), 1), "null_max": int(arr.max()),
                                           "p": round((1 + int((arr >= rv).sum())) / (1 + len(arr)), 4)}
    return comp


# ---------------------------------------------------------------- self-test

def selftest() -> bool:
    ok = True

    def check(label: str, good: bool, detail: str = "") -> None:
        nonlocal ok
        ok &= bool(good)
        print(f"  {'ok  ' if good else 'FAIL'} {label} {detail}")

    try:
        verified_texts()
        check("K1 and K2 decrypt to the reference plaintexts; K3 double rotation reproduces its plaintext", True)
    except AssertionError as exc:
        check("text verification", False, str(exc))
        return False
    lib = build_library()
    check("library has 31 texts", len(lib) == 31, f"({len(lib)})")
    pos = sorted(K4_CRIBS)
    ks = {name: "".join(next(k for k in AZ if dec_letter(K4_CT[i], k, v, P, C, A) == K4_CRIBS[i]) for i in pos)
          for name, (v, P, C, A) in {"AZ-Vig": ("vig", "AZ", "AZ", "AZ"), "AZ-Beau": ("beau", "AZ", "AZ", "AZ"),
                                     "KA-Vig": ("vig", "KA", "KA", "KA")}.items()}
    check("crib keystreams match the known values",
          ks == {"AZ-Vig": "BLZCDCYYGCKAZMUYKLGKORNA", "AZ-Beau": "JLJODEGKUKKKLOCGGBGOKTRU", "KA-Vig": "RDUMRIYWOYNKYELYOIECBAQK"})
    t = verified_texts()
    k2c, k2p = _letters(t["K2CT"])[:97], _letters(t["K2PT"])[:97]
    res, hits = run_search(k2c, {p: k2p[p] for p in K4_CRIBS}, {"ABSCISSA": "ABSCISSA"}, top_min=24, tails=False)
    check("real-data control: K2 with key ABSCISSA scores 24/24 at the K1/K2 convention, offset 0",
          res["primary"]["max_wrap"] == 24 and any(h["conv"] == ["vig", "KA", "KA", "KA", 0] and h["offset"] == 0 for h in hits))
    rng = random.Random(7)
    units = text_units(lib)
    labels, need, passthrough = build_patterns(K4_CT, K4_CRIBS)
    planted_ok = True
    for trial in range(12):
        name, mode, direction = rng.choice([u for u in units if u[1] == "consume"] if trial % 3 == 0 else units)
        tt = process_text(lib[name], mode, direction)
        off = rng.randrange(len(tt))
        conv = rng.choice(labels) if trial % 2 else rng.choice([lab for lab in labels if lab[0] != "allplus" and lab[4] == 0])
        pt = [rng.choice(AZ) for _ in range(N)]
        for p, ch in K4_CRIBS.items():
            pt[p] = ch
        pt = "".join(pt)
        ct = apply_config(pt, tt, off, conv, True)
        _, h = run_search(ct, K4_CRIBS, {name: lib[name]}, top_min=24, tails=False)
        planted_ok &= apply_config(ct, tt, off, conv, False) == pt and any(
            x["mode"] == mode and x["dir"] == direction and x["offset"] == off and tuple(x["conv"]) == conv for x in h)
    check("12 planted running keys (random text, mode, direction, offset, convention) are each found at 24/24", planted_ok)
    w = weight_matrix(need, passthrough)
    posa = np.array(pos, dtype=np.int64)
    bad, cache = 0, {}
    for _ in range(3000):
        u = rng.choice(units)
        if u not in cache:
            tt = process_text(lib[u[0]], u[1], u[2])
            cache[u] = (tt, score_text(tt, w, posa).astype(int))
        tt, sc = cache[u]
        o, p = rng.randrange(len(tt)), rng.randrange(len(labels))
        bad += crib_score(apply_config(K4_CT, tt, o, labels[p], False), K4_CRIBS) != sc[p, o]
    check("vectorised scores equal decrypt-and-count on 3,000 random configurations", bad == 0, f"({bad} mismatches)")
    print("SELFTEST", "PASS" if ok else "FAIL")
    return ok


# ---------------------------------------------------------------- driver

def environment(workers: int, affinity: str) -> dict:
    flags = ""
    try:
        with open("/proc/cpuinfo") as fh:
            flags = next((ln.split(":", 1)[1] for ln in fh if ln.startswith("flags")), "")
    except OSError:
        pass
    return {"python": platform.python_version(), "numpy": np.__version__,
            "usable_cpus": len(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else os.cpu_count(),
            "cpu_flags_of_interest": sorted(f for f in flags.split() if f in ("avx2", "avx512f", "sse4_2")),
            "workers": workers, "native_threads": os.environ.get("OPENBLAS_NUM_THREADS"), "affinity": affinity}


def run_nulls(n_null: int, workers: int, batch: int, affinity: str, say) -> dict[str, list]:
    jobs = [("shuffled_text", 1000 + i) for i in range(n_null)] + [("shuffled_ct", 5000 + i) for i in range(n_null)]
    chunks = [jobs[i:i + batch] for i in range(0, len(jobs), batch)]
    cpus = sorted(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else []
    null: dict[str, list] = {"shuffled_text": [], "shuffled_ct": []}
    t0, done = time.perf_counter(), 0
    with mp.get_context("fork").Pool(workers, initializer=_init_worker, initargs=(affinity, cpus, mp.Value("i", 0))) as pool:
        for part in pool.imap_unordered(null_batch, chunks):
            for kind, _seed, res in part:
                null[kind].append(res)
            done += len(part)
            if done % 100 < len(part) or done == len(jobs):
                say(f"  null {done}/{len(jobs)}  {time.perf_counter() - t0:.0f}s")
    return null


def main() -> int:
    ap = argparse.ArgumentParser(description="Sculpture-intrinsic running keys for K4 on verified texts.", epilog=_DOC,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--workers", type=int, default=min(22, max(1, len(os.sched_getaffinity(0)) - 2)))
    ap.add_argument("--batch-size", type=int, default=4, help="null repeats per worker task")
    ap.add_argument("--n-null", type=int, default=200, help="repeats of each null")
    ap.add_argument("--affinity", choices=("auto", "none", "pin"), default="auto", help="auto = none")
    ap.add_argument("--out", type=Path, default=Path(_ROOT) / "results" / "e_crib_75" / "summary.json")
    ap.add_argument("--top-min", type=int, default=8)
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--benchmark", action="store_true", help="time 44 null repeats and report repeats per second")
    ap.add_argument("--quiet", action="store_true")
    a = ap.parse_args()
    affinity = "none" if a.affinity == "auto" else a.affinity
    say = (lambda *x: None) if a.quiet else (lambda *x: print(*x, flush=True))

    if a.selftest:
        return 0 if selftest() else 1
    if a.benchmark:
        t0 = time.perf_counter()
        null = run_nulls(22, a.workers, a.batch_size, affinity, lambda *x: None)
        dt = time.perf_counter() - t0
        print(json.dumps({**environment(a.workers, affinity), "null_repeats": 44, "seconds": round(dt, 2),
                          "repeats_per_second": round(44 / dt, 2),
                          "correctness": "max over repeats %d" % max(r["extended"]["max_wrap"] for v in null.values() for r in v)}, indent=1))
        return 0
    try:
        t0 = time.perf_counter()
        lib = build_library()
        real, hits = run_search(K4_CT, K4_CRIBS, lib, top_min=a.top_min)
        say(json.dumps(environment(a.workers, affinity)))
        for s in real:
            say(f"[{s}] configs {real[s]['n_configs_wrap']:,} (no-wrap {real[s]['n_configs_nowrap']:,}) "
                f"max {real[s]['max_wrap']} (no-wrap {real[s]['max_nowrap']}) by group {real[s]['group_max_wrap']}")
        for h in hits:
            tt = process_text(lib[h["text"]], h["mode"], h["dir"])
            h["pt"] = apply_config(K4_CT, tt, h["offset"], tuple(h["conv"]), False)
            assert crib_score(h["pt"], K4_CRIBS) == h["score"]
        hits.sort(key=lambda h: (-h["score"], not h["primary"], h["text"]))
        overlays = physical_overlays(K4_CT, K4_CRIBS)
        txt = _letters(lib["K123PT_carved"])
        freq = np.array([txt.count(ch) / len(txt) for ch in AZ])
        rng = np.random.default_rng(3)
        uni_real = unigram_tail(K4_CT, K4_CRIBS, freq)
        uni_null = [unigram_tail("".join(rng.permutation(list(K4_CT))), K4_CRIBS, freq) for _ in range(200)]
        unigram = {s: {"real": round(uni_real[s], 4), "null_mean": round(float(np.mean([u[s] for u in uni_null])), 4),
                       "p": round((1 + sum(u[s] >= uni_real[s] for u in uni_null)) / 201, 4)} for s in uni_real}
        null = run_nulls(a.n_null, a.workers, a.batch_size, affinity, say)
    except KeyboardInterrupt:
        print("\ninterrupted; nothing written", file=sys.stderr, flush=True)
        return 130
    summary = {"real": real, "overlays": overlays, "n_null": a.n_null, "hits_at_or_above_top_min": len(hits),
               "top_min": a.top_min, "top_hits": hits[:50], "unigram_expected_ge6_per_offset": unigram,
               "null_comparison": {k: compare(real, v) for k, v in null.items()},
               "environment": environment(a.workers, affinity), "seconds": round(time.perf_counter() - t0, 1)}
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps(summary, indent=1))
    brief = {k: {kk: (vv["real"], vv["p"]) for kk, vv in v.items() if "max" in kk} for k, v in summary["null_comparison"].items()}
    print(json.dumps({"max_and_p": brief, "overlays": overlays, "unigram": unigram, "seconds": summary["seconds"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
