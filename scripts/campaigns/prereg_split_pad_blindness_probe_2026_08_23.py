#!/usr/bin/env python3
"""Split-pad blindness probe: does the executed envelope cover padding at BOTH ends?

ID:     prereg_split_pad_blindness_probe_2026_08_23
Family: campaigns / methodology (red-team question 4)
Status: support tool (NOT an attack; produces no K4 candidate)

QUESTION (section 12, red-team question 4 of
docs/campaigns/released_length_q3_outer_columnar_inner_2026_08_23.md):

    The four executed tiers pad at ONE end only. P1/S1/S3 pad trailing
    (head h = 0); S2 pads leading (tail t = 0). If the true model splits the
    carve filler across BOTH ends, h >= 1 AND t >= 1, would any executed
    tier have seen it?

MODEL UNDER TEST

    CT97 = filler(h) + Q3(columnar_read(PT)) + filler(t),  h + t = 97 - L

A carved index p maps to true plaintext index p - h, so the cribs sit at
21-h..33-h and 63-h..73-h. Crib index 21 must stay in frame, giving h <= 21.

METHOD

Plant a KNOWN solution at each (L, h) and decrypt it three ways:

    correct    body = CT[h : h+L],    cribs shifted by h        (expect 24/24)
    P1 frame   body = CT[: L],        cribs unshifted           (assumes h = 0)
    S2 frame   body = CT[97-L :],     cribs shifted by 97-L     (assumes t = 0)

h = 0 IS P1's model and t = 0 IS S2's model, so those rows are covered by
construction and are reported separately from the genuinely split rows
(h >= 1 AND t >= 1), which are the untested gap.

This measures a property of the SCORING FRAME, not of K4. No real-K4
inference, no plaintext leakage.

Run:
    PYTHONPATH=src python3 scripts/campaigns/prereg_split_pad_blindness_probe_2026_08_23.py
    PYTHONPATH=src python3 scripts/campaigns/prereg_split_pad_blindness_probe_2026_08_23.py --json
"""
from __future__ import annotations

import argparse
import json
import os
import random
import statistics
import sys
from typing import NamedTuple

_ROOT = os.path.dirname(os.path.abspath(__file__))
while not os.path.exists(os.path.join(_ROOT, "src")):
    _ROOT = os.path.dirname(_ROOT)
sys.path.insert(0, os.path.join(_ROOT, "src"))

from kryptos.kernel.constants import CRIB_DICT
from kryptos.kernel.scoring.aggregate import score_candidate
from kryptos.kernel.transforms.quagmire import quagmire_decrypt, quagmire_encrypt
from kryptos.kernel.transforms.transposition import (apply_perm, columnar_perm,
                                                     invert_perm)

SEED = 7
W_MIN, W_MAX = 5, 21
L_MIN, L_MAX = 74, 96
H_MAX = 21                 # crib index 21 must stay in frame
PERIODS = ("ABSCISSA", "ORDINATE", "VERDIGRIS")
TABLEAU, INDICATOR = "KRYPTOS", "K"
CRIB_SIGNAL = 18
# Per-tier N-B null maxima measured in the 2026-08-23 run (M=200 each).
TIER_NULL_MAX = {"P1": 10, "S2": 10}
PROBE_WORDS = ("MERIDIANFLUX", "ORDINATE", "PENTIMENTO", "VERDIGRIS", "LODESTONE",
               "PALIMPSEST", "ABSCISSA", "SHADOW", "COMPASS", "LATITUDE",
               "MAGNETIC", "NUANCE", "OSIRIS")


class Trial(NamedTuple):
    length: int
    head: int
    tail: int
    width: int
    period: str
    correct: int
    p1_frame: int
    s2_frame: int


def col_order(kw: str) -> list[int]:
    kw = kw.upper()
    ranked = sorted(range(len(kw)), key=lambda i: (kw[i], i))
    return [ranked.index(c) for c in range(len(kw))]


def plant(length: int, head: int) -> str:
    body = ["QWERTYUIOPASDFGHJKLZXCVBNM"[i % 26] for i in range(length)]
    for i, ch in enumerate("EASTNORTHEAST"):
        body[21 - head + i] = ch
    for i, ch in enumerate("BERLINCLOCK"):
        body[63 - head + i] = ch
    return "".join(body)


def shifted_cribs(shift: int) -> dict[int, str]:
    return {p - shift: c for p, c in CRIB_DICT.items() if p - shift >= 0}


def run_trial(length: int, head: int, width: int, period: str,
              rng: random.Random) -> Trial:
    tail = 97 - length - head
    cands = [w for w in PROBE_WORDS if len(w) == width]
    kw = cands[0] if cands else "".join(rng.sample("ABCDEFGHIJKLMNOPQRSTUVWXYZ", width))
    perm = columnar_perm(width, col_order(kw), length)
    pt = plant(length, head)
    enc = quagmire_encrypt(apply_perm(pt, perm), period_keyword=period,
                           ct_alphabet_keyword=TABLEAU, pt_alphabet_keyword=TABLEAU,
                           indicator=INDICATOR)
    rnd = lambda n: "".join(rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ") for _ in range(n))
    carved = rnd(head) + enc + rnd(tail)

    def peel(body: str, shift: int) -> int:
        d = quagmire_decrypt(body, period_keyword=period,
                             ct_alphabet_keyword=TABLEAU,
                             pt_alphabet_keyword=TABLEAU, indicator=INDICATOR)
        rec = apply_perm(d, invert_perm(columnar_perm(width, col_order(kw), len(body))))
        return score_candidate(rec, crib_dict=shifted_cribs(shift)).crib_score

    return Trial(length, head, tail, width, period,
                 correct=peel(carved[head:head + length], head),
                 p1_frame=peel(carved[:length], 0),
                 s2_frame=peel(carved[97 - length:], 97 - length))


def summarize(trials: list[Trial]) -> dict:
    split = [t for t in trials if t.head >= 1 and t.tail >= 1]

    def block(rows: list[Trial], attr: str, tier: str) -> dict:
        vals = [getattr(t, attr) for t in rows]
        cap = TIER_NULL_MAX.get(tier, 10)
        return {"n": len(vals), "min": min(vals), "max": max(vals),
                "mean": round(statistics.mean(vals), 3),
                "n_escalate_ge_18": sum(v >= CRIB_SIGNAL for v in vals),
                "n_above_tier_null_max": sum(v > cap for v in vals)}

    return {
        "seed": SEED, "n_trials": len(trials), "n_genuinely_split": len(split),
        "correct_frame": {"all_recovered_24": all(t.correct == 24 for t in trials),
                          "min": min(t.correct for t in trials)},
        "genuinely_split_h_ge_1_and_t_ge_1": {
            "p1_frame": block(split, "p1_frame", "P1"),
            "s2_frame": block(split, "s2_frame", "S2"),
            "detected_by_either": sum(
                1 for t in split
                if t.p1_frame >= CRIB_SIGNAL or t.s2_frame >= CRIB_SIGNAL),
        },
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    rng = random.Random(SEED)
    trials = [
        run_trial(L, h, w, p, rng)
        for L in range(L_MIN, L_MAX + 1)
        for w in range(W_MIN, W_MAX + 1) if L % w == 0
        for h in range(0, min(H_MAX, 97 - L) + 1)
        for p in PERIODS
    ]
    s = summarize(trials)
    if args.json:
        print(json.dumps({"summary": s, "trials": [t._asdict() for t in trials]},
                         indent=2))
        return 0
    print(f"trials: {s['n_trials']}   genuinely split (h>=1 and t>=1): "
          f"{s['n_genuinely_split']}")
    print(f"correct frame recovers 24/24 everywhere: "
          f"{s['correct_frame']['all_recovered_24']}")
    g = s["genuinely_split_h_ge_1_and_t_ge_1"]
    for tier in ("p1_frame", "s2_frame"):
        b = g[tier]
        print(f"  {tier:<9} on split solutions: mean {b['mean']:5.2f}  max {b['max']:2d}  "
              f"escalate {b['n_escalate_ge_18']}/{b['n']}  "
              f"above tier null max {b['n_above_tier_null_max']}/{b['n']}")
    print(f"  detected by EITHER executed frame: {g['detected_by_either']}"
          f"/{s['n_genuinely_split']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
