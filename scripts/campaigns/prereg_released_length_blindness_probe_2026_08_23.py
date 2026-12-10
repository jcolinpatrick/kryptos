#!/usr/bin/env python3
"""Planted-control blindness probe for the released-length pre-registration.

ID:      prereg_released_length_blindness_probe_2026_08_23
Family:  campaigns / methodology (pre-registration justification)
Status:  support tool (NOT an attack; produces no K4 candidate)

PURPOSE
-------
Measures the sensitivity that the fixed-97 scoring frame LOSES when the true
plaintext length is not 97. It answers exactly one question:

    If K4 really were Q3(columnar(PT)) with |PT| = L < 97 plus (97-L) carve
    filler, would the fixed-97 campaign
    ``f_quagmire_iii_outer_columnar_inner_2026_06_17`` have seen it?

Method: plant a KNOWN solution (cribs at the canonical anchors 21-33 / 63-73),
encrypt it under the model at length L, pad to 97, then decrypt it BOTH ways:

    correct frame   ->  CT[:L],  columnar length L   (expect crib 24/24)
    fixed-97 frame  ->  CT[:97], columnar length 97  (the 2026-06-17 frame)

The fixed-97 distribution is the blindness measurement. It is a property of
the SCORING FRAME, not of K4, so it involves no real-K4 inference and leaks
no plaintext.

This is a <30s deterministic control (org multi-core policy exempts smoke
tests of this size); it is single-process by design so the seed reproduces
byte-for-byte.

Run:
    PYTHONPATH=src python3 scripts/campaigns/prereg_released_length_blindness_probe_2026_08_23.py
    PYTHONPATH=src python3 scripts/campaigns/prereg_released_length_blindness_probe_2026_08_23.py --json
"""
from __future__ import annotations

import argparse
import json
import os
import random
import statistics
import sys
from typing import Iterator, NamedTuple

_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if os.path.join(_ROOT, "src") not in sys.path:
    sys.path.insert(0, os.path.join(_ROOT, "src"))

from kryptos.kernel.scoring.aggregate import score_candidate
from kryptos.kernel.transforms.quagmire import quagmire_decrypt, quagmire_encrypt
from kryptos.kernel.transforms.transposition import (
    apply_perm,
    columnar_perm,
    invert_perm,
)

# Frozen probe parameters. Changing any of these invalidates the numbers
# quoted in docs/campaigns/released_length_q3_outer_columnar_inner_2026_08_23.md.
SEED = 7
L_MIN, L_MAX = 74, 97          # 74 = lowest L that still contains crib pos 73
W_MIN, W_MAX = 4, 21
PERIODS = ("ABSCISSA", "ORDINATE", "VERDIGRIS")
TABLEAU = "KRYPTOS"
INDICATOR = "K"
N97_NULL_MAX = 7               # null_baselines/manifest.json, matched_variant_family AZ n97
CRIB_SIGNAL = 18               # the 2026-06-17 escalation threshold
PROBE_WORDS = (
    "MERIDIANFLUX", "ORDINATE", "PENTIMENTO", "VERDIGRIS", "LODESTONE",
    "PALIMPSEST", "ABSCISSA", "SHADOW", "COMPASS", "LATITUDE", "MAGNETIC",
    "NUANCE",
)


class Trial(NamedTuple):
    pad: int
    length: int
    width: int
    period: str
    crib_correct_frame: int
    crib_fixed97_frame: int


def col_order_from_keyword(keyword: str) -> list[int]:
    """Classical keyed-columnar column order (matches job_dispatcher's rule)."""
    kw = keyword.upper()
    ranked = sorted(range(len(kw)), key=lambda i: (kw[i], i))
    return [ranked.index(c) for c in range(len(kw))]


def plant_plaintext(length: int) -> str:
    """A length-L plaintext carrying both disclosed cribs at their anchors."""
    body = ["QWERTYUIOPASDFGHJKLZXCVBNM"[i % 26] for i in range(length)]
    for i, ch in enumerate("EASTNORTHEAST"):
        body[21 + i] = ch
    for i, ch in enumerate("BERLINCLOCK"):
        body[63 + i] = ch
    return "".join(body)


def clean_lattice(l_min: int, l_max: int) -> Iterator[tuple[int, int]]:
    """(length, width) pairs admitting a COMPLETE rectangular columnar grid."""
    for length in range(l_min, l_max + 1):
        for width in range(W_MIN, W_MAX + 1):
            if length % width == 0:
                yield length, width


def run_trial(length: int, width: int, period: str, rng: random.Random) -> Trial:
    candidates = [w for w in PROBE_WORDS if len(w) == width]
    keyword = candidates[0] if candidates else "".join(
        rng.sample("ABCDEFGHIJKLMNOPQRSTUVWXYZ", width)
    )
    perm = columnar_perm(width, col_order_from_keyword(keyword), length)
    plaintext = plant_plaintext(length)

    body = quagmire_encrypt(
        apply_perm(plaintext, perm), period_keyword=period,
        ct_alphabet_keyword=TABLEAU, pt_alphabet_keyword=TABLEAU,
        indicator=INDICATOR,
    )
    filler = "".join(
        rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ") for _ in range(97 - length)
    )
    carved = body + filler

    def peel(ct: str, grid_length: int) -> int:
        stripped = quagmire_decrypt(
            ct, period_keyword=period, ct_alphabet_keyword=TABLEAU,
            pt_alphabet_keyword=TABLEAU, indicator=INDICATOR,
        )
        undone = apply_perm(
            stripped,
            invert_perm(columnar_perm(width, col_order_from_keyword(keyword), grid_length)),
        )
        return score_candidate(undone).crib_score

    return Trial(
        pad=97 - length, length=length, width=width, period=period,
        crib_correct_frame=peel(carved[:length], length),
        crib_fixed97_frame=peel(carved, 97),
    )


def summarize(trials: list[Trial]) -> dict:
    correct = [t.crib_correct_frame for t in trials]
    fixed = [t.crib_fixed97_frame for t in trials]
    deep = [t for t in trials if t.pad >= 3]
    near = [t for t in trials if t.pad <= 2]
    return {
        "seed": SEED,
        "n_trials": len(trials),
        "n_clean_lattice_pairs": len(set((t.length, t.width) for t in trials)),
        "correct_frame": {
            "min": min(correct), "max": max(correct),
            "mean": round(statistics.mean(correct), 3),
            "all_recovered_24": all(v == 24 for v in correct),
        },
        "fixed97_frame": {
            "min": min(fixed), "max": max(fixed),
            "mean": round(statistics.mean(fixed), 3),
            "n_at_or_above_signal_18": sum(v >= CRIB_SIGNAL for v in fixed),
            "n_above_n97_null_max_7": sum(v > N97_NULL_MAX for v in fixed),
        },
        "pad_ge_3": {
            "n": len(deep),
            "n_at_or_above_signal_18": sum(t.crib_fixed97_frame >= CRIB_SIGNAL for t in deep),
            "n_above_n97_null_max_7": sum(t.crib_fixed97_frame > N97_NULL_MAX for t in deep),
        },
        "pad_le_2": {
            "n": len(near),
            "n_at_or_above_signal_18": sum(t.crib_fixed97_frame >= CRIB_SIGNAL for t in near),
            "n_above_n97_null_max_7": sum(t.crib_fixed97_frame > N97_NULL_MAX for t in near),
        },
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--json", action="store_true", help="emit the summary as JSON")
    args = ap.parse_args()

    rng = random.Random(SEED)
    trials = [
        run_trial(length, width, period, rng)
        for length, width in clean_lattice(L_MIN, L_MAX)
        for period in PERIODS
    ]
    summary = summarize(trials)

    if args.json:
        print(json.dumps({"summary": summary,
                          "trials": [t._asdict() for t in trials]}, indent=2))
        return 0

    s = summary
    print(f"planted controls: {s['n_trials']}   "
          f"clean (L,width) pairs: {s['n_clean_lattice_pairs']}")
    print(f"CORRECT  frame: mean {s['correct_frame']['mean']:.2f}  "
          f"all 24/24 = {s['correct_frame']['all_recovered_24']}")
    f = s["fixed97_frame"]
    print(f"FIXED-97 frame: mean {f['mean']:.2f}  max {f['max']}  "
          f"escalations(>=18) {f['n_at_or_above_signal_18']}/{s['n_trials']}  "
          f"above n97 null max(>7) {f['n_above_n97_null_max_7']}/{s['n_trials']}")
    d, n = s["pad_ge_3"], s["pad_le_2"]
    print(f"  pad >= 3 (L <= 94): {d['n_at_or_above_signal_18']}/{d['n']} escalate, "
          f"{d['n_above_n97_null_max_7']}/{d['n']} exceed null max")
    print(f"  pad <= 2 (L >= 95): {n['n_at_or_above_signal_18']}/{n['n']} escalate, "
          f"{n['n_above_n97_null_max_7']}/{n['n']} exceed null max")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
