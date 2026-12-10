#!/usr/bin/env python3
"""Turn 11, descriptive and post hoc: spread of the one-layer consistent count across the 20 null shuffles.

The K4 pass had 73,540 consistent one-layer configurations; the pooled null, scaled to one pass, had 67,527.
The pooled null hides the shuffle-to-shuffle spread. This recounts the 69 one-layer systems only, on the same
596 stratified stage-1 tasks used by the null, for K4 (world 0) and each shuffle (worlds 1..20), and reports
where K4 ranks. No decision hangs on it (handoffs/claude_kd4_prereg.md, "Secondary, descriptive only").

    PYTHONPATH=src python3 -u handoffs/claude_kd4_onelayer_spread.py [--workers 22]
"""
from __future__ import annotations

import argparse
import json
import math
import os
import sys
from multiprocessing import get_context

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import claude_kd4 as K  # noqa: E402

N1 = 69
assert all(len(s) == 1 for s in K.SYSTEMS[:N1]) and all(len(s) == 2 for s in K.SYSTEMS[N1:])


def one_layer_counts(args: tuple) -> tuple[int, tuple, np.ndarray]:
    world, task = args
    w1, up1, o1i = task
    ctk = np.array([K.KA_IDX[c] for c in K.world_text(world)], dtype=np.int64)
    cons = np.zeros((12, N1), dtype=np.int64)
    K.scan(ctk, K.CRIB_Q, K.CRIB_P, K.L, w1, bool(up1), np.array(K.unrank_lex(o1i, w1), dtype=np.int64),
           np.array(K.WIDTHS, dtype=np.int64), np.array((0, 1), dtype=np.int64), K.SYS_N[:N1], K.SYS_PL[:N1],
           K.SYS_P[:N1], False, 0, *K._G["index"].arrays(), cons, np.zeros_like(cons), np.zeros((N1, 26), dtype=np.int64),
           np.zeros((1, 4), dtype=np.int64))
    return world, task, cons.sum(axis=0)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--workers", type=int, default=22)
    args = ap.parse_args()
    K.setup()
    K.warm()
    sample = [t for w, t in K.null_jobs() if w == 1]
    weight = {(w1, up1): math.factorial(w1) / sum(1 for t in sample if t[:2] == (w1, up1)) for w1 in K.WIDTHS for up1 in (0, 1)}
    jobs = [(world, t) for world in range(0, K.NULL_WORLDS + 1) for t in sample]
    raw = np.zeros((K.NULL_WORLDS + 1, N1))
    scaled = np.zeros((K.NULL_WORLDS + 1, N1))
    with get_context("fork").Pool(min(args.workers, K.WORKER_CAP)) as pool:
        for world, task, c in pool.imap_unordered(one_layer_counts, jobs, chunksize=4):
            raw[world] += c
            scaled[world] += c * weight[task[:2]]
    tot = scaled.sum(axis=1)
    null = np.sort(tot[1:])
    out = {"tasks_per_world": len(sample), "k4_scaled_total": round(float(tot[0])),
           "null_scaled_totals_sorted": [round(float(x)) for x in null],
           "null_min": round(float(null[0])), "null_median": round(float(np.median(null))), "null_max": round(float(null[-1])),
           "null_worlds_at_or_above_k4": int((tot[1:] >= tot[0]).sum()),
           "k4_raw_on_sample": int(raw[0].sum()), "null_raw_on_sample_sorted": sorted(int(x) for x in raw[1:].sum(axis=1)),
           "by_period_k4_vs_null_median_scaled": {
               str(p): [round(float(sum(scaled[0, i] for i in range(N1) if K.SYSTEMS[i][0][1] == p))),
                        round(float(np.median([sum(scaled[w, i] for i in range(N1) if K.SYSTEMS[i][0][1] == p)
                                               for w in range(1, K.NULL_WORLDS + 1)])))]
               for p in range(3, 26)}}
    print(json.dumps(out, indent=1))
    with open(os.path.join(K.OUT_DIR, "onelayer_spread.json"), "w") as fh:
        json.dump(out, fh, indent=1)
    return 0


if __name__ == "__main__":
    sys.exit(main())
