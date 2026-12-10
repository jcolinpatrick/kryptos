#!/usr/bin/env python3
"""Turn 13 hand-off numbers: per-class consistent counts for the first-stage width 2-4 slice of the K4 pass.

Reads handoffs/claude_kd5_out/k4.npz (written by claude_kd5.py --run) and prints, for each of the 8 consistency
classes, the slice sum, its one-keyword part and the sha256 of the slice as little-endian int64 bytes, the same
convention as turn 11/12. Read-only; runs in a second.

    python3 handoffs/claude_kd5_slice_hashes.py
"""
from __future__ import annotations

import hashlib
import json
import os

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
CLASSES = (("KA", "KA", +1, "all"), ("KA", "KA", -1, "all"), ("AZ", "AZ", +1, "all"), ("AZ", "AZ", -1, "all"),
           ("KA", "AZ", +1, "one"), ("KA", "AZ", -1, "one"), ("AZ", "KA", +1, "one"), ("AZ", "KA", -1, "one"))
N_ONE = 69


def main() -> None:
    z = np.load(os.path.join(HERE, "claude_kd5_out", "k4.npz"), allow_pickle=False)
    cons = z["cons"]                                   # [class, w1-2, d1, w2-2, d2, system]
    assert cons.shape == (8, 6, 2, 6, 2, 849)
    rows = []
    for c, (a, b, s, scope) in enumerate(CLASSES):
        sl = cons[c, 0:3] if scope == "all" else cons[c, 0:3, ..., :N_ONE]
        rows.append({"class": c, "ct_alphabet": a, "pt_alphabet": b, "s": s, "systems": scope,
                     "slice_shape": list(sl.shape), "slice_consistent": int(sl.sum()),
                     "slice_consistent_one_keyword": int(cons[c, 0:3, ..., :N_ONE].sum()),
                     "slice_sha256": hashlib.sha256(np.ascontiguousarray(sl).astype("<i8").tobytes()).hexdigest(),
                     "full_consistent": int(cons[c].sum())})
    out = {"source": "handoffs/claude_kd5_out/k4.npz", "rows": rows}
    with open(os.path.join(HERE, "claude_kd5_out", "slice_hashes.json"), "w") as fh:
        json.dump(out, fh, indent=1)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
