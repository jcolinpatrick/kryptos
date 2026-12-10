#!/usr/bin/env python3
"""Turn 15 hand-off numbers: canonical list and sha256 of every K4 solution per cell.

Reads handoffs/claude_cl2k_out/cells.json (written by claude_cl2k.py --run). One line per solution:

    a|L1|L2          L = <key alphabet AZ or KA><+ or -><WORD>@<rotation>, the two L strings sorted as text

(one-keyword solutions have a single L). Key letter at position i (0-indexed) is WORD[(i + rotation) mod len(WORD)].
Lines are sorted as text and joined with "\n"; the hash is sha256 of that UTF-8 string. Read-only; runs in a second.

    python3 handoffs/claude_cl2k_solution_hashes.py
"""
from __future__ import annotations

import hashlib
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))


def line(sol: dict) -> str:
    parts = sorted(f"{c}{'+' if s > 0 else '-'}{w}@{r}" for c, s, w, r in sol["layers"])
    return "|".join([str(sol["a"])] + parts)


def main() -> None:
    state = json.load(open(os.path.join(HERE, "claude_cl2k_out", "cells.json")))
    out = {"source": "handoffs/claude_cl2k_out/cells.json", "code_sha256": state["meta"]["code_sha256"], "cells": {}}
    for frame in ("M", "D"):
        for numbering in ("AZ", "KA"):
            cell = state["cells"][frame][numbering]
            lines = sorted(line(s) for s in cell["solutions"])
            assert len(set(lines)) == len(lines)
            out["cells"][f"{frame}_{numbering}"] = {
                "equations": cell["equations"], "pairs": cell["pairs"], "rhs": cell["rhs"], "solutions": len(lines),
                "one_to_one": sum(s["one_to_one"] for s in cell["solutions"]),
                "sha256": hashlib.sha256("\n".join(lines).encode()).hexdigest(),
                "first": lines[0] if lines else None, "last": lines[-1] if lines else None}
    with open(os.path.join(HERE, "claude_cl2k_out", "solution_hashes.json"), "w") as fh:
        json.dump(out, fh, indent=1)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
