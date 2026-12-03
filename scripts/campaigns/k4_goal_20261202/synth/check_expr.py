"""check_expr.py - re-derive any reported formula from its printed text with grammar.py + pfree only.

  python3 check_expr.py "dsum11(adist51(i))" "rec(m=26,a=3,b=5,c=1,k0=2,k1=7)+4*i"
  python3 check_expr.py --results results.json      # re-check every formula printed in results.json
  python3 check_expr.py --results results_slope.json   # same for the slope-closure run
  python3 check_expr.py "sub(adist51(i),mul(i,par)) @slope 13"   # n_match of +-f + 13*i

No kern.c, no synth.py: this is the independent check that the printed formula is the function that
was tested, and that pfree.n_match / pfree.survivors give the reported numbers on the real cribs.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))
import grammar as G  # noqa: E402
from k4base import CRIB, POS  # noqa: E402
from pfree import REAL_PAIRS, n_match, survivors  # noqa: E402

TNAMES, TVECS, _, _ = G.terminals()
TIDX = {n: i for i, n in reversed(list(enumerate(TNAMES)))}
UIDX = {n: i for i, n in enumerate(G.UNARY_NAMES)}
BIDX = {n: i for i, n in enumerate(G.BINARY_NAMES)}
REC = re.compile(r"^rec\(m=(\d+),a=(\d+),b=(\d+),c=(\d+),k0=(\d+),k1=(\d+)\)(?:\+(\d+)\*i)?$")


def parse(s: str) -> G.Expr:
    s = s.strip()
    if "(" not in s:
        return ("t", TIDX[s])
    head, rest = s.split("(", 1)
    assert rest.endswith(")"), s
    body = rest[:-1]
    depth, cut = 0, None
    for k, ch in enumerate(body):
        depth += ch == "("
        depth -= ch == ")"
        if ch == "," and depth == 0:
            cut = k
            break
    if cut is None:
        return ("u", UIDX[head], parse(body))
    return ("b", BIDX[head], parse(body[:cut]), parse(body[cut + 1:]))


def vector(text: str) -> list[int] | None:
    m = REC.match(text.strip())
    if m:
        g = [int(x) if x else 0 for x in m.groups()]
        return G.recurrence(*g)
    return G.evaluate(parse(text), TVECS)


def check(text: str, pairs=REAL_PAIRS) -> dict:
    v = vector(text)
    if v is None:
        return {"expr": text, "excluded_by_magnitude_rule": True}
    kv = np.array([[x % 26 for x in (v[p] for p in POS)]])
    nmp, nmn = int(n_match(kv, pairs, 1)[0]), int(n_match(kv, pairs, -1)[0])
    sign = 1 if nmp >= nmn else -1
    fails = [f"{CRIB[POS[m]]}{POS[m]}->{POS[n]}" for m, n, d in pairs if (sign * (int(kv[0, n]) - int(kv[0, m])) - d) % 26]
    return {"expr": text, "n_match": {"+1": nmp, "-1": nmn}, "survivor": bool(survivors(kv, pairs, 1)[0] or survivors(kv, pairs, -1)[0]),
            "failed_pairs": fails, "key_mod26_at_cribs": [int(x) for x in kv[0]], "first_12_values": v[:12]}


def check_slope(text: str, slope: int, pairs=REAL_PAIRS) -> dict:
    """n_match on the real pairs, form C = pi(P) + k, for the two keys +f + slope*i and -f + slope*i."""
    v = vector(text)
    if v is None:
        return {}
    out = {}
    for sg in (1, -1):
        kv = np.array([[(sg * v[p] + slope * p) % 26 for p in POS]])
        out[f"{'+' if sg > 0 else '-'}f+{slope}*i"] = int(n_match(kv, pairs, 1)[0])
    return out


def check_slope_results(d: dict) -> int:
    """results_slope.json: every listed near-miss is re-derived as a key with its slope put back."""
    bad = 0
    rows = d["real"]["top_near_misses"]
    for x in rows:
        c = check_slope(x["expr"], x["slope"])
        ok = bool(c) and max(c.values()) == x["n_match"] and all(c.get(k) == v for k, v in x["direct_n_match_on_real_pairs"].items())
        bad += not ok
    surv = d["real"]["survivors"]
    for s_ in surv:                                    # key text: "[-](expr) + s*i"
        m = re.match(r"^(-?)\((.*)\) \+ (\d+)\*i$", s_["key"])
        c = check_slope(m.group(2), int(m.group(3))) if m else {}
        bad += not (c and c[f"{'-' if m.group(1) else '+'}f+{m.group(3)}*i"] == len(REAL_PAIRS))
    print(f"re-derived {len(rows)} slope near-misses and {len(surv)} slope survivors from their printed formulas: "
          f"{'all agree' if bad == 0 else str(bad) + ' DISAGREE'}")
    return bad


if __name__ == "__main__":
    args = sys.argv[1:]
    if args and args[0] == "--results":
        d = json.load(open(args[1] if len(args) > 1 else HERE / "results.json"))
        if d.get("id") == "synth-slope":
            sys.exit(1 if check_slope_results(d) else 0)
        bad = 0
        rows = d["real"]["top_near_misses"]
        for x in rows:
            c = check(x["expr"])
            ok = max(c["n_match"].values()) == x["n_match"] and c["failed_pairs"] == x["failed_pairs"]
            bad += not ok
        surv = [check(s["expr"]) for s in d["real"]["pfree_survivors"]]
        bad += sum(1 for c in surv if not c["survivor"])
        print(f"re-derived {len(rows)} near-misses and {len(surv)} survivors from their printed formulas: "
              f"{'all agree' if bad == 0 else str(bad) + ' DISAGREE'}")
        sys.exit(1 if bad else 0)
    for text in args:
        m = re.match(r"^(.*?)\s*@slope\s*(\d+)$", text)      # "expr @slope 13": also test +-expr + 13*i
        if m:
            print(json.dumps({"expr": m.group(1), "slope": int(m.group(2)), "n_match_form_plus": check_slope(m.group(1), int(m.group(2)))}))
        else:
            print(json.dumps(check(text)))
