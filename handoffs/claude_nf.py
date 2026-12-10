#!/usr/bin/env python3
"""claude_nf.py: trifid and 6x6 bifid with ANY cube or square, every period and block phase, decided exactly.
Each known plaintext letter gives d equations between digits of cells (all cipher letters are known); a cube exists iff the
equations can be met with all symbols in different cells.  Design and rules: claude_nf_prereg.md.

Hot path: a small depth-first search per system in Python (milliseconds each); processes over (text, system, period).
CP-SAT (OR-tools, pinned in requirements via the venv) is the independent second solver.

    PYTHONPATH=src python3 -u handoffs/claude_nf.py --selftest --benchmark
    PYTHONPATH=src python3 -u handoffs/claude_nf.py --calib --workers 22
    PYTHONPATH=src python3 -u handoffs/claude_nf.py --freeze
    PYTHONPATH=src python3 -u handoffs/claude_nf.py --run --workers 22
    PYTHONPATH=src python3 -u handoffs/claude_nf.py --report
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

for _v in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS", "NUMEXPR_NUM_THREADS"):
    os.environ.setdefault(_v, "1")

import numpy as np  # noqa: E402

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import claude_kaj as KJ  # noqa: E402

from kryptos.kernel.constants import CT, CRIB_DICT  # noqa: E402

OUT = HERE / "claude_nf_out"
PREREG = HERE / "claude_nf_prereg.md"
AZ = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
N = 97
SYSTEMS = (("trifid", 3, 3), ("bifid 6x6", 6, 2))          # name, digit base, digits per symbol
DIRS = ("enciphering", "deciphering")
PERIODS = range(2, N + 1)
NPLANT, NSHUF, WORKER_CAP = 40, 20, 22
SOLCAP, NODECAP = 20000, 3_000_000
TRIFID_KATS = (("", 5, "ATTACKATDAWN", "IAABLLABDJWN"), ("KRYPTOS", 7, "THEQUICKBROWNFOX", "TZGRN+KKBETPWUAX"),
               ("PALIMPSEST", 11, "ABCDEFGHIJKLMNOPQRSTUVWXYZ+", "ADGGQRHXIREAFQYOPKNKSK+ZOXS"), ("", 4, "A+ZBY+CXDWEV", "ICSWY+D+GWMM"))
G: dict = {}


def say(msg: str) -> None:
    print(time.strftime("%H:%M:%S"), msg, flush=True)


# ----------------------------------------------------------------------------- the cipher, literally
def blocks(n: int, p: int, phase: int) -> list[tuple[int, int]]:
    """(start, length) of each block; phase = length of a short first block (0: none)."""
    out = [(0, min(phase, n))] if phase else []
    s = min(phase, n)
    while s < n:
        out.append((s, min(p, n - s))); s += p
    return out


def fractionate(codes: list[tuple], p: int, phase: int, d: int, inverse: bool = False) -> list[tuple]:
    """Literal n-fid on digit tuples.  Forward: write each symbol's d digits in a column, read the block row by row, regroup
    in d's.  inverse=True undoes it."""
    out: list[tuple] = []
    for s, L in blocks(len(codes), p, phase):
        blk = codes[s:s + L]
        if not inverse:
            flat = [c[r] for r in range(d) for c in blk]
            out += [tuple(flat[d * j:d * j + d]) for j in range(L)]
        else:
            flat = [x for c in blk for x in c]
            out += [tuple(flat[r * L + a] for r in range(d)) for a in range(L)]
    return out


def apply(text: str, cube: dict, p: int, phase: int, d: int, inverse: bool) -> str:
    """cube: symbol -> digit tuple (one-to-one onto all cells)."""
    back = {v: k for k, v in cube.items()}
    return "".join(back[c] for c in fractionate([cube[ch] for ch in text], p, phase, d, inverse))


def std_cube(keyword: str = "") -> dict:
    order = "".join(dict.fromkeys(keyword + AZ + "+"))
    return {ch: (i // 9, (i // 3) % 3, i % 3) for i, ch in enumerate(order)}


# ----------------------------------------------------------------------------- equations and the two solvers
def equations(ct: str, cribs: dict, d: int, p: int, phase: int, direction: int) -> list[tuple]:
    """Digit equalities ((symbol, k), (symbol, k)).  direction 0: the text was made by the forward operation
    (digit r of plaintext place s+a = digit f%d of cipher place s+f//d, f = r*L+a); direction 1: by the inverse operation."""
    eq = []
    for s, L in blocks(len(ct), p, phase):
        for a in range(L):
            for r in range(d):
                f = r * L + a
                if direction == 0:
                    if s + a in cribs:
                        eq.append(((cribs[s + a], r), (ct[s + f // d], f % d)))
                elif s + f // d in cribs:
                    eq.append(((ct[s + a], r), (cribs[s + f // d], f % d)))
    return eq


def classes(eq: list[tuple], d: int) -> tuple[dict, int]:
    """symbol -> tuple of digit-class ids (union-find over the equalities), number of classes."""
    par: dict = {}

    def find(x):
        par.setdefault(x, x)
        while par[x] != x:
            par[x] = par[par[x]]; x = par[x]
        return x

    for u, v in eq:
        ru, rv = find(u), find(v)
        if ru != rv:
            par[ru] = rv
    ids: dict = {}; code = {}
    for sym in sorted({u[0] for e in eq for u in e}):
        code[sym] = tuple(ids.setdefault(find((sym, k)), len(ids)) for k in range(d))
    return code, len(ids)


def solve(eq: list[tuple], b: int, d: int, want: int = SOLCAP) -> dict:
    """Depth-first count of solutions up to renaming of the digit values (first class 0, each new value one above the
    highest so far).  status: 'cell' (two symbols forced into one cell), 'unsat', 'sat', 'undecided' (node limit)."""
    code, ncls = classes(eq, d); syms = sorted(code)
    if len(set(code.values())) < len(code):
        return dict(status="cell", symbols=len(syms), classes=ncls, sols=0, capped=False, first=None, code=code)
    order: list[int] = []; done: set = set(); complete_at: list[list] = []; placed: set = set()
    while len(order) < ncls:
        s0 = min((s for s in syms if set(code[s]) - done), key=lambda s: (len(set(code[s]) - done), s))
        for c in code[s0]:
            if c not in done:
                done.add(c); order.append(c); now = [s for s in syms if s not in placed and set(code[s]) <= done]
                placed |= set(now); complete_at.append(now)
    val = [-1] * ncls; used: set = set(); st = dict(sols=0, nodes=0, capped=False, over=False, first=None)

    def rec(i: int, mx: int) -> None:
        if i == ncls:
            st["sols"] += 1
            if st["first"] is None:
                st["first"] = list(val)
            st["capped"] = st["sols"] >= want
            return
        c = order[i]
        for v in range(min(mx + 2, b)):
            val[c] = v; st["nodes"] += 1; added = []; ok = True
            if st["nodes"] > NODECAP:
                st["over"] = True
                return
            for s in complete_at[i]:
                t = tuple(val[x] for x in code[s])
                if t in used:
                    ok = False; break
                used.add(t); added.append(t)
            if ok:
                rec(i + 1, max(mx, v))
            for t in added:
                used.discard(t)
            if st["capped"] or st["over"]:
                return
        val[c] = -1

    rec(0, -1)
    status = "sat" if st["sols"] else ("undecided" if st["over"] else "unsat")
    return dict(status=status, symbols=len(syms), classes=ncls, sols=st["sols"], capped=st["capped"] or st["over"], nodes=st["nodes"], first=st["first"], code=code)   # capped: the count is a lower bound


def solve_cpsat(eq: list[tuple], b: int, d: int) -> bool:
    """Independent decision with OR-tools CP-SAT: one variable per (symbol, digit), every equality posted, cells all different."""
    from ortools.sat.python import cp_model
    m = cp_model.CpModel(); syms = sorted({u[0] for e in eq for u in e}); v = {(s, k): m.NewIntVar(0, b - 1, f"{s}{k}") for s in syms for k in range(d)}
    for u, w in eq:
        m.Add(v[u] == v[w])
    m.AddAllDifferent([sum(v[(s, k)] * b ** k for k in range(d)) for s in syms])
    sv = cp_model.CpSolver(); sv.parameters.num_workers = 1; sv.parameters.max_time_in_seconds = 120
    r = sv.Solve(m)
    if r not in (cp_model.OPTIMAL, cp_model.FEASIBLE, cp_model.INFEASIBLE):
        raise RuntimeError("CP-SAT did not decide")
    return r != cp_model.INFEASIBLE


def canon(code: dict, val: list | None = None) -> dict:
    """Solution -> symbol -> digit tuple with the digit values renamed in order of first appearance (symbols sorted)."""
    ren: dict = {}; out = {}
    for s in sorted(code):
        out[s] = tuple(ren.setdefault(x if val is None else val[x], len(ren)) for x in code[s])
    return out


def decipher_partial(ct: str, sol: dict, d: int, p: int, phase: int, direction: int) -> str:
    """Undo the operation with the cells the equations fix; '.' where a cell or its symbol is not determined."""
    back = {v: k for k, v in sol.items()}
    if any(ch not in sol for ch in ct):
        codes = [sol.get(ch) for ch in ct]; out = []
        for s, L in blocks(len(ct), p, phase):
            for a in range(L):
                t = []
                for r in range(d):
                    f = r * L + a if direction == 0 else d * a + r
                    src = codes[s + f // d] if direction == 0 else codes[s + f % L]
                    t.append(None if src is None else src[f % d if direction == 0 else f // L])
                out.append(back.get(tuple(t), ".") if None not in t else ".")
        return "".join(out)
    res = fractionate([sol[ch] for ch in ct], p, phase, d, inverse=(direction == 0))
    return "".join(back.get(c, ".") for c in res)


# ----------------------------------------------------------------------------- planted texts
EDGES = ((97, 0), (2, 0), (2, 1), (50, 49), (13, 1))          # one block; shortest period, both phases; phase = period - 1; one-letter first block
LISTMAX = 2000                                              # solution sets up to this size are listed in full and compared


def plant(k: int, edge: tuple | None = None) -> dict:
    rng = np.random.default_rng([3951, k]); si = k % 2; di = (k // 2) % 2; _, b, d = SYSTEMS[si]
    p = int(rng.integers(2, N + 1)); phase = int(rng.integers(0, p))
    if edge is not None:
        p, phase = edge
    cells = [tuple((i // b ** j) % b for j in range(d)) for i in range(b ** d)]
    extra = [chr(97 + i) for i in range(b ** d - 26)]; perm = rng.permutation(len(cells)); cube = {s: cells[perm[i]] for i, s in enumerate(list(AZ) + extra)}
    pt = KJ.english(rng); ct = apply(pt, cube, p, phase, d, inverse=bool(di))
    return dict(k=k, si=si, di=di, p=p, phase=phase, cube=cube, pt=pt, ct=ct)


def check_plant(t: dict) -> dict:
    _, b, d = SYSTEMS[t["si"]]; eq = equations(t["ct"], CRIB_DICT, d, t["p"], t["phase"], t["di"]); r = solve(eq, b, d)
    truth_ok = all(t["cube"][u[0]][u[1]] == t["cube"][w[0]][w[1]] for u, w in eq)
    truth = canon({s: t["cube"][s] for s in r["code"]})
    among = None; nsol = r["sols"]; count_ok = None             # the planted cube satisfies the equations and has distinct cells, so it IS a solution;
    if r["status"] == "sat" and not r["capped"] and nsol <= LISTMAX:   # where the solutions are listed in full, the listing must contain it and match the count
        allsol = all_solutions(eq, b, d); among = truth in allsol; count_ok = len(allsol) == nsol
    back = apply(t["ct"], t["cube"], t["p"], t["phase"], d, inverse=not t["di"]) == t["pt"]
    dec = decipher_partial(t["ct"], canon(r["code"], r["first"]), d, t["p"], t["phase"], t["di"]) if r["status"] == "sat" and nsol == 1 and not r["capped"] else None
    return dict(k=t["k"], system=SYSTEMS[t["si"]][0], direction=DIRS[t["di"]], p=t["p"], phase=t["phase"], status=r["status"], sols=nsol, capped=r["capped"], truth_satisfies=bool(truth_ok),
                truth_among=among, count_ok=count_ok, distinct=len(set(t["cube"].values())) == len(t["cube"]), inverts=bool(back), cpsat=solve_cpsat(eq, b, d), extra_symbols=sum(ch.islower() for ch in t["ct"]),
                read_right=None if dec is None else sum(x == y for x, y in zip(dec, t["pt"])), read_wrong=None if dec is None else sum(x != y and x != "." for x, y in zip(dec, t["pt"])))


def all_solutions(eq: list[tuple], b: int, d: int) -> list[dict]:
    """Every solution in canonical form (small systems only)."""
    code, ncls = classes(eq, d); out = []; val = [-1] * ncls

    def rec(i: int, mx: int) -> None:
        if i == ncls:
            t = [tuple(val[x] for x in code[s]) for s in code]
            if len(set(t)) == len(t):
                out.append(canon(code, val))
            return
        for v in range(min(mx + 2, b)):
            val[i] = v
            # prune: symbols whose classes are all <= i must differ
            t = [tuple(val[x] for x in code[s]) for s in code if max(code[s]) <= i]
            if len(set(t)) == len(t):
                rec(i + 1, max(mx, v))

    if len(set(code.values())) == len(code):
        rec(0, -1)
    return out


def plant_ok(x: dict) -> bool:
    """Gate for one planted text.  The equations hold for the planted cube; the operation inverts; CP-SAT says satisfiable; the
    depth-first solver says satisfiable or stops at its node limit (never 'unsat'); where it lists every solution the planted
    cube is among them and the count matches."""
    return bool(x["truth_satisfies"] and x["distinct"] and x["inverts"] and x["cpsat"] and x["status"] in ("sat", "undecided") and x["truth_among"] is not False and x["count_ok"] is not False)


# ----------------------------------------------------------------------------- a whole text
def text_task(task: tuple) -> list:
    """(ct, si, di, p, cross) -> one row per phase: (si, di, p, phase, status code, classes, symbols, sols, cpsat or -1)."""
    ct, si, di, p, cross = task; _, b, d = SYSTEMS[si]; rows = []
    for phase in range(p):
        eq = equations(ct, CRIB_DICT, d, p, phase, di); r = solve(eq, b, d, want=1 if not cross else SOLCAP)
        cp = -1
        if cross or r["status"] == "undecided":
            cp = int(solve_cpsat(eq, b, d))
        sat = r["status"] == "sat" or (r["status"] == "undecided" and cp == 1)
        rows.append((si, di, p, phase, ("cell", "unsat", "sat", "undecided").index(r["status"]), r["classes"], r["symbols"], r["sols"], cp, int(sat)))
    return rows


def run_text(ct: str, pa: dict, cross: bool, batch: int = 2) -> dict:
    tasks = [(ct, si, di, p, cross) for si in range(2) for di in range(2) for p in PERIODS]; t0 = time.perf_counter(); rows = []
    with KJ.make_pool(**pa) as mp:
        for x in mp.imap_unordered(text_task, tasks, chunksize=batch):
            rows += x
    rows.sort()
    return dict(rows=rows, seconds=round(time.perf_counter() - t0, 1))


def _shuf(j: int) -> dict:
    ct = "".join(np.random.default_rng([3952, j]).permutation(list(CT))); rows = []
    for si in range(2):
        for di in range(2):
            for p in PERIODS:
                rows += text_task((ct, si, di, p, False))
    sat = [r for r in rows if r[9]]
    return dict(j=j, sat={f"{SYSTEMS[si][0]} {DIRS[di]}": sum(1 for r in sat if r[0] == si and r[1] == di) for si in range(2) for di in range(2)},
                sat_phase0={f"{SYSTEMS[si][0]} {DIRS[di]}": sum(1 for r in sat if r[0] == si and r[1] == di and r[3] == 0) for si in range(2) for di in range(2)},
                undecided=sum(1 for r in rows if r[4] == 3), systems=len(rows))


# ----------------------------------------------------------------------------- stages
def stage_selftest() -> bool:
    good = True

    def check(name: str, cond: bool, extra: str = "") -> None:
        nonlocal good
        good &= bool(cond); print(f"  [{'PASS' if cond else 'FAIL'}] {name}  {extra}", flush=True)

    rng = np.random.default_rng(3950)
    ok = all(apply(pt, std_cube(kw), p, 0, 3, False) == ct and apply(ct, std_cube(kw), p, 0, 3, True) == pt for kw, p, pt, ct in TRIFID_KATS)
    check("the literal encoder reproduces the four trifid test vectors of the 2026-08-24 campaign, and the decoder inverts them", ok, "; ".join(f"{kw or 'plain'} period {p}" for kw, p, _, _ in TRIFID_KATS))
    sq = "BGWKZQPNDSIOAXEFCLUMTHYVR"; cube5 = {ch: (i // 5, i % 5) for i, ch in enumerate(sq)}     # the textbook 5x5 bifid example, worked by hand in the notes
    check("the same encoder with 2 digits reproduces the textbook 5x5 bifid example FLEEATONCE -> UAEOLWRINS", apply("FLEEATONCE", cube5, 10, 0, 2, False) == "UAEOLWRINS" and apply("UAEOLWRINS", cube5, 10, 0, 2, True) == "FLEEATONCE")
    ok = True; n = 0
    for _ in range(400):
        si = int(rng.integers(2)); _, b, d = SYSTEMS[si]; L = int(rng.integers(1, 120)); p = int(rng.integers(2, 60)); ph = int(rng.integers(0, p))
        codes = [tuple(int(x) for x in rng.integers(0, b, d)) for _ in range(L)]; f = fractionate(codes, p, ph, d)
        ok &= fractionate(f, p, ph, d, inverse=True) == codes and sum(L2 for _, L2 in blocks(L, p, ph)) == L and sorted(x for c in f for x in c) == sorted(x for c in codes for x in c); n += 1
    check("forward and inverse operations undo each other; blocks cover the text; digits are only moved", ok, f"{n} random texts, both systems, any period and phase")
    res = [check_plant(plant(1000 + k)) for k in range(60)] + [check_plant(plant(1100 + 4 * e + c, EDGES[e])) for e in range(len(EDGES)) for c in range(4)]
    ok = all(plant_ok(x) for x in res); listed = sum(1 for x in res if x["truth_among"]); und = sum(1 for x in res if x["status"] == "undecided")
    one = sum(1 for x in res if x["sols"] == 1 and not x["capped"]); rr = [x for x in res if x["read_right"] is not None]
    check("80 planted texts (60 random, 20 at edge periods and phases): equations hold for the planted cube; CP-SAT satisfiable; depth-first never 'unsat'; listed in full -> cube among the solutions and count equal", ok,
          f"listed in full {listed}, not listed {sum(1 for x in res if x['truth_among'] is None and x['status'] == 'sat')}, depth-first node limit {und}; exactly one solution in {one}; where unique: letters read right {sum(x['read_right'] for x in rr)}, wrong {sum(x['read_wrong'] for x in rr)}, of {97 * len(rr)}")
    check("where the solution is unique, no letter is read wrongly", all(x["read_wrong"] == 0 for x in rr), f"{len(rr)} texts")
    ok = True; n = 0; nsat = 0
    for trial in range(300):                                 # wrong period or phase, or random text: the two solvers must agree
        t = plant(2000 + trial % 30); _, b, d = SYSTEMS[t["si"]]; p = int(rng.integers(2, N + 1)); ph = int(rng.integers(0, p))
        ct = t["ct"] if trial % 3 else "".join(rng.permutation(list(CT)))
        eq = equations(ct, CRIB_DICT, d, p, ph, t["di"]); r = solve(eq, b, d, want=1); cp = solve_cpsat(eq, b, d)
        ok &= r["status"] != "undecided" and (r["status"] == "sat") == cp; n += 1; nsat += cp
    check("depth-first solver and CP-SAT agree on 300 systems that are mostly unsatisfiable (wrong period or phase, shuffled K4)", ok, f"{n} systems, satisfiable {nsat}")
    eq = [(("A", 0), ("B", 0)), (("A", 1), ("B", 1)), (("A", 2), ("C", 0))]; r1 = solve(eq + [(("A", 2), ("B", 2))], 3, 3); r2 = solve(eq, 3, 3)
    check("hand cases: two symbols forced into one cell is reported; a free system counts its solutions", r1["status"] == "cell" and r2["status"] == "sat" and r2["sols"] == len(all_solutions(eq, 3, 3)) > 1, f"{r2['sols']} solutions")
    print("SELFTEST", "PASS" if good else "FAIL", flush=True); OUT.mkdir(exist_ok=True)
    KJ.jdump(dict(passed=bool(good), script=KJ.sha(Path(__file__).resolve()), time=time.strftime("%Y-%m-%d %H:%M:%S %Z")), OUT / "selftest.json")
    return good


def stage_benchmark() -> None:
    ct = "".join(np.random.default_rng([3952, 999]).permutation(list(CT))); res = []; OUT.mkdir(exist_ok=True)
    for workers, aff in ((14, "none"), (20, "none"), (22, "none"), (22, "pin")):
        r = run_text(ct, dict(workers=workers, affinity=aff), False)
        res.append(dict(workers=workers, affinity=aff, seconds=r["seconds"], systems=len(r["rows"]), systems_per_s=round(len(r["rows"]) / max(r["seconds"], 0.1)), sat=sum(x[9] for x in r["rows"]), out_hash=hash(tuple(r["rows"]))))
        say(f"workers {workers} affinity {aff}: {r['seconds']}s for {len(r['rows']):,} systems, satisfiable {res[-1]['sat']}")
    KJ.jdump(dict(env=KJ.env_info(), runs=res, identical_output=len({x["out_hash"] for x in res}) == 1, time=time.strftime("%Y-%m-%d %H:%M:%S %Z")), OUT / "benchmark.json")


def stage_calib(pa: dict) -> None:
    import ortools
    OUT.mkdir(exist_ok=True); res = dict(env=KJ.env_info(), ortools=ortools.__version__, pool_args=pa, script=KJ.sha(Path(__file__).resolve())); t0 = time.perf_counter()
    with KJ.make_pool(**pa) as mp:
        res["plants"] = sorted(mp.imap_unordered(_plant, range(NPLANTS), chunksize=1), key=lambda x: x["k"])
        say(f"planted texts passing the gate: {sum(plant_ok(x) for x in res['plants'])}/{NPLANTS}; listed in full {sum(1 for x in res['plants'] if x['truth_among'])}, "
            f"not listed {sum(1 for x in res['plants'] if x['truth_among'] is None and x['status'] == 'sat')}, depth-first node limit {sum(1 for x in res['plants'] if x['status'] == 'undecided')}, {time.perf_counter() - t0:.0f}s")
        res["shuffled"] = sorted(mp.imap_unordered(_shuf, range(NSHUF), chunksize=1), key=lambda x: x["j"])
    for key in res["shuffled"][0]["sat"]:
        v = sorted(x["sat"][key] for x in res["shuffled"]); v0 = sorted(x["sat_phase0"][key] for x in res["shuffled"])
        say(f"shuffled texts, {key}: satisfiable systems per text {v[0]} .. {v[-1]} (median {v[len(v) // 2]}) of 4,752; standard phase only {v0[0]} .. {v0[-1]} of 96")
    res["time"] = time.strftime("%Y-%m-%d %H:%M:%S %Z"); KJ.jdump(res, OUT / "calib.json")


NPLANTS = 4 * NPLANT + 4 * len(EDGES)


def _plant(k: int) -> dict:
    """0..159 random; 160..179 the edge periods and phases, each for both systems and both directions."""
    return check_plant(plant(k) if k < 4 * NPLANT else plant(k, EDGES[(k - 4 * NPLANT) // 4]))


def frozen_files() -> dict:
    import kryptos.kernel.constants as KC
    LK = KJ.lk()
    fs = [Path(__file__).resolve(), PREREG, HERE / "claude_kaj.py", HERE / "claude_lk.py", OUT / "calib.json", LK.REF / "carter_vol1.txt", LK.REF / "carter_gutenberg.txt"]
    return {**{p.name: KJ.sha(p) for p in fs}, "kernel_constants.py": KJ.sha(Path(KC.__file__))}


def stage_freeze() -> None:
    cal = json.loads((OUT / "calib.json").read_text()); st = json.loads((OUT / "selftest.json").read_text())
    assert len(cal["plants"]) == NPLANTS and len(cal["shuffled"]) == NSHUF and "time" in cal, "calibration incomplete"
    if not st["passed"] or st["script"] != KJ.sha(Path(__file__).resolve()) or cal.get("script") != st["script"]:
        raise SystemExit("no passing self-test of exactly this script, or the calibration was made by another version: not frozen")
    KJ.jdump(dict(time=time.strftime("%Y-%m-%d %H:%M:%S %Z"), files=frozen_files()), OUT / "freeze.json"); say("frozen")


def stage_run(pa: dict, batch: int = 2) -> None:
    fz = json.loads((OUT / "freeze.json").read_text())
    if fz["files"] != frozen_files():
        raise SystemExit("frozen files changed: refusing to run")
    cal = json.loads((OUT / "calib.json").read_text())
    if not all(plant_ok(x) for x in cal["plants"]):
        raise SystemExit("a planted text was not recovered: nothing is reported about K4")
    r = run_text(CT, pa, True, batch); rows = r["rows"]
    if len(rows) != 4 * sum(PERIODS) or len(set(x[:4] for x in rows)) != len(rows):
        raise SystemExit("not every system was decided exactly once: nothing reported")
    bad = [x for x in rows if x[8] != x[9] or x[4] == 3]
    if bad:
        raise SystemExit(f"the two solvers disagree, or the depth-first solver hit its limit, on {len(bad)} systems: nothing reported")
    sat = []
    for x in rows:
        if x[9]:
            si, di, p, ph = x[:4]; _, b, d = SYSTEMS[si]; eq = equations(CT, CRIB_DICT, d, p, ph, di); s = solve(eq, b, d)
            sols = all_solutions(eq, b, d) if not s["capped"] and s["sols"] <= 200 else [canon(s["code"], s["first"])]
            sat.append(dict(system=SYSTEMS[si][0], direction=DIRS[di], p=p, phase=ph, solutions=s["sols"], capped=s["capped"], classes=s["classes"],
                            readings=[decipher_partial(CT, z, d, p, ph, di) for z in sols[:20]], cribs_ok=all(all(dec[i] == CRIB_DICT[i] for i in CRIB_DICT) for dec in [decipher_partial(CT, z, d, p, ph, di) for z in sols[:20]])))
    out = dict(rows=rows, satisfiable=sat, seconds=r["seconds"], systems=len(rows), calib_sha=KJ.sha(OUT / "calib.json"), time=time.strftime("%Y-%m-%d %H:%M:%S %Z"), env=KJ.env_info(), pool_args=pa)
    KJ.jdump(out, OUT / "k4.json"); stage_report()


def stage_report() -> None:
    cal = json.loads((OUT / "calib.json").read_text()); L = []; pl = cal["plants"]
    okp = sum(plant_ok(x) for x in pl); uniq = [x for x in pl if x["sols"] == 1 and not x["capped"]]
    L.append(f"planted texts: {okp}/{len(pl)} pass (planted cube satisfies the equations, CP-SAT satisfiable, depth-first never 'unsat'); solutions listed in full with the planted cube among them and the count equal: "
             f"{sum(1 for x in pl if x['truth_among'] and x['count_ok'])}; not listed (more than {LISTMAX} solutions) {sum(1 for x in pl if x['truth_among'] is None and x['status'] == 'sat')}; depth-first node limit (CP-SAT decides) {sum(1 for x in pl if x['status'] == 'undecided')}; exactly one solution in {len(uniq)}; "
             f"where unique, letters read right {sum(x['read_right'] for x in uniq)} of {97 * len(uniq)}, wrong {sum(x['read_wrong'] for x in uniq)}")
    keys = list(cal["shuffled"][0]["sat"])
    for key in keys:
        v = sorted(x["sat"][key] for x in cal["shuffled"]); v0 = sorted(x["sat_phase0"][key] for x in cal["shuffled"])
        L.append(f"shuffled texts ({len(v)}), {key}: satisfiable systems per text {v[0]} .. {v[-1]} (median {v[len(v) // 2]}, total {sum(v)}) of 4,752; standard phase {v0[0]} .. {v0[-1]} (total {sum(v0)}) of 96")
    if (OUT / "k4.json").exists():
        s = json.loads((OUT / "k4.json").read_text())
        if s["calib_sha"] != KJ.sha(OUT / "calib.json"):
            raise SystemExit("k4.json was made with another calibration: no report")
        rows = s["rows"]; verdicts = []
        for si in range(2):
            for di in range(2):
                key = f"{SYSTEMS[si][0]} {DIRS[di]}"; mine = [x for x in rows if x[0] == si and x[1] == di]; nsat = sum(x[9] for x in mine); n0 = sum(x[9] for x in mine if x[3] == 0)
                cell = sum(1 for x in mine if x[4] == 0); v = sorted(x["sat"][key] for x in cal["shuffled"])
                L.append(f"K4, {key}: {len(mine):,} systems (periods 2-97, every phase); satisfiable {nsat} (standard phase {n0}); excluded {len(mine) - nsat}, of which {cell} because two letters are forced into one cell; both solvers agree on all")
                if si == 0:
                    verdicts.append(f"{key}: " + ("excluded for every cube, period and phase" if nsat == 0 else f"{nsat} CANDIDATE system(s)"))
                else:
                    verdicts.append(f"{key}: " + ("excluded for every square, period and phase" if nsat == 0 else f"{nsat} system(s) not excluded ({'inside' if v[0] <= nsat <= v[-1] else 'OUTSIDE'} the shuffled range {v[0]}..{v[-1]})"))
        for x in s["satisfiable"]:
            L.append(f"  SATISFIABLE: {x['system']} {x['direction']} period {x['p']} phase {x['phase']}: {x['solutions']}{'+' if x['capped'] else ''} solution(s), {x['classes']} free digit classes; known words reproduced: {x['cribs_ok']}; reading: {x['readings'][0]}")
        L.append("NOTES: the equations are validated by the planted texts (the two solvers share them, so their agreement checks the solving only). 'Satisfiable' would allow a non-letter at plaintext places outside the known words. "
                 "Exclusions hold for the carved text and known words exactly as given. Systems with long periods repeat block layouts, so the counts are not counts of independent trials.")
        L.append("VERDICT: " + "; ".join(verdicts) + f". {s['systems']:,} systems, {s['seconds']}s")
    (OUT / "report.txt").write_text("\n".join(L) + "\n"); print("\n".join(L), flush=True)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for f in ("selftest", "benchmark", "calib", "freeze", "run", "report"):
        ap.add_argument("--" + f, action="store_true")
    ap.add_argument("--workers", type=int, default=min(WORKER_CAP, max(1, len(os.sched_getaffinity(0)) - 2)))
    ap.add_argument("--batch-size", type=int, default=2, help="periods handed to a worker at a time (one period = all its phases); the K4 run takes about a second, so there is no checkpoint")
    ap.add_argument("--affinity", choices=["auto", "none", "pin"], default="auto")
    a = ap.parse_args()
    if a.workers > WORKER_CAP:
        raise SystemExit(f"worker cap is {WORKER_CAP}")
    pa = dict(workers=a.workers, affinity="none" if a.affinity == "auto" else a.affinity)
    try:
        if a.selftest and not stage_selftest():
            return 1
        if a.benchmark:
            stage_benchmark()
        if a.calib:
            stage_calib(pa)
        if a.freeze:
            stage_freeze()
        if a.run:
            stage_run(pa, a.batch_size)
        if a.report:
            stage_report()
    except KeyboardInterrupt:
        say("interrupted")
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
