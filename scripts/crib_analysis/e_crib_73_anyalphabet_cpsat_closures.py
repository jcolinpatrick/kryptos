#!/usr/bin/env python3
"""
Cipher: any-alphabet tableau families (Quagmire I-IV periodic, progressive key, CT-autokey, sum of two periodic keys, AZ/KA double tableau)
Family: crib_analysis
Status: exhausted
Keyspace: exact per cell -- all 26! mixed alphabets (26!^2 for Q4) x all keys, decided by CP-SAT feasibility
Last run: 2026-11-30 (docs/audits/anyalphabet_cpsat_closures_2026_11_30.md)
Best score: n/a (deductive feasibility test, not a scoring sweep)
"""
from __future__ import annotations

_DOC = """e_crib_73 -- exact any-alphabet closures for co-linear tableau models of K4.

PROVENANCE
----------
Imported 2026-11-30 from a 2026-09-29 clean-room session whose scripts were
never committed (cpsat_core.py, cpsat_families.py, cpsat_dbl.py, z3q124.py and
their positive controls). The model equations are unchanged. What changed on
import: CT and cribs come from kryptos.kernel.constants, every solve takes CT
and the crib dictionary as explicit arguments, Quagmire I and II use CP-SAT
instead of z3, and the CLI, resume, self-test and benchmark paths were added.
This closes part of AUDIT-6's "evidence import pending".

MODEL (direct frame: carved position i holds the cipher letter of plaintext i)
-----------------------------------------------------------------------------
For each of the 24 crib positions i, with pi_C / pi_P unknown permutations of
0..25 (the mixed alphabets) and K_i the key value at i:

    vig    pi_C(c_i) - pi_P(p_i) - K_i = 0   (mod 26)
    beau   pi_C(c_i) + pi_P(p_i) - K_i = 0   (mod 26)
    vbeau  pi_P(p_i) - pi_C(c_i) - K_i = 0   (mod 26)

    Q1    pi_P free, pi_C = AZ            K_i = k[i mod p]
    Q2    pi_P = AZ, pi_C free            K_i = k[i mod p]
    Q3    pi_P = pi_C free                K_i = k[i mod p]
    Q4    pi_P, pi_C free and independent K_i = k[i mod p]
    prog  pi_P = pi_C free                K_i = k[i mod p] + d*floor(i/p), d in 1..25
    sum2  pi_P = pi_C free                K_i = a[i mod p1] + b[i mod p2]
    ctak  pi_P = pi_C free                K_i = mu(c_{i -/+ L}) + shift, mu in {pi, AZ, KA}
    dbl   two stacked periodic layers on the FIXED alphabets AZ then KA (or KA
          then AZ), each layer vig/beau/vbeau with its own periodic key

A cell is (family, parameters, variant). CP-SAT returns INFEASIBLE (no
alphabet and no key satisfies the 24 cribs: the cell is CLOSED), FEASIBLE or
OPTIMAL (at least one assignment exists: the cell is OPEN, which is not
evidence for it), or UNKNOWN (time limit: INCONCLUSIVE, never a closure).

SCOPE: co-linear only. Says nothing about models with a crib-moving layer.

HOT PATH AND PARALLELISM
------------------------
The hot path is the CP-SAT search (native C++, CPU-bound). Each cell is one
independent single-threaded solve (num_workers=1), so the outer layer is a
process pool over cells; there is no nested native threading. Cells are
described by small tuples and return one small record each.

USAGE
-----
    PYTHONPATH=src python3 -u scripts/crib_analysis/e_crib_73_anyalphabet_cpsat_closures.py --selftest
    PYTHONPATH=src python3 -u scripts/crib_analysis/e_crib_73_anyalphabet_cpsat_closures.py --benchmark --workers 14
    PYTHONPATH=src python3 -u scripts/crib_analysis/e_crib_73_anyalphabet_cpsat_closures.py --families all --workers 22
    PYTHONPATH=src python3 -u scripts/crib_analysis/e_crib_73_anyalphabet_cpsat_closures.py --summarize

Needs ortools (pinned in requirements.txt). Output: one JSON line per cell in
--out (default results/e_crib_73/cells.jsonl). Re-running resumes: finished
cells are skipped; UNKNOWN cells are retried only with --retry-unknown.
"""

import argparse
import json
import math
import os
import platform
import random
import signal
import sys
import time
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path

_ROOT = os.path.dirname(os.path.abspath(__file__))
while not os.path.exists(os.path.join(_ROOT, "src")):
    _ROOT = os.path.dirname(_ROOT)
sys.path.insert(0, os.path.join(_ROOT, "src"))

from kryptos.kernel.constants import CT as K4_CT, CRIB_DICT as K4_CRIBS  # noqa: E402

AZ = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
KA = "KRYPTOSABCDEFGHIJLMNQUVWXZ"
ALPH = {"AZ": AZ, "KA": KA}
VARIANTS = ("vig", "beau", "vbeau")
SIGNS = {"vig": (1, -1), "beau": (1, 1), "vbeau": (-1, 1)}  # (sign of pi_C, sign of pi_P)
FAMILIES = ("Q1", "Q2", "Q3", "Q4", "prog", "sum2", "ctak", "dbl")
DBL_PMAX = 12
Cell = tuple  # (family, params tuple, variant or variant pair)


def cells_for(family: str) -> list[Cell]:
    """Deterministic cell list for one family."""
    if family in ("Q1", "Q2", "Q3", "Q4", "prog"):
        return [(family, (p,), v) for p in range(1, 27) for v in VARIANTS]
    if family == "sum2":
        return [(family, (p1, p2), v) for p1 in range(2, 15) for p2 in range(p1 + 1, 16) for v in VARIANTS]
    if family == "ctak":
        return [(family, (lag, mu, d), v) for lag in range(1, 61) for mu in ("pi", "AZ", "KA")
                for d in ("back", "fwd") for v in VARIANTS]
    if family == "dbl":
        return [(family, (a1, a2, p1, p2), f"{v1}+{v2}") for a1, a2 in (("AZ", "KA"), ("KA", "AZ"))
                for v1 in VARIANTS for v2 in VARIANTS for p1 in range(1, DBL_PMAX + 1) for p2 in range(1, DBL_PMAX + 1)]
    raise ValueError(family)


def _solve(model, timeout: float) -> str:
    from ortools.sat.python import cp_model
    solver = cp_model.CpSolver()
    solver.parameters.max_time_in_seconds = timeout
    solver.parameters.num_workers = 1
    return solver.StatusName(solver.Solve(model))


def _perm(model, tag: str) -> dict:
    d = {c: model.NewIntVar(0, 25, tag + c) for c in AZ}
    model.AddAllDifferent(list(d.values()))
    return d


def solve_tableau(cell: Cell, ct: str, cribs: dict, timeout: float) -> str:
    """Feasibility of one single-layer cell (Q1-Q4, prog, sum2, ctak) for the given CT and cribs."""
    from ortools.sat.python import cp_model
    family, params, variant = cell
    m = cp_model.CpModel()
    sc, sp = SIGNS[variant]
    fixed = {c: i for i, c in enumerate(AZ)}
    if family == "Q1":
        pi_p, pi_c = _perm(m, "p"), fixed
        m.Add(pi_p["E"] == 0)                      # gauge: a constant shift of pi_P is absorbed by the key
    elif family == "Q2":
        pi_p, pi_c = fixed, _perm(m, "c")
        m.Add(pi_c["K"] == 0)
    elif family == "Q4":
        pi_p, pi_c = _perm(m, "p"), _perm(m, "c")
        m.Add(pi_p["E"] == 0)
        m.Add(pi_c["K"] == 0)
    else:
        pi_p = pi_c = _perm(m, "x")
        m.Add(pi_p["K"] == 0)

    iv = lambda lo=0, hi=25: m.NewIntVar(lo, hi, "")
    if family in ("Q1", "Q2", "Q3", "Q4"):
        (p,) = params
        k = [iv() for _ in range(p)]
        key = lambda i: (k[i % p], 0, 25)
    elif family == "prog":
        (p,) = params
        k = [iv() for _ in range(p)]
        d = iv(1, 25)
        key = lambda i: (k[i % p] + d * (i // p), i // p, 25 + 25 * (i // p))
    elif family == "sum2":
        p1, p2 = params
        a = [iv() for _ in range(p1)]
        b = [iv() for _ in range(p2)]
        m.Add(a[0] == 0)
        key = lambda i: (a[i % p1] + b[i % p2], 0, 50)
    elif family == "ctak":
        lag, mu, direction = params
        shift = iv()

        def key(i):
            j = i - lag if direction == "back" else i + lag
            if j < 0 or j >= len(ct):
                return None
            kv = pi_c[ct[j]] if mu == "pi" else ALPH[mu].index(ct[j])
            return (kv + shift, 0, 50)
    else:
        raise ValueError(family)

    for i, pt in cribs.items():
        kk = key(i)
        if kk is None:
            continue
        expr, klo, khi = kk
        lo = min(0, sc * 25) + min(0, sp * 25) - khi
        hi = max(0, sc * 25) + max(0, sp * 25) - klo
        q = m.NewIntVar(math.floor(lo / 26), math.ceil(hi / 26), "")
        m.Add(sc * pi_c[ct[i]] + sp * pi_p[pt] - expr == 26 * q)
    return _solve(m, timeout)


def solve_double(cell: Cell, ct: str, cribs: dict, timeout: float) -> str:
    """Two stacked periodic layers on fixed, different alphabets (A1 then A2)."""
    from ortools.sat.python import cp_model
    _, (a1, a2, p1, p2), vv = cell
    v1, v2 = vv.split("+")
    A1, A2 = ALPH[a1], ALPH[a2]
    m = cp_model.CpModel()
    k1 = [m.NewIntVar(0, 25, "") for _ in range(p1)]
    k2 = [m.NewIntVar(0, 25, "") for _ in range(p2)]

    def lin(out, a, k, v):  # out == f(a, k) mod 26
        t = m.NewIntVar(-2, 2, "")
        if v == "vig":
            m.Add(out == a + k - 26 * t)
        elif v == "beau":
            m.Add(out == k - a - 26 * t)
        else:
            m.Add(out == a - k - 26 * t)

    a1_letter = [ord(ch) - 65 for ch in A1]               # A1 index -> letter id
    a2_index = [A2.index(chr(65 + x)) for x in range(26)]  # letter id -> A2 index
    for i, p in cribs.items():
        y1 = m.NewIntVar(0, 25, "")
        lin(y1, A1.index(p), k1[i % p1], v1)
        letter = m.NewIntVar(0, 25, "")
        m.AddElement(y1, a1_letter, letter)
        y2 = m.NewIntVar(0, 25, "")
        m.AddElement(letter, a2_index, y2)
        lin(A2.index(ct[i]), y2, k2[i % p2], v2)
    return _solve(m, timeout)


def solve_cell(cell: Cell, ct: str, cribs: dict, timeout: float) -> str:
    return solve_double(cell, ct, cribs, timeout) if cell[0] == "dbl" else solve_tableau(cell, ct, cribs, timeout)


# ---------------------------------------------------------------- workers

def _init_worker(affinity: str, cpus: list[int], counter) -> None:
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    if affinity == "pin" and hasattr(os, "sched_setaffinity") and cpus:
        with counter.get_lock():
            slot = counter.value
            counter.value += 1
        try:
            os.sched_setaffinity(0, {cpus[slot % len(cpus)]})
        except OSError as exc:  # degrade, but say so
            print(f"[affinity] pin failed in pid {os.getpid()}: {exc}", file=sys.stderr, flush=True)


def _run(args: tuple) -> dict:
    cell, timeout = args
    t0 = time.perf_counter()
    status = solve_cell(cell, K4_CT, K4_CRIBS, timeout)
    return {"family": cell[0], "params": list(cell[1]), "variant": cell[2], "status": status,
            "seconds": round(time.perf_counter() - t0, 2)}


def _key(rec: dict) -> str:
    return json.dumps([rec["family"], rec["params"], rec["variant"]])


def run_cells(cells: list[Cell], workers: int, timeout: float, affinity: str, out: Path | None,
              quiet: bool = False) -> list[dict]:
    """Solve cells in a process pool; append each record to `out` as it lands."""
    import multiprocessing as mp
    cpus = sorted(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else []
    counter = mp.Value("i", 0)
    recs: list[dict] = []
    fh = out.open("a") if out else None
    t0 = time.perf_counter()
    ex = ProcessPoolExecutor(workers, initializer=_init_worker, initargs=(affinity, cpus, counter))
    try:
        futs = [ex.submit(_run, (c, timeout)) for c in cells]
        for n, fut in enumerate(as_completed(futs), 1):
            rec = fut.result()
            recs.append(rec)
            if fh:
                fh.write(json.dumps(rec) + "\n")
                fh.flush()
            if not quiet and (n % 50 == 0 or n == len(cells)):
                print(f"[{n}/{len(cells)}] {time.perf_counter() - t0:.0f}s elapsed", flush=True)
    except KeyboardInterrupt:
        print("\ninterrupted: finished cells are saved; re-run to resume", file=sys.stderr, flush=True)
        for proc in list(getattr(ex, "_processes", {}).values()):
            proc.terminate()
        ex.shutdown(wait=False, cancel_futures=True)
        raise SystemExit(130)
    finally:
        if fh:
            fh.close()
    ex.shutdown()
    return recs


# ---------------------------------------------------------------- self-test

def _planted(cell: Cell, rng: random.Random) -> tuple[str, dict]:
    """A synthetic ciphertext that the cell's model generated, with the K4 crib words planted."""
    family, params, variant = cell
    pt = [rng.choice(AZ) for _ in range(97)]
    for i, c in K4_CRIBS.items():
        pt[i] = c
    pt = "".join(pt)
    if family == "dbl":
        a1, a2, p1, p2 = params
        v1, v2 = variant.split("+")
        f = lambda a, k, v: {"vig": a + k, "beau": k - a, "vbeau": a - k}[v] % 26
        k1 = [rng.randrange(26) for _ in range(p1)]
        k2 = [rng.randrange(26) for _ in range(p2)]
        A1, A2 = ALPH[a1], ALPH[a2]
        ct = "".join(A2[f(A2.index(A1[f(A1.index(ch), k1[i % p1], v1)]), k2[i % p2], v2)] for i, ch in enumerate(pt))
        return ct, dict(K4_CRIBS)
    ident = list(range(26))
    perm_c = ident if family == "Q1" else rng.sample(ident, 26)
    perm_p = ident if family == "Q2" else (rng.sample(ident, 26) if family in ("Q1", "Q4") else perm_c)
    inv_c = {perm_c[q]: q for q in range(26)}
    if family in ("Q1", "Q2", "Q3", "Q4", "prog"):
        (p,) = params
        k = [rng.randrange(26) for _ in range(p)]
        d = rng.randint(1, 25)
    elif family == "sum2":
        p1, p2 = params
        a = [rng.randrange(26) for _ in range(p1)]
        b = [rng.randrange(26) for _ in range(p2)]
    else:
        lag, mu, _direction = params
        shift = rng.randrange(26)
    ct = ""
    for i, ch in enumerate(pt):
        pp = perm_p[ord(ch) - 65]
        if family == "prog":
            key = k[i % p] + d * (i // p)
        elif family == "sum2":
            key = a[i % p1] + b[i % p2]
        elif family == "ctak":          # back direction only: the key letter must already exist
            j = i - lag
            key = rng.randrange(26) if j < 0 else (
                (perm_c[ord(ct[j]) - 65] if mu == "pi" else ALPH[mu].index(ct[j])) + shift)
        else:
            key = k[i % p]
        c = {"vig": pp + key, "beau": key - pp, "vbeau": pp - key}[variant] % 26
        ct += chr(65 + inv_c[c])
    return ct, dict(K4_CRIBS)


def selftest(timeout: float) -> bool:
    """Positive controls (planted truth must be feasible) and one derived negative control."""
    rng = random.Random(11)
    panel = [("Q1", (7,)), ("Q2", (9,)), ("Q3", (10,)), ("Q3", (8,)), ("Q4", (8,)), ("Q4", (5,)), ("prog", (7,)),
             ("prog", (4,)), ("sum2", (3, 5)), ("sum2", (7, 10)), ("ctak", (5, "pi", "back")),
             ("ctak", (12, "KA", "back")), ("ctak", (3, "AZ", "back")), ("dbl", ("AZ", "KA", 4, 9)),
             ("dbl", ("KA", "AZ", 11, 6)), ("dbl", ("AZ", "KA", 12, 12))]
    ok = True
    for family, params in panel:
        variant = rng.choice(VARIANTS) if family != "dbl" else f"{rng.choice(VARIANTS)}+{rng.choice(VARIANTS)}"
        cell = (family, params, variant)
        ct, cribs = _planted(cell, rng)
        status = solve_cell(cell, ct, cribs, timeout)
        good = status in ("OPTIMAL", "FEASIBLE")
        ok &= good
        print(f"  positive  {family:5} {str(params):22} {variant:11} {status:10} {'ok' if good else 'FAIL'}")
    # Derived negative: at period 1 every family here is one monoalphabetic map, and K4 has CT 'Q' at
    # positions 25 and 26 under plaintext N and O, so the real cribs must be infeasible.
    for family in ("Q1", "Q2", "Q3", "Q4"):
        status = solve_cell((family, (1,), "vig"), K4_CT, K4_CRIBS, timeout)
        good = status == "INFEASIBLE"
        ok &= good
        print(f"  negative  {family:5} (1,) on real K4            vig         {status:10} {'ok' if good else 'FAIL'}")
    print("SELFTEST", "PASS" if ok else "FAIL")
    return ok


# ---------------------------------------------------------------- reporting

def summarize(path: Path) -> dict:
    """Group cells by (family, params): CLOSED if every variant is INFEASIBLE, OPEN if any is feasible."""
    latest: dict[str, dict] = {}
    for line in path.read_text().splitlines():
        rec = json.loads(line)
        latest[_key(rec)] = rec
    groups: dict[tuple, list[str]] = {}
    for rec in latest.values():
        groups.setdefault((rec["family"], tuple(rec["params"])), []).append(rec["status"])
    out: dict[str, dict] = {}
    for (family, params), statuses in groups.items():
        if all(s == "INFEASIBLE" for s in statuses):
            verdict = "closed"
        elif any(s in ("OPTIMAL", "FEASIBLE") for s in statuses):
            verdict = "open"
        else:
            verdict = "inconclusive"
        out.setdefault(family, {"closed": [], "open": [], "inconclusive": []})[verdict].append(list(params))
    for fam in out.values():
        for v in fam.values():
            v.sort(key=lambda x: [str(type(y)) + str(y).zfill(4) for y in x])
    return {"cells": len(latest), "statuses": {s: sum(r["status"] == s for r in latest.values())
                                               for s in sorted({r["status"] for r in latest.values()})},
            "families": out}


def environment(workers: int, affinity: str) -> dict:
    import ortools
    flags = ""
    try:
        with open("/proc/cpuinfo") as fh:
            flags = next((ln.split(":", 1)[1] for ln in fh if ln.startswith("flags")), "")
    except OSError:
        pass
    return {"python": platform.python_version(), "ortools": ortools.__version__,
            "usable_cpus": len(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else os.cpu_count(),
            "cpu_flags_of_interest": sorted(f for f in flags.split() if f in ("avx2", "avx512f", "sse4_2")),
            "workers": workers, "native_threads_per_solve": 1, "affinity": affinity}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0], epilog=_DOC,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--families", default="all", help="comma list of %s, or 'all'" % ",".join(FAMILIES))
    ap.add_argument("--workers", type=int, default=min(22, max(1, len(os.sched_getaffinity(0)) - 2)))
    ap.add_argument("--batch-size", type=int, default=0, help="solve only the first N pending cells (0 = all)")
    ap.add_argument("--timeout", type=float, default=600.0, help="seconds per cell; a timeout is UNKNOWN, never a closure")
    ap.add_argument("--affinity", choices=("auto", "none", "pin"), default="auto",
                    help="auto = none (each solve is short; pinning showed no reason to be default)")
    ap.add_argument("--out", type=Path, default=Path(_ROOT) / "results" / "e_crib_73" / "cells.jsonl")
    ap.add_argument("--retry-unknown", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--benchmark", action="store_true", help="time the 78 Q3 cells without writing results")
    ap.add_argument("--summarize", action="store_true")
    ap.add_argument("--quiet", action="store_true")
    a = ap.parse_args()
    affinity = "none" if a.affinity == "auto" else a.affinity

    if a.selftest:
        return 0 if selftest(min(a.timeout, 120.0)) else 1
    if a.summarize:
        print(json.dumps(summarize(a.out), indent=1))
        return 0
    if a.benchmark:
        cells = cells_for("Q3")
        t0 = time.perf_counter()
        recs = run_cells(cells, a.workers, min(a.timeout, 60.0), affinity, None, quiet=True)
        dt = time.perf_counter() - t0
        closed = sorted(r["params"][0] for r in recs if r["status"] == "INFEASIBLE" and r["variant"] == "vig")
        print(json.dumps({**environment(a.workers, affinity), "cells": len(cells), "seconds": round(dt, 2),
                          "cells_per_second": round(len(cells) / dt, 2),
                          "correctness": "Q3 vig closed periods " + str(closed)}, indent=1))
        return 0

    fams = FAMILIES if a.families == "all" else tuple(a.families.split(","))
    cells = [c for f in fams for c in cells_for(f)]
    a.out.parent.mkdir(parents=True, exist_ok=True)
    done: dict[str, str] = {}
    if a.out.exists():
        for line in a.out.read_text().splitlines():
            rec = json.loads(line)
            done[_key(rec)] = rec["status"]
    skip = lambda c: (st := done.get(json.dumps([c[0], list(c[1]), c[2]]))) is not None and (
        st != "UNKNOWN" or not a.retry_unknown)
    pending = [c for c in cells if not skip(c)]
    if a.batch_size:
        pending = pending[:a.batch_size]
    if not a.quiet:
        print(json.dumps(environment(a.workers, affinity)))
        print(f"cells total {len(cells)}, already done {len(cells) - len(pending)}, to solve {len(pending)}", flush=True)
    if pending:
        run_cells(pending, a.workers, a.timeout, affinity, a.out, a.quiet)
    s = summarize(a.out)
    print(json.dumps({"cells": s["cells"], "statuses": s["statuses"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
