"""Run the linear-span engine over tiered feature libraries, with planted controls and matched nulls."""
import sys, time, itertools
import numpy as np
import features as ft
from linspan import Lib, diffmat, solve13, describe, target, REAL, in_span, GAP2

def lib(fn):
    F, names = ft.as_matrix(fn()); return Lib(diffmat(F), names, F)

t0 = time.perf_counter()
ctphys = lambda: {**ft.tier_ct(), **ft.tier_phys()}
L = {"A": lib(ft.tier_a), "B": lib(ft.tier_b), "C": lib(ft.tier_c), "X": lib(ctphys), "T": lib(ft.tier_text)}
LIBS = {id(v): v for v in L.values()}
print({k: len(v) for k, v in L.items()}, f"built in {time.perf_counter()-t0:.1f}s", flush=True)

RUNS = ["A", "AA", "AAA", "AAAA", "B", "BB", "BBB", "C", "CC", "CAA", "X", "XX", "XXX", "XA", "XAA", "XXA",
        "XAAA", "XBB", "XC", "XXB", "XXC", "T", "TT", "TC", "TX", "TAA", "TXA"]
def nsub(run):
    from math import comb
    out = 1.0
    for g in set(run): out *= comb(len(L[g]), run.count(g))
    return out
def chance(run): return nsub(run) * 13.0 ** -(11 - len(run))

def go(run, d):
    return solve13([(L[g], None) for g in run], d)

rng = np.random.default_rng(20261202)
only = sys.argv[1:] or RUNS
tot_ch = 0.0
for run in only:
    t1 = time.perf_counter()
    # planted control: random classes, random nonzero mod-13 coefficients
    ok = 0; NP = 3
    for _ in range(NP):
        pick = []
        for g in run:
            while True:
                c = int(rng.integers(len(L[g])))
                if (id(L[g]), c) not in pick: pick.append((id(L[g]), c)); break
        a = rng.integers(1, 13, size=len(run))
        d = sum(int(a[m]) * LIBS[lid].D13[c] for m, (lid, c) in enumerate(pick)) % 13
        ok += tuple(sorted(pick)) in go(run, d)
    # matched null: uniform random targets
    NN = 5
    nullhits = sum(len(go(run, rng.integers(0, 13, size=11))) for _ in range(NN))
    res = {}
    for comp in ("AZ", "KA"):
        d = target(REAL[comp]); hits = go(run, d)
        res[comp] = [describe(h, LIBS, d, comp) for h in hits]
    tot_ch += chance(run)
    ninj = {c: sum(1 for h in res[c] if h.get("pi_injective")) for c in res}
    print(f"{run:5s} injective AZ {ninj['AZ']} KA {ninj['KA']} | subsets {nsub(run):.3g} chance/world {chance(run):.2g} | planted {ok}/{NP} | null hits {nullhits} in {NN} worlds"
          f" | REAL AZ {len(res['AZ'])}  KA {len(res['KA'])} | {time.perf_counter()-t1:.1f}s", flush=True)
    for comp in ("AZ", "KA"):
        for h in sorted(res[comp], key=lambda h: -h.get("pi_distinct", 0))[:12]:
            print(f"      [{comp}] {h}", flush=True)
print(f"sum of chance expectations per world over these runs: {tot_ch:.3f}; total {time.perf_counter()-t0:.1f}s")
