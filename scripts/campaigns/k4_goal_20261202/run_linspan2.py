"""Linear-span engine over tiered feature libraries for any target (M_AZ, M_KA, D_AZ, D_KA)."""
import sys, time
from math import comb
import numpy as np
import features as ft
from linspan2 import Lib, solve13, describe, TARGETS

tname = sys.argv[1]; tgt = TARGETS[tname]; only = sys.argv[2:]
t0 = time.perf_counter()
def lib(fn):
    F, names = ft.as_matrix(fn()); return Lib(tgt.diffmat(F), names, F)
ctphys = lambda: {**ft.tier_ct(), **ft.tier_phys()}
L = {"A": lib(ft.tier_a), "B": lib(ft.tier_b), "C": lib(ft.tier_c), "X": lib(ctphys), "T": lib(ft.tier_text)}
LIBS = {id(v): v for v in L.values()}
print(tname, "dim", tgt.dim, {k: len(v) for k, v in L.items()}, f"built in {time.perf_counter()-t0:.1f}s", flush=True)
def nsub(run):
    out = 1.0
    for g in set(run): out *= comb(len(L[g]), run.count(g))
    return out
chance = lambda run: nsub(run) * 13.0 ** -(tgt.dim - len(run))
go = lambda run, d: solve13([(L[g], None) for g in run], d, tgt.P)
rng = np.random.default_rng(20261202); tot = 0.0
for run in only:
    t1 = time.perf_counter(); ok = 0; NP = 3
    for _ in range(NP):
        pick = []
        for g in run:
            while True:
                c = int(rng.integers(len(L[g])))
                if (id(L[g]), c) not in pick: pick.append((id(L[g]), c)); break
        a = rng.integers(1, 13, size=len(run))
        d = sum(int(a[m]) * LIBS[lid].D13[c] for m, (lid, c) in enumerate(pick)) % 13
        ok += tuple(sorted(pick)) in go(run, d)
    NN = 5
    nullhits = sum(len(go(run, rng.integers(0, 13, size=tgt.dim))) for _ in range(NN))
    res = [describe(h, LIBS, tgt) for h in go(run, tgt.d)]
    tot += chance(run)
    print(f"{run:5s} subsets {nsub(run):.3g} chance/world {chance(run):.2g} | planted {ok}/{NP} | null hits {nullhits}/{NN} worlds"
          f" | REAL hits {len(res)} injective {sum(1 for h in res if h.get('injective'))} | {time.perf_counter()-t1:.1f}s", flush=True)
    for h in sorted(res, key=lambda h: (not h.get("injective", False), -int(h.get("distinct", "0/0").split("/")[0])))[:15]:
        print("      ", h, flush=True)
print(f"{tname}: sum of chance expectations per world {tot:.3f}; total {time.perf_counter()-t0:.1f}s")
