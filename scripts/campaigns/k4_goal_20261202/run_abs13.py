"""Z13 component of the crib key under KNOWN alphabets (frames AZ/KA on each side; Vigenere C-P or Beaufort C+P).
Is K13_i = sum_m a_m*phi_m(i) + const (mod 13) for a few simple features? 24 equations -> 23 consecutive
differences. The join hashes the first 16 difference equations; hits are verified on all 23.
Chance for a generic s-subset: 13^-(23-s). The Z2 component is ignored here (it follows position parity + a class bit)."""
import sys, time, itertools
from math import comb
import numpy as np
import features as ft
from linspan2 import Lib, solve13
from k4base import CT, CRIB, POS, AZ, KA

NUM = {"AZ": {c: i for i, c in enumerate(AZ)}, "KA": {c: i for i, c in enumerate(KA)}}
I = np.array(POS[:-1]); J = np.array(POS[1:]); H = 16
def diff(F): return ((F[:, J] - F[:, I]) % 26).astype(np.int64)
ctphys = lambda: {**ft.tier_ct(), **ft.tier_phys()}
t0 = time.perf_counter()
raw = {}
for nm, fn in (("A", ft.tier_a), ("B", ft.tier_b), ("C", ft.tier_c), ("X", ctphys), ("T", ft.tier_text)):
    F, names = ft.as_matrix(fn()); D = diff(F)
    raw[nm] = (Lib(D[:, :H], names, F), D)
L = {k: v[0] for k, v in raw.items()}; FULL = {id(v[0]): v[1] for v in raw.values()}; LIBS = {id(v): v for v in L.values()}
print({k: len(v) for k, v in L.items()}, f"built {time.perf_counter()-t0:.1f}s", flush=True)
P16 = 13 ** np.arange(H, dtype=np.int64)
def verify(hit, dfull):
    """does some member choice + nonzero coefficients satisfy all 23 equations mod 13?"""
    feats = [(LIBS[lid], c) for lid, c in hit]
    for pick in itertools.product(*[Lb.members[c][:4] for Lb, c in feats]):
        D = np.array([FULL[id(Lb)][m] for (Lb, _), m in zip(feats, pick)]) % 13
        for a in itertools.product(range(1, 13), repeat=len(pick)):
            if not ((np.array(a) @ D - dfull) % 13).any():
                return [Lb.allnames[m] for (Lb, _), m in zip(feats, pick)], a
    return None
RUNS = sys.argv[1:] or ["A", "AA", "AAA", "AAAA", "B", "BB", "BBB", "C", "CC", "CAA", "X", "XX", "XXX", "XA", "XAA", "XXA", "XBB", "XC", "XXB", "T", "TT", "TC", "TX", "TAA"]
rng = np.random.default_rng(3)
frames = []
for pn in ("AZ", "KA"):
    for cn in ("AZ", "KA"):
        for mode in ("vig", "beau"):
            P = np.array([NUM[pn][CRIB[p]] for p in POS]); C = np.array([NUM[cn][CT[p]] for p in POS])
            K = (C - P) % 13 if mode == "vig" else (C + P) % 13
            frames.append((f"P:{pn} C:{cn} {mode}", (K[1:] - K[:-1]) % 13))
for run in RUNS:
    t1 = time.perf_counter()
    slots = [(L[g], None) for g in run]
    # planted control in the full 23-dim space
    ok = 0
    for _ in range(2):
        pick = []
        for g in run:
            while True:
                c = int(rng.integers(len(L[g]))); m = L[g].members[c][0]
                if (g, m) not in pick: pick.append((g, m)); break
        a = rng.integers(1, 13, size=len(run))
        dfull = sum(int(a[n]) * raw[g][1][m] for n, (g, m) in enumerate(pick)) % 13
        hits = solve13(slots, dfull[:H], P16)
        ok += any(verify(h, dfull) for h in hits)
    out = []
    for name, dfull in frames:
        hits = solve13(slots, dfull[:H], P16)
        ver = [v for v in (verify(h, dfull) for h in hits) if v]
        out.append((name, len(hits), ver))
    nsub = 1.0
    for g in set(run): nsub *= comb(len(L[g]), run.count(g))
    print(f"{run:5s} subsets {nsub:.3g} | planted {ok}/2 | 16-eq prefilter hits per frame {[o[1] for o in out]} | verified {sum(len(o[2]) for o in out)} | {time.perf_counter()-t1:.1f}s", flush=True)
    for name, _, ver in out:
        for v in ver: print("     VERIFIED", name, v, flush=True)
print(f"total {time.perf_counter()-t0:.1f}s")
