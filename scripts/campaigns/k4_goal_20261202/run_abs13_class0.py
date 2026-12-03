"""Class-0-only variant of run_abs13: hypothesis "the letters {E,I,L,N,O,S,T} sit at their normal alphabet
places (pi = identity + const on them), so at the 15 crib slots holding those letters the standard key
K_i = C_i - P_i (Vigenere) or C_i + P_i (Beaufort) is the true key". Is K (mod 13) a combination of a few
simple features?  15 slots -> 14 consecutive difference equations; hash on the first 10, verify all 14.
Chance for a generic s-subset: 13^-(14-s).  (mod 2 the key equals position parity on these slots by construction.)
Nulls: the same test on random key values at the 15 slots."""
import sys, time, itertools
from math import comb
import numpy as np
import features as ft
from linspan2 import Lib, solve13
from k4base import CT, CRIB, POS, AZ, KA

NUM = {"AZ": {c: i for i, c in enumerate(AZ)}, "KA": {c: i for i, c in enumerate(KA)}}
CLASS0 = set("EILNOST")
SEL = [p for p in POS if CRIB[p] in CLASS0]
assert len(SEL) == 15, SEL
I = np.array(SEL[:-1]); J = np.array(SEL[1:]); NEQ = len(I); H = 10
def diff(F): return ((F[:, J] - F[:, I]) % 26).astype(np.int64)
ctphys = lambda: {**ft.tier_ct(), **ft.tier_phys()}
t0 = time.perf_counter()
raw = {}
for nm, fn in (("A", ft.tier_a), ("B", ft.tier_b), ("C", ft.tier_c), ("X", ctphys), ("T", ft.tier_text)):
    F, names = ft.as_matrix(fn()); D = diff(F)
    raw[nm] = (Lib(D[:, :H], names, F), D)
L = {k: v[0] for k, v in raw.items()}; FULL = {id(v[0]): v[1] for v in raw.values()}; LIBS = {id(v): v for v in L.values()}
print("class-0 slots", SEL, {k: len(v) for k, v in L.items()}, f"built {time.perf_counter()-t0:.1f}s", flush=True)
PH = 13 ** np.arange(H, dtype=np.int64)
def verify(hit, dfull):
    feats = [(LIBS[lid], c) for lid, c in hit]
    for pick in itertools.product(*[Lb.members[c][:4] for Lb, c in feats]):
        D = np.array([FULL[id(Lb)][m] for (Lb, _), m in zip(feats, pick)]) % 13
        for a in itertools.product(range(1, 13), repeat=len(pick)):
            if not ((np.array(a) @ D - dfull) % 13).any():
                return [Lb.allnames[m] for (Lb, _), m in zip(feats, pick)], a
    return None
RUNS = sys.argv[1:] or ["A", "AA", "AAA", "AAAA", "B", "BB", "BBB", "C", "CC", "CAA", "X", "XX", "XA", "XAA", "XXA", "XBB", "XC", "T", "TT", "TC", "TX", "TAA"]
rng = np.random.default_rng(31)
frames = []
for pn, cn in (("AZ", "AZ"), ("KA", "KA"), ("AZ", "KA"), ("KA", "AZ")):
    for mode in ("vig", "beau"):
        P = np.array([NUM[pn][CRIB[p]] for p in SEL]); C = np.array([NUM[cn][CT[p]] for p in SEL])
        K = (C - P) % 13 if mode == "vig" else (C + P) % 13
        frames.append((f"P:{pn} C:{cn} {mode}", (K[1:] - K[:-1]) % 13))
NNULL = 8
for n in range(NNULL):
    K = rng.integers(0, 13, size=15); frames.append((f"null{n}", (K[1:] - K[:-1]) % 13))
for run in RUNS:
    t1 = time.perf_counter()
    slots = [(L[g], None) for g in run]
    ok = 0
    for _ in range(2):
        pick = []
        for g in run:
            while True:
                c = int(rng.integers(len(L[g]))); m = L[g].members[c][0]
                if (g, m) not in pick: pick.append((g, m)); break
        a = rng.integers(1, 13, size=len(run))
        dfull = sum(int(a[n]) * raw[g][1][m] for n, (g, m) in enumerate(pick)) % 13
        hits = solve13(slots, dfull[:H], PH)
        ok += any(verify(h, dfull) for h in hits)
    out = []
    for name, dfull in frames:
        hits = solve13(slots, dfull[:H], PH)
        ver = [v for v in (verify(h, dfull) for h in list(hits)[:20000]) if v]
        out.append((name, len(hits), ver))
    nsub = 1.0
    for g in set(run): nsub *= comb(len(L[g]), run.count(g))
    real = out[:8]; nul = out[8:]
    print(f"{run:5s} subsets {nsub:.3g} expect/frame {nsub*12**len(run)/13**NEQ:.2g} | planted {ok}/2 | prefilter hits real {[o[1] for o in real]} null {[o[1] for o in nul]}"
          f" | VERIFIED real {[len(o[2]) for o in real]} null {[len(o[2]) for o in nul]} | {time.perf_counter()-t1:.1f}s", flush=True)
    for name, _, ver in real:
        for v in ver[:6]: print("     VERIFIED", name, v, flush=True)
print(f"total {time.perf_counter()-t0:.1f}s")
