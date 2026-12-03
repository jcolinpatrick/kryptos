"""F2 / F2b for every target: k_i = a*i + w[i mod p] (+ b*floor((i+phi)/m)), w unknown.
Union-find with offsets over Z26; 'cycles' = number of constraints actually tested."""
import sys, numpy as np
from targets import ALL as TARGETS, Target
from k4base import CT, CRIB, POS, AZ

def check(pairs, a, p, extra=None):
    parent = list(range(p)); off = [0] * p
    def find(x):
        if parent[x] == x: return x, 0
        r, o = find(parent[x]); parent[x] = r; off[x] = (off[x] + o) % 26
        return r, off[x]
    cycles = 0
    for i, j, d in pairs:
        need = (d - a * (j - i)) % 26
        if extra is not None: need = (need - (extra[j] - extra[i])) % 26
        (ri, oi), (rj, oj) = find(i % p), find(j % p)
        if ri == rj:
            cycles += 1
            if (oj - oi - need) % 26: return False, cycles
        else:
            parent[rj] = ri; off[rj] = (oi + need - oj) % 26
    return True, cycles

def sweep(pairs, pmax=60):
    return [(p, a, c) for p in range(1, pmax + 1) for a in range(26) for ok, c in [check(pairs, a, p)] if ok]

def null_target(kind, rng):
    ct = list(CT)
    for p in POS: ct[p] = AZ[int(rng.integers(26))]
    return Target(kind, "AZ", "".join(ct))

rng = np.random.default_rng(5)
for name, tgt in TARGETS.items():
    res = sweep(tgt.pairs)
    by = {c: sum(1 for r in res if r[2] == c) for c in sorted({r[2] for r in res})}
    agg = {}
    for t in range(200):
        for r in sweep(null_target(tgt.kind, rng).pairs): agg[r[2]] = agg.get(r[2], 0) + 1
    print(f"{name}: F2 consistent by tested-cycles {by}; with >=2 cycles: {[r for r in res if r[2] >= 2]}")
    print(f"     null mean by cycles (200 worlds): { {c: round(v / 200, 2) for c, v in sorted(agg.items())} }")
    if "--f2b" in sys.argv:
        best = []
        for p in range(1, 27):
            for m in range(2, 49):
                for phi in range(m):
                    ex = [((i + phi) // m) for i in range(97)]
                    for b in range(1, 26):
                        exb = [b * x for x in ex]
                        for a in range(26):
                            ok, cyc = check(tgt.pairs, a, p, exb)
                            if ok and cyc >= 4: best.append((p, m, phi, b, a, cyc))
        print(f"     F2b survivors with >=4 tested cycles: {len(best)} {best[:10]}")
