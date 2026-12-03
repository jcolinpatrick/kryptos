"""Family F2: k_i = a*i + w[i mod p] (per-letter progression + periodic word), ANY alphabet.
Also F2b: k_i = a*i + b*floor(i/m) + w[i mod p].
Consistency by union-find with offsets over Z26. 'cycles' = number of redundant
(i.e. actually tested) constraints; chance of passing ~ 26^-cycles."""
import itertools, numpy as np
from k4base import POS
from pfree import REAL_PAIRS, null_pairs

def check(pairs, a, p, extra=None):
    parent = list(range(p)); off = [0]*p          # value[x] = value[root] + off[x]
    def find(x):
        if parent[x] == x: return x, 0
        r, o = find(parent[x]); parent[x] = r; off[x] = (off[x] + o) % 26
        return r, off[x]
    cycles = 0
    for m, n, d in pairs:
        i, j = POS[m], POS[n]
        need = (d - a*(j - i)) % 26
        if extra is not None:
            need = (need - (extra[j] - extra[i])) % 26
        (ri, oi), (rj, oj) = find(i % p), find(j % p)
        if ri == rj:
            cycles += 1
            if (oj - oi - need) % 26: return False, cycles
        else:
            parent[rj] = ri; off[rj] = (oi + need - oj) % 26
    return True, cycles

def sweep(pairs, pmax=60):
    out = []
    for p in range(1, pmax + 1):
        for a in range(26):
            ok, cyc = check(pairs, a, p)
            if ok: out.append((p, a, cyc))
    return out

if __name__ == "__main__":
    res = sweep(REAL_PAIRS)
    print("REAL: consistent (p, a, tested-cycles) with cycles>=2:")
    print([r for r in res if r[2] >= 2])
    print("REAL: count by cycles:", {c: sum(1 for r in res if r[2] == c) for c in sorted({r[2] for r in res})})
    rng = np.random.default_rng(5)
    agg = {}
    for t in range(300):
        for r in sweep(null_pairs(rng)):
            agg[r[2]] = agg.get(r[2], 0) + 1
    print("NULL mean count by cycles over 300 worlds:", {c: round(v/300, 3) for c, v in sorted(agg.items())})
    # F2b: add a block-step term b*floor((i+phi)/m)
    best = []
    for p in range(1, 27):
        for m in range(2, 49):
            for phi in range(m):
                ex = [((i + phi)//m) for i in range(97)]
                for b in range(1, 26):
                    exb = [b*x for x in ex]
                    for a in range(26):
                        ok, cyc = check(REAL_PAIRS, a, p, exb)
                        if ok and cyc >= 4: best.append((p, m, phi, b, a, cyc))
    print("F2b REAL survivors with >=4 tested cycles:", len(best), best[:20])
