"""Family F1: key = alpha*row + beta*col (+ gamma*diag terms) on a grid, any substitution alphabet.

Text is laid into a grid of width w with `off` blank cells before the first letter.
Fill routes: row-major, boustrophedon (serpentine), column-major (w = number of rows),
column boustrophedon. Key at a cell is a linear function of its coordinates.
Exact pi-free test on the 11 same-letter differences; planted control and matched null.
"""
import itertools, sys, time
import numpy as np
from k4base import N, POS
from pfree import REAL_PAIRS, survivors, planted_pairs, null_pairs

P = np.array(POS)

def coords(w: int, off: int, route: str):
    """Return (r, c) arrays for all 97 positions."""
    j = np.arange(N) + off
    if route in ("row", "serp"):
        r, c = j // w, j % w
        if route == "serp":
            c = np.where(r % 2 == 1, w - 1 - c, c)
    else:  # column-major: w = number of rows
        c, r = j // w, j % w
        if route == "cserp":
            r = np.where(c % 2 == 1, w - 1 - r, r)
    return r, c

ROUTES = ("row", "serp", "col", "cserp")
AB = np.array(list(itertools.product(range(26), range(26))))      # (676, 2)

def family(pairs):
    hits, tested = [], 0
    for route in ROUTES:
        for w in range(2, 98):
            for off in range(w):
                r, c = coords(w, off, route)
                rp, cp = r[P], c[P]
                K = AB[:, :1] * rp[None, :] + AB[:, 1:] * cp[None, :]          # (676, 24)
                tested += K.shape[0]
                ok = survivors(K, pairs)
                for t in np.nonzero(ok)[0]:
                    hits.append((route, w, off, int(AB[t, 0]), int(AB[t, 1])))
    return hits, tested

if __name__ == "__main__":
    t0 = time.perf_counter()
    rng = np.random.default_rng(20261202)
    # planted controls: random route/w/off/alpha/beta with a random secret alphabet
    found = 0; NPL = 40
    for t in range(NPL):
        route = ROUTES[rng.integers(4)]; w = int(rng.integers(2, 98)); off = int(rng.integers(w))
        a, b = int(rng.integers(1, 26)), int(rng.integers(1, 26))
        r, c = coords(w, off, route)
        pp = planted_pairs((a * r[P] + b * c[P]) % 26, rng)
        hits, _ = family(pp)
        found += (route, w, off, a, b) in hits
    print(f"planted controls recovered: {found}/{NPL}")
    # matched null
    nul = []
    for t in range(40):
        h, _ = family(null_pairs(rng)); nul.append(len(h))
    print("null survivors per world (40 worlds):", sum(nul), "max", max(nul))
    hits, tested = family(REAL_PAIRS)
    # drop trivial degenerate hits (none expected)
    print(f"REAL K4: tested {tested} configurations, survivors {len(hits)}")
    for h in hits[:50]:
        print("  ", h)
    print(f"elapsed {time.perf_counter()-t0:.1f}s")
