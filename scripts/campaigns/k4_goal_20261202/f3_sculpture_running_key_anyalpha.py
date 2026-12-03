"""Family F3: running key from the sculpture's own verified texts, ANY plaintext alphabet.

Generalises kryptos e_crib_75 (31 verified texts x 832 fixed tableau conventions) to an arbitrary
plaintext-side alphabet, via the exact same-letter difference filter. Cipher component AZ or KA.
key_i = num(text[(o + d*i) mod L]) (stride d, cyclic), optionally cumulative-summed.
Parameter-free per configuration, so chance survival is 26^-11 each.
"""
import sys, time
import numpy as np
sys.path.insert(0, "/home/cpatrick/kryptos/scripts/crib_analysis")
from k4base import CT, CRIB, POS, AZ, KA, N
import e_crib_75_sculpture_running_key_verified as e75

P = np.array(POS)
NUM = {"AZ": {c: i for i, c in enumerate(AZ)}, "KA": {c: i for i, c in enumerate(KA)}}

def pairs_for(ct_at_pos, comp):
    """11 chain pairs with differences measured in the cipher component `comp` ('AZ' or 'KA')."""
    last, out = {}, []
    for n, p in enumerate(POS):
        ch = CRIB[p]
        if ch in last:
            m = last[ch]
            out.append((m, n, (NUM[comp][ct_at_pos[n]] - NUM[comp][ct_at_pos[m]]) % 26))
        last[ch] = n
    return out

def surv(K, pairs, sign):
    ok = np.ones(K.shape[0], dtype=bool)
    for m, n, d in pairs:
        ok &= ((sign * (K[:, n] - K[:, m]) - d) % 26 == 0)
    return ok

def configs(lib):
    """Yield (label, K matrix over all offsets)."""
    for name, raw in lib.items():
        txt = "".join(ch for ch in raw.upper() if ch.isalpha())
        for direction in ("fwd", "rev"):
            t = txt if direction == "fwd" else txt[::-1]
            L = len(t)
            for numname in ("AZ", "KA"):
                v = np.array([NUM[numname][c] for c in t], dtype=np.int64)
                o = np.arange(L)[:, None]
                for d in range(1, 41):
                    if L < 2: continue
                    idx_full = (o + d * np.arange(N)[None, :]) % L          # (L, 97)
                    full = v[idx_full]
                    yield (name, direction, numname, d, "plain"), full[:, P]
                    yield (name, direction, numname, d, "cumsum"), np.cumsum(full, axis=1)[:, P]

def run(lib, ct_at_pos, want=None):
    hits, tested = [], 0
    pr = {c: pairs_for(ct_at_pos, c) for c in ("AZ", "KA")}
    for label, K in configs(lib):
        for comp in ("AZ", "KA"):
            for sign in (1, -1):
                tested += K.shape[0]
                ok = surv(K, pr[comp], sign)
                for o in np.nonzero(ok)[0]:
                    hits.append(label + (int(o), comp, sign))
    return hits, tested

if __name__ == "__main__":
    t0 = time.perf_counter()
    lib = e75.build_library()
    print(len(lib), "texts; total letters", sum(len([c for c in v if c.isalpha()]) for v in lib.values()))
    rng = np.random.default_rng(20261202)
    real = [CT[p] for p in POS]
    # planted controls: random text/dir/numbering/stride/offset, random secret alphabet, AZ or KA component
    names = list(lib); found = 0; NPL = 12
    for t in range(NPL):
        name = names[rng.integers(len(names))]
        txt = "".join(ch for ch in lib[name].upper() if ch.isalpha())
        direction = ("fwd", "rev")[rng.integers(2)]; tt = txt if direction == "fwd" else txt[::-1]
        numname = ("AZ", "KA")[rng.integers(2)]; d = int(rng.integers(1, 41)); o = int(rng.integers(len(tt)))
        comp = ("AZ", "KA")[rng.integers(2)]; sign = (1, -1)[rng.integers(2)]
        pi = rng.permutation(26)
        k = [NUM[numname][tt[(o + d * p) % len(tt)]] for p in POS]
        comp_alpha = AZ if comp == "AZ" else KA
        planted = [comp_alpha[(pi[AZ.index(CRIB[p])] + sign * k[n]) % 26] for n, p in enumerate(POS)]
        sub = {name: lib[name]}
        hits, _ = run(sub, planted)
        found += (name, direction, numname, d, "plain", o, comp, sign) in hits
    print(f"planted controls recovered: {found}/{NPL}")
    nul = 0
    for t in range(3):
        fake = [AZ[x] for x in rng.integers(0, 26, size=24)]
        h, _ = run(lib, fake); nul += len(h)
    print("null survivors over 3 random-crib-ciphertext worlds:", nul)
    hits, tested = run(lib, real)
    print(f"REAL K4: tested {tested} configurations, survivors {len(hits)}")
    for h in hits[:40]: print("  ", h)
    print(f"elapsed {time.perf_counter()-t0:.1f}s")
