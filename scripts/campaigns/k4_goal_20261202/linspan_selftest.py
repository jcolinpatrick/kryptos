import numpy as np, itertools
from linspan import *
rng = np.random.default_rng(1)
okc = 0; T = 12
for t in range(T):
    F = rng.integers(0, 26, size=(60, N)); S = rng.choice(60, 3, replace=False)
    a = rng.choice([u for u in range(1, 26) if u % 13], size=3)
    k = (a[:, None] * F[S]).sum(0) % 26; pi = rng.permutation(26)
    ct = "".join(AZ[(pi[NUMS["AZ"][CRIB[p]]] + k[p]) % 26] if p in CRIB else "A" for p in range(N))
    d = target(chain_pairs(ct, "AZ"))
    L = Lib(diffmat(F), [f"f{m}" for m in range(60)])
    hits = solve13([(L, None)] * 3, d)
    want = {f"f{m}" for m in S}
    got = [describe(h, {id(L): L}, d) for h in hits]
    okc += any(set(g["features"]) == want and g["mod2"] == "in-span" for g in got)
print(f"planted 3-of-60 controls recovered (mod 13 support + mod 2 in-span): {okc}/{T}")
# brute-force cross-check of the join on a small library, n=2 and n=3
F = rng.integers(0, 26, size=(14, N)); L = Lib(diffmat(F), [f"g{m}" for m in range(14)])
d = rng.integers(0, 13, size=11)
# make sure there is something to find: d = 3*D0 + 5*D4 + 7*D9 mod 13
d = (3 * L.D13[0] + 5 * L.D13[4] + 7 * L.D13[9]) % 13
for n in (1, 2, 3, 4):
    fast = {tuple(c for _, c in h) for h in solve13([(L, None)] * n, d)}
    slow = set()
    for S in itertools.combinations(range(len(L)), n):
        for a in itertools.product(range(1, 13), repeat=n):
            if not ((np.array(a) @ L.D13[list(S)] - d) % 13).any(): slow.add(S); break
    print(f"n={n}: fast {len(fast)} slow {len(slow)} equal {fast == slow}")
