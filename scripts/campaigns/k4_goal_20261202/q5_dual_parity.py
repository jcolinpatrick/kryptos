"""Dual parity check. Primal (published): par(C_i + i) is a function of the plaintext letter.
Dual (new here?): par(P_i + i) is a function of the ciphertext letter.
Joint: b_i = par(C_i - P_i + i) is constant on each connected component of the bipartite graph
(plaintext letter) -- (ciphertext letter) over the 24 crib positions.
Nulls: (A) uniform random letters at the 24 crib slots; (B) K4's 97 letters shuffled."""
import numpy as np
from k4base import CT, CRIB, POS, AZ
A = {c: i for i, c in enumerate(AZ)}
P = np.array([A[CRIB[p]] for p in POS]); I = np.array(POS)
def checks(Cv):
    """returns (primal_ok, dual_ok, n_components) for cipher values Cv at the 24 crib slots."""
    prim = {}; dual = {}
    pok = dok = True
    for n in range(24):
        a = (Cv[n] + I[n]) % 2; b = (P[n] + I[n]) % 2
        if prim.setdefault(P[n], a) != a: pok = False
        if dual.setdefault(Cv[n], b) != b: dok = False
    return pok, dok
real = np.array([A[CT[p]] for p in POS])
print("REAL primal, dual:", checks(real))
# detail
g = {}
for n in range(24):
    g.setdefault(CT[POS[n]], []).append((POS[n], CRIB[POS[n]], int((P[n] + I[n]) % 2)))
for k, v in sorted(g.items()):
    if len(v) > 1: print("  cipher", k, v)
# components and class bit
par = lambda x: x % 2
parent = {}
def find(x):
    while parent.setdefault(x, x) != x: x = parent[x]
    return x
for n in range(24):
    a, b = find(("p", CRIB[POS[n]])), find(("c", CT[POS[n]]))
    if a != b: parent[a] = b
comp = {}
for n in range(24):
    comp.setdefault(find(("p", CRIB[POS[n]])), []).append((POS[n], CRIB[POS[n]], CT[POS[n]], int((real[n] - P[n] + I[n]) % 2)))
print("components:", len(comp))
for k, v in comp.items():
    print("  b values", sorted({x[3] for x in v}), "plain", sorted({x[1] for x in v}), "cipher", sorted({x[2] for x in v}))
rng = np.random.default_rng(5)
T = 4_000_000
cp = cd = cj = 0
B = 200_000
for s in range(0, T, B):
    Cv = rng.integers(0, 26, size=(B, 24))
    # vectorised primal
    a = (Cv + I) % 2
    pok = np.ones(B, dtype=bool)
    letters = {}
    for n in range(24): letters.setdefault(P[n], []).append(n)
    for L, idx in letters.items():
        for m in idx[1:]: pok &= a[:, m] == a[:, idx[0]]
    q = (P + I) % 2
    dok = np.ones(B, dtype=bool)
    for m in range(24):
        for n in range(m + 1, 24):
            if q[m] != q[n]: dok &= Cv[:, m] != Cv[:, n]
    cp += pok.sum(); cd += dok.sum(); cj += (pok & dok).sum()
print(f"NULL A (uniform letters), {T} trials: primal {cp} (1 in {T/max(cp,1):.0f}), dual {cd} (1 in {T/max(cd,1):.0f}), joint {cj} (1 in {T/max(cj,1):.0f})")
ctv = np.array([A[c] for c in CT]); cp = cd = cj = 0; T2 = 4_000_000
for s in range(0, T2, B):
    perm = np.argsort(rng.random((B, 97)), axis=1)[:, :24]
    Cv = ctv[perm]
    a = (Cv + I) % 2
    pok = np.ones(B, dtype=bool)
    for L, idx in letters.items():
        for m in idx[1:]: pok &= a[:, m] == a[:, idx[0]]
    dok = np.ones(B, dtype=bool)
    for m in range(24):
        for n in range(m + 1, 24):
            if q[m] != q[n]: dok &= Cv[:, m] != Cv[:, n]
    cp += pok.sum(); cd += dok.sum(); cj += (pok & dok).sum()
print(f"NULL B (K4 letters shuffled), {T2} trials: primal {cp} (1 in {T2/max(cp,1):.0f}), dual {cd} (1 in {T2/max(cd,1):.0f}), joint {cj} (1 in {T2/max(cj,1):.0f})")
