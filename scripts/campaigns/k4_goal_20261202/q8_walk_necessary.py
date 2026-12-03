"""Pairwise necessary conditions for a +/-1-step key walk in model M (C = pi(P) + k, AZ cipher numbering):
for same-letter pairs at gap g: |d| <= g and d = g (mod 2). How many of the 11 pairs satisfy this, and how
likely is 11/11 under random crib ciphertext letters? Also the threshold-free statistic sum|d|."""
import numpy as np
from targets import ALL as T, Target
from k4base import CT, POS, AZ
rng = np.random.default_rng(8)
def stats(t):
    d = np.where(t.d > 13, t.d - 26, t.d); g = t.J - t.I
    ok = (np.abs(d) <= g) & ((d - g) % 2 == 0)
    return int(ok.sum()), int(np.abs(d).sum()), list(zip(g.tolist(), d.tolist()))
for name in ("M_AZ", "M_KA", "D_AZ", "D_KA"):
    n, s, det = stats(T[name]); print(name, "pairs satisfying walk-necessary:", n, "/", T[name].dim, " sum|d| =", s, det)
# null for M_AZ: random letters at crib slots
t = T["M_AZ"]; g = t.J - t.I
idx = {p: n for n, p in enumerate(POS)}
ii = np.array([idx[a] for a in t.I]); jj = np.array([idx[b] for b in t.J])
N = 20_000_000; cnt = 0; cs = 0; cpar = 0
obs_s = stats(t)[1]
for s0 in range(0, N, 2_000_000):
    Cv = rng.integers(0, 26, size=(2_000_000, 24))
    d = (Cv[:, jj] - Cv[:, ii]) % 26; d = np.where(d > 13, d - 26, d)
    par = ((d - g) % 2 == 0).all(axis=1)
    ok = par & (np.abs(d) <= g).all(axis=1)
    cnt += ok.sum(); cpar += par.sum(); cs += (np.abs(d).sum(axis=1) <= obs_s).sum()
print(f"NULL (uniform letters, {N} trials): all-11 walk-necessary {cnt} (1 in {N/max(cnt,1):.0f}); parity only {cpar} (1 in {N/cpar:.0f}); sum|d| <= {obs_s}: {cs} (p = {cs/N:.5f})")
