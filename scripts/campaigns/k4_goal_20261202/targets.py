"""Exact key-difference targets from the cribs, for two model classes and two numberings each.

M (plaintext alphabet unknown):  comp(C_i) = pi(P_i) + k_i   -> same PLAINTEXT letter at i<j:  k_j - k_i = comp(C_j) - comp(C_i)
D (cipher alphabet unknown):     C_i = sigma(num(P_i) + k_i) -> same CIPHER letter at i<j:     k_j - k_i = num(P_i) - num(P_j)
(Beaufort-type sign variants are the same constraints with k -> -k.)
Each Target: pairs [(pos_i, pos_j, d)], and inj(k24) -> number of distinct implied alphabet values
(must equal `need` for a bijective alphabet)."""
from __future__ import annotations
import numpy as np
from k4base import CT, CRIB, POS, AZ, KA

NUMS = {"AZ": {c: i for i, c in enumerate(AZ)}, "KA": {c: i for i, c in enumerate(KA)}}

class Target:
    def __init__(self, kind: str, numbering: str, ct: str = CT, crib: dict = CRIB):
        self.kind, self.numbering, self.name = kind, numbering, f"{kind}_{numbering}"
        self.pos = sorted(crib); num = NUMS[numbering]
        self.pl = [crib[p] for p in self.pos]; self.cl = [ct[p] for p in self.pos]
        group = self.pl if kind == "M" else self.cl
        last, pairs = {}, []
        for n, p in enumerate(self.pos):
            g = group[n]
            if g in last:
                m = last[g]; q = self.pos[m]
                d = (num[ct[p]] - num[ct[q]]) if kind == "M" else (num[crib[q]] - num[crib[p]])
                pairs.append((q, p, d % 26))
            last[g] = n
        self.pairs = pairs
        self.I = np.array([a for a, _, _ in pairs]); self.J = np.array([b for _, b, _ in pairs])
        self.d = np.array([c for _, _, c in pairs], dtype=np.int64)
        self.dim = len(pairs); self.gap2 = (self.J - self.I) % 2
        self.P = 13 ** np.arange(self.dim, dtype=np.int64)
        self.group = group; self.need = len(set(group))
        self.val = np.array([num[c] for c in (self.cl if kind == "M" else self.pl)])
        self.cpos = np.array(self.pos)

    def implied(self, k24: np.ndarray) -> dict:
        """alphabet values implied by key values at the 24 crib positions (sets per group letter)."""
        out = {}
        v = (self.val - k24) % 26 if self.kind == "M" else (self.val + k24) % 26
        for n, g in enumerate(self.group):
            out.setdefault(g, set()).add(int(v[n]))
        return out

    def inj(self, k24: np.ndarray) -> tuple[bool, bool, int]:
        im = self.implied(k24)
        cons = all(len(s) == 1 for s in im.values())
        nd = len({next(iter(s)) for s in im.values()})
        return cons, cons and nd == self.need, nd

    def diffmat(self, F: np.ndarray) -> np.ndarray:
        return ((F[:, self.J] - F[:, self.I]) % 26).astype(np.int64)

ALL = {f"{k}_{n}": Target(k, n) for k in ("M", "D") for n in ("AZ", "KA")}

if __name__ == "__main__":
    for t in ALL.values():
        print(t.name, "pairs", t.dim, "need distinct", t.need, "parity d==gap:", int(((t.d % 2) == t.gap2).sum()), "/", t.dim)
        print("   ", [(a, b, int(c) if c <= 13 else int(c) - 26) for a, b, c in t.pairs])
