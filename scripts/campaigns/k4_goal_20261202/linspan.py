"""Linear-span engine over Z26 = Z2 x Z13 for model M (any plaintext alphabet).

Question: are there feature sequences phi_m(i) and coefficients a_m with
    k_i = sum_m a_m * phi_m(i)   (mod 26)
satisfying all 11 same-letter key differences?  With D_m = phi_m(p_j) - phi_m(p_i) over the 11 pairs,
this is "target d lies in span{D_m}" mod 13 AND mod 2 (CRT). The mod-13 part is the discriminating one
(chance 13^-(11-s) for a generic s-subset) and is solved exactly by a meet-in-the-middle join on
base-13 encodings. Each mod-13 support is then annotated:
  mod2 = "in-span"  : d is also in the mod-2 span of the same features (full Z26 solution, 26^-(11-s))
  mod2 = "needs-alt": only with an extra parity-alternation term 13*i (true for real K4 by the
                      published parity regularity: d = position gap mod 2 on all 11 pairs)
"""
from __future__ import annotations
import itertools
import numpy as np
from k4base import CT, CRIB, POS, AZ, KA, N

NUMS = {"AZ": {c: i for i, c in enumerate(AZ)}, "KA": {c: i for i, c in enumerate(KA)}}
P13 = 13 ** np.arange(11, dtype=np.int64)

def chain_pairs(ct: str = CT, comp: str = "AZ", crib: dict = CRIB) -> list[tuple[int, int, int]]:
    last, out = {}, []
    for p in sorted(crib):
        ch = crib[p]
        if ch in last:
            q = last[ch]
            out.append((q, p, (NUMS[comp][ct[p]] - NUMS[comp][ct[q]]) % 26))
        last[ch] = p
    return out

REAL = {c: chain_pairs(CT, c) for c in ("AZ", "KA")}
PI = np.array([p[0] for p in REAL["AZ"]]); PJ = np.array([p[1] for p in REAL["AZ"]])
GAP2 = (PJ - PI) % 2

def target(pairs) -> np.ndarray:
    return np.array([p[2] for p in pairs], dtype=np.int64)

def diffmat(F: np.ndarray) -> np.ndarray:
    """F: (m, 97) integer features -> (m, 11) differences mod 26."""
    return ((F[:, PJ] - F[:, PI]) % 26).astype(np.int64)

def in_span(Dsub: np.ndarray, d: np.ndarray, p: int) -> bool:
    """Is d in the span of the rows of Dsub over GF(p)?"""
    A = np.concatenate([Dsub.T % p, (d % p)[:, None]], axis=1).astype(np.int64)   # (11, s+1)
    rows, cols = A.shape; r = 0
    for c in range(cols - 1):
        pr = next((x for x in range(r, rows) if A[x, c] % p), None)
        if pr is None: continue
        A[[r, pr]] = A[[pr, r]]
        A[r] = (A[r] * pow(int(A[r, c]), -1, p)) % p
        for x in range(rows):
            if x != r and A[x, c]:
                A[x] = (A[x] - A[x, c] * A[r]) % p
        r += 1
        if r == rows: break
    return not A[r:, cols - 1].any()

class Lib:
    """Feature library deduplicated by mod-13 projective class of the difference vector."""
    def __init__(self, D: np.ndarray, names: list[str], F: np.ndarray | None = None):
        self.F = F
        D13 = D % 13; cls = {}
        for m in range(D.shape[0]):
            v = D13[m]; nz = np.nonzero(v)[0]
            if nz.size == 0: continue
            key = tuple(int(x) for x in (v * pow(int(v[nz[0]]), -1, 13)) % 13)
            cls.setdefault(key, []).append(m)
        self.keys = list(cls)
        self.D13 = np.array(self.keys, dtype=np.int64).reshape(-1, 11)
        self.members = [cls[k] for k in self.keys]
        self.names = [names[ms[0]] + (f" (+{len(ms)-1} equiv)" if len(ms) > 1 else "") for ms in self.members]
        self.D26 = D; self.allnames = names
    def __len__(self): return len(self.keys)

def _side(sets: list[np.ndarray], D13s: list[np.ndarray], same: list[int]):
    """All sum_m a_m v_m, one v_m from each set, a in 1..12. `same[m]` = group id; within a group indices
    must be strictly increasing. Returns (vectors mod 13 (n,11), index tuples (n,k))."""
    if not sets:
        return np.zeros((1, 11), dtype=np.int64), np.zeros((1, 0), dtype=np.int64)
    V = np.zeros((1, 11), dtype=np.int64); I = np.zeros((1, 0), dtype=np.int64)
    a = np.arange(1, 13, dtype=np.int64)
    for m, (idx, D13) in enumerate(zip(sets, D13s)):
        nv, ni = [], []
        scaled = (a[:, None, None] * D13[idx][None, :, :]) % 13                # (12, f, 11)
        for t in range(V.shape[0]) if V.shape[0] < 64 else [None]:
            pass
        # cartesian product in chunks over existing partial sums
        f = len(idx)
        prev = [j for j in range(m) if same[j] == same[m]]
        CH = max(1, 4_000_000 // max(1, 12 * f))
        for s in range(0, V.shape[0], CH):
            Vc = V[s:s + CH]; Ic = I[s:s + CH]
            W = (Vc[:, None, None, :] + scaled[None, :, :, :]) % 13             # (c, 12, f, 11)
            J = np.broadcast_to(idx[None, None, :], (Vc.shape[0], 12, f))
            keep = np.ones((Vc.shape[0], 12, f), dtype=bool)
            if prev:
                keep &= (idx[None, None, :] > Ic[:, prev[-1]][:, None, None])
            W = W[keep]; Jk = J[keep]
            Irep = np.broadcast_to(Ic[:, None, None, :], (Vc.shape[0], 12, f, Ic.shape[1]))[keep]
            nv.append(W); ni.append(np.concatenate([Irep, Jk[:, None]], axis=1))
        V = np.concatenate(nv); I = np.concatenate(ni)
    return V, I

def solve13(slots: list[tuple[Lib, np.ndarray | None]], d: np.ndarray) -> set[tuple]:
    """Exact: all choices of one feature class per slot (classes from the same Lib object and same
    index-set in increasing order) such that d = sum a_m D_m mod 13 with all a_m nonzero.
    slots: list of (lib, index array or None for all). Returns a set of tuples of (slot lib id, class index)."""
    k = len(slots)
    idxs = [np.arange(len(L)) if ix is None else np.asarray(ix) for L, ix in slots]
    gid = []
    for m, (L, ix) in enumerate(slots):
        g = next((gid[j] for j in range(m) if slots[j][0] is L and len(idxs[j]) == len(idxs[m]) and (idxs[j] == idxs[m]).all()), m)
        gid.append(g)
    # choose the left/right split that minimises the larger side
    best = None
    for mask in range(1 << k):
        ls = [m for m in range(k) if mask >> m & 1]; rs = [m for m in range(k) if not mask >> m & 1]
        if not rs: continue
        size = lambda ms: float(np.prod([12.0 * len(idxs[m]) for m in ms])) if ms else 1.0
        cost = max(size(ls), size(rs))
        if best is None or cost < best[0]: best = (cost, ls, rs)
    left, right = best[1], best[2]
    LV, LI = _side([idxs[m] for m in left], [slots[m][0].D13 for m in left], [gid[m] for m in left])
    RV, RI = _side([idxs[m] for m in right], [slots[m][0].D13 for m in right], [gid[m] for m in right])
    Lc = LV @ P13; Rc = ((d % 13)[None, :] - RV) % 13 @ P13
    o = np.argsort(Lc, kind="stable"); Ls = Lc[o]
    lo = np.searchsorted(Ls, Rc, "left"); hi = np.searchsorted(Ls, Rc, "right")
    hits = set()
    for t in np.nonzero(hi > lo)[0]:
        for u in range(lo[t], hi[t]):
            choice = [None] * k
            for pos, m in enumerate(left): choice[m] = int(LI[o[u], pos])
            for pos, m in enumerate(right): choice[m] = int(RI[t, pos])
            # reject repeated class within a group (can arise across the left/right split)
            ok = True; seen = {}
            for m in range(k):
                key = (gid[m], choice[m])
                if key in seen: ok = False; break
                seen[key] = m
            if ok:
                hits.add(tuple(sorted((id(slots[m][0]), choice[m]) for m in range(k))))
    return hits

CPOS = np.array(POS)
CNUM = {c: np.array([NUMS[c][CT[p]] for p in POS]) for c in ("AZ", "KA")}
CLET = [CRIB[p] for p in POS]

def pi_values(k24: np.ndarray, comp: str) -> tuple[bool, bool, int]:
    """Given key values at the 24 crib positions: (consistent, injective, n_distinct) of pi = C - k."""
    pi = {}
    for n, ch in enumerate(CLET):
        pi.setdefault(ch, set()).add(int((CNUM[comp][n] - k24[n]) % 26))
    cons = all(len(v) == 1 for v in pi.values())
    vals = {next(iter(v)) for v in pi.values()}
    return cons, cons and len(vals) == len(pi), len(vals)

def describe(hit: tuple, libs: dict[int, Lib], d: np.ndarray, comp: str = "AZ", cap: int = 3) -> dict:
    """Coefficients relative to the named member features; mod-2 completion; injectivity of pi."""
    feats = [(libs[lid], c) for lid, c in hit]
    best = None
    for pick in itertools.product(*[L.members[c][:cap] for L, c in feats]):
        D = np.array([L.D26[m] for (L, _), m in zip(feats, pick)])
        a13 = next((a for a in itertools.product(range(1, 13), repeat=len(pick))
                    if not ((np.array(a) @ D - d) % 13).any()), None)
        if a13 is None: continue
        for alt in (0, 1):
            for a2 in itertools.product((0, 1), repeat=len(pick)):
                if ((np.array(a2) @ D + alt * GAP2 - d) % 2).any(): continue
                a26 = [(14 * x + 13 * y) % 26 for x, y in zip(a13, a2)]
                rec = {"features": [L.allnames[m] for (L, _), m in zip(feats, pick)], "coef26": a26,
                       "alt13i": alt, "mod2": "needs-alt" if alt else "in-span"}
                if all(L.F is not None for L, _ in feats):
                    k24 = sum(a * L.F[m][CPOS] for a, (L, _), m in zip(a26, feats, pick)) + 13 * alt * CPOS
                    cons, inj, nd = pi_values(k24 % 26, comp)
                    rec.update({"pi_consistent": cons, "pi_injective": inj, "pi_distinct": nd})
                score = (rec.get("pi_injective", False), rec.get("pi_distinct", 0), -alt)
                if best is None or score > best[0]: best = (score, rec)
    if best is None:
        return {"features": [L.names[c] for L, c in feats], "mod2": "none"}
    return best[1]
