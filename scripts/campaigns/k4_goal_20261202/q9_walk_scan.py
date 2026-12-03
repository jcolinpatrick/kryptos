"""Unit-step key walk, exact scan over candidate alphabets.

PRIMAL: p_sigma(C_i) = pi(P_i) + k_i, k_{i+1} - k_i in {+1,-1}; sigma from a candidate list, pi ANY injective map.
DUAL:   s(C_i) = p_pi(P_i) + k_i, same walk; pi from the list, sigma^{-1} ANY injective map.
SAME:   p(C_i) = p(P_i) + k_i with one alphabet on both sides: all 22 in-crib steps must be +/-1.
Unknowns: 12 steps inside crib 1 (21..33), 10 inside crib 2 (63..73), and M = k_63 - k_33 (30 steps: even, |M| <= 30).
"""
import sys, itertools, time
from collections import defaultdict
import numpy as np
from k4base import CT, CRIB, POS, AZ, KA

def walks(n):
    steps = np.array(list(itertools.product((1, -1), repeat=n)), dtype=np.int64)
    return np.concatenate([np.zeros((len(steps), 1), dtype=np.int64), np.cumsum(steps, axis=1)], axis=1)
S1 = walks(12)      # S1[w][t] = k_{21+t} - k_21
S2 = walks(10)      # S2[w][t] = k_{63+t} - k_63
MS = np.arange(-30, 31, 2)

# ---- primal tables
K1 = defaultdict(list)
for w in range(len(S1)):
    s = S1[w]; K1[((s[7] - s[3]) % 26, s[9] % 26, (s[10] - s[1]) % 26, (s[11] - s[2]) % 26, (s[12] - s[7]) % 26)].append(w)
K2 = defaultdict(list)
for w in range(len(S2)):
    s = S2[w]; K2[((s[7] - s[3]) % 26, (s[9] - s[6]) % 26)].append(w)
CL = [CT[p] for p in POS]; PL = [CRIB[p] for p in POS]

def primal(alpha: str):
    p = {c: i for i, c in enumerate(alpha)}
    e = (p["S"] - p["R"]) % 26
    w1s = K1.get(((p["R"] - p["V"]) % 26, (p["G"] - p["F"]) % 26, (p["K"] - p["L"]) % 26, e, e))
    if not w1s: return []
    w2s = K2.get(((p["Z"] - p["V"]) % 26, (p["P"] - p["M"]) % 26))
    if not w2s: return []
    out = []
    for w1 in w1s:
        a = S1[w1]
        for w2 in w2s:
            b = S2[w2]
            for M in MS:
                if ((a[12] - a[9]) + M + b[1] - (p["Y"] - p["G"])) % 26: continue
                if ((a[12] - a[6]) + M + b[2]) % 26: continue
                if ((a[12] - a[4]) + M + b[5] - (p["T"] - p["Q"])) % 26: continue
                if ((a[12] - a[5]) + M + b[8] - (p["F"] - p["Q"])) % 26: continue
                k = list(a) + [a[12] + M + x for x in b]
                pi = {}
                for n in range(24): pi.setdefault(PL[n], set()).add((p[CL[n]] - k[n]) % 26)
                cons = all(len(v) == 1 for v in pi.values()); vals = {next(iter(v)) for v in pi.values()}
                out.append((int(M), [int(x) for x in k], cons and len(vals) == 13, {x: next(iter(v)) for x, v in pi.items()}))
    return out

# ---- dual tables: pi known (positions q), sigma^{-1} free
D1 = defaultdict(list)
for w in range(len(S1)):
    s = S1[w]; D1[((s[5] - s[4]) % 26, (s[7] - s[2]) % 26, (s[12] - s[11]) % 26)].append(w)
D2 = defaultdict(list)
for w in range(len(S2)):
    s = S2[w]; D2[((s[5] - s[4]) % 26, (s[9] - s[2]) % 26)].append(w)

def dual(alpha: str):
    q = {c: i for i, c in enumerate(alpha)}
    st = (q["S"] - q["T"]) % 26
    w1s = D1.get(((q["N"] - q["O"]) % 26, st, st))
    if not w1s: return []
    w2s = D2.get(((q["I"] - q["N"]) % 26, (q["R"] - q["C"]) % 26))
    if not w2s: return []
    out = []
    for w1 in w1s:
        a = S1[w1]
        for w2 in w2s:
            b = S2[w2]
            for M in MS:
                if ((a[12] - a[8]) + M + b[0] - (q["H"] - q["B"])) % 26: continue          # N: 29 -> 63
                if ((a[12] - a[6]) + M + b[2]) % 26: continue                               # P: 27 -> 65
                if ((a[12] - a[3]) + M + b[3] - (q["T"] - q["L"])) % 26: continue          # V: 24 -> 66
                if ((a[12] - a[0]) + M + b[8] - (q["E"] - q["O"])) % 26: continue          # F: 21 -> 71
                if ((a[12] - a[10]) + M + b[10] - (q["A"] - q["K"])) % 26: continue        # K: 31 -> 73
                k = list(a) + [a[12] + M + x for x in b]
                sg = {}
                for n in range(24): sg.setdefault(CL[n], set()).add((q[PL[n]] + k[n]) % 26)
                cons = all(len(v) == 1 for v in sg.values()); vals = {next(iter(v)) for v in sg.values()}
                out.append((int(M), [int(x) for x in k], cons and len(vals) == 14, {x: next(iter(v)) for x, v in sg.items()}))
    return out

def same(alpha: str) -> int:
    """number of in-crib steps that are +/-1 when one alphabet is used on both sides (max 22)."""
    p = {c: i for i, c in enumerate(alpha)}
    k = [(p[CL[n]] - p[PL[n]]) % 26 for n in range(24)]
    return sum(1 for n in range(23) if POS[n + 1] == POS[n] + 1 and (k[n + 1] - k[n]) % 26 in (1, 25))

def constructions(word: str) -> dict[str, str]:
    kw = []
    for ch in word.upper():
        if "A" <= ch <= "Z" and ch not in kw: kw.append(ch)
    if len(kw) < 2: return {}
    rest = [c for c in AZ if c not in kw]
    base = "".join(kw + rest); out = {"keyed": base, "keyed_restrev": "".join(kw + rest[::-1])}
    w = len(kw); rows = [base[i:i + w] for i in range(0, 26, w)]
    order = sorted(range(w), key=lambda c: kw[c])
    t = "".join(r[c] for c in order for r in rows if c < len(r))
    if len(t) == 26: out["transposed"] = t
    return out

if __name__ == "__main__":
    t0 = time.perf_counter()
    rng = np.random.default_rng(1)
    # chance rate on random alphabets
    R = 300_000; hp = hd = 0; best_same = 0
    for _ in range(R):
        a = "".join(AZ[i] for i in rng.permutation(26))
        hp += any(x[2] for x in primal(a)); hd += any(x[2] for x in dual(a)); best_same = max(best_same, same(a))
    print(f"random alphabets ({R}): primal-injective hits {hp}, dual-injective hits {hd}, best same-alphabet steps {best_same}/22  [{time.perf_counter()-t0:.0f}s]", flush=True)
    # planted controls: random sigma, random walk, random pi -> construct ciphertext? (CT is fixed; instead verify a constructed sigma)
    for name, a in (("AZ", AZ), ("KA", KA)):
        print(name, "primal", [(x[0], x[2]) for x in primal(a)][:5], "dual", [(x[0], x[2]) for x in dual(a)][:5], "same-steps", same(a))
    seen = set(); n = 0; hits = []
    files = sys.argv[1:] or ["/home/cpatrick/kryptos/wordlists/thematic_keywords.txt", "/home/cpatrick/kryptos/wordlists/thematic_keywords_v2.txt",
                             "/home/cpatrick/kryptos/wordlists/quagmire3_keywords_oranchak.txt", "/home/cpatrick/kryptos/wordlists/quagmire4_keywords_oranchak.txt",
                             "/home/cpatrick/kryptos/wordlists/english.txt"]
    best = (0, None)
    for f in files:
        for line in open(f, errors="ignore"):
            w = "".join(ch for ch in line.strip().upper() if "A" <= ch <= "Z")
            for cn, a in constructions(w).items():
                if a in seen: continue
                seen.add(a); n += 1
                for kind, fn in (("primal", primal), ("dual", dual)):
                    r = fn(a)
                    if r: hits.append((kind, w, cn, a, [(x[0], x[2]) for x in r], r[0]))
                s = same(a)
                if s > best[0]: best = (s, (w, cn, a))
        print(f"after {f.split('/')[-1]}: {n} distinct alphabets, raw hits {len(hits)}, injective hits {sum(1 for h in hits if any(i for _, i in h[4]))}, best same-alphabet steps {best}  [{time.perf_counter()-t0:.0f}s]", flush=True)
    for h in hits[:60]:
        print("  ", h[0], h[1], h[2], h[3], h[4][:4])
        if any(i for _, i in h[4]): print("      INJECTIVE: key", h[5][1], "alphabet map", h[5][3])
