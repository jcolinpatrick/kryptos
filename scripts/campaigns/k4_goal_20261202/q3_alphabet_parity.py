"""Which keyword-mixed alphabets reproduce the crib parity classes?
Classes (from par(C_i+i)): odd {A,C,K,L,N,T}, even {B,E,H,I,O,R,S}.
Model M with pi(P) = index of P in a keyed alphabet (any rotation: parity flips with odd rotation,
so both colourings accepted). Also tested: reversed alphabet, and 'transposed' keyed alphabets
(keyword-columnar, read by columns in key order), the ACA K3/K4 construction.
Chance rate per alphabet: 2 * 2^-13 = 1/4096."""
import sys
from k4base import AZ
ODD, EVEN = set("ACKLNT"), set("BEHIORS")

def keyed(word):
    seen = []
    for ch in word.upper():
        if ch.isalpha() and ch not in seen: seen.append(ch)
    return "".join(seen) + "".join(c for c in AZ if c not in seen)

def transposed(word):
    base = keyed(word); kw = []
    for ch in word.upper():
        if ch.isalpha() and ch not in kw: kw.append(ch)
    w = len(kw)
    if w < 2: return None
    rows = [base[i:i+w] for i in range(0, 26, w)]
    order = sorted(range(w), key=lambda c: kw[c])
    return "".join(r[c] for c in order for r in rows if c < len(r))

def fits(alpha):
    par = {ch: i % 2 for i, ch in enumerate(alpha)}
    a = {par[c] for c in ODD}; b = {par[c] for c in EVEN}
    return len(a) == 1 and len(b) == 1 and a != b

def scan(path, label):
    n = h = 0; hits = []
    for line in open(path, errors="ignore"):
        w = "".join(ch for ch in line.strip().upper() if ch.isalpha())
        if len(w) < 3: continue
        n += 1
        for kind, alpha in (("keyed", keyed(w)), ("keyed_rev", keyed(w)[::-1]), ("transposed", transposed(w))):
            if alpha and len(alpha) == 26 and fits(alpha):
                h += 1; hits.append((w, kind, alpha))
    print(f"{label}: {n} words, {3*n} alphabets, hits {h}, expected by chance {3*n/4096:.2f}")
    return hits

for f in ("thematic_keywords.txt", "thematic_keywords_v2.txt", "quagmire3_keywords_oranchak.txt", "quagmire4_keywords_oranchak.txt"):
    hs = scan("/home/cpatrick/kryptos/wordlists/" + f, f)
    for h in hs[:40]: print("   ", h)
hs = scan("/home/cpatrick/kryptos/wordlists/english.txt", "english.txt")
print("   sample:", [h[0] for h in hs[:60]])
for name, alpha in (("AZ", AZ), ("KA", "KRYPTOSABCDEFGHIJLMNQUVWXZ"), ("KA_rev", "KRYPTOSABCDEFGHIJLMNQUVWXZ"[::-1])):
    print(name, fits(alpha))
