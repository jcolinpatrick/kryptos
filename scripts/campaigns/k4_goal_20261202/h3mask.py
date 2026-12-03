"""H3 mask: assume BOTH parity regularities are structural with the minimal classes
   plaintext class 1 = {A,B,C,H,K,R}, ciphertext class 1 = {K,L,M,N,O,P}  (everything else class 0).
Then at every position: class(P_i) = class(C_i) and par(P_i) = class + par(C_i) + par(i).
cells: '1e' {A,C,K}  '1o' {B,H,R}  '0e' {E,G,I,M,O,Q,S,U,W,Y}  '0o' {D,F,J,L,N,P,T,V,X,Z}"""
from k4base import CT, CRIB, POS, AZ
A = {c: i for i, c in enumerate(AZ)}

def cells(p1: str = "ABCHKR") -> dict[str, str]:
    p1 = set(p1)
    return {"1e": "".join(c for c in AZ if c in p1 and A[c] % 2 == 0), "1o": "".join(c for c in AZ if c in p1 and A[c] % 2 == 1),
            "0e": "".join(c for c in AZ if c not in p1 and A[c] % 2 == 0), "0o": "".join(c for c in AZ if c not in p1 and A[c] % 2 == 1)}

def mask(ct: str = CT, c1: str = "KLMNOP", p1: str = "ABCHKR") -> list[str]:
    cl = cells(p1); out = []
    for i, c in enumerate(ct):
        g = 1 if c in c1 else 0
        par = (g + A[c] + i) % 2
        out.append(cl[f"{g}{'eo'[par]}"])
    return out

def cellseq(text: str, p1: str = "ABCHKR") -> list[str]:
    """cell label of each letter of a plaintext (for planted controls)."""
    p1s = set(p1)
    return [f"{1 if c in p1s else 0}{'eo'[A[c] % 2]}" for c in text]

if __name__ == "__main__":
    m = mask()
    bad = [p for p in POS if CRIB[p] not in m[p]]
    print("crib consistency violations:", bad)
    from collections import Counter
    lab = {v: k for k, v in cells().items()}
    cnt = Counter(lab[x] for x in m)
    eng = {"1e": 11.8, "1o": 13.6, "0e": 45.2, "0o": 29.6}
    print("cell counts over 97 positions (H3) vs English expectation:")
    for k in ("1e", "1o", "0e", "0o"):
        print(f"   {k} {cells()[k]:11s} observed {cnt[k]:3d}   expected {eng[k]*0.97:5.1f}")
    for i in range(0, 97, 1):
        tag = CRIB.get(i, "")
        print(f"{i:3d} {CT[i]} {m[i]:10s} {tag}")
