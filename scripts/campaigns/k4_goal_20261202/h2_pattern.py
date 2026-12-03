"""H2: both parity regularities are structural, i.e. for ALL 97 positions
   (P) par(C_i + i) = f(P_i)      (D) par(P_i + i) = g(C_i).
Then b_i = par(C_i + P_i + i) = F(P_i) = G(C_i): a class bit shared by plaintext and ciphertext letter.
From the cribs: F=1 for {A,B,C,H,K,R}, F=0 for {E,I,L,N,O,S,T};  G=1 for {K,L,M,N,P}, G=0 for {F,G,Q,R,S,T,V,Y,Z}.
At each position the plaintext letter must satisfy F(P_i) = G(C_i) and par(P_i) = G(C_i) + par(C_i) + par(i).
This module builds the per-position candidate sets."""
from k4base import CT, CRIB, POS, AZ
A = {c: i for i, c in enumerate(AZ)}
F1, F0 = set("ABCHKR"), set("EILNOST")
G1, G0 = set("KLMNP"), set("FGQRSTVYZ")
UNK_P = [c for c in AZ if c not in F1 | F0]          # 13 plaintext letters with unknown class
UNK_C = [c for c in AZ if c not in G1 | G0]          # 12 ciphertext letters with unknown class

def cand(i: int, gbit: int, wild: bool = True) -> str:
    """candidate plaintext letters at position i if the class bit of C_i is gbit."""
    par = (gbit + A[CT[i]] + i) % 2
    base = (F1 if gbit else F0)
    out = [c for c in AZ if A[c] % 2 == par and (c in base or (wild and c in UNK_P))]
    return "".join(out)

if __name__ == "__main__":
    known = sum(1 for c in CT if c in G1 | G0)
    print("positions with known class:", known, "of 97; unknown-class cipher letters:", "".join(UNK_C))
    print("pos C  class  candidates (core | wildcards)")
    for i, c in enumerate(CT):
        if c in G1 | G0:
            g = 1 if c in G1 else 0
            core = cand(i, g, False); full = cand(i, g)
            tag = f"crib={CRIB[i]}" if i in CRIB else ""
            print(f"{i:3d} {c}  G={g}   {core:5s} | {''.join(x for x in full if x not in core):7s} {tag}")
        else:
            print(f"{i:3d} {c}  G=?   {cand(i,0,False):5s} or {cand(i,1,False):5s}")
    # class counts at non-crib known positions
    from collections import Counter
    cnt = Counter()
    for i, c in enumerate(CT):
        if i in CRIB or c not in G1 | G0: continue
        g = 1 if c in G1 else 0
        cnt[cand(i, g, False)] += 1
    print("non-crib known-class positions by core set:", dict(cnt))
