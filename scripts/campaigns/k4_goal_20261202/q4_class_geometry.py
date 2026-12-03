"""Do the crib parity classes follow a simple geometry of some alphabet laid in a grid?
f-classes: par(C_i+i):  odd {A,C,K,L,N,T}  even {B,E,H,I,O,R,S}
g-classes: par(C_i-P_i+i): 1 {A,B,C,H,K,R}  0 {E,I,L,N,O,S,T}
Test, for alphabets x widths: is the class a function of the column alone / row alone /
(r+c) parity / index parity? Report exact fits and one-exception fits, with a permutation null."""
import random
from k4base import AZ, KA
F = {**{c:1 for c in "ACKLNT"}, **{c:0 for c in "BEHIORS"}}
G = {**{c:1 for c in "ABCHKR"}, **{c:0 for c in "EILNOST"}}
def keyed(w):
    s=[]; [s.append(c) for c in w if c not in s]
    return "".join(s)+"".join(c for c in AZ if c not in s)
ALPHAS = {"AZ":AZ,"KA":KA,"AZrev":AZ[::-1],"KArev":KA[::-1],
          "PALIMPSEST":keyed("PALIMPSEST"),"ABSCISSA":keyed("ABSCISSA"),
          "BERLINCLOCK":keyed("BERLINCLOCK"),"EASTNORTHEAST":keyed("EASTNORTHEAST"),
          "SHADOW":keyed("SHADOW"),"LUCID":keyed("LUCID"),"ILLUSION":keyed("ILLUSION"),"IQLUSION":keyed("IQLUSION")}
def misfit(cls, key):
    """min letters to drop so that class is a function of key(letter)."""
    from collections import defaultdict
    d=defaultdict(lambda:[0,0])
    for ch,v in cls.items(): d[key(ch)][v]+=1
    return sum(min(a,b) for a,b in d.values()), len(d)
def tests(alpha, w):
    idx={c:i for i,c in enumerate(alpha)}
    yield "col", lambda ch: idx[ch]%w
    yield "row", lambda ch: idx[ch]//w
    yield "r+c par", lambda ch: (idx[ch]//w+idx[ch]%w)%2
def run(cls, label, verbose=True):
    best=[]
    for an,alpha in ALPHAS.items():
        for w in range(2,14):
            for tn,key in tests(alpha,w):
                m,k=misfit(cls,key)
                best.append((m,k,an,w,tn))
    best.sort()
    if verbose:
        print(label,"best fits (misfits, #groups, alphabet, width, rule):")
        for b in best[:8]: print("   ",b)
    return best
bf=run(F,"f"); bg=run(G,"g")
# null: random balanced 6/7 split of the same 13 letters
random.seed(3); letters=list(F)
cnt0=cnt1=0; T=400
def score(best): return min((m, k) for m,k,*_ in best if k<=4)   # few-group rules only
sf, sg = score(bf), score(bg)
print("observed min misfits with <=4 groups: f",sf," g",sg)
for t in range(T):
    random.shuffle(letters)
    cls={c:(1 if n<6 else 0) for n,c in enumerate(letters)}
    s=score(run(cls,"",False))
    cnt0+= s[0]<=sf[0]; cnt1+= s[0]<=sg[0]
print(f"null: P(min misfit <= f's) = {cnt0/T:.3f};  P(<= g's) = {cnt1/T:.3f}")
