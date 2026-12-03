from k4base import *
from collections import Counter
import random
def ic(v):
    n=len(v); c=Counter(v); return sum(x*(x-1) for x in c.values())/(n*(n-1))
print("IC of (C - a*i) mod 26, whole text and per parity class")
for a in range(26):
    v=[(C[i]-a*i)%26 for i in range(N)]
    print(a, round(ic(v),4), "half-classes:", round(ic([x%13 for x in v]),4), "evens-only-ic", round(ic([x//2 for x in v]),4))
# null distribution of max IC over a
random.seed(1)
mx=[]
for t in range(2000):
    s=C[:]; random.shuffle(s)
    mx.append(max(ic([(s[i]-a*i)%26 for i in range(N)]) for a in range(26)))
mx.sort()
print("null max-IC over a: median %.4f  95%% %.4f  99%% %.4f"%(mx[1000],mx[1900],mx[1980]))
