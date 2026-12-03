"""Check the unverified solvekryptos.com candidate against the crib parity regularity.
This tests the CANDIDATE TEXT only as a hypothesis; it is not a verified plaintext."""
from k4base import *
from collections import defaultdict
cand = ("THECOMPASSROSEISHEREX" "EASTNORTHEAST" "THISISYOURPOSITIONX" "COMMISSION" "BERLINCLOCK" "WHICHISNORTHEASTOFHEREX")
assert len(cand) == 97, len(cand)
assert all(cand[p] == CRIB[p] for p in POS)
by = defaultdict(list)
for i, ch in enumerate(cand):
    by[ch].append((C[i] + i) % 2)
agree = tot = 0
for ch, v in sorted(by.items()):
    maj = max(v.count(0), v.count(1))
    print(ch, len(v), v, "consistent" if maj == len(v) else f"{len(v)-maj} off")
    tot += len(v) - 1; agree += maj - 1
print("independent checks:", tot, " satisfied-by-majority:", agree)
# keystream under AZ Vigenere for eyeballing
print("K_vig:", "".join(AZ[(C[i] - A[cand[i]]) % 26] for i in range(97)))
print("K_bea:", "".join(AZ[(C[i] + A[cand[i]]) % 26] for i in range(97)))
