"""Shared constants for the 2026-12-02 goal session (verified against the kernel at import)."""
import sys
sys.path.insert(0, "/home/cpatrick/kryptos/src")
from kryptos.kernel.constants import CT as _CT, CRIB_DICT as _CD

CT = _CT
N = len(CT)
CRIB = dict(sorted(_CD.items()))          # 0-indexed position -> plaintext letter
AZ = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
KA = "KRYPTOSABCDEFGHIJLMNQUVWXZ"
A = {c: i for i, c in enumerate(AZ)}
C = [A[c] for c in CT]
POS = sorted(CRIB)

def same_letter_pairs():
    """All (i, j, delta) with i<j, same crib plaintext letter; delta = C[j]-C[i] mod 26.
    Under ANY model C_i = pi(P_i) + k_i (pi a fixed substitution), delta = k_j - k_i."""
    out = []
    for a in range(len(POS)):
        for b in range(a + 1, len(POS)):
            i, j = POS[a], POS[b]
            if CRIB[i] == CRIB[j]:
                out.append((i, j, (C[j] - C[i]) % 26))
    return out

PAIRS = same_letter_pairs()

if __name__ == "__main__":
    assert N == 97
    print(CT)
    print("cribs:", "".join(CRIB[p] for p in POS), POS[0], POS[-1])
    for i, j, d in PAIRS:
        sd = d if d <= 13 else d - 26
        print(f"  {CRIB[i]} {i:2d}->{j:2d}  dpos={j-i:2d}  dk={d:2d} ({sd:+d})  parity_ok={(d-(j-i))%2==0}")
    print(len(PAIRS), "pairs")
