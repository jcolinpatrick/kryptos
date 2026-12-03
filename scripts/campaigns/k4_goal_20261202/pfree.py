"""Alphabet-independent ("pi-free") keystream filter.

Model class: C_i = pi(P_i) + k_i (mod 26) or C_i = k_i - pi(P_i), pi ANY fixed map
(not necessarily a bijection). For two crib positions i<j with the same plaintext
letter, k_j - k_i = +/-(C_j - C_i). A candidate keystream is consistent with the
cribs under SOME pi iff all same-letter differences match.

Vectorised: candidates are rows of an integer array holding k at the 24 crib
positions (any integers; reduced mod 26 here).
"""
from __future__ import annotations
import numpy as np
from k4base import C, CRIB, POS, AZ

IDX = {p: n for n, p in enumerate(POS)}            # crib position -> column 0..23

def independent_pairs(cvals: list[int] | None = None) -> list[tuple[int, int, int]]:
    """Chain pairs (consecutive occurrences of each letter): 11 independent constraints.
    cvals: ciphertext values at POS (defaults to the real K4)."""
    cv = cvals if cvals is not None else [C[p] for p in POS]
    last: dict[str, int] = {}
    out = []
    for n, p in enumerate(POS):
        ch = CRIB[p]
        if ch in last:
            m = last[ch]
            out.append((m, n, (cv[n] - cv[m]) % 26))
        last[ch] = n
    return out

REAL_PAIRS = independent_pairs()

def survivors(K: np.ndarray, pairs=REAL_PAIRS, sign: int = +1) -> np.ndarray:
    """K: (B,24) int array of key values at POS. Returns boolean mask of rows
    consistent with all same-letter differences. sign=+1: C=pi(P)+k ; sign=-1: C=pi(P)-k
    (Beaufort-type C = k - pi(P) gives the same differences as sign=+1)."""
    ok = np.ones(K.shape[0], dtype=bool)
    for m, n, d in pairs:
        ok &= ((sign * (K[:, n] - K[:, m]) - d) % 26 == 0)
        if not ok.any():
            break
    return ok

def n_match(K: np.ndarray, pairs=REAL_PAIRS, sign: int = +1) -> np.ndarray:
    """Number of the 11 constraints satisfied per row (for near-miss ranking)."""
    s = np.zeros(K.shape[0], dtype=np.int16)
    for m, n, d in pairs:
        s += ((sign * (K[:, n] - K[:, m]) - d) % 26 == 0)
    return s

def planted_pairs(kvals: np.ndarray, rng: np.random.Generator):
    """Build a planted world: random pi (bijection), given key values at POS.
    Returns the pair list that world would show."""
    pi = rng.permutation(26)
    cv = [int((pi[AZ.index(CRIB[p])] + kvals[n]) % 26) for n, p in enumerate(POS)]
    return independent_pairs(cv)

def null_pairs(rng: np.random.Generator):
    """Matched null: uniformly random ciphertext letters at the crib positions."""
    cv = [int(x) for x in rng.integers(0, 26, size=len(POS))]
    return independent_pairs(cv)

if __name__ == "__main__":
    assert len(REAL_PAIRS) == 11
    # self-test 1: the true direct-frame Vigenere keystream (pi = identity) must survive
    kv = np.array([[(C[p] - AZ.index(CRIB[p])) % 26 for p in POS]])
    assert survivors(kv).all()
    # self-test 2: adding any pi-dependent offset keeps survival; a random stream fails
    rng = np.random.default_rng(7)
    pi = rng.permutation(26)
    k2 = np.array([[(C[p] - pi[AZ.index(CRIB[p])]) % 26 for p in POS]])
    assert survivors(k2).all()
    R = rng.integers(0, 26, size=(200000, 24))
    assert survivors(R).sum() == 0
    # self-test 3: planted world recovered
    kplant = rng.integers(0, 26, size=24)
    pp = planted_pairs(kplant, rng)
    assert survivors(kplant[None, :], pp).all()
    print("pfree self-tests PASS; pairs:", [(POS[m], POS[n], d) for m, n, d in REAL_PAIRS])
