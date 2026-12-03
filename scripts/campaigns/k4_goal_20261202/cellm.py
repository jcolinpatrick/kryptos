"""Reduced-alphabet language test for 'structural parity' hypotheses (ciphertext-only).

If a parity regularity is structural, the ciphertext letter and its position fix a coarse SYMBOL of the
plaintext letter at all 97 positions (not only at the cribs). English, read through the same coarse map,
has strong sequential structure (all six vowels AEIOUY are even letters). So the predicted symbol sequence
at the 73 non-crib positions must look like English-in-symbols, and must NOT if the hypothesis is false.

  n-gram model: Witten-Bell interpolated, trained on the first 80% of six vetted English books;
  statistic: log2-likelihood of the 73 non-crib symbols (crib symbols serve as context);
  null: the 73 non-crib ciphertext letters shuffled over the 73 non-crib positions;
  positive control: 97-letter windows of held-out English mapped by the true map, scored on the same 73 positions.
"""
from __future__ import annotations
import re
import numpy as np
from k4base import CT, CRIB, POS, AZ

CORP = "/data/cryptolab_k4_class_screens_20261004/corpus/"
BOOKS = ["pg145.txt", "pg16389.txt", "pg54.txt", "pg1661.txt", "pg242.txt", "Carter_Tomb.txt"]
A = {c: i for i, c in enumerate(AZ)}
CTN = np.array([A[c] for c in CT], dtype=np.int64)
NONCRIB = np.array([i for i in range(97) if i not in CRIB]); CRIBPOS = np.array(POS)
SCORED = np.zeros(97, dtype=bool); SCORED[NONCRIB] = True

def load(fn: str) -> np.ndarray:
    t = open(CORP + fn, encoding="utf-8", errors="ignore").read()
    m1 = re.search(r"\*\*\* ?START OF.*?\*\*\*", t); m2 = re.search(r"\*\*\* ?END OF", t)
    if m1 and m2: t = t[m1.end():m2.start()]
    return np.array([ord(c) - 65 for c in t.upper() if "A" <= c <= "Z"], dtype=np.int64)

_corp = None
def corpus() -> tuple[list[np.ndarray], list[np.ndarray]]:
    global _corp
    if _corp is None:
        tr, te = [], []
        for fn in BOOKS:
            x = load(fn); cut = int(len(x) * 0.8); tr.append(x[:cut]); te.append(x[cut:])
        _corp = (tr, te)
    return _corp

class NGram:
    def __init__(self, seqs: list[np.ndarray], S: int, order: int):
        self.S, self.order = S, order
        self.logp = []
        prev = np.full((1, S), 1.0 / S)
        for k in range(order):                      # context length k
            cnt = np.zeros(S ** (k + 1), dtype=np.float64)
            for s in seqs:
                if len(s) <= k: continue
                code = np.zeros(len(s) - k, dtype=np.int64)
                for j in range(k + 1): code = code * S + s[j:len(s) - k + j]
                cnt += np.bincount(code, minlength=S ** (k + 1))
            cnt = cnt.reshape(-1, S)
            tot = cnt.sum(axis=1, keepdims=True); typ = (cnt > 0).sum(axis=1, keepdims=True)
            lower = np.repeat(prev, S, axis=0) if k else prev      # context code = older symbols high digits; drop the oldest
            if k:
                lower = np.tile(prev, (S, 1))                      # ctx_k = oldest*S^(k-1) + rest ; rest indexes prev
            p = (cnt + np.maximum(typ, 1) * lower) / (tot + np.maximum(typ, 1))
            self.logp.append(np.log2(p)); prev = p

    def score(self, X: np.ndarray, scored: np.ndarray = SCORED) -> np.ndarray:
        """X: (B, L) symbols. Sum of log2 P(x_i | up to order-1 previous symbols) over scored positions."""
        B, L = X.shape; S = self.S; out = np.zeros(B)
        for i in range(L):
            if not scored[i]: continue
            k = min(i, self.order - 1); code = np.zeros(B, dtype=np.int64)
            for j in range(i - k, i): code = code * S + X[:, j]
            out += self.logp[k][code, X[:, i]]
        return out

def windows(te: list[np.ndarray], n: int, rng) -> np.ndarray:
    out = np.zeros((n, 97), dtype=np.int64); sizes = np.array([len(t) for t in te], dtype=float)
    which = rng.choice(len(te), size=n, p=sizes / sizes.sum())
    for r, w in enumerate(which):
        o = int(rng.integers(0, len(te[w]) - 97)); out[r] = te[w][o:o + 97]
    return out

def shuffles(n: int, rng) -> np.ndarray:
    """n ciphertexts: crib-position letters fixed, the other 73 shuffled."""
    out = np.tile(CTN, (n, 1))
    for r in range(n): out[r, NONCRIB] = rng.permutation(CTN[NONCRIB])
    return out

PAR = np.arange(26) % 2; IPAR = np.arange(97) % 2
def ind(letters: str) -> np.ndarray:
    v = np.zeros(26, dtype=np.int64)
    for c in letters: v[A[c]] = 1
    return v

def k4_cells(ctn: np.ndarray, c1: np.ndarray) -> np.ndarray:
    """(B,97) ciphertext numbers, c1 (26,) class-1 indicator of CIPHER letters -> 4-cell symbols 2*class + parity(P)."""
    g = c1[ctn]; par = (g + PAR[ctn] + IPAR[None, :]) % 2
    return 2 * g + par
def plain_cells(p1: np.ndarray) -> np.ndarray:
    """letter -> 4-cell symbol 2*class + parity under plaintext class-1 indicator p1."""
    return 2 * p1 + PAR
