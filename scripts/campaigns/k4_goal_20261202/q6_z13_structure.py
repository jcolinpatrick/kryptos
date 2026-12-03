"""CRT split of the standard-alphabet crib key. K_i = C_i - P_i (Vigenere), also Beaufort C_i + P_i.
Z2 part: governed by position parity + a letter-class bit (primal+dual parity regularities).
Z13 part: is it concentrated near 0? is it periodic? Threshold-free statistic: sum of circular |K mod 13|.
Null: uniform random letters at crib slots (and K4-shuffle)."""
import numpy as np
from k4base import CT, CRIB, POS, AZ, KA
rng = np.random.default_rng(11)
def stat(Pv, Cv, mode):
    k = (Cv - Pv) % 13 if mode == "vig" else (Cv + Pv) % 13
    return np.minimum(k, 13 - k).sum(axis=-1)
for nm, alpha in (("AZ", AZ), ("KA", KA)):
    idx = {c: i for i, c in enumerate(alpha)}
    Pv = np.array([idx[CRIB[p]] for p in POS]); Cv = np.array([idx[CT[p]] for p in POS])
    allc = np.array([idx[c] for c in CT])
    for mode in ("vig", "beau"):
        obs = stat(Pv, Cv, mode)
        T = 400_000
        nullA = stat(Pv, rng.integers(0, 26, size=(T, 24)), mode)
        perm = np.argsort(rng.random((T, 97)), axis=1)[:, :24]
        nullB = stat(Pv, allc[perm], mode)
        k = (Cv - Pv) % 13 if mode == "vig" else (Cv + Pv) % 13
        signed = [int(x) if x <= 6 else int(x) - 13 for x in k]
        print(f"{nm} {mode}: K mod 13 (signed) = {signed}")
        print(f"     sum|K13| = {obs}; null uniform mean {nullA.mean():.1f} sd {nullA.std():.1f} p(<=obs) = {(nullA <= obs).mean():.5f}; shuffle p = {(nullB <= obs).mean():.5f}")
# mixed frames: plaintext AZ / cipher KA and reverse
for pn, cn in (("AZ", "KA"), ("KA", "AZ")):
    pi_ = {c: i for i, c in enumerate(AZ if pn == "AZ" else KA)}; ci_ = {c: i for i, c in enumerate(AZ if cn == "AZ" else KA)}
    Pv = np.array([pi_[CRIB[p]] for p in POS]); Cv = np.array([ci_[CT[p]] for p in POS])
    for mode in ("vig", "beau"):
        obs = stat(Pv, Cv, mode); nullA = stat(Pv, rng.integers(0, 26, size=(200_000, 24)), mode)
        print(f"P:{pn} C:{cn} {mode}: sum|K13| = {obs}, p = {(nullA <= obs).mean():.5f}")
# periodicity of the Z13 component (AZ, vig): for which periods p are all same-residue positions equal?
idx = {c: i for i, c in enumerate(AZ)}
K13 = {p: (idx[CT[p]] - idx[CRIB[p]]) % 13 for p in POS}
K26 = {p: (idx[CT[p]] - idx[CRIB[p]]) % 26 for p in POS}
for name, K, m in (("Z13", K13, 13), ("Z26", K26, 26)):
    res = []
    for per in range(1, 60):
        cls = {}; ok = True; checks = 0
        for p in POS:
            r = p % per
            if r in cls:
                checks += 1
                if cls[r] != K[p]: ok = False
            else: cls[r] = K[p]
        if ok: res.append((per, checks))
    print(name, "periods consistent with strict periodicity (period, #checks):", res)
