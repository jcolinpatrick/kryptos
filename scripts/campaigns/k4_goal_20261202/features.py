"""Feature libraries for the linear-span engine. Every feature is an integer sequence over i = 0..96."""
from __future__ import annotations
import sys
import numpy as np
from k4base import CT, AZ, KA, N
sys.path.insert(0, "/home/cpatrick/kryptos/scripts/crib_analysis")

I = np.arange(N, dtype=np.int64)
NUMS = {"AZ": {c: i for i, c in enumerate(AZ)}, "KA": {c: i for i, c in enumerate(KA)}}

def digit_sum(n: int, b: int) -> int:
    s = 0
    while n: s += n % b; n //= b
    return s

def tier_a() -> dict[str, np.ndarray]:
    """Small core: polynomial position terms, the carved layout, a few narrow grids."""
    f = {"i": I, "i^2": I * I, "tri(i)": I * (I + 1) // 2, "i^3": I ** 3}
    r, c = (I + 27) // 31, (I + 27) % 31                      # carved rows: 0-3 | 4-34 | 35-65 | 66-96
    f.update({"carved_row": r, "carved_col": c, "carved_serp": np.where(r % 2 == 0, c, 30 - c),
              "carved_row*col": r * c, "carved_row*i": r * I, "carved_col^2": c * c})
    for w in range(2, 15):
        f[f"row_w{w}"] = I // w; f[f"col_w{w}"] = I % w
        f[f"serp_w{w}"] = np.where((I // w) % 2 == 0, I % w, w - 1 - I % w)
        f[f"row*col_w{w}"] = (I // w) * (I % w)
    return f

def tier_b() -> dict[str, np.ndarray]:
    """Medium: grids w 2..24 with every start offset; steps at carved row breaks; reflections."""
    f = dict(tier_a())
    for w in range(2, 25):
        for o in range(w):
            r, c = (I + o) // w, (I + o) % w
            f[f"row_w{w}_o{o}"] = r; f[f"col_w{w}_o{o}"] = c
    for b in range(2, 13):
        f[f"digsum_b{b}(i)"] = np.array([digit_sum(int(x), b) for x in I])
        f[f"digsum_b{b}(i+1)"] = np.array([digit_sum(int(x) + 1, b) for x in I])
    for c2 in range(0, 2 * N - 1, 4):
        f[f"|2i-{c2}|"] = np.abs(2 * I - c2)
    return f

def tier_c() -> dict[str, np.ndarray]:
    """Large: grids w 2..48 every offset (row, col, serpentine, row*col), steps, reflections, triangle waves."""
    f = dict(tier_b())
    for w in range(2, 49):
        for o in range(w):
            r, c = (I + o) // w, (I + o) % w
            f[f"row_w{w}_o{o}"] = r; f[f"col_w{w}_o{o}"] = c
            f[f"serp_w{w}_o{o}"] = np.where(r % 2 == 0, c, w - 1 - c)
            f[f"row*col_w{w}_o{o}"] = r * c
    for t in range(1, N):
        f[f"step@{t}"] = (I >= t).astype(np.int64)
    for c2 in range(0, 2 * N - 1):
        f[f"|2i-{c2}|"] = np.abs(2 * I - c2)
    for P in range(2, 61):
        for o in range(P):
            f[f"triwave_P{P}_o{o}"] = np.abs(((I + o) % P) * 2 - P)
    return f

def tier_ct() -> dict[str, np.ndarray]:
    """Ciphertext-derived: lags, leads, mirror, running totals; AZ and KA numbering."""
    f = {}
    for nm, num in NUMS.items():
        c = np.array([num[ch] for ch in CT], dtype=np.int64)
        for l in range(1, 41):
            v = np.zeros(N, dtype=np.int64); v[l:] = c[:-l]; f[f"C[i-{l}]_{nm}"] = v
            v = np.zeros(N, dtype=np.int64); v[:-l] = c[l:]; f[f"C[i+{l}]_{nm}"] = v
        f[f"C[96-i]_{nm}"] = c[::-1].copy()
        f[f"cumsum_excl(C)_{nm}"] = np.concatenate([[0], np.cumsum(c)[:-1]])
        f[f"cumsum_excl(C+1)_{nm}"] = np.concatenate([[0], np.cumsum(c + 1)[:-1]])
        f[f"i*C[i-1]_{nm}"] = I * f[f"C[i-1]_{nm}"]
    return f

def tier_text() -> dict[str, np.ndarray]:
    """Sculpture texts (verified library of kryptos e_crib_75) as key sequences: every cyclic offset,
    forward and reversed, AZ and KA numbering, stride 1."""
    import e_crib_75_sculpture_running_key_verified as e75
    f = {}
    for name, raw in e75.build_library().items():
        txt = "".join(ch for ch in raw.upper() if ch.isalpha())
        for direction in ("fwd", "rev"):
            t = txt if direction == "fwd" else txt[::-1]
            L = len(t)
            for nm, num in NUMS.items():
                v = np.array([num[ch] for ch in t], dtype=np.int64)
                for o in range(L):
                    f[f"{name}/{direction}/{nm}/o{o}"] = v[(o + I) % L]
    return f

def as_matrix(f: dict[str, np.ndarray]) -> tuple[np.ndarray, list[str]]:
    names = list(f)
    return np.array([f[n] for n in names], dtype=np.int64), names

if __name__ == "__main__":
    from linspan import Lib, diffmat
    for nm, fn in (("A", tier_a), ("B", tier_b), ("C", tier_c), ("CT", tier_ct), ("TEXT", tier_text)):
        F, names = as_matrix(fn()); L = Lib(diffmat(F), names)
        print(f"tier {nm}: {len(names)} features -> {len(L)} distinct mod-13 classes")

def tier_phys() -> dict[str, np.ndarray]:
    """Physical overlay: the tableau cell at the same (row, col) as each K4 letter on the cipher side,
    direct and left-right mirrored, as AZ and KA indices (blank label cell -> 0)."""
    import e_crib_75_sculpture_running_key_verified as e75
    rows = e75.tableau_rows()                       # 28 rows: header, A..Z, footer (label column first)
    f = {}
    cells = []
    for i in range(N):
        r, c = (24, 27 + i) if i < 4 else (25 + (i - 4) // 31, (i - 4) % 31)
        cells.append((r, c))
    for mode in ("direct", "mirror", "direct_nolabel", "mirror_nolabel"):
        for nm, num in NUMS.items():
            v = []
            for r, c in cells:
                row = rows[r] if "nolabel" not in mode else rows[r][1:]
                cc = c if mode.startswith("direct") else (30 - c)
                ch = row[cc] if 0 <= cc < len(row) else " "
                v.append(num.get(ch, 0))
            f[f"tableau_{mode}_{nm}"] = np.array(v, dtype=np.int64)
    return f
