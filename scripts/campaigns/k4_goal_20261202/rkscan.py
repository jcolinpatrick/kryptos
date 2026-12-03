"""Universal running-key scanner, ANY plaintext alphabet (model M), exact.

For a text T (letters only) and every offset o, key_p = num(T[o+p]) for K4 position p.
Checks the 11 same-plaintext-letter key differences (chance 26^-11 per alignment), then
requires the implied plaintext map pi to be injective on the 13 crib letters.
Variants: text forward/reversed, key numbering AZ/KA, cipher component AZ/KA, sign +/-.
Usage: python3 -u rkscan.py FILE [FILE...]   |   python3 -u rkscan.py --selftest
"""
import sys, time
import numpy as np
from k4base import CT, CRIB, POS, AZ, KA

NUM = {"AZ": {c: i for i, c in enumerate(AZ)}, "KA": {c: i for i, c in enumerate(KA)}}
LUT = {}
for name, d in NUM.items():
    a = np.full(256, 255, dtype=np.uint8)
    for ch, v in d.items():
        a[ord(ch)] = v; a[ord(ch.lower())] = v
    LUT[name] = a

def chain_pairs(comp: str) -> list[tuple[int, int, int]]:
    """(pos_i, pos_j, d): same crib letter at pos_i < pos_j, d = C_j - C_i in component alphabet."""
    last, out = {}, []
    for p in POS:
        ch = CRIB[p]
        if ch in last:
            q = last[ch]
            out.append((q, p, (NUM[comp][CT[p]] - NUM[comp][CT[q]]) % 26))
        last[ch] = p
    return out
PAIRS = {c: chain_pairs(c) for c in ("AZ", "KA")}
SPAN = POS[-1] + 1          # text letters needed beyond the offset

def load(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()

def letters(raw: bytes, numbering: str) -> np.ndarray:
    a = LUT[numbering][np.frombuffer(raw, dtype=np.uint8)]
    return a[a != 255].astype(np.int16)

def scan(T: np.ndarray, comp: str, sign: int) -> np.ndarray:
    """Offsets o (K4 position 0 aligned to T[o]) passing all 11 differences. o may be negative
    down to -POS[0] in principle; we scan o >= -POS[0] by padding handled by the caller."""
    n = len(T) - SPAN + 1
    if n <= 0:
        return np.empty(0, dtype=np.int64)
    pairs = PAIRS[comp]
    i, j, d = pairs[0]
    m = ((sign * (T[j:j + n] - T[i:i + n]) - d) % 26) == 0
    idx = np.nonzero(m)[0]
    for i, j, d in pairs[1:]:
        if idx.size == 0:
            break
        idx = idx[((sign * (T[idx + j] - T[idx + i]) - d) % 26) == 0]
    return idx

def injective(T: np.ndarray, o: int, comp: str, sign: int) -> tuple[bool, dict]:
    pi = {}
    for p in POS:
        pi.setdefault(CRIB[p], set()).add((NUM[comp][CT[p]] - sign * int(T[o + p])) % 26)
    vals = [next(iter(v)) for v in pi.values()]
    return (all(len(v) == 1 for v in pi.values()) and len(set(vals)) == len(vals)), {k: next(iter(v)) for k, v in pi.items()}

def scan_text(raw: bytes, label: str, verbose: bool = True) -> tuple[int, list]:
    hits, tested = [], 0
    for numbering in ("AZ", "KA"):
        T0 = letters(raw, numbering)
        # pad the front so that alignments starting before the text (K4 pos < 21 unused) are covered
        pad = np.zeros(POS[0], dtype=np.int16)
        for direction in ("fwd", "rev"):
            T = T0 if direction == "fwd" else T0[::-1].copy()
            Tp = np.concatenate([pad, T])
            for comp in ("AZ", "KA"):
                for sign in (1, -1):
                    idx = scan(Tp, comp, sign)
                    tested += max(0, len(Tp) - SPAN + 1)
                    for o in idx:
                        inj, pi = injective(Tp, int(o), comp, sign)
                        hits.append((label, numbering, direction, comp, sign, int(o) - POS[0], inj))
    return tested, hits

def selftest() -> bool:
    rng = np.random.default_rng(7)
    ok = True
    for t in range(20):
        L = 5000
        raw = bytearray(rng.integers(65, 91, size=L).astype(np.uint8).tobytes())
        numbering = ("AZ", "KA")[rng.integers(2)]; comp = ("AZ", "KA")[rng.integers(2)]
        sign = (1, -1)[rng.integers(2)]; o = int(rng.integers(0, L - SPAN))
        pi = rng.permutation(26)
        alpha = AZ if numbering == "AZ" else KA
        for p in POS:
            k = (sign * (NUM[comp][CT[p]] - int(pi[NUM["AZ"][CRIB[p]]]))) % 26
            raw[o + p] = ord(alpha[k])
        _, hits = scan_text(bytes(raw), "plant", verbose=False)
        want = ("plant", numbering, "fwd", comp, sign, o, True)
        ok &= want in hits
        ok &= all(h[1:6] == want[1:6] for h in hits)      # no spurious hits in random text
    return ok

if __name__ == "__main__":
    if sys.argv[1:] == ["--selftest"]:
        print("selftest", "PASS" if selftest() else "FAIL"); sys.exit(0)
    t0 = time.perf_counter(); total = 0; allhits = []
    for path in sys.argv[1:]:
        raw = load(path)
        tested, hits = scan_text(raw, path.split("/")[-1])
        total += tested; allhits += hits
        nl = len(letters(raw, "AZ"))
        print(f"{path.split('/')[-1]:45s} letters {nl:>10d}  alignments {tested:>12d}  hits {len(hits)} (injective {sum(h[-1] for h in hits)})", flush=True)
    print(f"TOTAL alignments {total}, hits {len(allhits)}, injective hits {sum(h[-1] for h in allhits)}, {time.perf_counter()-t0:.1f}s")
    for h in allhits[:50]:
        print("  ", h)
