"""Universal running-key scanner for any Target (M_* : any plaintext alphabet; D_* : any cipher alphabet).
key_p = num(T[o + stride*p]) (cyclic for small texts with --cyclic), text fwd/rev, key numbering AZ/KA, sign +/-.
Chance per alignment: 26^-dim. Survivors must also give an injective implied alphabet.
Usage: python3 -u rkscan2.py [--strides N] [--sculpture] FILE..."""
import sys, time
import numpy as np
from k4base import AZ, KA
from targets import ALL as TARGETS, NUMS

LUT = {}
for name, d in NUMS.items():
    a = np.full(256, 255, dtype=np.uint8)
    for ch, v in d.items():
        a[ord(ch)] = v; a[ord(ch.lower())] = v
    LUT[name] = a

def letters(raw: bytes, numbering: str) -> np.ndarray:
    a = LUT[numbering][np.frombuffer(raw, dtype=np.uint8)]
    return a[a != 255].astype(np.int16)

def scan(T: np.ndarray, tgt, sign: int, stride: int = 1, cyclic: bool = False) -> np.ndarray:
    """Offsets o with key_p = T[o + stride*p] passing all pairs of tgt."""
    L = len(T); span = stride * tgt.pos[-1] + 1
    if cyclic:
        o = np.arange(L); get = lambda p, idx: T[(idx + stride * p) % L]
    else:
        if L < span: return np.empty(0, dtype=np.int64)
        o = np.arange(L - span + 1); get = lambda p, idx: T[idx + stride * p]
    idx = o
    for i, j, d in tgt.pairs:
        if idx.size == 0: break
        idx = idx[((sign * (get(j, idx) - get(i, idx)) - d) % 26) == 0]
    return idx

def scan_text(raw: bytes, label: str, strides=(1,), cyclic=False, targets=None):
    hits, tested = [], 0
    for numbering in ("AZ", "KA"):
        T0 = letters(raw, numbering)
        for direction in ("fwd", "rev"):
            T = T0 if direction == "fwd" else T0[::-1].copy()
            for tname, tgt in (targets or TARGETS).items():
                for sign in (1, -1):
                    for st in strides:
                        idx = scan(T, tgt, sign, st, cyclic)
                        tested += len(T) if cyclic else max(0, len(T) - st * tgt.pos[-1])
                        for o in idx:
                            k24 = np.array([T[(int(o) + st * p) % len(T)] for p in tgt.pos]) * sign
                            cons, inj, nd = tgt.inj(k24 % 26)
                            hits.append((label, tname, numbering, direction, sign, st, int(o), inj, f"{nd}/{tgt.need}"))
    return tested, hits

def selftest() -> bool:
    rng = np.random.default_rng(3); ok = True
    for t in range(24):
        L = 6000; raw = bytearray(rng.integers(65, 91, size=L).astype(np.uint8).tobytes())
        tname = list(TARGETS)[t % 4]; tgt = TARGETS[tname]
        numbering = ("AZ", "KA")[rng.integers(2)]; sign = (1, -1)[rng.integers(2)]; st = int(rng.integers(1, 4))
        o = int(rng.integers(0, L - st * tgt.pos[-1] - 1)); perm = rng.permutation(26)
        alpha = AZ if numbering == "AZ" else KA
        grp = {g: int(perm[n]) for n, g in enumerate(sorted(set(tgt.group)))}
        for n, p in enumerate(tgt.pos):
            # M: val = pi + k  -> k = val - pi ;  D: val + k = s -> k = s - val     (then key letter = sign*k)
            k = (tgt.val[n] - grp[tgt.group[n]]) % 26 if tgt.kind == "M" else (grp[tgt.group[n]] - tgt.val[n]) % 26
            raw[o + st * p] = ord(alpha[(sign * k) % 26])
        _, hits = scan_text(bytes(raw), "plant", strides=(1, 2, 3))
        ok &= ("plant", tname, numbering, "fwd", sign, st, o, True, f"{tgt.need}/{tgt.need}") in hits
    return ok

if __name__ == "__main__":
    args = sys.argv[1:]
    if args == ["--selftest"]:
        print("selftest", "PASS" if selftest() else "FAIL"); sys.exit(0)
    t0 = time.perf_counter(); total = 0; allhits = []
    strides = (1,)
    if "--strides" in args:
        n = int(args[args.index("--strides") + 1]); strides = tuple(range(1, n + 1)); del args[args.index("--strides"):args.index("--strides") + 2]
    if "--sculpture" in args:
        args.remove("--sculpture")
        sys.path.insert(0, "/home/cpatrick/kryptos/scripts/crib_analysis")
        import e_crib_75_sculpture_running_key_verified as e75
        for name, txt in e75.build_library().items():
            tested, hits = scan_text(txt.encode(), name, strides=strides, cyclic=True)
            total += tested; allhits += hits
        print(f"sculpture library: alignments {total}, hits {len(allhits)}", flush=True)
    for path in args:
        raw = open(path, "rb").read()
        tested, hits = scan_text(raw, path.split("/")[-1], strides=strides)
        total += tested; allhits += hits
        print(f"{path.split('/')[-1]:40s} alignments {tested:>12d} hits {len(hits)}", flush=True)
    inj = [h for h in allhits if h[7]]
    print(f"TOTAL alignments {total}, raw hits {len(allhits)}, injective hits {len(inj)}, {time.perf_counter()-t0:.1f}s")
    for h in allhits[:40]: print("  ", h)
