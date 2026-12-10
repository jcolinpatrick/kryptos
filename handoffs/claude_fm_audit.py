#!/usr/bin/env python3
"""claude_fm_audit.py (turn 053): plain reference for the Fractionated Morse test, written separately from claude_fm.py.

As a module: level1_order(seq) lists, for one reading-order sequence of 97 letters, the single-phrase fits and the
Level 1 fits by GENERAL matching (augmenting paths over letters and trios), not by the compiled rule of claude_fm.py.
The mark strings come from the separately written encoder (claude_fm_enc.py).

As a script: recounts K4 over all 9,312 reading orders and compares with the record of the single K4 scan
(claude_fm_out/k4.json and k4_single_fits.npy).  It refuses to run before that scan exists.  Hot path: plain Python
set operations, CPU-bound, so processes (one task = `--batch-size` strides); no shared state; results are short lists.

    ops/tools/handoff_runner.py handoffs/claude_fm_audit.py --workers 22
    ops/tools/handoff_runner.py handoffs/claude_fm_audit.py --benchmark        (one stride of a shuffled text, no K4 result)
"""
from __future__ import annotations

import argparse
import hashlib
import json
import multiprocessing as mp
import os
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path[:0] = [str(HERE), str(ROOT / "src")]
import claude_fm_enc as E  # noqa: E402

OUT = HERE / "claude_fm_out"
N, NM = 97, 291
TRIOS = E.trio_table()
PH1 = ("EASTNORTHEAST", "EAST NORTHEAST", "EASTNORTH EAST", "EAST NORTH EAST")
PH2 = ("BERLINCLOCK", "BERLIN CLOCK")
P1 = [E.to_marks(t) for t in PH1]
P2 = [E.to_marks(t) for t in PH2]
_PS: dict = {}
_CONS: dict = {}
_TEXT: dict = {}


def known_of(form: str, o: int) -> dict[int, str]:
    """Stream position -> mark fixed by a phrase form at offset o (with the separator before and after it)."""
    L = len(form)
    k = {o + i: m for i, m in enumerate(form)}
    if o > 0:
        k[o - 1] = E.SEP
    if o + L <= NM - 1:
        k[o + L] = E.SEP
    return k


def patset(pat: tuple) -> frozenset:
    s = _PS.get(pat)
    if s is None:
        s = frozenset(t for t in TRIOS if all(p is None or p == m for p, m in zip(pat, t)))
        _PS[pat] = s
    return s


def constraints(known: dict[int, str]) -> list[tuple[int, frozenset]]:
    """(trio index, trios allowed there) for every trio touched by the known marks."""
    return [(j, patset(tuple(known.get(3 * j + r) for r in range(3)))) for j in sorted({p // 3 for p in known})]


def allowed_sets(seq: str, cons: list[tuple[int, frozenset]]) -> dict[str, frozenset] | None:
    out: dict[str, frozenset] = {}
    for j, ok in cons:
        ch = seq[j]
        cur = out.get(ch)
        cur = ok if cur is None else cur & ok
        if not cur:
            return None
        out[ch] = cur
    return out


def has_alphabet(sets: dict) -> bool:
    """Can every constrained letter get its own trio from its set?  (The unconstrained letters take what is left.)"""
    match: dict = {}

    def aug(ch, seen: set) -> bool:
        for t in sets[ch]:
            if t in seen:
                continue
            seen.add(t)
            if t not in match or aug(match[t], seen):
                match[t] = ch
                return True
        return False

    return all(aug(ch, set()) for ch in sets)


def cons_of(phrase: int, f: int, o: int) -> list[tuple[int, frozenset]]:
    key = (phrase, f, o)
    if key not in _CONS:
        _CONS[key] = constraints(known_of((P1 if phrase == 0 else P2)[f], o))
    return _CONS[key]


def level1_order(seq: str) -> tuple[list, list, list]:
    """(fits of the first phrase [(form, offset)], fits of the second phrase, Level 1 fits [(f1, o1, f2, o2)])."""
    s: list[list] = [[], []]
    for ph, forms in enumerate((P1, P2)):
        for f, form in enumerate(forms):
            for o in range(NM - len(form) + 1):
                a = allowed_sets(seq, cons_of(ph, f, o))
                if a is not None and has_alphabet(a):
                    s[ph].append((f, o))
    fits = []
    for f1, o1 in s[0]:
        L1 = len(P1[f1])
        k1 = known_of(P1[f1], o1)
        for f2, o2 in s[1]:
            L2 = len(P2[f2])
            if not (o2 >= o1 + L1 + 1 or o1 >= o2 + L2 + 1):
                continue
            k2 = known_of(P2[f2], o2)
            if any(k1.get(p, m) != m for p, m in k2.items()):
                continue
            k = dict(k1)
            k.update(k2)
            a = allowed_sets(seq, constraints(k))
            if a is not None and has_alphabet(a):
                fits.append((f1, o1, f2, o2))
    return s[0], s[1], fits


def pairs_apart_per_order() -> int:
    """Number of placement pairs per order, counted by enumeration."""
    n = 0
    for a in P1:
        for b in P2:
            for o1 in range(NM - len(a) + 1):
                for o2 in range(NM - len(b) + 1):
                    n += o2 >= o1 + len(a) + 1 or o1 >= o2 + len(b) + 1
    return n


def _strides(task: tuple[int, int]) -> tuple[list, list, int]:
    lo, hi = task
    text = _TEXT["t"]
    singles, fits, pairs = [], [], 0
    for s in range(lo, hi):
        for a in range(N):
            q = N * (s - 1) + a
            s1, s2, ft = level1_order(E.read_order(text, a, s))
            singles += [(q, f, o) for f, o in s1] + [(q, 4 + f, o) for f, o in s2]
            fits += [(q,) + t for t in ft]
            pairs += sum(1 for f1, o1 in s1 for f2, o2 in s2 if o2 >= o1 + len(P1[f1]) + 1 or o1 >= o2 + len(P2[f2]) + 1)
    return singles, fits, pairs


def _init(cpus) -> None:
    import signal
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    if cpus:
        try:
            os.sched_setaffinity(0, {cpus[(os.getpid()) % len(cpus)]})
        except (AttributeError, OSError) as e:
            print("affinity not applied:", e, flush=True)


def recount(text: str, workers: int, batch: int, affinity: str) -> tuple[list, list, int]:
    _TEXT["t"] = text
    tasks = [(lo, min(97, lo + batch)) for lo in range(1, 97, batch)]
    cpus = sorted(os.sched_getaffinity(0)) if affinity == "pin" else None
    with mp.get_context("fork").Pool(workers, initializer=_init, initargs=(cpus,)) as pool:
        parts = pool.map(_strides, tasks, chunksize=1)
    singles = sorted(x for p in parts for x in p[0])
    fits = sorted(x for p in parts for x in p[1])
    return singles, fits, sum(p[2] for p in parts)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--workers", type=int, default=min(22, max(1, len(os.sched_getaffinity(0)) - 2)))
    ap.add_argument("--batch-size", type=int, default=1, help="strides per task")
    ap.add_argument("--affinity", choices=("auto", "none", "pin"), default="auto", help="auto = none")
    ap.add_argument("--benchmark", action="store_true", help="time one stride of a shuffled text and stop")
    a = ap.parse_args()
    if a.workers > 22:
        raise SystemExit("worker cap is 22")
    import numpy as np
    from kryptos.kernel.constants import CT
    if a.benchmark:
        rng = np.random.default_rng([53058, 0])
        _TEXT["t"] = "".join(CT[i] for i in rng.permutation(N))
        t = time.perf_counter()
        s, f, p = _strides((1, 2))
        dt = time.perf_counter() - t
        print(f"benchmark (shuffled text, stride 1, 97 orders, one process): {dt:.2f} s, {97 * (1008 + 495) / dt:,.0f} single "
              f"placements per second; single fits {len(s)}, pairs {p}, Level 1 fits {len(f)}")
        return 0
    kp = OUT / "k4.json"
    if not kp.exists():
        raise SystemExit("the single K4 scan does not exist yet: refusing to read K4")
    k4 = json.loads(kp.read_text())
    try:
        t = time.perf_counter()
        singles, fits, pairs = recount(CT, a.workers, a.batch_size, a.affinity)
        dt = time.perf_counter() - t
    except KeyboardInterrupt:
        print("interrupted; nothing written")
        return 130
    arr = np.array(singles, dtype=np.int32).reshape(-1, 3)
    rec_arr = np.load(OUT / "k4_single_fits.npy")
    digest = hashlib.sha256(np.ascontiguousarray(arr).tobytes()).hexdigest()
    same_singles = arr.shape == rec_arr.shape and bool((arr == rec_arr).all())
    kfits = sorted(tuple(r) for r in k4["fits"])
    out = dict(time=time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()), seconds=round(dt, 1), workers=a.workers,
               orders=N * 96, pairs_per_order=pairs_apart_per_order(),
               single_fits=len(singles), single_fits_phrase1=sum(1 for r in singles if r[1] < 4),
               single_fits_phrase2=sum(1 for r in singles if r[1] >= 4), pairs_of_single_fits_apart=pairs,
               level1_fits=len(fits), fits=fits[:1000],
               single_fits_sha256=digest, record_sha256=k4["single_fits_sha256"],
               same_single_fits=same_singles, same_digest=digest == k4["single_fits_sha256"],
               same_pairs=pairs == k4["pairs_of_single_fits_apart"], same_level1=[tuple(f) for f in fits] == kfits,
               python=sys.version.split()[0], numpy=np.__version__)
    out["agree"] = bool(out["same_single_fits"] and out["same_digest"] and out["same_pairs"] and out["same_level1"])
    (OUT / "audit_k4.json").write_text(json.dumps(out, indent=1))
    print(json.dumps({k: v for k, v in out.items() if k != "fits"}, indent=1))
    print("RECOUNT AGREES" if out["agree"] else "RECOUNT DIFFERS")
    return 0 if out["agree"] else 1


if __name__ == "__main__":
    sys.exit(main())
