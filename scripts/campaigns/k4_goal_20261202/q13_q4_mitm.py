#!/usr/bin/env python3
"""Q13: Quagmire IV with ANY TWO keyword-built alphabets, periodic key with optional progression, co-linear. Exact.

Model.  xC = position of the cipher letter in alphabet sC, xP = position of the plain letter in alphabet sP,
both drawn from the ~1.54M keyword-built alphabets (keyword first, tail straight or reversed; plus AZ, KA).
  form V:  xC(C_i) - xP(P_i) = w[e_i mod p] + d*e_i      form B:  xC(C_i) + xP(P_i) = w[e_i mod p] + d*e_i
e_i = i for crib 1 and i + sl for crib 2 (sl = phase slip between the cribs, 0..p-1), w free, d = 0..25.
For two crib positions in the same class the unknown w cancels, so
  xC(C_i) - xC(C_j) - d*(e_i - e_j)  =  +-( xP(P_i) - xP(P_j) )
The left side depends only on sC, the right side only on sP: a meet-in-the-middle join over 1.54M x 1.54M
alphabet pairs (2.4e12) per cell.  A cell (p, sl, form, d) has m = 24 - (classes present) constraints;
chance matches per cell are about 2.4e12 * 26^-m, so cells with m >= 10 are reported as exact and cells with
m = 8, 9 only against the matched null.
Modes: real | null:<seed> | plant:<seed>.
Usage: q13_q4_mitm.py MODE [--workers N] [--pmax P] [--affinity auto|none|pin] [--benchmark]
"""
from __future__ import annotations
import argparse, json, os, random, sys, time
from concurrent.futures import ProcessPoolExecutor
import numpy as np

HERE = "/data/kryptos/analysis_runs/k4_goal_20261202"
sys.path.insert(0, HERE)
from k4base import CT, CRIB, POS, AZ, KA  # noqa: E402
from q12_kwalpha_runkey import load_alphas  # noqa: E402

PT = dict(CRIB)
POW = (26 ** np.arange(13)).astype(np.uint64)
G: dict = {}


def cell_pairs(p: int, sl: int) -> tuple[list[tuple[int, int]], list[int]]:
    """Constraint pairs (index into POS) for period p and slip sl, and the effective indices e_i."""
    e = [i + (sl if i >= 63 else 0) for i in POS]
    groups: dict[int, list[int]] = {}
    for n, x in enumerate(e): groups.setdefault(x % p, []).append(n)
    pairs = [(g[0], k) for g in groups.values() for k in g[1:]]
    return pairs, e


def init(alphas: list[str], ct: str, affinity: str) -> None:
    n = len(alphas)
    arr = np.frombuffer("".join(alphas).encode(), np.uint8).reshape(n, 26).astype(np.int64) - 65
    inv = np.zeros((n, 26), np.int64); np.put_along_axis(inv, arr, np.broadcast_to(np.arange(26), (n, 26)).copy(), axis=1)
    G["XC"] = inv[:, [ord(ct[i]) - 65 for i in POS]].astype(np.int16)
    G["XP"] = inv[:, [ord(PT[i]) - 65 for i in POS]].astype(np.int16)
    if affinity == "pin" and hasattr(os, "sched_setaffinity"):
        cpus = sorted(os.sched_getaffinity(0)); os.sched_setaffinity(0, {cpus[os.getpid() % len(cpus)]})


def keys(R: np.ndarray) -> np.ndarray:
    key = np.zeros(len(R), np.uint64)
    for t in range(min(13, R.shape[1])): key += R[:, t].astype(np.uint64) * POW[t]
    return key


def work(job: tuple) -> list:
    """One (p, sl, form): sort the plain-side signatures once, then join the cipher side for every d."""
    p, sl, form, ds = job
    pairs, e = cell_pairs(p, sl); m = len(pairs)
    if m < 8: return [(p, sl, form, d, m, 0, []) for d in ds]
    a = np.array([q[0] for q in pairs]); b = np.array([q[1] for q in pairs])
    sgn = 1 if form == "V" else -1
    Rp = (sgn * (G["XP"][:, a].astype(np.int64) - G["XP"][:, b].astype(np.int64))) % 26
    kp = keys(Rp); order = np.argsort(kp, kind="stable"); ks = kp[order]
    base = G["XC"][:, a].astype(np.int64) - G["XC"][:, b].astype(np.int64)
    step = np.array([e[x] - e[y] for x, y in pairs], np.int64)
    out = []
    for d in ds:
        Rc = (base - d * step[None, :]) % 26
        kc = keys(Rc)
        lo = np.searchsorted(ks, kc, "left"); hi = np.searchsorted(ks, kc, "right")
        hits = []; count = 0
        for ci in np.nonzero(hi > lo)[0]:
            for j in order[lo[ci]:hi[ci]]:
                if m > 13 and not (Rc[ci, 13:] == Rp[j, 13:]).all(): continue
                count += 1
                if len(hits) < 50: hits.append((int(ci), int(j)))
        out.append((p, sl, form, d, m, count, hits))
    return out


def make_ct(mode: str, alphas: list[str]) -> tuple[str, dict | None]:
    if mode == "real": return CT, None
    kind, seed = mode.split(":"); rng = random.Random(int(seed)); c = list(CT)
    if kind == "null":
        for i in POS: c[i] = rng.choice(AZ)
        return "".join(c), None
    sC, sP = rng.choice(alphas), rng.choice(alphas); p = rng.randrange(3, 13); sl = rng.randrange(p); d = rng.choice([0, 0, rng.randrange(26)])
    form = rng.choice("VB"); w = [rng.randrange(26) for _ in range(p)]
    for i in POS:
        e = i + (sl if i >= 63 else 0); k = (w[e % p] + d * e) % 26; xp = sP.index(PT[i])
        c[i] = sC[(k + xp) % 26] if form == "V" else sC[(k - xp) % 26]
    return "".join(c), dict(sC=sC, sP=sP, p=p, sl=sl, d=d, form=form)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("mode"); ap.add_argument("--workers", type=int, default=14); ap.add_argument("--pmax", type=int, default=16)
    ap.add_argument("--affinity", choices=("auto", "none", "pin"), default="none"); ap.add_argument("--benchmark", action="store_true")
    a = ap.parse_args(); t0 = time.time()
    alphas = load_alphas()
    if a.benchmark: alphas = alphas[::8]
    ct, truth = make_ct(a.mode, alphas)
    ds = tuple(range(26)) if not a.benchmark else tuple(sorted({0, 1} | ({truth["d"]} if truth else set())))
    jobs = [(p, sl, f, ds) for p in range(1, a.pmax + 1) for sl in range(p) for f in "VB"]
    jobs.sort(key=lambda j: -j[0])                      # long jobs first
    res = []
    with ProcessPoolExecutor(a.workers, initializer=init, initargs=(alphas, ct, a.affinity)) as ex:
        for rr in ex.map(work, jobs): res += rr
    dt = time.time() - t0
    tested = [r for r in res if r[4] >= 8]
    print(f"mode={a.mode} alphabets={len(alphas)} pairs/cell={len(alphas) ** 2:.3g} cells={len(res)} tested(m>=8)={len(tested)} "
          f"workers={a.workers} affinity={a.affinity} time={dt:.1f}s rate={len(tested) / dt:.1f} cells/s")
    by_m: dict[int, list[int]] = {}
    for r in tested: by_m.setdefault(r[4], []).append(r[5])
    for m in sorted(by_m): print(f"  m={m:2d}: cells={len(by_m[m]):5d}  cells with hits={sum(1 for x in by_m[m] if x):5d}  total hits={sum(by_m[m])}")
    shown = 0
    for p, sl, f, d, m, cnt, hits in sorted(tested, key=lambda r: -r[4]):
        if cnt and m >= 10 and shown < 40:
            for ci, j in hits[:3]: print(f"  HIT m={m} p={p} sl={sl} form={f} d={d}: sC={alphas[ci]} sP={alphas[j]}"); shown += 1
    if truth:
        print("TRUTH", truth)
        ok = [r for r in tested if (r[0], r[1], r[2], r[3]) == (truth["p"], truth["sl"], truth["form"], truth["d"])]
        found = any((alphas[ci], alphas[j]) == (truth["sC"], truth["sP"]) for r in ok for ci, j in r[6])
        print("planted cell tested:", bool(ok), "| planted pair found:", found, "| hits in that cell:", ok[0][5] if ok else None)
    json.dump(dict(mode=a.mode, cells=[(r[0], r[1], r[2], r[3], r[4], r[5]) for r in tested],
                   hits=[(r[0], r[1], r[2], r[3], r[4], [(alphas[c], alphas[j]) for c, j in r[6][:10]]) for r in tested if r[5]][:2000], truth=truth),
              open(f"{HERE}/q13_{a.mode.replace(':', '_')}.json", "w"))


if __name__ == "__main__":
    main()
