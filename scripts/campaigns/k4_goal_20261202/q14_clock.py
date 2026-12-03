#!/usr/bin/env python3
"""Q14: key stream read off a running clock, any alphabet. Exact.

Model.  One clock tick per letter: t_i = t0 + s*i.  The key is a linear combination (mod 26) of the clock's
display fields at t_i, with free coefficients:
  lamps   (Berlin set-theory clock rows): H5 = h div 5, H1 = h mod 5, M5 = m div 5, M1 = m mod 5  [+ S = even second]
  digits  (digital display): h div 10, h mod 10, m div 10, m mod 10   (24 h and 12 h)                [+ s div 10, s mod 10]
Resolution "min": t in minutes of the day, t0 in 0..1439, s in 1..1439.
Resolution "sec": t in seconds of the day, t0 in 0..86399, s in 1..SMAX.
Targets: the four exact key-difference targets of targets.py (M/D x AZ/KA), which hold for ANY alphabet on
the free side.  For each (t0, s) the 10-11 constraints are linear in the coefficients: consistency is decided
by Gaussian elimination mod 2 and mod 13.  A pass is then solved (one particular solution, free coefficients 0) and its implied
alphabet checked for being one-to-one.  Chance of a pass per (t0, s): 26^-(constraints - rank).
Modes: real | null:<seed> | plant:<seed>
Usage: q14_clock.py MODE [--res min|sec] [--smax N] [--workers N] [--batch N] [--affinity auto|none|pin] [--benchmark]
"""
from __future__ import annotations
import argparse, itertools, json, os, random, sys, time
from concurrent.futures import ProcessPoolExecutor
import numpy as np

HERE = "/data/kryptos/analysis_runs/k4_goal_20261202"
sys.path.insert(0, HERE)
from k4base import CT, CRIB, POS, AZ, KA  # noqa: E402
from targets import Target  # noqa: E402

PA = np.array(POS, dtype=np.int64)
G: dict = {}


def fields(t: np.ndarray, res: str, fam: str) -> np.ndarray:
    """t: (B, 24) clock time -> (B, nf, 24) display fields."""
    if res == "min":
        h, m, sec = (t // 60) % 24, t % 60, None
    else:
        h, m, sec = (t // 3600) % 24, (t // 60) % 60, t % 60
    if fam == "lamps":
        f = [h // 5, h % 5, m // 5, m % 5]
        if sec is not None: f.append((sec % 2 == 0).astype(np.int64))
    elif fam == "digits24":
        f = [h // 10, h % 10, m // 10, m % 10]
        if sec is not None: f += [sec // 10, sec % 10]
    else:  # digits12
        h12 = (h + 11) % 12 + 1
        f = [h12 // 10, h12 % 10, m // 10, m % 10]
        if sec is not None: f += [sec // 10, sec % 10]
    return np.stack(f, axis=1)


def consistent(A: np.ndarray, p: int) -> np.ndarray:
    """Batched Gaussian elimination mod prime p on augmented systems A (B, R, C); True where solvable."""
    A = A % p; B, R, C = A.shape
    inv = np.zeros(p, np.int64)
    for x in range(1, p): inv[x] = pow(x, -1, p)
    row = np.zeros(B, np.int64); ar = np.arange(R)[None, :]
    for col in range(C - 1):
        mask = (A[:, :, col] != 0) & (ar >= row[:, None])
        idx = np.nonzero(mask.any(1))[0]
        if not len(idx): continue
        piv = mask[idx].argmax(1); r0 = row[idx]
        tmp = A[idx, r0].copy(); A[idx, r0] = A[idx, piv]; A[idx, piv] = tmp
        prow = (A[idx, r0] * inv[A[idx, r0, col]][:, None]) % p
        A[idx, r0] = prow
        fac = A[idx][:, :, col].copy(); fac[np.arange(len(idx)), r0] = 0
        A[idx] = (A[idx] - fac[:, :, None] * prow[:, None, :]) % p
        row[idx] += 1
    return ~(((ar >= row[:, None]) & (A[:, :, -1] != 0)).any(1))


def solve_mod(D: np.ndarray, d: np.ndarray, p: int) -> tuple[np.ndarray | None, int]:
    """One system x @ D = d (mod prime p), D (nf, dim): a particular solution (free coefficients 0) and the nullity."""
    nf, dim = D.shape
    A = np.concatenate([D.T % p, (d % p)[:, None]], axis=1).astype(np.int64)      # (dim, nf + 1)
    piv = []; r = 0
    for c in range(nf):
        rows = [i for i in range(r, dim) if A[i, c]]
        if not rows: continue
        A[[r, rows[0]]] = A[[rows[0], r]]
        A[r] = (A[r] * pow(int(A[r, c]), -1, p)) % p
        for i in range(dim):
            if i != r and A[i, c]: A[i] = (A[i] - A[i, c] * A[r]) % p
        piv.append(c); r += 1
    if A[r:, -1].any(): return None, nf - r
    x = np.zeros(nf, np.int64)
    for i, c in enumerate(piv): x[c] = A[i, -1]
    return x, nf - r


def solve_one(F: np.ndarray, tg: Target) -> list[tuple]:
    """One coefficient vector mod 26 for one consistent (t0, s) (free coefficients set to 0), with the
    one-to-one check of its implied alphabet and the two nullities (mod 2, mod 13)."""
    D = (F[:, G["J"][tg.name]] - F[:, G["I"][tg.name]]) % 26
    x2, n2 = solve_mod(D, tg.d, 2); x13, n13 = solve_mod(D, tg.d, 13)
    if x2 is None or x13 is None: return []
    x = (13 * x2 + 14 * x13) % 26
    assert (((x @ D) - tg.d) % 26 == 0).all()
    k24 = (x @ F) % 26
    cons, inj, nd = tg.inj(k24)
    return [(tuple(int(v) for v in x), bool(inj), int(nd), (int(n2), int(n13)))]


def init(ct: str, affinity: str) -> None:
    G["T"] = {f"{k}_{n}": Target(k, n, ct=ct) for k in ("M", "D") for n in ("AZ", "KA")}
    G["I"] = {nm: np.searchsorted(PA, t.I) for nm, t in G["T"].items()}
    G["J"] = {nm: np.searchsorted(PA, t.J) for nm, t in G["T"].items()}
    if affinity == "pin" and hasattr(os, "sched_setaffinity"):
        cpus = sorted(os.sched_getaffinity(0)); os.sched_setaffinity(0, {cpus[os.getpid() % len(cpus)]})


def work(job: tuple) -> tuple:
    res, fam, t0s, s_lo, s_hi = job
    day = 1440 if res == "min" else 86400
    t0 = np.asarray(t0s, dtype=np.int64); ss = np.arange(s_lo, s_hi, dtype=np.int64)
    T0, S = np.meshgrid(t0, ss, indexing="ij"); T0 = T0.ravel(); S = S.ravel()
    t = (T0[:, None] + S[:, None] * PA[None, :]) % day
    F = fields(t, res, fam)                                           # (B, nf, 24)
    hits = []; n = len(T0)
    for nm, tg in G["T"].items():
        D = (F[:, :, G["J"][nm]] - F[:, :, G["I"][nm]])               # (B, nf, dim)
        A = np.concatenate([D.transpose(0, 2, 1), np.broadcast_to(tg.d[None, :, None], (n, tg.dim, 1))], axis=2)
        ok = consistent(A.copy(), 2) & consistent(A.copy(), 13)
        for b in np.nonzero(ok)[0]:
            for coef, inj, nd, nul in solve_one(F[b], tg):
                hits.append((res, fam, nm, int(T0[b]), int(S[b]), coef, inj, nd, nul))
    return n, hits


def make_ct(mode: str, res: str) -> tuple[str, dict | None]:
    if mode == "real": return CT, None
    kind, seed = mode.split(":"); rng = random.Random(int(seed)); c = list(CT)
    if kind == "null":
        for i in POS: c[i] = rng.choice(AZ)
        return "".join(c), None
    day = 1440 if res == "min" else 86400
    fam = rng.choice(["lamps", "digits24", "digits12"]); t0 = rng.randrange(day); s = rng.randrange(1, 60)
    nf = fields(np.zeros((1, 24), np.int64), res, fam).shape[1]
    coef = [rng.randrange(1, 26) for _ in range(nf)]
    pi = list(range(26)); rng.shuffle(pi)
    t = (t0 + s * PA) % day; F = fields(t[None, :], res, fam)[0]; k = (np.array(coef) @ F) % 26
    for n, i in enumerate(POS): c[i] = AZ[(pi[AZ.index(CRIB[i])] + int(k[n])) % 26]      # model M_AZ
    return "".join(c), dict(fam=fam, t0=t0, s=s, coef=coef, target="M_AZ")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("mode"); ap.add_argument("--res", choices=("min", "sec"), default="min")
    ap.add_argument("--smax", type=int, default=0); ap.add_argument("--workers", type=int, default=14)
    ap.add_argument("--batch", type=int, default=48); ap.add_argument("--affinity", choices=("auto", "none", "pin"), default="none")
    ap.add_argument("--benchmark", action="store_true")
    a = ap.parse_args(); t_start = time.time()
    ct, truth = make_ct(a.mode, a.res)
    day = 1440 if a.res == "min" else 86400
    smax = a.smax or (1439 if a.res == "min" else 59)
    t0_all = list(range(day)) if not a.benchmark else list(range(0, day, 16 if a.res == "sec" else 4))
    if truth and truth["t0"] not in t0_all: t0_all.append(truth["t0"])
    sstep = 240 if a.res == "min" else 12
    jobs = [(a.res, fam, t0_all[x:x + a.batch], s, min(s + sstep, smax + 1))
            for fam in ("lamps", "digits24", "digits12") for x in range(0, len(t0_all), a.batch) for s in range(1, smax + 1, sstep)]
    total = 0; hits = []
    with ProcessPoolExecutor(a.workers, initializer=init, initargs=(ct, a.affinity)) as ex:
        for n, h in ex.map(work, jobs, chunksize=4): total += n; hits += h
    dt = time.time() - t_start
    inj = [h for h in hits if h[6]]
    print(f"mode={a.mode} res={a.res} clock settings (family x t0 x step)={total} x 4 targets workers={a.workers} batch={a.batch} "
          f"affinity={a.affinity} time={dt:.1f}s rate={total * 4 / dt / 1e6:.2f}M systems/s")
    print(f"  consistent clock settings: {len(hits)}; with a one-to-one implied alphabet (particular solution): {len(inj)}")
    for h in (inj or hits)[:25]: print("   ", h)
    if truth:
        print("TRUTH", truth)
        found = any(h[1] == truth["fam"] and h[2] == truth["target"] and h[3] == truth["t0"] and h[4] == truth["s"] for h in hits)
        print("planted setting recovered:", found)
    json.dump(dict(mode=a.mode, res=a.res, total=total, hits=hits[:5000], truth=truth),
              open(f"{HERE}/q14_{a.res}_{a.mode.replace(':', '_')}.json", "w"))


if __name__ == "__main__":
    main()
