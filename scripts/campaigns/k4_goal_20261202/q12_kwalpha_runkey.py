#!/usr/bin/env python3
"""Q12: keyword-built mixed alphabet (any of ~1.54M) + running key, co-linear.

Model.  sigma = a keyword-built alphabet (keyword first, tail straight or reversed; plus AZ, KA).
Alphabet pairs (cipher side, plain side): (s,s) Quagmire III, (s,AZ) (s,KA) Quagmire II-like,
(AZ,s) (KA,s) Quagmire I-like.  Residual r_i = xC(C_i) - xP(P_i) | xC + xP | xP - xC  (mod 26).
Key letter = N[r_i] with the row-label alphabet N in {sigma, AZ, KA}.  45 conventions per alphabet,
each read forwards and backwards (90 key readings).

Two tests on the 24 forced key letters (13 at 21-33, 11 at 63-73):
  LM    : English quadgram log10 score of the two fragments (18 quadgrams); top list vs matched nulls.
  EXACT : the 13-letter fragment looked up in every 13-gram of the on-disk source texts (fwd + rev),
          then confirmed on the 11-letter fragment 42 places later.
Modes: real | null:<seed> | plant:<seed>.  Hot path is numpy (native), parallel over processes.
Usage: q12_kwalpha_runkey.py MODE [--workers N] [--batch N] [--affinity auto|none|pin] [--benchmark] [--no-exact]
"""
from __future__ import annotations
import argparse, heapq, json, os, random, sys, time
from concurrent.futures import ProcessPoolExecutor
import numpy as np

HERE = "/data/kryptos/analysis_runs/k4_goal_20261202"
OLD = "/data/kryptos/analysis_runs/k4_goal_20261122"
RESCUE = "/data/vm-backup-prep-2026-09-29/tmp-rescue/-home-cpatrick-kryptos/31ae3543-f886-4416-b68d-fd593c335a2d/scratchpad/wf/scheidt_masking"
sys.path.insert(0, HERE)
from k4base import CT, CRIB, POS, AZ, KA  # noqa: E402

PT = {i: CRIB[i] for i in POS} if isinstance(CRIB, dict) else None
if PT is None:  # CRIB given as aligned string
    PT = {i: c for i, c in zip(POS, CRIB)}
PAIRS5 = (("s", "s"), ("s", "AZ"), ("s", "KA"), ("AZ", "s"), ("KA", "s"))
SIGNS = ("C-P", "C+P", "P-C")
NUMS = ("s", "AZ", "KA")
KA_CODE = np.array([ord(c) - 65 for c in KA], np.int64)
KA_INV = np.zeros(26, np.int64); KA_INV[KA_CODE] = np.arange(26)
F1 = list(range(0, 13)); F2 = list(range(13, 24))
QW = [(s, s + 1, s + 2, s + 3) for s in range(0, 10)] + [(s, s + 1, s + 2, s + 3) for s in range(13, 21)]
POW13 = (26 ** np.arange(12, -1, -1)).astype(np.uint64)
G: dict = {}


def keyed(word: str, base: str) -> str:
    seen = []
    for c in word + base:
        if c not in seen: seen.append(c)
    return "".join(seen)


def load_alphas() -> list[str]:
    words = set()
    for fn in ("/home/cpatrick/kryptos/wordlists/english.txt", "/home/cpatrick/kryptos/wordlists/thematic_keywords.txt",
               "/home/cpatrick/kryptos/wordlists/thematic_keywords_v2.txt"):
        for ln in open(fn, errors="replace"):
            w = ln.split("#")[0].strip().upper()
            if w.isalpha() and w.isascii() and 3 <= len(w) <= 20: words.add(w)
    return sorted({keyed(w, AZ) for w in words} | {keyed(w, AZ[::-1]) for w in words} | {AZ, KA})


def load_quad() -> tuple[np.ndarray, np.ndarray]:
    qj = json.load(open("/home/cpatrick/kryptos/data/english_quadgrams.json"))
    qt = np.full(26 ** 4, -7.0, np.float32)
    for g, v in qj.items():
        if len(g) == 4 and g.isalpha(): qt[sum((ord(c) - 65) * 26 ** (3 - j) for j, c in enumerate(g))] = v
    idx = np.arange(26 ** 4)
    a, b, c, d = idx // 17576, (idx // 676) % 26, (idx // 26) % 26, idx % 26
    return qt, qt[d * 17576 + c * 676 + b * 26 + a]      # forward table, table for the reversed reading


def load_corpus() -> tuple[np.ndarray, np.ndarray, list[str], np.ndarray, np.ndarray]:
    """All 13-grams of the on-disk source texts (fwd + rev) as sorted uint64 keys, with their offsets."""
    sys.path.insert(0, RESCUE)
    from sources import all_sources  # noqa: E402
    names, texts, starts, pos = [], [], [], 0
    for name, (t, cyc) in all_sources(True).items():
        if cyc and len(t) < 200: t = t * (200 // len(t) + 2)
        if len(t) < 60: continue
        for d in ("fwd", "rev"):
            s = t if d == "fwd" else t[::-1]
            names.append(f"{name}:{d}"); texts.append(s); starts.append(pos); pos += len(s)
    big = np.frombuffer("".join(texts).encode(), np.uint8).astype(np.int64) - 65
    bounds = np.array(starts + [pos])
    valid = np.zeros(len(big), bool)
    for s, e in zip(bounds[:-1], bounds[1:]):
        if e - s >= 53: valid[s:e - 52] = True          # 13-gram at o, 11-gram at o+42 inside one text
    offs = np.nonzero(valid)[0]
    key = np.zeros(len(offs), np.uint64)
    for j in range(13): key += big[offs + j].astype(np.uint64) * POW13[j]
    order = np.argsort(key, kind="stable")
    return key[order], offs[order], names, bounds, big


def make_ct(mode: str, alphas: list[str]) -> tuple[str, dict | None]:
    """real CT, a matched null (random letters at the crib slots), or a planted world (truth returned)."""
    if mode == "real": return CT, None
    kind, seed = mode.split(":"); rng = random.Random(int(seed)); c = list(CT)
    if kind == "null":
        for i in POS: c[i] = rng.choice(AZ)
        return "".join(c), None
    txt = "".join(ch for ch in open("/home/cpatrick/kryptos/reference/Carter_Tomb.txt", errors="replace").read().upper() if "A" <= ch <= "Z")
    o = rng.randrange(len(txt) - 200); key = txt[o:o + 97]
    s = rng.choice(alphas); pc, pp = rng.choice(PAIRS5); sg = rng.choice(SIGNS); nn = rng.choice(NUMS)
    al = {"s": s, "AZ": AZ, "KA": KA}
    for i in POS:
        r = al[nn].index(key[i]); xp = al[pp].index(PT[i])
        xc = (r + xp) % 26 if sg == "C-P" else (r - xp) % 26 if sg == "C+P" else (xp - r) % 26
        c[i] = al[pc][xc]
    truth = dict(alpha=s, pair=(pc, pp), sign=sg, num=nn, key=key[21:34] + "|" + key[63:74])
    return "".join(c), truth


def stage(args: tuple) -> tuple[list, list, int]:
    alphas, ct, topn, exact = args
    qt, qtr = G["qt"]; n = len(alphas)
    arr = np.frombuffer("".join(alphas).encode(), np.uint8).reshape(n, 26).astype(np.int64) - 65
    inv = np.zeros((n, 26), np.int64); np.put_along_axis(inv, arr, np.broadcast_to(np.arange(26), (n, 26)).copy(), axis=1)
    cc = np.array([ord(ct[i]) - 65 for i in POS]); pc = np.array([ord(PT[i]) - 65 for i in POS])
    X = {("s", "C"): inv[:, cc], ("s", "P"): inv[:, pc],
         ("AZ", "C"): np.broadcast_to(cc, (n, 24)), ("AZ", "P"): np.broadcast_to(pc, (n, 24)),
         ("KA", "C"): np.broadcast_to(KA_INV[cc], (n, 24)), ("KA", "P"): np.broadcast_to(KA_INV[pc], (n, 24))}
    best: list = []; hits: list = []; tested = 0
    for ci, (ac, ap) in enumerate(PAIRS5):
        xc, xp = X[(ac, "C")], X[(ap, "P")]
        for si, sg in enumerate(SIGNS):
            r = ((xc - xp) if sg == "C-P" else (xc + xp) if sg == "C+P" else (xp - xc)) % 26
            for ni, nn in enumerate(NUMS):
                a = np.take_along_axis(arr, r, axis=1) if nn == "s" else (r if nn == "AZ" else KA_CODE[r])
                code = [a[:, q[0]] * 17576 + a[:, q[1]] * 676 + a[:, q[2]] * 26 + a[:, q[3]] for q in QW]
                for di, tab in enumerate((qt, qtr)):
                    sc = np.zeros(n, np.float32)
                    for cd in code: sc += tab[cd]
                    tested += n; k = min(topn, n)
                    for j in np.argpartition(sc, -k)[-k:]:
                        f1 = "".join(AZ[x] for x in a[j, F1]); f2 = "".join(AZ[x] for x in a[j, F2])
                        if di: f1, f2 = f1[::-1], f2[::-1]
                        best.append((float(sc[j]), alphas[j], f"{ac}/{ap}|{sg}|N={nn}|{'rev' if di else 'fwd'}", f1 + "|" + f2))
                if exact:
                    keys, offs, big = G["ckeys"], G["coffs"], G["cbig"]
                    h = np.zeros(n, np.uint64)
                    for j in range(13): h += a[:, j].astype(np.uint64) * POW13[j]
                    p = np.searchsorted(keys, h); p[p >= len(keys)] = 0
                    for j in np.nonzero(keys[p] == h)[0]:
                        o = int(offs[p[j]]); ok2 = bool((big[o + 42:o + 53] == a[j, 13:24]).all())
                        hits.append((alphas[j], f"{ac}/{ap}|{sg}|N={nn}", o, ok2, "".join(AZ[x] for x in a[j, F1])))
    return heapq.nlargest(topn, best), hits, tested


def init(exact: bool, affinity: str) -> None:
    G["qt"] = load_quad()
    if exact:
        k, o, names, bounds, big = load_corpus(); G.update(ckeys=k, coffs=o, cbig=big)
    if affinity == "pin" and hasattr(os, "sched_setaffinity"):
        cpus = sorted(os.sched_getaffinity(0)); os.sched_setaffinity(0, {cpus[os.getpid() % len(cpus)]})


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("mode"); ap.add_argument("--workers", type=int, default=14); ap.add_argument("--batch", type=int, default=20000)
    ap.add_argument("--affinity", choices=("auto", "none", "pin"), default="none"); ap.add_argument("--benchmark", action="store_true")
    ap.add_argument("--no-exact", action="store_true"); ap.add_argument("--topn", type=int, default=25)
    a = ap.parse_args(); t0 = time.time()
    alphas = load_alphas()
    if a.benchmark: alphas = alphas[::8]            # every 8th alphabet: a spread subset for timing and controls
    ct, truth = make_ct(a.mode, alphas)
    exact = not a.no_exact
    jobs = [(alphas[i:i + a.batch], ct, a.topn, exact) for i in range(0, len(alphas), a.batch)]
    best: list = []; hits: list = []; tested = 0
    with ProcessPoolExecutor(a.workers, initializer=init, initargs=(exact, a.affinity)) as ex:
        for b, h, t in ex.map(stage, jobs):
            best = heapq.nlargest(a.topn, best + b); hits += h; tested += t
    dt = time.time() - t0
    print(f"mode={a.mode} alphabets={len(alphas)} key-readings={tested} workers={a.workers} batch={a.batch} affinity={a.affinity} "
          f"time={dt:.1f}s rate={tested / dt / 1e6:.2f}M/s exact={exact}")
    for s, al, cv, fr in best[:12]: print(f"  {s:8.2f}  {al}  {cv}  {fr}")
    print(f"EXACT 13-gram hits: {len(hits)}; confirmed on crib 2: {sum(1 for h in hits if h[3])}")
    for h in hits[:20]: print("   ", h)
    if truth:
        print("TRUTH", truth)
        rk = [i for i, (s, al, cv, fr) in enumerate(best) if al == truth["alpha"] and fr == truth["key"]]
        print("truth rank in top list:", (rk[0] + 1) if rk else "not in top list")
    json.dump(dict(mode=a.mode, tested=tested, best=best, hits=hits, truth=truth), open(f"{HERE}/q12_{a.mode.replace(':', '_')}.json", "w"))


if __name__ == "__main__":
    main()
