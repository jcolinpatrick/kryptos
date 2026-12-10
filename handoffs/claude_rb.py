#!/usr/bin/env python3
"""claude_rb.py: Ragbaby-type ciphers on K4 in carved order, for ANY 26-letter alphabet.  Letter k of word w is moved
a*w + b*k + c places along one mixed alphabet W (a = b = 1: the Ragbaby rule).  The 24 known places give
place_W(cipher) - place_W(plain) = shift; a system is excluded when these ties contradict each other or force two
letters onto one place of W.  Exact, no key search.  Design and rule: claude_rb_prereg.md.

Hot path: one compiled numba loop over 296,120,448 systems (a few minutes on one core).  It runs in ONE process on
purpose: the 22-worker cap is held by the calibration of claude_tk.py while this runs.

    PYTHONPATH=src python3 -u handoffs/claude_rb.py --selftest
    PYTHONPATH=src python3 -u handoffs/claude_rb.py --null          (20 shuffled texts)
    PYTHONPATH=src python3 -u handoffs/claude_rb.py --run           (reads K4; needs the two stages above)
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

for _v in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS", "NUMEXPR_NUM_THREADS", "NUMBA_NUM_THREADS"):
    os.environ.setdefault(_v, "1")

import numpy as np  # noqa: E402
from numba import njit  # noqa: E402

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import claude_nf as F  # noqa: E402   (constants and the shared helpers only)

KJ = F.KJ
OUT = HERE / "claude_rb_out"
CT, N, AZ = F.CT, F.N, F.AZ
POS = sorted(F.CRIB_DICT); PT = F.CRIB_DICT
ENE = ((4, 5, 4), (4, 9), (9, 4), (13,))                    # word lengths inside EASTNORTHEAST
BC = ((6, 5), (11,))                                        # inside BERLINCLOCK
OFFS = range(9)                                             # letters of the first word of a group that came before the known letters
NSHUF, NPLANT = 20, 400


def say(msg: str) -> None:
    print(time.strftime("%H:%M:%S"), msg, flush=True)


def divisions() -> list:
    """Every word division: (name, word index of each known place inside its group, place in the word counted from 1)."""
    out = []
    for e in ENE:
        for o1 in OFFS:
            for b in BC:
                for o2 in OFFS:
                    wj = []; kk = []
                    for lens, off in ((e, o1), (b, o2)):
                        for j, ln in enumerate(lens):
                            for k in range(1, ln + 1):
                                wj.append(j); kk.append(k + (off if j == 0 else 0))
                    out.append((f"{'|'.join(str(v) for v in e)}+{o1} / {'|'.join(str(v) for v in b)}+{o2}", wj, kk))
    return out


DIVS = divisions()
GRP = [0 if q < 40 else 1 for q in POS]                     # 0: EASTNORTHEAST, 1: BERLINCLOCK
NSYS = 26 ** 4 * len(DIVS)


@njit(cache=True, nogil=True)
def scan(P, C, grp, WJ, KK, d0, d1, out, ns):
    """Every system of divisions d0..d1.  Letters are tied by place(C) - place(P) = shift; a tree of letters with offsets
    to the root is kept.  out rows (division, a, b, c1, c2) for systems with no contradiction and no two letters on one place."""
    par = np.zeros(26, np.int64); pot = np.zeros(26, np.int64); r = np.zeros(24, np.int64); rt = np.zeros(26, np.int64); tp = np.zeros(26, np.int64)
    for d in range(d0, d1):
        for a in range(26):
            for b in range(26):
                for q in range(24):
                    r[q] = (a * WJ[d, q] + b * KK[d, q]) % 26
                for c1 in range(26):
                    for c2 in range(26):
                        for x in range(26):
                            par[x] = x; pot[x] = 0
                        ok = True
                        for q in range(24):
                            s = (r[q] + (c1 if grp[q] == 0 else c2)) % 26
                            x = P[q]; px = 0
                            while par[x] != x:
                                px += pot[x]; x = par[x]
                            y = C[q]; py = 0
                            while par[y] != y:
                                py += pot[y]; y = par[y]
                            if x == y:
                                if (py - px - s) % 26 != 0:
                                    ok = False
                                    break
                            else:
                                par[y] = x; pot[y] = (px + s - py) % 26
                        if not ok:
                            continue
                        for x in range(26):
                            y = x; t = 0
                            while par[y] != y:
                                t += pot[y]; y = par[y]
                            rt[x] = y; tp[x] = t % 26
                        for x in range(25):
                            for y in range(x + 1, 26):
                                if rt[x] == rt[y] and tp[x] == tp[y]:
                                    ok = False
                                    break
                            if not ok:
                                break
                        if ok:
                            if ns[0] < out.shape[0]:
                                k = ns[0]; out[k, 0] = d; out[k, 1] = a; out[k, 2] = b; out[k, 3] = c1; out[k, 4] = c2
                            ns[0] += 1


def arrays(ct: str) -> tuple:
    return (np.array([ord(PT[q]) - 65 for q in POS], dtype=np.int64), np.array([ord(ct[q]) - 65 for q in POS], dtype=np.int64), np.array(GRP, dtype=np.int64),
            np.array([d[1] for d in DIVS], dtype=np.int64), np.array([d[2] for d in DIVS], dtype=np.int64))


def kernel(ct: str, d0: int = 0, d1: int | None = None) -> list:
    out = np.zeros((200_000, 5), dtype=np.int64); ns = np.zeros(1, dtype=np.int64); scan(*arrays(ct), d0, len(DIVS) if d1 is None else d1, out, ns)
    assert ns[0] <= out.shape[0], "survivor list too short"
    return [tuple(int(v) for v in row) for row in out[:ns[0]]]


# ----------------------------------------------------------------------------- one system in plain Python (written independently of scan)
def shifts(sysm: tuple) -> list:
    d, a, b, c1, c2 = sysm; _, wj, kk = DIVS[d]
    return [(a * wj[i] + b * kk[i] + (c1 if GRP[i] == 0 else c2)) % 26 for i in range(24)]


def py_groups(ct: str, sysm: tuple) -> list | None:
    """Groups of tied letters as {letter: place relative to the group's first letter}, or None if the ties contradict each
    other or put two letters of a group on one place."""
    sh = shifts(sysm); adj: dict = {}
    for i, q in enumerate(POS):
        adj.setdefault(PT[q], []).append((ct[q], sh[i])); adj.setdefault(ct[q], []).append((PT[q], -sh[i]))
    seen: dict = {}; groups = []
    for x0 in sorted(adj):
        if x0 in seen:
            continue
        val = {x0: 0}; todo = [x0]
        while todo:
            x = todo.pop()
            for y, s in adj[x]:
                w = (val[x] + s) % 26
                if y not in val:
                    val[y] = w; todo.append(y)
                elif val[y] != w:
                    return None
        if len(set(val.values())) != len(val):
            return None
        seen.update(val); groups.append(val)
    return groups


def complete(groups: list) -> str | None:
    """A full alphabet (26 letters in order of place) that keeps every group's relative places, or None if none exists.
    Exact: every rotation of every group is tried; the first group is fixed (rotating the whole alphabet changes nothing)."""
    gs = sorted(groups, key=lambda g: -len(g)); used: dict = {}

    def put(i: int) -> bool:
        if i == len(gs):
            return True
        for t in range(1 if i == 0 else 26):
            cells = {(v + t) % 26: ch for ch, v in gs[i].items()}
            if not any(c in used for c in cells):
                used.update(cells)
                if put(i + 1):
                    return True
                for c in cells:
                    del used[c]
        return False

    if not put(0):
        return None
    rest = [ch for ch in AZ if ch not in used.values()]; free = [p for p in range(26) if p not in used]
    for p, ch in zip(free, rest):
        used[p] = ch
    return "".join(used[p] for p in range(26))


def holds(ct: str, sysm: tuple, W: str) -> bool:
    """Literal: every known letter moved its shift along W gives the carved letter."""
    sh = shifts(sysm)
    return all(W[(W.index(PT[q]) + sh[i]) % 26] == ct[q] for i, q in enumerate(POS))


def null_ct(j: int) -> str:
    return "".join(np.random.default_rng([4503, j]).permutation(list(CT)))


def plant(k: int) -> dict:
    rng = np.random.default_rng([4501, k]); W = "".join(rng.permutation(list(AZ))); sysm = (int(rng.integers(len(DIVS))), *(int(v) for v in rng.integers(0, 26, 4)))
    sh = shifts(sysm); ct = [AZ[int(v)] for v in rng.integers(0, 26, N)]
    for i, q in enumerate(POS):
        ct[q] = W[(W.index(PT[q]) + sh[i]) % 26]
    return dict(k=k, ct="".join(ct), W=W, sysm=sysm)


# ----------------------------------------------------------------------------- stages
def stage_selftest() -> bool:
    good = True

    def check(name: str, cond: bool, extra: str = "") -> None:
        nonlocal good
        good &= bool(cond); print(f"  [{'PASS' if cond else 'FAIL'}] {name}  {extra}", flush=True)

    OUT.mkdir(exist_ok=True); rng = np.random.default_rng(4500)
    d = [x for x in DIVS if x[0] == "4|5|4+0 / 6|5+0"]
    check("word divisions: 648, each with 24 places; EAST|NORTH|EAST / BERLIN|CLOCK numbers its words 0,1,2 / 0,1 and its letters from 1 in each word", len(DIVS) == 648 and all(len(x[1]) == 24 == len(x[2]) for x in DIVS) and len(d) == 1
          and d[0][1] == [0] * 4 + [1] * 5 + [2] * 4 + [0] * 6 + [1] * 5 and d[0][2] == [1, 2, 3, 4, 1, 2, 3, 4, 5, 1, 2, 3, 4, 1, 2, 3, 4, 5, 6, 1, 2, 3, 4, 5], f"{NSYS:,} systems")
    pl = [plant(k) for k in range(NPLANT)]; ok = True; nsurv = []
    for t in pl:
        s = t["sysm"]; got = kernel(t["ct"], s[0], s[0] + 1); g = py_groups(t["ct"], s); W2 = complete(g) if g else None
        ok &= s in got and holds(t["ct"], s, t["W"]) and g is not None and W2 is not None and holds(t["ct"], s, W2) and sorted(W2) == list(AZ); nsurv.append(len(got))
    check(f"{NPLANT} planted systems (random alphabet, steps, constants, division): each survives at its own parameters, its alphabet satisfies every equation literally, and the completion search returns an alphabet that does too", ok,
          f"survivors in the planted division ({26 ** 4:,} systems each): {min(nsurv)}..{max(nsurv)}")
    ok = True; n = 0; npass = 0
    for trial in range(40):                                     # compiled against plain Python: every system of one (division, a, b) block
        t = pl[trial]; ct = t["ct"] if trial % 2 else null_ct(900 + trial); dd = t["sysm"][0] if trial % 4 < 2 else int(rng.integers(len(DIVS))); got = set(kernel(ct, dd, dd + 1))
        a, b = (t["sysm"][1], t["sysm"][2]) if trial % 4 < 2 else (int(rng.integers(26)), int(rng.integers(26)))
        for c1 in range(26):
            for c2 in range(26):
                s = (dd, a, b, c1, c2); p = py_groups(ct, s) is not None; ok &= p == (s in got); n += 1; npass += p
    check("compiled test equals the plain Python test (planted and shuffled texts)", ok and npass > 0, f"{n:,} systems, {npass} of them passing")
    bad = [{"A": 0, "B": 1, "C": 2, "D": 3, "E": 4, "F": 5, "G": 6, "H": 7, "I": 8, "J": 9, "K": 10, "L": 11, "M": 12, "N": 13}, {"O": 0, "P": 2, "Q": 4, "R": 6, "S": 8, "T": 10, "U": 12, "V": 14, "W": 16, "X": 18, "Y": 20, "Z": 22, }]
    fine = [{"A": 0, "B": 2, "C": 4}, {"D": 0, "E": 2}, {"F": 0, "G": 13}]; W3 = complete(fine)
    check("completion search: two groups that cannot share the alphabet (14 neighbours and 12 letters two apart) give none; three groups that can are placed with their relative places kept", complete(bad) is None and W3 is not None
          and all((W3.index(b) - W3.index(a)) % 26 == (g[b] - g[a]) % 26 for g in fine for a in g for b in g) and sorted(W3) == list(AZ), W3 or "")
    t = pl[0]; x = list(t["ct"]); q = POS[5]; x[q] = AZ[(AZ.index(x[q]) + 1) % 26]; x = "".join(x); g0 = py_groups(x, t["sysm"])
    check("one changed letter under a known word: the planted alphabet no longer satisfies the equations", not holds(x, t["sysm"], t["W"]), "the ties now contradict each other" if g0 is None else "the ties are still consistent with another alphabet")
    print("SELFTEST", "PASS" if good else "FAIL", flush=True)
    KJ.jdump(dict(passed=bool(good), script=KJ.sha(Path(__file__).resolve()), time=time.strftime("%Y-%m-%d %H:%M:%S %Z")), OUT / "selftest.json")
    return good


def full(ct: str) -> dict:
    t0 = time.perf_counter(); surv = kernel(ct); done = []
    for s in surv:
        g = py_groups(ct, s)
        if g is None:
            raise RuntimeError(f"compiled test and plain Python disagree on {s}")
        W = complete(g)
        if W is not None and not holds(ct, s, W):
            raise RuntimeError(f"completed alphabet fails the equations for {s}")
        done.append(dict(sys=list(s), division=DIVS[s[0]][0], alphabet=W, tied=sum(len(v) for v in g), groups=len(g)))
    return dict(passed_ties=len(surv), survivors=[x for x in done if x["alphabet"] is not None], seconds=round(time.perf_counter() - t0, 1))


def stage_null() -> None:
    OUT.mkdir(exist_ok=True); res = []
    for j in range(NSHUF):
        r = full(null_ct(j)); res.append(dict(j=j, passed_ties=r["passed_ties"], survivors=len(r["survivors"]), ragbaby=sum(1 for x in r["survivors"] if x["sys"][1] == 1 and x["sys"][2] == 1), seconds=r["seconds"]))
        say(f"shuffled text {j}: {r['passed_ties']} systems pass the ties, {len(r['survivors'])} survive completion, {r['seconds']}s")
    KJ.jdump(dict(script=KJ.sha(Path(__file__).resolve()), nulls=res, time=time.strftime("%Y-%m-%d %H:%M:%S %Z")), OUT / "null.json")


def stage_run() -> None:
    me = KJ.sha(Path(__file__).resolve()); st = json.loads((OUT / "selftest.json").read_text()); nu = json.loads((OUT / "null.json").read_text())
    if not st["passed"] or st["script"] != me or nu["script"] != me or len(nu["nulls"]) != NSHUF:
        raise SystemExit("no passing self-test and complete shuffled-text run of exactly this script: refusing to read K4")
    r = full(CT); ns = sorted(x["survivors"] for x in nu["nulls"]); r.update(systems=NSYS, null_survivors=ns, script=me, time=time.strftime("%Y-%m-%d %H:%M:%S %Z"))
    KJ.jdump(r, OUT / "k4.json"); k = len(r["survivors"])
    say(f"K4: {NSYS:,} systems; {r['passed_ties']} pass the ties; {k} survive completion; shuffled texts: {ns[0]}..{ns[-1]} survivors; {r['seconds']}s")
    for x in r["survivors"][:40]:
        say(f"  survivor division {x['division']}, a {x['sys'][1]}, b {x['sys'][2]}, c1 {x['sys'][3]}, c2 {x['sys'][4]}, {x['tied']} letters tied in {x['groups']} groups, one alphabet {x['alphabet']}")
    if k == 0:
        say("VERDICT: excluded exactly. No 26-letter alphabet makes K4's known words a cipher of this family, for any steps a, b, any constants and any of the 648 word divisions.")
    elif k > ns[-1] or any(x["sys"][1] == 1 and x["sys"][2] == 1 for x in r["survivors"]):
        say("VERDICT: survivors to examine by hand (more than every shuffled text, or one at a = b = 1).")
    else:
        say("VERDICT: chance survivors only (no more than shuffled texts, none at a = b = 1): no candidate; no exclusion is claimed for the surviving systems.")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for f in ("selftest", "null", "run"):
        ap.add_argument("--" + f, action="store_true")
    a = ap.parse_args()
    if a.selftest and not stage_selftest():
        return 1
    if a.null:
        stage_null()
    if a.run:
        stage_run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
