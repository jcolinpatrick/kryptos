#!/usr/bin/env python3
"""claude_kaj.py: a keyword alphabet on one side, a secret alphabet on the other.

Owner's ranked list of 2026-12-02, rank 4 of 8 (`keyword_alphabet_join`). Exact, no score in the filter.

  Kc : idx_Y(C_i) = pi(P_i) + k_i        Y a keyword alphabet, pi ANY one-to-one map       (11 equations)
  Kp : C_i = sigma(idx_Y(P_i) + k_i)     Y a keyword alphabet, sigma ANY one-to-one map    (10 equations)
  C  : num(C_i) = pi(P_i) + s*idx_Y(T[o + d*i])   num = AZ or KA, T a sculpture text, pi ANY map (11 equations)

  Arm A  Kc and Kp, Pool F alphabets, k_i = a*i + m*f(i), f any feature of S/features.py
  Arm B  Kc only,   Pool E alphabets, k_i = a*i + s*g_i,  g any stream of the hand-number bank (K2 coordinates excluded)
  Arm C  Pool E alphabets x 24,008 text windows (stride 1); thematic alphabets x strides 2..40

Stages: --selftest --benchmark --calib --freeze --run --report.  K4 is read only by --run, after --freeze.
"""
from __future__ import annotations

import os

for _v in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS", "NUMEXPR_NUM_THREADS"):
    os.environ.setdefault(_v, "1")

import argparse
import glob
import hashlib
import json
import logging
import math
import multiprocessing as mp
import platform
import sys
import time
from dataclasses import dataclass
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
S = Path("/data/kryptos/analysis_runs/k4_goal_20261202")
sys.path[:0] = [str(ROOT / "src"), str(HERE), str(S), str(S / "ideate_handseq"), str(S / "ideate_agency"),
                str(ROOT / "scripts" / "crib_analysis")]

from kryptos.kernel.constants import CRIB_DICT, CT  # noqa: E402

OUT = HERE / "claude_kaj_out"
CACHE = ROOT / "analysis_runs" / "claude_kaj_cache"
PREREG = HERE / "claude_kaj_prereg.md"
WL = ROOT / "wordlists"
WORDFILES = ("thematic_keywords.txt", "thematic_keywords_v2.txt", "quagmire3_keywords_oranchak.txt",
             "quagmire4_keywords_oranchak.txt", "english.txt")
AZ = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
KA = "KRYPTOSABCDEFGHIJLMNQUVWXZ"
NUMS = {"AZ": AZ, "KA": KA}
N = 97
POS = sorted(CRIB_DICT)
POSA = np.array(POS, dtype=np.int64)
NON = [i for i in range(N) if i not in CRIB_DICT]
I97 = np.arange(N, dtype=np.int64)
UNITS = [u for u in range(1, 26) if math.gcd(u, 26) == 1]
INV26 = {u: pow(u, -1, 26) for u in UNITS}
INV13 = {t: pow(t, -1, 13) for t in range(1, 13)}
SPEC_KC = [(24, 28), (21, 30), (22, 31), (23, 32), (28, 33), (30, 64), (27, 65), (25, 68), (66, 70), (26, 71), (69, 72)]
SPEC_KP = [(25, 26), (23, 28), (32, 33), (29, 63), (27, 65), (24, 66), (67, 68), (21, 71), (65, 72), (31, 73)]
NPLANT_READ = 20          # planted worlds per frame that calibrate the reading of a survivor
NPLANT_JOIN = 4           # planted worlds per arm and frame that the join must recover
NNULL = 3                 # matched null worlds per arm and frame
NDRAW = 1000              # random-key draws behind each survivor's reading
log = logging.getLogger("kaj")
_B: dict = {}             # big read-only arrays, set in the parent before a pool forks


# ----------------------------------------------------------------------------- small tools
def code(M: np.ndarray, base: int = 26) -> np.ndarray:
    """Pack each row (values 0..base-1) into one 64-bit integer."""
    out = np.zeros(M.shape[0], dtype=np.uint64)
    for e in range(M.shape[1]):
        out = out * np.uint64(base) + M[:, e].astype(np.uint64)
    return out


def chain_pairs(seq) -> tuple[np.ndarray, np.ndarray]:
    """Consecutive occurrences of each value: columns (m, n), m < n."""
    last: dict[int, int] = {}
    pm, pn = [], []
    for n, x in enumerate(seq):
        x = int(x)
        if x in last:
            pm.append(last[x]); pn.append(n)
        last[x] = n
    return np.array(pm, dtype=np.int64), np.array(pn, dtype=np.int64)


def firsts(seq) -> np.ndarray:
    seen, out = set(), []
    for n, x in enumerate(seq):
        if int(x) not in seen:
            seen.add(int(x)); out.append(n)
    return np.array(out, dtype=np.int64)


def pos_matrix(alphs: np.ndarray) -> np.ndarray:
    """alphs: array of 26-byte strings. Row r, column L = place of letter L (A=0) in alphabet r."""
    a = np.frombuffer(alphs.tobytes(), dtype=np.uint8).reshape(-1, 26) - 65
    return np.argsort(a, axis=1).astype(np.uint8)


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def jdump(obj, path: Path) -> None:
    def enc(o):
        if isinstance(o, (np.integer,)):
            return int(o)
        if isinstance(o, (np.floating,)):
            return float(o)
        if isinstance(o, np.ndarray):
            return o.tolist()
        raise TypeError(type(o))
    path.write_text(json.dumps(obj, indent=1, default=enc))


# ----------------------------------------------------------------------------- worlds
@dataclass
class World:
    name: str
    pl: np.ndarray            # plaintext letters at the 24 crib slots (A=0)
    cl: np.ndarray            # cipher letters at the 24 crib slots
    ct: str                   # 97 cipher letters
    pt: str | None = None     # planted plaintext
    truth: dict | None = None


PL0 = np.array([ord(CRIB_DICT[p]) - 65 for p in POS], dtype=np.int64)
CL0 = np.array([ord(CT[p]) - 65 for p in POS], dtype=np.int64)


def k4_world() -> World:
    return World("K4", PL0.copy(), CL0.copy(), CT)


def with_crib_ct(cl: np.ndarray) -> str:
    ct = list(CT)
    for n, p in enumerate(POS):
        ct[p] = AZ[int(cl[n])]
    return "".join(ct)


def null_world(arm: str, frame: str, j: int) -> World:
    """Kc and C: random cipher letters at the crib slots. Kp: real cipher letters, random plaintext letters."""
    rng = np.random.default_rng([3102, "ABC".index(arm), 0 if frame == "Kc" else 1, j])
    r = rng.integers(0, 26, 24)
    if frame == "Kp":
        return World(f"null{j}", r, CL0.copy(), CT)
    return World(f"null{j}", PL0.copy(), r, with_crib_ct(r))


# ----------------------------------------------------------------------------- alphabet pools
def constructions(word: str):
    """Verbatim from S/ideate_beyondM/x06_parity_alphabet_scan.py (that file runs a scan at import)."""
    kw = []
    for ch in word:
        if ch not in kw:
            kw.append(ch)
    if len(kw) < 2:
        return
    rest = [c for c in AZ if c not in kw]
    base = "".join(kw + rest)
    yield "keyed", base
    yield "keyed_rev", base[::-1]
    yield "kw_last", "".join(rest + kw)
    yield "keyed_restrev", "".join(kw + rest[::-1])
    w = len(kw); rows = [base[i:i + w] for i in range(0, 26, w)]
    order = sorted(range(w), key=lambda c: kw[c])
    yield "transposed", "".join(r[c] for c in order for r in rows if c < len(r))


def words(fname: str, minlen: int = 3):
    seen = set()
    for line in open(WL / fname, errors="ignore"):
        w = "".join(ch for ch in line.strip().upper() if "A" <= ch <= "Z")
        if len(w) >= minlen and w not in seen:
            seen.add(w); yield w


def layings() -> dict[str, str]:
    """The four 2x13 chart layings (agency proposal 14)."""
    out = {}
    for xn, X in NUMS.items():
        for kind in ("pairs", "halves"):
            al = [""] * 26
            for n, ch in enumerate(X):
                par, r13 = (n % 2, n // 2) if kind == "pairs" else (n // 13, n % 13)
                x = next(v for v in range(26) if v % 2 == par and v % 13 == r13)
                al[x] = ch
            out[f"{kind}_{xn}"] = "".join(al)
    return out


def pool_F() -> np.ndarray:
    fn = CACHE / "poolF.npy"
    if not fn.exists():
        CACHE.mkdir(parents=True, exist_ok=True)
        s = {AZ, KA} | set(layings().values())
        for f in WORDFILES:
            for w in words(f):
                for _, a in constructions(w):
                    s.add(a)
        np.save(fn, np.array(sorted(s), dtype="S26"))
    return np.load(fn)


def pool_E() -> tuple[np.ndarray, np.ndarray]:
    """(full pool, thematic subset) of e_crib_74's build_alphabets()."""
    fn, ft = CACHE / "poolE.npy", CACHE / "poolE_thematic.npy"
    if not fn.exists():
        CACHE.mkdir(parents=True, exist_ok=True)
        import e_crib_74_gromark_generalized_exact as g74
        full, them = g74.build_alphabets()
        np.save(fn, np.array(full, dtype="S26")); np.save(ft, np.array(them, dtype="S26"))
    return np.load(fn), np.load(ft)


def label_F(alph: str, cap: int = 6) -> list[str]:
    out = [k for k, v in {"AZ": AZ, "KA": KA, **layings()}.items() if v == alph]
    for f in WORDFILES:
        for w in words(f):
            for kind, a in constructions(w):
                if a == alph:
                    out.append(f"{w}/{kind}")
                    if len(out) >= cap:
                        return out
    return out


def label_E(alph: str, cap: int = 6) -> list[str]:
    import re
    import e_crib_74_gromark_generalized_exact as g74
    out = [k for k, v in NUMS.items() if v == alph]
    for f in WORDFILES:
        for line in open(WL / f, errors="ignore"):
            w = re.sub("[^A-Z]", "", line.upper())
            if len(w) >= 2 and (g74.kw_first(w) == alph or g74.kw_columnar(w) == alph):
                out.append(w)
                if len(out) >= cap:
                    return out
    return out


# ----------------------------------------------------------------------------- Arm A: rule keys
_FEAT: dict = {}


def feats() -> dict:
    """Feature library on all 97 positions, and its classes on the 24 crib slots (values relative to slot 0)."""
    if not _FEAT:
        import features as FT
        names, rows, tier = [], [], []
        for t, fn in (("c", FT.tier_c), ("ct", FT.tier_ct), ("text", FT.tier_text)):
            for k, v in fn().items():
                names.append(k); rows.append(np.asarray(v, dtype=np.int64) % 26); tier.append(t)
        F = np.array(rows, dtype=np.int64)
        rel = (F[:, POSA] - F[:, POSA[:1]]) % 26
        _, first, inv = np.unique(_rowhash(rel), return_index=True, return_inverse=True)
        _FEAT.update(F=F, names=names, tier=np.array(tier), rel=rel[first], cls=inv, first=first)
    return _FEAT


def _rowhash(M: np.ndarray) -> np.ndarray:
    """Exact key for a 24-column row of values 0..25: two packed halves combined (no collisions: 26^12 < 2^57)."""
    a, b = code(M[:, :12]), code(M[:, 12:])
    order = np.lexsort((b, a))
    key = np.zeros(M.shape[0], dtype=np.uint64)
    new = np.ones(M.shape[0], dtype=bool)
    new[1:] = (a[order][1:] != a[order][:-1]) | (b[order][1:] != b[order][:-1])
    key[order] = np.cumsum(new).astype(np.uint64)
    return key


def need_of(frame: str, pos: np.ndarray, w: World, pm, pn) -> np.ndarray:
    if frame == "Kc":
        x = pos[:, w.cl].astype(np.int16)
        return (x[:, pn] - x[:, pm]) % 26
    x = pos[:, w.pl].astype(np.int16)
    return (x[:, pm] - x[:, pn]) % 26


def inj(frame: str, x24: np.ndarray, K: np.ndarray, w: World) -> np.ndarray:
    """K (R, 24) key values at the crib slots. True where the implied secret alphabet is one-to-one."""
    cols = firsts(w.pl if frame == "Kc" else w.cl)
    sgn = -1 if frame == "Kc" else 1
    V = (x24[None, cols].astype(np.int64) + sgn * K[:, cols]) % 26
    V.sort(axis=1)
    return (np.diff(V, axis=1) != 0).all(axis=1)


def inj_ref(frame: str, x24, k24, w: World) -> bool:
    """Dictionary reference: consistent AND one-to-one."""
    d: dict[int, int] = {}
    for n in range(24):
        key = int(w.pl[n]) if frame == "Kc" else int(w.cl[n])
        val = int((x24[n] - k24[n]) % 26) if frame == "Kc" else int((x24[n] + k24[n]) % 26)
        if d.setdefault(key, val) != val:
            return False
    return len(set(d.values())) == len(d)


def join_A(frame: str, w: World, alphs: np.ndarray, pos: np.ndarray, cap: int = 400, want: tuple | None = None) -> dict:
    """want = (alphabet index, a, m, class): reported in `want_found` whatever the listing caps do."""
    ft = feats()
    seq = w.pl if frame == "Kc" else w.cl
    pm, pn = chain_pairs(seq)
    E = len(pm)
    gaps = (POSA[pn] - POSA[pm]) % 26
    ncode = code(need_of(frame, pos, w, pm, pn))
    uniq, inv = np.unique(ncode, return_inverse=True)
    dF = (ft["rel"][:, pn] - ft["rel"][:, pm]) % 26
    ms = np.arange(1, 26, dtype=np.int64)
    hits, offered = [], []
    for a in range(26):
        off = (a * gaps[None, None, :] + ms[:, None, None] * dF[None, :, :]) % 26          # (25, classes, E)
        oc = code(off.reshape(-1, E))
        offered.append(np.unique(oc))
        ix = np.minimum(np.searchsorted(uniq, oc), len(uniq) - 1)
        for j in np.flatnonzero(uniq[ix] == oc):
            hits.append((int(ix[j]), a, int(ms[j // dF.shape[0]]), int(j % dF.shape[0])))
    offered = np.unique(np.concatenate(offered))
    matches = int(np.isin(uniq, offered).sum())
    res = dict(frame=frame, world=w.name, equations=E, alphabets=int(len(alphs)), groups=int(len(uniq)),
               classes=int(dF.shape[0]), offered=int(len(offered)),
               expected=float(len(uniq)) * float(len(offered)) / 26.0 ** E, matches=matches,
               key_hits=len(hits), solutions=0, one_to_one=0, hits=[], survivors=[], want_found=False)
    order = np.argsort(inv, kind="stable")
    starts = np.concatenate([[0], np.cumsum(np.bincount(inv, minlength=len(uniq)))])
    for g, a, m, c in hits:
        members = order[starts[g]:starts[g + 1]]
        k24 = ((a * POSA + m * ft["rel"][c]) % 26)[None, :]
        nfeat = int((ft["cls"] == c).sum())
        res["solutions"] += len(members) * nfeat
        for y in members:
            ok = bool(inj(frame, pos[y, w.cl if frame == "Kc" else w.pl], k24, w)[0])
            res["one_to_one"] += ok * nfeat
            res["want_found"] |= ok and want == (int(y), a, m, c)
            rec = dict(alphabet=alphs[y].decode(), y=int(y), a=a, m=m, cls=c, features=nfeat,
                       example=ft["names"][int(ft["first"][c])], one_to_one=ok)
            if len(res["hits"]) < cap:
                res["hits"].append(rec)
            if ok and len(res["survivors"]) < cap:
                res["survivors"].append(rec)
    return res


# ----------------------------------------------------------------------------- reading a survivor
def read_M(x97: np.ndarray, k97: np.ndarray, w: World) -> str | None:
    """num(C_i) = pi(P_i) + k_i with num(C_i) = x97. Crib letters upper case, read letters lower case,
    '.' = a letter that is not one of the crib letters."""
    v = (x97 - k97) % 26
    inv: dict[int, str] = {}
    for n, p in enumerate(POS):
        ch = AZ[int(w.pl[n])]
        if inv.setdefault(int(v[p]), ch) != ch:
            return None
    out = [inv.get(int(v[i]), ".").lower() for i in range(N)]
    for n, p in enumerate(POS):
        out[p] = AZ[int(w.pl[n])]
    return "".join(out)


def read_D(alph: str, k97: np.ndarray, w: World) -> str | None:
    """C_i = sigma(idx_Y(P_i) + k_i). '?' = cipher letter that no crib fixes."""
    idx = {c: i for i, c in enumerate(alph)}
    sinv: dict[str, int] = {}
    for n, p in enumerate(POS):
        val = int((idx[AZ[int(w.pl[n])]] + k97[p]) % 26)
        if sinv.setdefault(w.ct[p], val) != val:
            return None
    out = [alph[int((sinv[w.ct[i]] - k97[i]) % 26)].lower() if w.ct[i] in sinv else "?" for i in range(N)]
    for n, p in enumerate(POS):
        out[p] = AZ[int(w.pl[n])]
    return "".join(out)


def lk():
    import claude_lk as LK
    if not LK._G.get("lib"):
        LK.load()
    return LK


def score_survivor(kind: str, alph: str, x97: np.ndarray | None, k97: np.ndarray, w: World, seed: list[int]) -> dict:
    """Exact reading score of one key, and the same score for NDRAW keys that agree with it on the crib
    slots and are uniformly random everywhere else (what a chance fit reads like)."""
    LK = lk()
    rd = (lambda k: read_M(x97, k, w)) if kind == "M" else (lambda k: read_D(alph, k, w))
    text = rd(k97)
    s = LK.llr_text(text)
    rng = np.random.default_rng([3103] + seed)
    draws = np.empty(NDRAW)
    for t in range(NDRAW):
        k = k97.copy(); k[NON] = rng.integers(0, 26, len(NON))
        draws[t] = LK.llr_text(rd(k))
    return dict(text=text, score=float(s), draw_max=float(draws.max()), draw_mean=float(draws.mean()),
                above_all_draws=bool(s > draws.max()))


def x97_of(alph: str, ct: str) -> np.ndarray:
    idx = {c: i for i, c in enumerate(alph)}
    return np.array([idx[c] for c in ct], dtype=np.int64)


# ----------------------------------------------------------------------------- Arm B: number streams
def bank() -> tuple[np.ndarray, list[tuple[str, int]]]:
    if "G" not in _B:
        parts, index = [], []
        for fn in sorted(glob.glob(str(S / "ideate_handseq" / "banks" / "*.npy"))):
            nm = Path(fn).stem
            if nm == "K2_coordinates_expanded":
                continue
            a = np.load(fn); parts.append(a); index.append((nm, int(a.shape[0])))
        _B["G"] = np.concatenate(parts, axis=0); _B["Gindex"] = index
    return _B["G"], _B["Gindex"]


def where(row: int) -> tuple[str, int]:
    for nm, n in bank()[1]:
        if row < n:
            return nm, row
        row -= n
    raise IndexError(row)


def tables_B(G: np.ndarray | None = None) -> dict:
    """Stream differences at the 11 Kc pairs, sorted, for mod 26, 13 and 2."""
    key = "TB" if G is None else None
    if key and key in _B:
        return _B[key]
    Gm = bank()[0] if G is None else G
    pm, pn = chain_pairs(PL0)
    dG = (Gm[:, pn].astype(np.int16) - Gm[:, pm].astype(np.int16)) % 26
    T = {}
    for mod in (26, 13, 2):
        c = code(dG % mod, mod); o = np.argsort(c, kind="stable")
        T[mod] = (c[o], o.astype(np.int32))
    if key:
        _B[key] = T
    return T


def _lookup(tab: np.ndarray, q: np.ndarray) -> list[tuple[int, int, int]]:
    lo = np.searchsorted(tab, q, "left")
    ok = np.flatnonzero((lo < len(tab)) & (tab[np.minimum(lo, len(tab) - 1)] == q))
    return [(int(wi), int(lo[wi]), int(np.searchsorted(tab, q[wi], "right"))) for wi in ok]


def _scan_B(a: int) -> list[tuple]:
    need, gaps, T = _B["needU"], _B["gapsB"], _B["TBuse"]
    Tn = (need - a * gaps[None, :]) % 26
    out = []
    for u in UNITS:
        out += [(wi, a, u, 26, lo, hi) for wi, lo, hi in _lookup(T[26][0], code((Tn * INV26[u]) % 26))]
    ev = np.flatnonzero((Tn % 2 == 0).all(axis=1))
    if ev.size:
        for t in range(1, 13):
            out += [(int(ev[wi]), a, 2 * t, 13, lo, hi)
                    for wi, lo, hi in _lookup(T[13][0], code(((Tn[ev] // 2) * INV13[t]) % 13, 13))]
    th = np.flatnonzero((Tn % 13 == 0).all(axis=1))
    if th.size:
        out += [(int(th[wi]), a, 13, 2, lo, hi) for wi, lo, hi in _lookup(T[2][0], code(Tn[th] // 13, 2))]
    return out


def join_B(w: World, alphs: np.ndarray, pos: np.ndarray, pool_args: dict, G=None, cap: int = 400) -> dict:
    Gm = bank()[0] if G is None else G
    T = tables_B(G)
    pm, pn = chain_pairs(w.pl)
    assert np.array_equal(w.pl, PL0), "Arm B is Kc only: the plaintext cribs are fixed"
    gaps = (POSA[pn] - POSA[pm]) % 26
    need = need_of("Kc", pos, w, pm, pn).astype(np.int32)
    uniq, first, inv = np.unique(code(need), return_index=True, return_inverse=True)
    _B.update(needU=need[first], gapsB=gaps.astype(np.int32), TBuse=T)
    with make_pool(**pool_args) as pool:
        raw = [h for part in pool.map(_scan_B, range(26)) for h in part]
    res = dict(frame="Kc", world=w.name, alphabets=int(len(alphs)), groups=int(len(uniq)), streams=int(Gm.shape[0]),
               expected=float(len(alphs)) * 650.0 * Gm.shape[0] / 26.0 ** 11, key_hits=len(raw), solutions=0,
               one_to_one=0, hits=[], survivors=[])
    for g, a, s, mod, lo, hi in raw:
        rows = np.sort(T[mod][1][lo:hi].astype(np.int64))
        members = np.flatnonzero(inv == g)
        K = (a * POSA[None, :] + s * Gm[rows].astype(np.int64)) % 26
        res["solutions"] += len(members) * len(rows)
        for y in members:
            ok = inj("Kc", pos[y, w.cl], K, w)
            res["one_to_one"] += int(ok.sum())
            for r, o in zip(rows[:20], ok[:20]):
                rec = dict(alphabet=alphs[y].decode(), y=int(y), a=a, s=s, row=int(r), stream=list(where(int(r))) if G is None else None,
                           rows_in_hit=len(rows), one_to_one=bool(o))
                if len(res["hits"]) < cap:
                    res["hits"].append(rec)
            for r in rows[ok][:50]:
                if len(res["survivors"]) < cap:
                    res["survivors"].append(dict(alphabet=alphs[y].decode(), y=int(y), a=a, s=s, row=int(r),
                                                 stream=list(where(int(r))) if G is None else None))
    res["_raw"] = raw
    return res


# ----------------------------------------------------------------------------- Arm C: text keys through a keyword alphabet
_LIB: dict = {}


def library() -> list[tuple[str, str, np.ndarray]]:
    """(name, direction, letters) for the 31 sculpture texts, forward and reversed (order of a5.windows)."""
    if not _LIB:
        import e_crib_75_sculpture_running_key_verified as e75
        rows = []
        for name, raw in e75.build_library().items():
            t = "".join(ch for ch in raw.upper() if ch.isalpha())
            for direction in ("fwd", "rev"):
                tt = t if direction == "fwd" else t[::-1]
                if len(tt) >= 2:
                    rows.append((name, direction, np.frombuffer(tt.encode(), dtype=np.uint8).astype(np.int64) - 65))
        _LIB["rows"] = rows
    return _LIB["rows"]


def windows(strides=(1,)) -> tuple[np.ndarray, list[tuple[str, str, int, int]]]:
    """Text letters at the 24 crib slots for every text, direction, cyclic offset and stride."""
    key = ("W", tuple(strides))
    if key not in _LIB:
        rows, labels = [], []
        for d in strides:
            for name, direction, v in library():
                L = len(v)
                rows.append(v[(np.arange(L)[:, None] + d * POSA[None, :]) % L].astype(np.uint8))
                labels += [(name, direction, o, d) for o in range(L)]
        _LIB[key] = (np.concatenate(rows), labels)
    return _LIB[key]


def text97(label) -> np.ndarray:
    name, direction, o, d = label
    v = next(x for n, dr, x in library() if n == name and dr == direction)
    return v[(o + d * I97) % len(v)]


COMBOS = [("AZ", 1), ("AZ", -1), ("KA", 1), ("KA", -1)]


def targets_C(w: World, pm, pn) -> np.ndarray:
    """tau(T_n) - tau(T_m) must equal s*(num(C_n) - num(C_m)) for the four (num, s)."""
    tg = np.zeros((4, len(pm)), dtype=np.uint8)
    for c, (num, s) in enumerate(COMBOS):
        x = np.array([NUMS[num].index(AZ[int(v)]) for v in w.cl], dtype=np.int64)
        tg[c] = (s * (x[pn] - x[pm])) % 26
    return tg


def _scan_C(task: tuple[int, int]) -> list[tuple[int, int, int]]:
    lo, hi = task
    WC, tg, pos = _B["WC"], _B["tgC"], _B["posC"]
    E, nW = WC.shape
    step = max(1, 4_000_000 // nW)
    out = []
    for b0 in range(lo, hi, step):
        pc = pos[b0:min(hi, b0 + step)].astype(np.int16)
        T2 = ((pc[:, None, :] - pc[:, :, None]) % 26).astype(np.uint8).reshape(len(pc), 676)      # [x*26+y] = tau(y)-tau(x)
        D = T2[:, WC[0]]
        for t0 in np.unique(tg[:, 0]):
            ai, r = np.nonzero(D == t0)
            for c in np.flatnonzero(tg[:, 0] == t0):
                a2, r2 = ai, r
                for e in range(1, E):
                    if a2.size == 0:
                        break
                    keep = T2[a2, WC[e][r2]] == tg[c, e]
                    a2, r2 = a2[keep], r2[keep]
                out += [(b0 + int(x), int(y), int(c)) for x, y in zip(a2, r2)]
    return out


def join_C(w: World, alphs: np.ndarray, pos: np.ndarray, strides, pool_args: dict, batch: int, cap: int = 400) -> dict:
    W, labels = windows(strides)
    pm, pn = chain_pairs(w.pl)
    WC = (W[:, pm].astype(np.uint16) * 26 + W[:, pn].astype(np.uint16)).T.copy()
    tg = targets_C(w, pm, pn)
    _B.update(WC=WC, tgC=tg, posC=pos)
    tasks = [(lo, min(len(alphs), lo + batch)) for lo in range(0, len(alphs), batch)]
    with make_pool(**pool_args) as pool:
        raw = [h for part in pool.imap_unordered(_scan_C, tasks) for h in part]
    raw.sort()
    res = dict(frame="C", world=w.name, alphabets=int(len(alphs)), windows=int(W.shape[0]), strides=[int(min(strides)), int(max(strides))],
               tests=int(len(alphs)) * int(W.shape[0]) * 4, expected=float(len(alphs)) * W.shape[0] * 4 / 26.0 ** len(pm),
               solutions=len(raw), one_to_one=0, hits=[], survivors=[])
    for y, r, c in raw:
        num, s = COMBOS[c]
        x24 = np.array([NUMS[num].index(AZ[int(v)]) for v in w.cl], dtype=np.int64)
        k24 = (s * pos[y, W[r]].astype(np.int64)) % 26
        ok = bool(inj("Kc", x24, k24[None, :], w)[0])
        res["one_to_one"] += ok
        rec = dict(alphabet=alphs[y].decode(), y=int(y), window=list(labels[r]), r=int(r), num=num, s=s, one_to_one=ok)
        if len(res["hits"]) < cap:
            res["hits"].append(rec)
        if ok and len(res["survivors"]) < cap:
            res["survivors"].append(rec)
    return res


# ----------------------------------------------------------------------------- pool
def pin_order() -> list[int]:
    """Usable CPUs, alternating between NUMA nodes (no SMT on this VM; verified from sysfs at run time)."""
    cpus = sorted(os.sched_getaffinity(0))
    nodes: dict[int, list[int]] = {}
    for c in cpus:
        nd = [int(Path(p).name[4:]) for p in glob.glob(f"/sys/devices/system/cpu/cpu{c}/node*")]
        nodes.setdefault(nd[0] if nd else 0, []).append(c)
    out, lists = [], [v for _, v in sorted(nodes.items())]
    while any(lists):
        for v in lists:
            if v:
                out.append(v.pop(0))
    return out


def _init(cpus, counter) -> None:
    import signal
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    if cpus is not None:
        with counter.get_lock():
            k = counter.value; counter.value += 1
        try:
            os.sched_setaffinity(0, {cpus[k % len(cpus)]})
        except (AttributeError, OSError) as e:           # unsupported platform: run unpinned
            log.warning("affinity not applied: %s", e)


def make_pool(workers: int, affinity: str):
    ctx = mp.get_context("fork")
    cpus = pin_order() if affinity == "pin" else None
    if cpus:
        log.debug("pin map (worker k -> cpu): %s", cpus[:workers])
    return ctx.Pool(workers, initializer=_init, initargs=(cpus, ctx.Value("i", 0)))


# ----------------------------------------------------------------------------- plants
def english(rng) -> str:
    H = lk().held()
    o = int(rng.integers(0, len(H) - N))
    pt = [AZ[v] for v in H[o:o + N]]
    for p in POS:
        pt[p] = CRIB_DICT[p]
    return "".join(pt)


def plant_A(frame: str, k: int, alphs: np.ndarray) -> World:
    """Kp: the draw is repeated until the planted cipher letters repeat on the cribs as often as K4's (10 equations)."""
    ft = feats()
    rng = np.random.default_rng([3101, 0, 0 if frame == "Kc" else 1, k])
    pt = english(rng)
    P = np.array([ord(ch) - 65 for ch in pt], dtype=np.int64)
    for attempt in range(1, 100001):
        y = int(rng.integers(len(alphs))); Y = alphs[y].decode()
        f = int(rng.choice(np.flatnonzero(ft["tier"] != "ct")))
        a, m, c = int(rng.integers(26)), int(rng.integers(1, 26)), int(rng.integers(26))
        perm = rng.permutation(26)
        k97 = (a * I97 + m * ft["F"][f] + c) % 26
        if frame == "Kc":
            ct = "".join(Y[int((perm[P[i]] + k97[i]) % 26)] for i in range(N))
        else:
            ct = "".join(AZ[int(perm[(Y.index(pt[i]) + k97[i]) % 26])] for i in range(N))
        cl = np.array([ord(ct[p]) - 65 for p in POS], dtype=np.int64)
        if frame == "Kc" or len(chain_pairs(cl)[0]) == 10:
            break
    else:
        raise RuntimeError("no plant")
    return World(f"plant{k}", PL0.copy(), cl, ct, pt, dict(y=y, alphabet=Y, a=a, m=m, f=f, cls=int(ft["cls"][f]), name=ft["names"][f],
                                                            attempts=attempt))


def plant_B(k: int, alphs: np.ndarray) -> World:
    G = bank()[0]
    rng = np.random.default_rng([3101, 1, 0, k])
    y = int(rng.integers(len(alphs))); Y = alphs[y].decode()
    row, a, s = int(rng.integers(G.shape[0])), int(rng.integers(26)), int(rng.integers(1, 26))
    perm = rng.permutation(26)
    cl = np.array([ord(Y[int((perm[PL0[n]] + a * POS[n] + s * int(G[row, n])) % 26)]) - 65 for n in range(24)], dtype=np.int64)
    return World(f"plant{k}", PL0.copy(), cl, with_crib_ct(cl), None, dict(y=y, alphabet=Y, a=a, s=s, row=row))


def plant_C(k: int, alphs: np.ndarray, strides) -> World:
    W, labels = windows(strides)
    rng = np.random.default_rng([3101, 2, int(max(strides)), k])
    y = int(rng.integers(len(alphs))); Y = alphs[y].decode()
    r, c = int(rng.integers(W.shape[0])), int(rng.integers(4))
    num, s = COMBOS[c]
    perm = rng.permutation(26)
    pt = english(rng)
    T = text97(labels[r])
    ct = "".join(NUMS[num][int((perm[ord(pt[i]) - 65] + s * Y.index(AZ[int(T[i])])) % 26)] for i in range(N))
    cl = np.array([ord(ct[p]) - 65 for p in POS], dtype=np.int64)
    return World(f"plant{k}", PL0.copy(), cl, ct, pt, dict(y=y, alphabet=Y, r=r, window=list(labels[r]), num=num, s=s))


def key97_A(rec: dict, f: int) -> np.ndarray:
    return (rec["a"] * I97 + rec["m"] * feats()["F"][f]) % 26


def key97_C(rec: dict) -> np.ndarray:
    T = text97(tuple(rec["window"]))
    return (rec["s"] * np.array([rec["alphabet"].index(AZ[int(v)]) for v in T], dtype=np.int64)) % 26


def read_A(frame: str, rec: dict, f: int, w: World, seed: list[int]) -> dict:
    k97 = key97_A(rec, f)
    if frame == "Kc":
        return score_survivor("M", rec["alphabet"], x97_of(rec["alphabet"], w.ct), k97, w, seed)
    return score_survivor("D", rec["alphabet"], None, k97, w, seed)


def read_C(rec: dict, w: World, seed: list[int]) -> dict:
    return score_survivor("M", rec["alphabet"], x97_of(NUMS[rec["num"]], w.ct), key97_C(rec), w, seed)


def agree(text: str, pt: str) -> tuple[int, int]:
    shown = [i for i in NON if text[i].isalpha()]
    return sum(text[i].upper() == pt[i] for i in shown), len(shown)


def read_all(arm: str, frame: str, res: dict, w: World, cap_feat: int = 20) -> None:
    """Attach readings to the one-to-one survivors of a join result (Arm B survivors store 24 key values only)."""
    ft = feats() if arm == "A" else None
    for n, rec in enumerate(res["survivors"]):
        if arm == "A":
            rec["readings"] = []
            for f in np.flatnonzero(ft["cls"] == rec["cls"])[:cap_feat]:
                rd = read_A(frame, rec, int(f), w, [0, n, int(f)])
                rd["feature"] = ft["names"][int(f)]
                rec["readings"].append(rd)
        elif arm == "C":
            rec["readings"] = [read_C(rec, w, [2, n])]
        else:
            rec["readings"] = []          # needs the 97-value stream; see the preregistration


# ----------------------------------------------------------------------------- stages
def stage_selftest(pool_args: dict) -> bool:
    ok_all = True

    def check(name: str, ok: bool, note: str = "") -> None:
        nonlocal ok_all
        ok_all &= bool(ok)
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}  {note}", flush=True)

    rng = np.random.default_rng(31)
    pm, pn = chain_pairs(PL0)
    check("Kc pairs equal the specification's 11", sorted((POS[m], POS[n]) for m, n in zip(pm, pn)) == sorted(SPEC_KC))
    qm, qn = chain_pairs(CL0)
    check("Kp pairs equal the specification's 10", sorted((POS[m], POS[n]) for m, n in zip(qm, qn)) == sorted(SPEC_KP))
    lay = layings()
    check("2x13 layings are alphabets", all(sorted(v) == list(AZ) for v in lay.values()) and len(set(lay.values())) == 4)
    F, (E_, Th) = pool_F(), pool_E()
    both = np.array([AZ, KA], dtype="S26")
    check("pools contain AZ and KA", bool(np.isin(both, F).all() and np.isin(both, E_).all()),
          f"Pool F {len(F):,} (curator 3,895,427 + 4 layings), Pool E {len(E_):,} (curator 1,547,991), thematic {len(Th):,}")
    posF = pos_matrix(F[:5000])
    check("pos_matrix inverts the alphabet", all(F[r].decode()[posF[r, L]] == AZ[L] for r in (0, 17, 4999) for L in range(26)))
    ft = feats()
    relfull = (ft["F"][:, POSA] - ft["F"][:, POSA[:1]]) % 26
    check("feature classes are exact", bool((ft["rel"][ft["cls"]] == relfull).all()) and len(np.unique(relfull, axis=0)) == len(ft["rel"]),
          f"{len(ft['names']):,} features, {len(ft['rel']):,} classes on the crib slots")
    # vector one-to-one check against the dictionary reference
    bad = 0
    for frame in ("Kc", "Kp"):
        for _ in range(300):
            w = World("t", rng.integers(0, 26, 24) if frame == "Kp" else PL0, CL0 if frame == "Kp" else rng.integers(0, 26, 24), CT)
            x24 = rng.integers(0, 26, 24); pi = rng.permutation(26) if rng.random() < 0.7 else rng.integers(0, 26, 26)
            # a consistent key built from a map (one-to-one or not)
            k24 = (x24 - pi[w.pl]) % 26 if frame == "Kc" else (pi[w.cl] - x24) % 26
            bad += bool(inj(frame, x24, k24[None, :], w)[0]) != inj_ref(frame, x24, k24, w)
    check("vector one-to-one check equals the dictionary reference (600 cases)", bad == 0)
    # Arm A join against brute force on a small pool
    sub = np.concatenate([F[rng.integers(0, len(F), 300)], np.array([AZ, KA], dtype="S26")]); psub = pos_matrix(sub)
    bad = 0; found = 0
    for frame in ("Kc", "Kp"):
        w = plant_A(frame, 900, sub)
        res = join_A(frame, w, sub, psub, want=(w.truth["y"], w.truth["a"], w.truth["m"], w.truth["cls"]))
        bad += not res["want_found"]
        seq = w.pl if frame == "Kc" else w.cl
        qm, qn = chain_pairs(seq)
        nd = need_of(frame, psub, w, qm, qn)
        cls = rng.integers(0, len(ft["rel"]), 400).tolist() + [w.truth["cls"]]
        brute = set()
        for c in cls:
            for a in range(26):
                for m in range(1, 26):
                    k = (a * POSA + m * ft["rel"][c]) % 26
                    d = (k[qn] - k[qm]) % 26
                    for y in np.flatnonzero((nd == d[None, :]).all(axis=1)):
                        brute.add((int(y), a, m, int(c)))
        got = {(h["y"], h["a"], h["m"], h["cls"]) for h in res["hits"] if h["cls"] in set(cls)}
        bad += got != brute
        t = w.truth
        found += any(h["y"] == t["y"] and h["a"] == t["a"] and h["m"] == t["m"] and h["cls"] == t["cls"] for h in res["survivors"])
        hit = next(h for h in res["survivors"] if h["y"] == t["y"] and h["a"] == t["a"] and h["m"] == t["m"] and h["cls"] == t["cls"])
        rd = read_A(frame, hit, t["f"], w, [9, 9])
        ag = agree(rd["text"], w.pt)
        bad += ag[0] != ag[1]
        print(f"      {frame} plant read: {rd['text']}  ({ag[0]}/{ag[1]} letters right, score {rd['score']:.2f}, draws max {rd['draw_max']:.2f})")
    check("Arm A join equals brute force; the planted key is found and reads its text", bad == 0 and found == 2)
    # Arm B join against brute force on a small bank
    G = bank()[0]
    Gs = G[rng.integers(0, G.shape[0], 3000)].copy()
    subE = E_[rng.integers(0, len(E_), 40)]; psE = pos_matrix(subE)
    bad = 0; mit = []
    from mitm import Table
    tab = Table([(int(m), int(n), 0) for m, n in zip(pm, pn)], Gs)
    for trial, s_force in enumerate((None, 6, 13, 9)):
        y, row, a = int(rng.integers(len(subE))), int(rng.integers(len(Gs))), int(rng.integers(26))
        s = int(rng.integers(1, 26)) if s_force is None else s_force
        perm = rng.permutation(26); Y = subE[y].decode()
        cl = np.array([ord(Y[int((perm[PL0[n]] + a * POS[n] + s * int(Gs[row, n])) % 26)]) - 65 for n in range(24)])
        w = World("t", PL0.copy(), cl, with_crib_ct(cl))
        res = join_B(w, subE, psE, pool_args, G=Gs)
        nd = need_of("Kc", psE, w, pm, pn)
        dG = (Gs[:, pn].astype(np.int64) - Gs[:, pm].astype(np.int64)) % 26
        gaps = (POSA[pn] - POSA[pm]) % 26
        brute, nc = 0, code(nd)
        for a2 in range(26):
            for s2 in range(1, 26):
                oc = code((a2 * gaps[None, :] + s2 * dG) % 26)
                brute += sum(int((oc == c).sum()) for c in nc)          # (alphabet, stream) pairs that fit all 11 equations
        bad += brute != res["solutions"]
        mit.append((tab.search(nd.astype(np.int64))[0], res["solutions"]))
        bad += not any(h["y"] == y and h["a"] == a and h["s"] == s and h["row"] == row for h in res["survivors"])
    check("Arm B join equals brute force (unit, even and 13-fold scales); planted streams found", bad == 0)
    check("Arm B counts equal S/ideate_handseq/mitm.py on the four planted worlds", all(x == y and x > 0 for x, y in mit), str(mit))
    # Arm C join against brute force
    bad = 0
    for strides in ((1,), (2, 3)):
        w = plant_C(901, subE, strides)
        res = join_C(w, subE, psE, strides, pool_args, batch=8)
        W, labels = windows(strides)
        tg = targets_C(w, pm, pn)
        brute = set()
        for y in range(len(subE)):
            K = psE[y][W].astype(np.int64)
            d = (K[:, pn] - K[:, pm]) % 26
            for c in range(4):
                for r in np.flatnonzero((d == tg[c][None, :]).all(axis=1)):
                    brute.add((y, int(r), c))
        got = {(h["y"], h["r"], COMBOS.index((h["num"], h["s"]))) for h in res["hits"]}
        bad += got != brute
        t = w.truth
        hit = [h for h in res["survivors"] if h["y"] == t["y"] and h["r"] == t["r"] and h["num"] == t["num"] and h["s"] == t["s"]]
        bad += len(hit) != 1
        if hit:
            rd = read_C(hit[0], w, [9, 8]); ag = agree(rd["text"], w.pt); bad += ag[0] != ag[1]
            print(f"      C plant read (strides {strides}): {rd['text']}  ({ag[0]}/{ag[1]} right, score {rd['score']:.2f}, draws max {rd['draw_max']:.2f})")
    check("Arm C join equals brute force; the planted window is found and reads its text", bad == 0)
    W, labels = windows((1,))
    deg = [r for r, lb in enumerate(labels) if bool((W[r] == CL0).all())]
    check("the windows that are K4's own ciphertext exist in the library", len(deg) >= 2, str([labels[r] for r in deg]))
    print("SELFTEST", "PASS" if ok_all else "FAIL")
    return ok_all


def env_info() -> dict:
    flags = ""
    try:
        flags = next(l for l in open("/proc/cpuinfo") if l.startswith("flags")).split(":")[1]
    except (OSError, StopIteration):
        pass
    return dict(python=platform.python_version(), numpy=np.__version__, cpus=len(os.sched_getaffinity(0)),
                avx512="avx512f" in flags, avx2="avx2" in flags,
                native_threads={v: os.environ.get(v) for v in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS")})


def stage_benchmark(batch: int) -> None:
    """Throughput on null worlds only (K4 not read)."""
    E_, _ = pool_E(); posE = pos_matrix(E_)
    bank(); tables_B()
    out = dict(env=env_info(), runs=[])
    wB, wC = null_world("B", "Kc", 90), null_world("C", "Kc", 90)
    subC = slice(0, 200_000)
    ref = {}
    for workers, aff in ((14, "none"), (20, "none"), (22, "none"), (22, "pin"), (14, "pin")):
        pa = dict(workers=workers, affinity=aff)
        t = time.perf_counter(); rb = join_B(wB, E_, posE, pa); tb = time.perf_counter() - t
        t = time.perf_counter(); rc = join_C(wC, E_[subC], posE[subC], (1,), pa, batch); tc = time.perf_counter() - t
        sig = (rb["solutions"], rb["one_to_one"], rc["solutions"], rc["one_to_one"])
        ref.setdefault("sig", sig)
        row = dict(workers=workers, affinity=aff, B_wall=round(tb, 2), B_lookups_per_s=round(rb["groups"] * 650 / tb),
                   C_wall=round(tc, 2), C_tests_per_s=round(rc["tests"] / tc), same_output=sig == ref["sig"])
        out["runs"].append(row); print(row, flush=True)
    OUT.mkdir(exist_ok=True); jdump(out, OUT / "benchmark.json")


def strip(res: dict) -> dict:
    return {k: v for k, v in res.items() if not k.startswith("_")}


def run_arm_A(w_of, alphs, pos, tag: str) -> dict:
    out = {}
    for frame in ("Kc", "Kp"):
        w = w_of(frame)
        t = time.perf_counter(); res = join_A(frame, w, alphs, pos); read_all("A", frame, res, w)
        res["seconds"] = round(time.perf_counter() - t, 1); out[frame] = res
        log.info("%s A %s: groups %s offered %s expected %.3g matches %s solutions %s one-to-one %s (%.0fs)", tag, frame,
                 f"{res['groups']:,}", f"{res['offered']:,}", res["expected"], res["matches"], res["solutions"], res["one_to_one"], res["seconds"])
    return out


def _cal_A(task: tuple) -> tuple:
    """One Arm A calibration world in a worker (pool F arrays are inherited from the parent)."""
    kind, frame, k = task
    F, posF = _B["F"], _B["posF"]
    if kind == "null":
        w = null_world("A", frame, k)
        t0 = time.perf_counter(); res = join_A(frame, w, F, posF); read_all("A", frame, res, w)
        res["seconds"] = round(time.perf_counter() - t0, 1)
        return task, strip(res)
    w = plant_A(frame, k, F); t = w.truth
    res = join_A(frame, w, F, posF, want=(t["y"], t["a"], t["m"], t["cls"]))
    rd = read_A(frame, dict(alphabet=t["alphabet"], a=t["a"], m=t["m"]), t["f"], w, [1, k])
    ag = agree(rd["text"], w.pt)
    return task, dict(k=k, truth=t, recovered=bool(res["want_found"]), matches=res["matches"], solutions=res["solutions"],
                      one_to_one=res["one_to_one"], expected=res["expected"], score=rd["score"], draw_max=rd["draw_max"],
                      above_all_draws=rd["above_all_draws"], right=ag[0], shown=ag[1], text=rd["text"])


def stage_calib(pool_args: dict, batch: int) -> None:
    OUT.mkdir(exist_ok=True)
    F = pool_F(); posF = pos_matrix(F)
    E_, Th = pool_E(); posE = pos_matrix(E_)
    import a5_keyword_keyalpha as a5
    A5 = np.array(sorted(a5.alphabets()), dtype="S26"); posA5 = pos_matrix(A5)
    cal: dict = dict(pools=dict(F=len(F), E=len(E_), E_thematic=len(Th), a5=len(A5)), A={}, B={}, C1={}, C2={})
    # Arm A: 20 planted worlds per frame (join and reading) and the nulls, one world per worker
    feats(); lk(); _B.update(F=F, posF=posF)
    tasks = [("plant", fr, k) for fr in ("Kc", "Kp") for k in range(NPLANT_READ)] + [("null", fr, j) for fr in ("Kc", "Kp") for j in range(NNULL)]
    for fr in ("Kc", "Kp"):
        cal["A"][fr] = dict(plants=[None] * NPLANT_READ, nulls=[None] * NNULL)
    with make_pool(**pool_args) as pool:
        for (kind, fr, k), row in pool.imap_unordered(_cal_A, tasks):
            cal["A"][fr]["plants" if kind == "plant" else "nulls"][k] = row
            if kind == "plant":
                log.info("plant A %s %d: recovered %s matches %d one-to-one %d score %.2f draws max %.2f read %d/%d", fr, k, row["recovered"],
                         row["matches"], row["one_to_one"], row["score"], row["draw_max"], row["right"], row["shown"])
            else:
                log.info("null A %s %d: groups %s offered %s expected %.3g matches %d solutions %d one-to-one %d (%.0fs)", fr, k, f"{row['groups']:,}",
                         f"{row['offered']:,}", row["expected"], row["matches"], row["solutions"], row["one_to_one"], row["seconds"])
    jdump(cal, OUT / "calib.json")
    # Arm B
    bank(); tables_B()
    rows = []
    for k in range(NPLANT_JOIN):
        w = plant_B(k, E_); t = w.truth
        res = join_B(w, E_, posE, pool_args)
        rec = any(h["y"] == t["y"] and h["a"] == t["a"] and h["s"] == t["s"] and h["row"] == t["row"] for h in res["survivors"])
        if not rec:        # the survivor list is capped; check the raw hits
            Tb = _B["TB"]
            for g, a, s, mod, lo, hi in res["_raw"]:
                rec |= a == t["a"] and s == t["s"] and t["row"] in Tb[mod][1][lo:hi]
        rows.append(dict(k=k, truth=t, stream=list(where(t["row"])), recovered=bool(rec), solutions=res["solutions"], one_to_one=res["one_to_one"]))
        log.info("plant B %d: recovered %s solutions %d one-to-one %d", k, rec, res["solutions"], res["one_to_one"])
    nulls = []
    for j in range(NNULL):
        t0 = time.perf_counter(); res = join_B(null_world("B", "Kc", j), E_, posE, pool_args); res["seconds"] = round(time.perf_counter() - t0, 1)
        nulls.append(strip(res))
        log.info("null B %d: expected %.2f solutions %d one-to-one %d (%.0fs)", j, res["expected"], res["solutions"], res["one_to_one"], res["seconds"])
    cal["B"] = dict(plants=rows, nulls=nulls)
    jdump(cal, OUT / "calib.json")
    # Arm C: C1 = Pool E, stride 1; C2 = thematic alphabets, strides 2..40
    for key, alphs, pos, strides in (("C1", E_, posE, (1,)), ("C2", A5, posA5, tuple(range(2, 41)))):
        rows = []
        for k in range(NPLANT_READ):
            w = plant_C(k, alphs, strides); t = w.truth
            rec = dict(alphabet=t["alphabet"], window=t["window"], num=t["num"], s=t["s"])
            rd = read_C(rec, w, [3, k]); ag = agree(rd["text"], w.pt)
            row = dict(k=k, truth=t, score=rd["score"], draw_max=rd["draw_max"], above_all_draws=rd["above_all_draws"], right=ag[0], shown=ag[1], text=rd["text"])
            if k < NPLANT_JOIN:
                res = join_C(w, alphs, pos, strides, pool_args, batch)
                row.update(recovered=any(h["y"] == t["y"] and h["r"] == t["r"] and h["num"] == t["num"] and h["s"] == t["s"] for h in res["survivors"]),
                           solutions=res["solutions"], one_to_one=res["one_to_one"])
            rows.append(row)
            log.info("plant %s %d: recovered %s score %.2f draws max %.2f read %d/%d", key, k, row.get("recovered"), rd["score"], rd["draw_max"], ag[0], ag[1])
        nulls = []
        for j in range(NNULL):
            t0 = time.perf_counter(); res = join_C(null_world("C", "Kc", j), alphs, pos, strides, pool_args, batch)
            res["seconds"] = round(time.perf_counter() - t0, 1); nulls.append(strip(res))
            log.info("null %s %d: tests %s expected %.2g solutions %d one-to-one %d (%.0fs)", key, j, f"{res['tests']:,}", res["expected"],
                     res["solutions"], res["one_to_one"], res["seconds"])
        cal[key] = dict(plants=rows, nulls=nulls)
        jdump(cal, OUT / "calib.json")


def frozen_files() -> dict:
    return {p.name: sha(p) for p in (Path(__file__).resolve(), PREREG, OUT / "calib.json", OUT / "benchmark.json")}


def stage_freeze() -> None:
    if (OUT / "k4.json").exists():
        raise SystemExit("K4 results exist: refusing to freeze")
    jdump(dict(time=time.strftime("%Y-%m-%d %H:%M:%S %Z"), files=frozen_files()), OUT / "freeze.json")
    print((OUT / "freeze.json").read_text())


def stage_run(pool_args: dict, batch: int) -> None:
    fz = json.loads((OUT / "freeze.json").read_text())
    if fz["files"] != frozen_files():
        raise SystemExit("frozen files changed: refusing to read K4")
    F = pool_F(); posF = pos_matrix(F)
    E_, Th = pool_E(); posE = pos_matrix(E_)
    import a5_keyword_keyalpha as a5
    A5 = np.array(sorted(a5.alphabets()), dtype="S26"); posA5 = pos_matrix(A5)
    w = k4_world()
    out: dict = dict(time=time.strftime("%Y-%m-%d %H:%M:%S %Z"), env=env_info(), pool_args=pool_args)
    out["A"] = {fr: strip(r) for fr, r in run_arm_A(lambda fr: w, F, posF, "K4").items()}
    jdump(out, OUT / "k4.json")
    bank(); tables_B()
    t0 = time.perf_counter(); res = join_B(w, E_, posE, pool_args); res["seconds"] = round(time.perf_counter() - t0, 1)
    them = set(Th.tolist())
    res["thematic_hits"] = sum(h["alphabet"].encode() in them for h in res["hits"])
    res["thematic_survivors"] = sum(h["alphabet"].encode() in them for h in res["survivors"])
    out["B"] = strip(res)
    log.info("K4 B: expected %.2f solutions %d one-to-one %d (%.0fs)", res["expected"], res["solutions"], res["one_to_one"], res["seconds"])
    jdump(out, OUT / "k4.json")
    for key, alphs, pos, strides in (("C1", E_, posE, (1,)), ("C2", A5, posA5, tuple(range(2, 41)))):
        t0 = time.perf_counter(); res = join_C(w, alphs, pos, strides, pool_args, batch); read_all("C", "C", res, w)
        res["seconds"] = round(time.perf_counter() - t0, 1); out[key] = strip(res)
        log.info("K4 %s: tests %s expected %.2g solutions %d one-to-one %d (%.0fs)", key, f"{res['tests']:,}", res["expected"], res["solutions"],
                 res["one_to_one"], res["seconds"])
        jdump(out, OUT / "k4.json")


def stage_report() -> None:
    cal = json.loads((OUT / "calib.json").read_text())
    k4 = json.loads((OUT / "k4.json").read_text()) if (OUT / "k4.json").exists() else None
    L = []
    L.append(f"pools: F {cal['pools']['F']:,}  E {cal['pools']['E']:,} (thematic {cal['pools']['E_thematic']:,})  a5 thematic {cal['pools']['a5']:,}")
    thr = {}
    for arm, frames in (("A", ("Kc", "Kp")), ("B", (None,)), ("C1", (None,)), ("C2", (None,))):
        for fr in frames:
            c = cal[arm][fr] if fr else cal[arm]
            tag = f"{arm} {fr}" if fr else arm
            pl = c["plants"]
            joined = [p for p in pl if "recovered" in p]
            line = f"{tag}: join plants recovered {sum(p['recovered'] for p in joined)}/{len(joined)}"
            sc = sorted(p["score"] for p in pl if p.get("score") is not None)
            if sc:
                thr[tag] = sc[2]
                line += (f"; reading plants {len(sc)}: above all draws {sum(bool(p.get('above_all_draws')) for p in pl)}/{len(sc)}, "
                         f"scores {sc[0]:.2f} to {sc[-1]:.2f}, third-lowest {sc[2]:.2f}")
            L.append(line)
            for nrow in c["nulls"]:
                L.append(f"    {nrow['world']}: expected {nrow['expected']:.3g}, " + (f"matches {nrow['matches']}, " if "matches" in nrow else "") +
                         f"solutions {nrow['solutions']}, one-to-one {nrow['one_to_one']}" +
                         "".join(f" | read {r['score']:.2f} vs draws {r['draw_max']:.2f}" for s in nrow["survivors"] for r in s.get("readings", [])))
            if k4:
                r = k4[arm][fr] if fr else k4[arm]
                L.append(f"    K4: expected {r['expected']:.3g}, " + (f"matches {r['matches']}, " if "matches" in r else "") +
                         f"solutions {r['solutions']}, one-to-one {r['one_to_one']}")
                for s in r["survivors"]:
                    L.append("      survivor " + json.dumps({k: v for k, v in s.items() if k != "readings"}))
                    for rd in s.get("readings", []):
                        t = thr.get(tag, thr.get("A Kc"))
                        verdict = "CANDIDATE" if rd["above_all_draws"] and rd["score"] >= t else "chance-like"
                        L.append(f"        {rd.get('feature', '')} score {rd['score']:.2f} draws max {rd['draw_max']:.2f} third-lowest plant {t:.2f} -> {verdict}")
                        L.append(f"        {rd['text']}")
    txt = "\n".join(L)
    (OUT / "report.txt").write_text(txt + "\n")
    print(txt)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for st in ("selftest", "benchmark", "calib", "freeze", "run", "report"):
        ap.add_argument(f"--{st}", action="store_true")
    ap.add_argument("--workers", type=int, default=min(22, max(1, len(os.sched_getaffinity(0)) - 2)))
    ap.add_argument("--batch-size", type=int, default=2048, help="alphabets per Arm C task")
    ap.add_argument("--affinity", choices=("auto", "none", "pin"), default="auto", help="auto = none (see benchmark.json)")
    ap.add_argument("--quiet", action="store_true"); ap.add_argument("--verbose", action="store_true")
    a = ap.parse_args()
    logging.basicConfig(level=logging.WARNING if a.quiet else logging.DEBUG if a.verbose else logging.INFO,
                        format="%(asctime)s %(message)s", datefmt="%H:%M:%S", stream=sys.stdout)
    if a.workers > 22:
        raise SystemExit("worker cap is 22")
    pa = dict(workers=a.workers, affinity="pin" if a.affinity == "pin" else "none")
    try:
        if a.selftest and not stage_selftest(pa):
            return 1
        if a.benchmark:
            stage_benchmark(a.batch_size)
        if a.calib:
            stage_calib(pa, a.batch_size)
        if a.freeze:
            stage_freeze()
        if a.run:
            stage_run(pa, a.batch_size)
        if a.report:
            stage_report()
    except KeyboardInterrupt:
        print("interrupted; partial JSON files are complete up to the last finished stage", flush=True)
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
