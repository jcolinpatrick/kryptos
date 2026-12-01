#!/usr/bin/env python3
"""
Cipher: generalized Gromark (lagged-recurrence numeric key over mixed alphabets)
Family: crib_analysis
Status: exhausted
Keyspace: 729 recurrence rules (base 3-26, primer length 2-8, base^length <= 300000) = 36,203,781 primers; alphabets: all 26! pairs (sweep), 1.55M keyword-built alphabets (lookup), all 26! shared (shared)
Last run: 2026-11-30 (docs/audits/gromark_generalized_exact_2026_11_30.md)
Best score: n/a (exact feasibility and exact lookup, not a scoring sweep)
"""
from __future__ import annotations

_DOC = """e_crib_74 -- generalized Gromark on K4, decided exactly in the direct frame.

PROVENANCE
----------
Imported 2026-11-30 from a 2026-09-29 clean-room session whose scripts were
never committed (grom_filter.py, grom_keyword_lookup.py, grom_kw_join.py,
q3key_feas.py and their controls). Model equations unchanged. On import: CT
and cribs come from kryptos.kernel.constants and are passed explicitly, the
keyword lookups are vectorised hash joins with exact re-verification of any
hit, and the shared-alphabet phase gained a free-shift arm (marked below).
The annealing stage of that session is NOT imported: it has a search-power
caveat and is not an exact result.

MODEL
-----
Key digits k_0..k_{n-1} (the primer, each < b) extend by
    k_i = (a*k_{i-n} + c*k_{i-n+j}) mod b,   (a, c) in {(1,1), (1,-1), (-1,1)},  1 <= j < n
and encipher C(c_i) = P(p_i) + k_i (mod 26), with P and C the positions of
plaintext and cipher letters in two mixed alphabets. (b=10, n=5, a=c=1, j=1
is the classic Gromark that Bean 2021 analysed.)

PHASES
------
sweep   For every rule and every primer: a vectorised necessary filter (crib
        pairs sharing a plaintext or cipher letter force key equalities and
        inequalities), then CP-SAT feasibility with P and C free. Output: the
        list of primers for which SOME pair of alphabets fits all 24 cribs.
lookup  For every feasible key: is there a KEYWORD-built alphabet pair that
        fits, allowing a constant shift v and either sign of the key?
          join  one alphabet from the thematic pool (which contains AZ and
                KA), the other from the full keyword pool, both orders
          same  the same keyword alphabet on both sides
        Alphabet builders: keyword-first and ACA keyed-columnar.
shared  For every feasible key: CP-SAT with ONE free alphabet on both sides
        (all 26!). Arm "v0" (forms vig, beau; no shift) is the 2026-09-29
        test. Arm "vfree" (forms vig, beau, minus; free constant shift) is an
        EXTENSION added on import and is strictly wider.

SCOPE: co-linear only; the 729 rules above only. FEASIBLE is not evidence.
A solver time limit is UNKNOWN (inconclusive), never a closure.

HOT PATHS AND PARALLELISM
-------------------------
sweep: numpy recurrence + boolean filter (vectorised, native) then many small
CP-SAT solves; lookup: numpy hashing and searchsorted; shared: small CP-SAT
solves. All are CPU-bound native work parallelised by a process pool over
rules / key chunks, with native thread pools forced to 1 so processes are the
only parallel layer. The lookup pool is forked after the alphabet tables are
built, so workers share them read-only instead of receiving them by pickle.

USAGE
-----
    PYTHONPATH=src python3 -u scripts/crib_analysis/e_crib_74_gromark_generalized_exact.py --selftest
    PYTHONPATH=src python3 -u scripts/crib_analysis/e_crib_74_gromark_generalized_exact.py --phase all --workers 22
    PYTHONPATH=src python3 -u scripts/crib_analysis/e_crib_74_gromark_generalized_exact.py --summarize
Needs numpy and ortools (pinned in requirements.txt). Output under
results/e_crib_74/. sweep and shared resume from their JSONL files.
"""

import os

for _v in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS", "NUMEXPR_NUM_THREADS"):
    os.environ.setdefault(_v, "1")   # processes are the outer parallel layer

import argparse
import itertools
import json
import multiprocessing as mp
import platform
import random
import re
import signal
import sys
import time
from pathlib import Path

import numpy as np

_ROOT = os.path.dirname(os.path.abspath(__file__))
while not os.path.exists(os.path.join(_ROOT, "src")):
    _ROOT = os.path.dirname(_ROOT)
sys.path.insert(0, os.path.join(_ROOT, "src"))

from kryptos.kernel.constants import CT as K4_CT, CRIB_DICT as K4_CRIBS  # noqa: E402

AZ = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
KA = "KRYPTOSABCDEFGHIJLMNQUVWXZ"
MAX_PRIMERS = 300_000
WORDLISTS = Path(_ROOT) / "wordlists"
THEMATIC_FILES = ("thematic_keywords.txt", "thematic_keywords_v2.txt",
                  "quagmire3_keywords_oranchak.txt", "quagmire4_keywords_oranchak.txt")
FEASIBLE = ("OPTIMAL", "FEASIBLE")
Spec = tuple  # (b, n, a, c, j)


# ---------------------------------------------------------------- key generation and the sweep

def all_specs() -> list[Spec]:
    return [(b, n, a, c, j) for b in range(3, 27) for n in range(2, 9) if b ** n <= MAX_PRIMERS
            for (a, c) in ((1, 1), (1, -1), (-1, 1)) for j in range(1, n)]


def keystreams(spec: Spec, primers: np.ndarray, length: int = 97) -> np.ndarray:
    """Rows = primers, columns = key digit at each text position."""
    b, n, a, c, j = spec
    k = np.zeros((primers.shape[0], length), dtype=np.int16)
    k[:, :n] = primers
    for i in range(n, length):
        k[:, i] = (a * k[:, i - n] + c * k[:, i - n + j]) % b
    return k


def crib_pairs(ct: str, cribs: dict) -> tuple[list, list]:
    """Position pairs whose key digits must be equal / must differ for ANY two alphabets."""
    eq, neq = [], []
    for x, y in itertools.combinations(sorted(cribs), 2):
        same_p, same_c = cribs[x] == cribs[y], ct[x] == ct[y]
        if same_p and same_c:
            eq.append((x, y))
        elif same_p or same_c:
            neq.append((x, y))
    return eq, neq


def stage_a(spec: Spec, ct: str, cribs: dict, chunk: int) -> tuple[np.ndarray, int]:
    """Primers that pass the pairwise necessary conditions, and the number tried."""
    b, n = spec[0], spec[1]
    eq, neq = crib_pairs(ct, cribs)
    out, total = [], b ** n
    for start in range(0, total, chunk):
        idx = np.arange(start, min(total, start + chunk), dtype=np.int64)
        pr = np.empty((len(idx), n), dtype=np.int16)
        for col in range(n - 1, -1, -1):          # same order as itertools.product(range(b), repeat=n)
            pr[:, col] = idx % b
            idx = idx // b
        k = keystreams(spec, pr)
        ok = np.ones(len(pr), dtype=bool)
        for x, y in eq:
            ok &= k[:, x] == k[:, y]
        for x, y in neq:
            ok &= k[:, x] != k[:, y]
        out.append(pr[ok])
    return (np.concatenate(out) if out else np.zeros((0, n), np.int16)), total


def two_alphabet_status(kvals, ct: str, cribs: dict, timeout: float) -> str:
    """CP-SAT: do free plaintext and cipher alphabets exist with C(c_i) - P(p_i) = k_i (mod 26)?"""
    from ortools.sat.python import cp_model
    m = cp_model.CpModel()
    pos = sorted(cribs)
    p = {ch: m.NewIntVar(0, 25, "") for ch in set(cribs.values())}
    c = {ch: m.NewIntVar(0, 25, "") for ch in {ct[i] for i in pos}}
    m.AddAllDifferent(list(p.values()))
    m.AddAllDifferent(list(c.values()))
    m.Add(p[cribs[pos[0]]] == 0)                   # gauge: a common shift of P is absorbed by C
    for i in pos:
        t = m.NewIntVar(-2, 1, "")
        m.Add(c[ct[i]] - p[cribs[i]] - int(kvals[i]) == 26 * t)
    s = cp_model.CpSolver()
    s.parameters.max_time_in_seconds = timeout
    s.parameters.num_workers = 1
    return s.StatusName(s.Solve(m))


def primer_text(spec: Spec, primer) -> str:
    return "".join(map(str, primer)) if spec[0] <= 10 else ",".join(map(str, primer))


def sweep_spec(args: tuple) -> dict:
    spec, ct, cribs, chunk, timeout = args
    t0 = time.perf_counter()
    surv, total = stage_a(spec, ct, cribs, chunk)
    k = keystreams(spec, surv) if len(surv) else np.zeros((0, 97), np.int16)
    feas, unknown = [], 0
    for row in range(len(surv)):
        st = two_alphabet_status(k[row], ct, cribs, timeout)
        if st in FEASIBLE:
            feas.append(primer_text(spec, surv[row].tolist()))
        elif st != "INFEASIBLE":
            unknown += 1
    return {"spec": list(spec), "total": int(total), "stageA": int(len(surv)), "feasible": len(feas),
            "unknown": unknown, "primers": feas, "seconds": round(time.perf_counter() - t0, 2)}


def load_keys(sweep_path: Path) -> list[tuple[str, np.ndarray]]:
    """(tag, key digits at all 97 positions) for every feasible primer in the sweep output."""
    keys = []
    for line in sweep_path.read_text().splitlines():
        rec = json.loads(line)
        spec = tuple(rec["spec"])
        for p in rec["primers"]:
            prim = [int(x) for x in (p if spec[0] <= 10 else p.split(","))]
            k = keystreams(spec, np.array([prim], dtype=np.int16))[0]
            keys.append(("b%dn%da%dc%dj%d:%s" % (*spec, p), k))
    keys.sort(key=lambda t: t[0])
    return keys


# ---------------------------------------------------------------- keyword alphabets and the lookup

def kw_first(word: str) -> str:
    seen: list[str] = []
    for ch in word + AZ:
        if ch not in seen:
            seen.append(ch)
    return "".join(seen)


def kw_columnar(word: str) -> str:
    k: list[str] = []
    for ch in word:
        if ch not in k:
            k.append(ch)
    seq = k + [ch for ch in AZ if ch not in k]
    w = len(k)
    rows = [seq[i:i + w] for i in range(0, 26, w)]
    order = sorted(range(w), key=lambda q: k[q])
    return "".join(row[q] for q in order for row in rows if q < len(row))


def build_alphabets() -> tuple[list[str], list[str]]:
    """(full keyword pool, thematic pool). Both contain AZ and KA."""
    full, them = {AZ, KA}, {AZ, KA}
    for line in (WORDLISTS / "english.txt").read_text(errors="ignore").splitlines():
        w = line.strip().upper()
        if re.fullmatch("[A-Z]{2,}", w):
            full.add(kw_first(w))
            full.add(kw_columnar(w))
    for name in THEMATIC_FILES:
        for line in (WORDLISTS / name).read_text(errors="ignore").splitlines():
            w = re.sub("[^A-Z]", "", line.upper())
            if len(w) >= 2:
                them.add(kw_first(w))
                them.add(kw_columnar(w))
    full |= them
    return sorted(full), sorted(them)


def index_matrix(alphabets: list[str]) -> np.ndarray:
    """Row r, column L = position of letter L in alphabet r."""
    a = np.array([[ord(ch) - 65 for ch in al] for al in alphabets], dtype=np.int16)
    return np.argsort(a, axis=1).astype(np.int16)


def diffs(mat: np.ndarray, letters: np.ndarray) -> np.ndarray:
    """Positions at the crib letters, as differences from the first crib slot (removes a constant shift)."""
    x = mat[:, letters]
    return ((x[:, 1:] - x[:, [0]]) % 26).astype(np.int16)


def row_hash(x: np.ndarray) -> np.ndarray:
    h = np.zeros(x.shape[0], dtype=np.uint64)
    mul = np.uint64(1000003)
    for col in range(x.shape[1]):
        h = h * mul + x[:, col].astype(np.uint64)
    return h


_T: dict = {}   # lookup tables, built once in the parent and inherited by forked workers


def prepare_lookup(full: list[str], them: list[str], ct: str, cribs: dict) -> None:
    pos = sorted(cribs)
    cvec = np.array([ord(ct[i]) - 65 for i in pos])
    pvec = np.array([ord(cribs[i]) - 65 for i in pos])
    mf, mt = index_matrix(full), index_matrix(them)
    dC, dP = diffs(mf, cvec), diffs(mf, pvec)
    hC, hP = row_hash(dC), row_hash(dP)
    oC, oP = np.argsort(hC, kind="stable"), np.argsort(hP, kind="stable")
    _T.update(full=full, them=them, pos=pos, dC=dC, dP=dP, hC_sorted=hC[oC], oC=oC, hP_sorted=hP[oP], oP=oP,
              dC_th=diffs(mt, cvec), dP_th=diffs(mt, pvec), same=((dC - dP) % 26).astype(np.int16))


def _matches(want: np.ndarray, sorted_h: np.ndarray, order: np.ndarray, table: np.ndarray):
    """Yield (row of want, row of table) for exact equality, found through the hash index."""
    h = row_hash(want)
    lo = np.searchsorted(sorted_h, h, side="left")
    hi = np.searchsorted(sorted_h, h, side="right")
    for q in np.nonzero(hi > lo)[0]:
        for r in order[lo[q]:hi[q]]:
            if np.array_equal(table[r], want[q]):
                yield int(q), int(r)


def lookup_chunk(keys: list[tuple[str, list[int]]]) -> list[tuple]:
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    t, hits = _T, []
    for tag, kc in keys:
        kc = np.asarray(kc)
        dk = (kc[1:] - kc[0]) % 26
        for s in (1, -1):
            for q, r in _matches((t["dP_th"] + s * dk[None, :]) % 26, t["hC_sorted"], t["oC"], t["dC"]):
                hits.append(("join", tag, s, t["them"][q], t["full"][r]))
            for q, r in _matches((t["dC_th"] - s * dk[None, :]) % 26, t["hP_sorted"], t["oP"], t["dP"]):
                hits.append(("join", tag, s, t["full"][r], t["them"][q]))
            rows = np.nonzero((t["same"] == ((s * dk) % 26)[None, :]).all(axis=1))[0]
            hits += [("same", tag, s, t["full"][r], t["full"][r]) for r in rows.tolist()]
    return hits


def run_lookup(keys, full, them, ct, cribs, workers: int, batch: int) -> list[tuple]:
    prepare_lookup(full, them, ct, cribs)
    pos = _T["pos"]
    items = [(tag, [int(k[i]) for i in pos]) for tag, k in keys]
    chunks = [items[i:i + batch] for i in range(0, len(items), batch)]
    hits: list[tuple] = []
    with mp.get_context("fork").Pool(workers) as pool:
        for part in pool.imap_unordered(lookup_chunk, chunks):
            hits += part
    return sorted(set(hits))


# ---------------------------------------------------------------- one shared free alphabet

def shared_status(kc: list[int], form: str, free_shift: bool, ct: str, cribs: dict, timeout: float) -> str:
    """One free alphabet pi on both sides. vig: pi(c)-pi(p)=k+v; beau: pi(c)+pi(p)=k+v; minus: pi(c)-pi(p)=v-k."""
    from ortools.sat.python import cp_model
    m = cp_model.CpModel()
    pi = {ch: m.NewIntVar(0, 25, "") for ch in AZ}
    m.AddAllDifferent(list(pi.values()))
    v = m.NewIntVar(0, 25, "") if free_shift else 0
    if form != "beau" or free_shift:
        m.Add(pi["K"] == 0)                         # a shift of pi is a symmetry here
    for i, k in zip(sorted(cribs), kc):
        t = m.NewIntVar(-3, 3, "")
        c, p = pi[ct[i]], pi[cribs[i]]
        lhs = c + p - k if form == "beau" else (c - p - k if form == "vig" else c - p + k)
        m.Add(lhs - v == 26 * t)
    s = cp_model.CpSolver()
    s.parameters.max_time_in_seconds = timeout
    s.parameters.num_workers = 1
    return s.StatusName(s.Solve(m))


SHARED_ARMS = (("v0", "vig"), ("v0", "beau"), ("vfree", "vig"), ("vfree", "beau"), ("vfree", "minus"))


def shared_chunk(args: tuple) -> list[dict]:
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    jobs, ct, cribs, timeout = args
    return [{"tag": tag, "arm": arm, "form": form,
             "status": shared_status(kc, form, arm == "vfree", ct, cribs, timeout)} for tag, kc, arm, form in jobs]


# ---------------------------------------------------------------- self-test

def _planted(rng: random.Random, spec: Spec, c_alpha: str, p_alpha: str, shift: int) -> tuple[str, list[int], np.ndarray]:
    pt = [rng.choice(AZ) for _ in range(97)]
    for i, ch in K4_CRIBS.items():
        pt[i] = ch
    primer = [rng.randrange(spec[0]) for _ in range(spec[1])]
    k = keystreams(spec, np.array([primer], dtype=np.int16))[0]
    ct = "".join(c_alpha[(p_alpha.index(ch) + int(k[q]) + shift) % 26] for q, ch in enumerate(pt))
    return ct, primer, k


def selftest(timeout: float, chunk: int) -> bool:
    ok = True

    def check(label: str, good: bool, detail: str = "") -> None:
        nonlocal ok
        ok &= good
        print(f"  {'ok  ' if good else 'FAIL'} {label} {detail}")

    rec = sweep_spec(((10, 5, 1, 1, 1), K4_CT, K4_CRIBS, chunk, timeout))
    check("classic Gromark b10 n5 on K4 reproduces Bean 2021 (1040 pass the filter, 39 feasible)",
          (rec["stageA"], rec["feasible"]) == (1040, 39), f"got {rec['stageA']}, {rec['feasible']}")
    rng = random.Random(21)
    pool = sorted({kw_first(w) for w in ("PALIMPSEST", "ABSCISSA", "SHADOW", "BERLIN", "CLOCK", "LUCID")} |
                  {kw_columnar(w) for w in ("PALIMPSEST", "ABSCISSA", "SHADOW", "BERLIN", "CLOCK", "LUCID")} | {AZ, KA})
    cribs = dict(K4_CRIBS)
    for word, pmode, spec in (("PALIMPSEST", "AZ", (10, 5, 1, 1, 1)), ("SHADOW", "KA", (5, 6, 1, 1, 2)),
                              ("BERLIN", "same", (12, 4, 1, -1, 1))):
        c_alpha = kw_columnar(word)
        p_alpha = {"AZ": AZ, "KA": KA, "same": c_alpha}[pmode]
        ct, primer, k = _planted(rng, spec, c_alpha, p_alpha, rng.randrange(26))
        surv, _ = stage_a(spec, ct, cribs, chunk)
        check(f"planted {word}/{pmode} {spec}: true primer survives the filter",
              any(row.tolist() == primer for row in surv))
        check(f"planted {word}/{pmode}: two free alphabets feasible on the true key",
              two_alphabet_status(k, ct, cribs, timeout) in FEASIBLE)
        hits = run_lookup([("true", k)], pool, pool, ct, cribs, workers=2, batch=1)
        want = "same" if pmode == "same" else "join"
        check(f"planted {word}/{pmode}: keyword lookup finds the planted alphabets",
              any(h[0] == want and h[2] == 1 and h[3] == p_alpha and h[4] == c_alpha for h in hits), f"({len(hits)} hits)")
        if pmode == "same":
            kc = [int(k[i]) for i in sorted(cribs)]
            check("planted same-alphabet: shared free-alphabet solve feasible with free shift (vig)",
                  shared_status(kc, "vig", True, ct, cribs, timeout) in FEASIBLE)
    perm = AZ
    while perm == AZ:
        perm = "".join(rng.sample(AZ, 26))
    ct, primer, k = _planted(rng, (10, 5, 1, 1, 1), perm, perm, 0)
    kc = [int(k[i]) for i in sorted(cribs)]
    check("planted random shared alphabet, no shift: v0 vig feasible", shared_status(kc, "vig", False, ct, cribs, timeout) in FEASIBLE)
    check("negative control: a deliberately wrong key on the planted text is infeasible (v0 vig)",
          shared_status([(x + 1 + 3 * q) % 26 for q, x in enumerate(kc)], "vig", False, ct, cribs, timeout) == "INFEASIBLE")
    print("SELFTEST", "PASS" if ok else "FAIL")
    return ok


# ---------------------------------------------------------------- driver

def _pool(workers: int, affinity: str):
    cpus = sorted(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else []
    counter = mp.Value("i", 0)

    def init(aff, cpu_list, ctr):
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        if aff == "pin" and cpu_list and hasattr(os, "sched_setaffinity"):
            with ctr.get_lock():
                slot = ctr.value
                ctr.value += 1
            try:
                os.sched_setaffinity(0, {cpu_list[slot % len(cpu_list)]})
            except OSError as exc:
                print(f"[affinity] pin failed: {exc}", file=sys.stderr, flush=True)

    return mp.get_context("fork").Pool(workers, initializer=init, initargs=(affinity, cpus, counter))


def environment(workers: int, affinity: str) -> dict:
    import ortools
    flags = ""
    try:
        with open("/proc/cpuinfo") as fh:
            flags = next((ln.split(":", 1)[1] for ln in fh if ln.startswith("flags")), "")
    except OSError:
        pass
    return {"python": platform.python_version(), "numpy": np.__version__, "ortools": ortools.__version__,
            "usable_cpus": len(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else os.cpu_count(),
            "cpu_flags_of_interest": sorted(f for f in flags.split() if f in ("avx2", "avx512f", "sse4_2")),
            "workers": workers, "native_threads": 1, "affinity": affinity}


def summarize(out: Path) -> dict:
    s: dict = {}
    sweep = out / "sweep.jsonl"
    if sweep.exists():
        recs = [json.loads(x) for x in sweep.read_text().splitlines()]
        s["sweep"] = {"rules": len(recs), "primers": sum(r["total"] for r in recs),
                      "pass_filter": sum(r["stageA"] for r in recs), "feasible": sum(r["feasible"] for r in recs),
                      "unknown": sum(r["unknown"] for r in recs),
                      "classic_b10_n5_j1": next(({"pass_filter": r["stageA"], "feasible": r["feasible"]} for r in recs
                                                 if r["spec"] == [10, 5, 1, 1, 1]), None)}
    if (out / "lookup.json").exists():
        d = json.loads((out / "lookup.json").read_text())
        s["lookup"] = {k: d[k] for k in ("keys", "full_alphabets", "thematic_alphabets", "join_hits", "same_hits")}
    shared = out / "shared.jsonl"
    if shared.exists():
        tab: dict = {}
        for x in shared.read_text().splitlines():
            r = json.loads(x)
            cell = tab.setdefault(f"{r['arm']}/{r['form']}", {})
            cell[r["status"]] = cell.get(r["status"], 0) + 1
        s["shared"] = tab
    return s


def main() -> int:
    ap = argparse.ArgumentParser(description="Generalized Gromark on K4, exact (see --help epilog).", epilog=_DOC,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--phase", choices=("sweep", "lookup", "shared", "all"), default="all")
    ap.add_argument("--workers", type=int, default=min(22, max(1, len(os.sched_getaffinity(0)) - 2)))
    ap.add_argument("--batch-size", type=int, default=200_000, help="primers per vectorised filter chunk")
    ap.add_argument("--timeout", type=float, default=60.0, help="seconds per CP-SAT solve; a timeout is UNKNOWN")
    ap.add_argument("--affinity", choices=("auto", "none", "pin"), default="auto", help="auto = none")
    ap.add_argument("--out", type=Path, default=Path(_ROOT) / "results" / "e_crib_74")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--benchmark", action="store_true", help="time the filter on the 12 base-10 length-5 rules")
    ap.add_argument("--summarize", action="store_true")
    ap.add_argument("--quiet", action="store_true")
    a = ap.parse_args()
    affinity = "none" if a.affinity == "auto" else a.affinity
    say = (lambda *x: None) if a.quiet else (lambda *x: print(*x, flush=True))

    if a.selftest:
        return 0 if selftest(a.timeout, a.batch_size) else 1
    if a.summarize:
        print(json.dumps(summarize(a.out), indent=1))
        return 0
    if a.benchmark:
        rules = [s for s in all_specs() if s[0] == 10 and s[1] == 5]
        t0 = time.perf_counter()
        with _pool(a.workers, affinity) as pool:
            recs = pool.map(sweep_spec, [(s, K4_CT, K4_CRIBS, a.batch_size, a.timeout) for s in rules])
        dt = time.perf_counter() - t0
        n = sum(r["total"] for r in recs)
        print(json.dumps({**environment(a.workers, affinity), "rules": len(rules), "primers": n, "seconds": round(dt, 2),
                          "primers_per_second": round(n / dt), "correctness": "feasible total %d" % sum(r["feasible"] for r in recs)}, indent=1))
        return 0

    a.out.mkdir(parents=True, exist_ok=True)
    say(json.dumps(environment(a.workers, affinity)))
    sweep_path, shared_path = a.out / "sweep.jsonl", a.out / "shared.jsonl"
    try:
        if a.phase in ("sweep", "all"):
            done = {tuple(json.loads(x)["spec"]) for x in sweep_path.read_text().splitlines()} if sweep_path.exists() else set()
            todo = [s for s in all_specs() if s not in done]
            todo.sort(key=lambda s: -(s[0] ** s[1]))           # largest rules first, so the pool stays balanced
            say(f"sweep: {len(all_specs())} rules, {len(done)} done, {len(todo)} to run")
            t0 = time.perf_counter()
            with _pool(a.workers, affinity) as pool, sweep_path.open("a") as fh:
                for n, rec in enumerate(pool.imap_unordered(
                        sweep_spec, [(s, K4_CT, K4_CRIBS, a.batch_size, a.timeout) for s in todo]), 1):
                    fh.write(json.dumps(rec) + "\n")
                    fh.flush()
                    if n % 100 == 0 or n == len(todo):
                        say(f"  [{n}/{len(todo)}] {time.perf_counter() - t0:.0f}s")
        keys = load_keys(sweep_path) if sweep_path.exists() else []
        if a.phase in ("lookup", "all"):
            t0 = time.perf_counter()
            full, them = build_alphabets()
            say(f"lookup: {len(keys)} keys, {len(full)} keyword alphabets, {len(them)} thematic ({time.perf_counter() - t0:.0f}s to build)")
            hits = run_lookup(keys, full, them, K4_CT, K4_CRIBS, a.workers, 64)
            (a.out / "lookup.json").write_text(json.dumps({
                "keys": len(keys), "full_alphabets": len(full), "thematic_alphabets": len(them),
                "join_hits": sum(h[0] == "join" for h in hits), "same_hits": sum(h[0] == "same" for h in hits),
                "hits": hits[:5000], "seconds": round(time.perf_counter() - t0, 1)}, indent=1))
            say(f"lookup: {len(hits)} hits in {time.perf_counter() - t0:.0f}s")
        if a.phase in ("shared", "all"):
            pos = sorted(K4_CRIBS)
            done = set()
            if shared_path.exists():
                for x in shared_path.read_text().splitlines():
                    r = json.loads(x)
                    done.add((r["tag"], r["arm"], r["form"]))
            jobs = [(tag, [int(k[i]) for i in pos], arm, form) for tag, k in keys for arm, form in SHARED_ARMS
                    if (tag, arm, form) not in done]
            say(f"shared: {len(keys) * len(SHARED_ARMS)} solves, {len(done)} done, {len(jobs)} to run")
            chunks = [(jobs[i:i + 64], K4_CT, K4_CRIBS, a.timeout) for i in range(0, len(jobs), 64)]
            t0 = time.perf_counter()
            with _pool(a.workers, affinity) as pool, shared_path.open("a") as fh:
                for n, part in enumerate(pool.imap_unordered(shared_chunk, chunks), 1):
                    fh.writelines(json.dumps(r) + "\n" for r in part)
                    fh.flush()
                    if n % 100 == 0 or n == len(chunks):
                        say(f"  [{n}/{len(chunks)} chunks] {time.perf_counter() - t0:.0f}s")
    except KeyboardInterrupt:
        print("\ninterrupted: finished work is saved; re-run to resume", file=sys.stderr, flush=True)
        return 130
    print(json.dumps(summarize(a.out)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
