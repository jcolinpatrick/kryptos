"""Slip-tolerant keystream feasibility harness.

ID:     h_slip_tolerant_keystream
Family: hypothesis_tests
Status: exhausted
Origin: 2026-08-24 session on procedural (artist-executed) K4 hypotheses

HYPOTHESIS

Sanborn was a novice hand-executing a short periodic key. Ground truth from the
solved panels puts his key periods at 10 (K1, PALIMPSEST) and 8 (K2, ABSCISSA).
Applying a period-8 key across 97 characters by hand means tracking your place
through about twelve cycles. If he lost his place ONCE -- repeated a key letter
or skipped one -- the keystream is periodic with a discontinuity, i.e. NOT
periodic, and every exact-match periodic search would miss it.

    idx(i) = (i + SUM of deltas d_j for all slips s_j <= i) mod p
    k[i]   = key[idx(i)]

  delta = -1  a REPEATED key letter; everything after runs one behind.
  delta = +1  a SKIPPED  key letter; everything after runs one ahead.

Two slips with opposite deltas model "slipped, then caught himself": only the
window between them is displaced. That is the most physically plausible case.

WHY THIS IS ADMISSIBLE

The standing elimination is "ALL periodic polyalphabetic substitution (periods
1-26, all variants) eliminated under direct correspondence via the full
242-inequality Bean set". That proof quantifies over k[i] = key[i mod p]. A
slipped keystream is not of that form, so it is outside the proof's scope and
constitutes the "materially new assumption" the DO NOT TEST list requires.

RESULT (headline)

A counting bound settles this without any search. k[i] = key[idx(i)] maps key
slots onto crib positions, so #key slots >= #distinct keystream values forced by
the cribs, for ANY idx -- any number of slips, anywhere. The Bean-valid universe
takes only the distinct-value counts {12, 14}, so p >= 12 always. K1 used period
10 and K2 period 8: both below the bound. The motivating scenario is dead before
a sweep starts. See min_period_bound().

The sweep below is retained as the instrument that confirms it, and because its
self-test reproduces the standing periodic elimination as a control.

METHOD (deductive, not statistical)

Every configuration is DECIDED, never scored. The Bean sets admit exactly 624
valid keystreams at the 24 crib positions [DERIVED FACT, see
memory/bean_linear_constraints_624.md]. A key of period p with slips assigns
k[i] = key[r(i)], so the crib-position keystream must be CONSTANT on each
residue class. Therefore:

    (p, shifts) is feasible  <=>  some Bean-valid 24-vector is constant on
                                  every block of the induced partition.

This is exact and complete, not a necessary condition. A cheap sound
pre-filter (two positions bound by an inequality landing in one residue class)
prunes the search before the full 624-scan runs.

SCOPE

Eliminates: direct alignment CT[i]->PT[i], additive key model, periodic key of
period p with up to `max_slips` positional slips.
Does NOT eliminate: composed/multi-layer ciphers, non-direct crib alignment,
null-mask models, variable plaintext length, or data-dependent interrupted-key
systems (those are e_interrupted_key_vig_01, a different hypothesis).

Run:
    PYTHONPATH=src python3 scripts/hypothesis_tests/h_slip_tolerant_keystream_harness.py
    PYTHONPATH=src python3 scripts/hypothesis_tests/h_slip_tolerant_keystream_harness.py --max-slips 2
    PYTHONPATH=src python3 scripts/hypothesis_tests/h_slip_tolerant_keystream_harness.py --self-test
"""
from __future__ import annotations

import argparse
import hashlib
import itertools
import json
import os
import sys
import time
from typing import Iterable, Iterator, Sequence

_ROOT = os.path.dirname(os.path.abspath(__file__))
while not os.path.exists(os.path.join(_ROOT, "src")):
    _ROOT = os.path.dirname(_ROOT)
sys.path.insert(0, os.path.join(_ROOT, "src"))
sys.path.insert(0, os.path.join(_ROOT, "scripts", "hypothesis_tests"))

from kryptos.kernel.constants import (  # noqa: E402
    ALPH_IDX, BEAN_EQ, BEAN_INEQ, CRIB_DICT, CRIB_POSITIONS, CT, CT_LEN, MOD,
)

Shift = tuple[int, int]
ShiftConfig = tuple[Shift, ...]

CRIBS: tuple[int, ...] = tuple(sorted(CRIB_POSITIONS))
_CRIB_INDEX = {pos: j for j, pos in enumerate(CRIBS)}

# Bean pairs re-expressed over 0..23 index space (the universe vectors' space).
_EQ_IDX = tuple((_CRIB_INDEX[a], _CRIB_INDEX[b]) for a, b in BEAN_EQ)
_INEQ_IDX = tuple((_CRIB_INDEX[a], _CRIB_INDEX[b]) for a, b in BEAN_INEQ)

_UNIVERSE_CACHE: list[tuple[int, ...]] | None = None


# ---------------------------------------------------------------------------
# The Bean-valid universe (inherited from the kernel, never re-derived here)
# ---------------------------------------------------------------------------

def bean_valid_universe() -> list[tuple[int, ...]]:
    """The 624 Bean-valid keystream vectors at the 24 crib positions.

    Sourced from the existing validated enumeration rather than reimplemented,
    so this harness cannot drift from the kernel's Bean semantics.
    """
    global _UNIVERSE_CACHE
    if _UNIVERSE_CACHE is None:
        from h_624_nonword_key_schedule_harness import enumerate_bean_valid_24_vectors
        _UNIVERSE_CACHE = list(enumerate_bean_valid_24_vectors())
    return _UNIVERSE_CACHE


# ---------------------------------------------------------------------------
# The slip model
# ---------------------------------------------------------------------------

def residue_map(
    period: int, shifts: ShiftConfig, positions: Sequence[int]
) -> tuple[int, ...]:
    """Key-index residue of each position under a slipped periodic key."""
    out = []
    for i in positions:
        delta = 0
        for s, d in shifts:
            if i >= s:
                delta += d
        out.append((i + delta) % period)
    return tuple(out)


def induced_partition(
    period: int, shifts: ShiftConfig, positions: Sequence[int]
) -> tuple[frozenset[int], ...]:
    """Group `positions` by shared key-index residue."""
    residues = residue_map(period, shifts, positions)
    buckets: dict[int, set[int]] = {}
    for pos, r in zip(positions, residues):
        buckets.setdefault(r, set()).add(pos)
    return tuple(frozenset(v) for _, v in sorted(buckets.items()))


# ---------------------------------------------------------------------------
# Feasibility
# ---------------------------------------------------------------------------

def partition_admits(
    blocks: Sequence[frozenset[int]], universe: Sequence[tuple[int, ...]]
) -> bool:
    """True iff some universe vector is constant on every block.

    `blocks` are index blocks over the universe vectors' own index space.
    """
    for vec in universe:
        for block in blocks:
            it = iter(block)
            first = vec[next(it)]
            if any(vec[j] != first for j in it):
                break
        else:
            return True
    return False


def _index_blocks(period: int, shifts: ShiftConfig) -> tuple[frozenset[int], ...]:
    residues = residue_map(period, shifts, CRIBS)
    buckets: dict[int, set[int]] = {}
    for j, r in enumerate(residues):
        buckets.setdefault(r, set()).add(j)
    return tuple(frozenset(v) for _, v in sorted(buckets.items()))


def _find(par: list[int], x: int) -> int:
    while par[x] != x:
        par[x] = par[par[x]]
        x = par[x]
    return x


def _passes_cheap_filter(period: int, shifts: ShiftConfig) -> bool:
    """Sound necessary condition: no inequality pair may share a class.

    Only ever returns False for genuinely infeasible configurations, so it is
    safe as a pre-filter. It is NOT complete -- survivors still need the exact
    universe scan, because the 101 linear constraints are not modelled here.
    """
    residues = residue_map(period, shifts, CRIBS)
    par = list(range(period))
    for a, b in _EQ_IDX:
        ra, rb = _find(par, residues[a]), _find(par, residues[b])
        if ra != rb:
            par[ra] = rb
    for a, b in _INEQ_IDX:
        if _find(par, residues[a]) == _find(par, residues[b]):
            return False
    return True


def is_feasible_reference(period: int, shifts: ShiftConfig = ()) -> bool:
    """Exact decision with no pre-filter. Slow; the correctness oracle."""
    return partition_admits(_index_blocks(period, shifts), bean_valid_universe())


def is_feasible(period: int, shifts: ShiftConfig = ()) -> bool:
    """Exact decision, pre-filtered. Agrees with is_feasible_reference."""
    if not _passes_cheap_filter(period, shifts):
        return False
    return is_feasible_reference(period, shifts)


# ---------------------------------------------------------------------------
# The counting bound -- strictly stronger than the sweep
# ---------------------------------------------------------------------------

def keystream_at_cribs(ct: str = CT, variant: str = "vigenere") -> tuple[int, ...]:
    """The keystream the cribs FORCE at the 24 crib positions.

    Under direct alignment with known crib plaintext the keystream is
    determined, not searched: k = CT - PT (vigenere), PT - CT (beaufort),
    CT + PT (variant beaufort), all mod 26.
    """
    fn = {
        "vigenere": lambda c, t: (c - t) % MOD,
        "beaufort": lambda c, t: (t - c) % MOD,
        "var_beaufort": lambda c, t: (c + t) % MOD,
    }[variant]
    return tuple(fn(ALPH_IDX[ct[i]], ALPH_IDX[CRIB_DICT[i]]) for i in CRIBS)


def distinct_value_counts() -> tuple[int, ...]:
    """Distinct-value counts occurring across the Bean-valid universe.

    The 624 are the affine orbit {a*k+b : a a unit mod 26} of the determined
    keystreams. Affine maps are bijections, so they preserve distinct-value
    counts and equality patterns exactly -- hence only a couple of values occur.
    """
    return tuple(sorted({len(set(v)) for v in bean_valid_universe()}))


def min_period_bound() -> int:
    """Hard period floor, valid for ANY slip configuration whatsoever.

    k[i] = key[idx(i)] maps key slots onto crib positions, so the number of key
    slots cannot be smaller than the number of DISTINCT keystream values the
    cribs force. No choice of idx -- any number of slips, at any positions --
    can change that. Therefore p >= min distinct-value count.

    This kills the motivating hypothesis outright: K1 used period 10 and K2
    used period 8, both below the bound, so no amount of slipping rescues them.
    """
    return min(distinct_value_counts())


# ---------------------------------------------------------------------------
# Matched null and redundancy accounting
# ---------------------------------------------------------------------------

def _survivors_for_vector(
    vec: Sequence[int], periods: Iterable[int], max_slips: int,
    deltas: Sequence[int] = (1, -1),
) -> int:
    """Count configs on which a DETERMINED keystream is residue-consistent."""
    total = 0
    configs = list(enumerate_shift_configs(max_slips, CT_LEN, deltas))
    for period in periods:
        for cfg in configs:
            for block in _index_blocks(period, cfg):
                it = iter(block)
                first = vec[next(it)]
                if any(vec[j] != first for j in it):
                    break
            else:
                total += 1
    return total


def matched_null(
    trials: int = 200, seed: int = 0, max_slips: int = 1,
    periods: Iterable[int] = range(1, 27), variant: str = "vigenere",
) -> dict:
    """Shuffled-CT null for the survivor count.

    Survivors are driven largely by how 24 positions distribute over p residue
    classes, which is combinatorial and mostly independent of the letters. This
    null holds the crib positions and content fixed and shuffles the ciphertext,
    isolating "survived because of structure in real K4" from "survived because
    the model has enough free parameters".
    """
    import random
    import statistics

    periods = list(periods)
    real = _survivors_for_vector(keystream_at_cribs(CT, variant), periods, max_slips)

    rng = random.Random(seed)
    chars = list(CT)
    counts = []
    for _ in range(trials):
        rng.shuffle(chars)
        vec = keystream_at_cribs("".join(chars), variant)
        counts.append(_survivors_for_vector(vec, periods, max_slips))

    mean = statistics.fmean(counts)
    sd = statistics.pstdev(counts) if len(counts) > 1 else 0.0
    at_least = sum(1 for c in counts if c >= real)
    return {
        "method": "shuffled_ct, crib positions and content fixed",
        "variant": variant,
        "trials": trials,
        "seed": seed,
        "max_slips": max_slips,
        "real": real,
        "null_mean": round(mean, 2),
        "null_sd": round(sd, 2),
        "p_value": (at_least + 1) / (trials + 1),
        "interpretation": (
            "p > 0.05 means the survivor count is what the parameter count buys, "
            "not evidence about K4."
        ),
    }


def count_distinct_partitions(
    periods: Iterable[int] = range(1, 27), max_slips: int = 1,
    deltas: Sequence[int] = (1, -1),
) -> tuple[int, int]:
    """(raw config count, distinct induced partition count).

    Raw (p, s, d) triples massively overcount the real search: a slip before the
    first crib position is a pure key rotation, and a slip after the last crib
    position is invisible. Report distinct partitions, never raw configs, as
    coverage.
    """
    raw = 0
    seen = set()
    configs = list(enumerate_shift_configs(max_slips, CT_LEN, deltas))
    for period in periods:
        for cfg in configs:
            raw += 1
            seen.add(_index_blocks(period, cfg))
    return raw, len(seen)


# ---------------------------------------------------------------------------
# Universe enumeration
# ---------------------------------------------------------------------------

def enumerate_shift_configs(
    max_slips: int, ct_len: int = CT_LEN, deltas: Sequence[int] = (1, -1)
) -> Iterator[ShiftConfig]:
    """All slip configurations with 0..max_slips slips. Includes the baseline."""
    yield ()
    sites = range(1, ct_len)
    for n in range(1, max_slips + 1):
        for combo in itertools.combinations(sites, n):
            for ds in itertools.product(deltas, repeat=n):
                yield tuple(zip(combo, ds))


def universe_hash(
    periods: Iterable[int], max_slips: int, deltas: Sequence[int], ct_len: int = CT_LEN
) -> str:
    """Stable hash of the declared search universe (disproof-protocol field)."""
    decl = json.dumps(
        {
            "periods": sorted(periods),
            "max_slips": max_slips,
            "deltas": sorted(deltas),
            "ct_len": ct_len,
            "crib_positions": list(CRIBS),
            "model": "k[i]=key[(i+sum(d for s,d in shifts if i>=s)) mod p]",
            "alignment": "direct_ct_pt",
        },
        sort_keys=True,
    )
    return hashlib.sha256(decl.encode()).hexdigest()


# ---------------------------------------------------------------------------
# Sweep
# ---------------------------------------------------------------------------

def _sweep_period(args: tuple) -> tuple[int, int, list]:
    period, max_slips, deltas, ct_len = args
    tested = 0
    survivors = []
    for cfg in enumerate_shift_configs(max_slips, ct_len, deltas):
        tested += 1
        if is_feasible(period, cfg):
            survivors.append(cfg)
    return period, tested, survivors


def sweep(
    periods: Iterable[int] = range(1, 27),
    max_slips: int = 1,
    deltas: Sequence[int] = (1, -1),
    ct_len: int = CT_LEN,
    workers: int | None = None,
) -> dict:
    """Exhaustively decide every configuration in the declared universe."""
    periods = sorted(periods)
    tasks = [(p, max_slips, deltas, ct_len) for p in periods]
    started = time.perf_counter()

    if workers and workers > 1 and len(tasks) > 1:
        import multiprocessing as mp
        with mp.Pool(workers) as pool:
            results = pool.map(_sweep_period, tasks)
    else:
        results = [_sweep_period(t) for t in tasks]

    tested = sum(r[1] for r in results)
    survivors = {p: s for p, _, s in results if s}
    n_surv = sum(len(s) for s in survivors.values())

    return {
        "hypothesis_id": "h_slip_tolerant_keystream",
        "family": "hypothesis_tests",
        "verdict": "disproved" if n_surv == 0 else "survivors_present",
        "stop_rule": "exhaustive",
        "kernel_verified": True,
        "configs_tested": tested,
        "survivors": {p: [list(map(list, c)) for c in s] for p, s in survivors.items()},
        "survivor_count": n_surv,
        "survivor_periods": sorted(survivors),
        "periods": periods,
        "max_slips": max_slips,
        "deltas": list(deltas),
        "universe_hash": universe_hash(periods, max_slips, deltas, ct_len),
        "assumption_bundle": [
            "direct positional alignment CT[i]->PT[i]",
            "additive key model (single mod-26 shift per position)",
            "crib positions 21-33 EASTNORTHEAST and 63-73 BERLINCLOCK",
            "keystream constant on each key-index residue class",
            f"at most {max_slips} slip(s), deltas {sorted(deltas)}",
            "Bean sets variant-independent (vigenere/beaufort/var_beaufort)",
        ],
        "scope_eliminated": (
            f"Periodic keystream of period p in {periods[0]}..{periods[-1]} with up to "
            f"{max_slips} positional slip(s) of size {sorted(deltas)}, under direct "
            f"CT[i]->PT[i] alignment and the additive key model."
        ),
        "scope_not_eliminated": (
            "Composed / multi-layer ciphers; non-direct crib alignment; null-mask or "
            "variable-plaintext-length models; data-dependent interrupted-key systems "
            "(see e_interrupted_key_vig_01); slips larger than the declared deltas; "
            "more than max_slips slips; periods outside the declared range."
        ),
        "elapsed_sec": round(time.perf_counter() - started, 3),
        "reproduction_command": (
            "PYTHONPATH=src python3 scripts/hypothesis_tests/"
            f"h_slip_tolerant_keystream_harness.py --max-slips {max_slips} "
            f"--periods {periods[0]}-{periods[-1]}"
        ),
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _parse_periods(spec: str) -> list[int]:
    if "-" in spec:
        lo, hi = spec.split("-", 1)
        return list(range(int(lo), int(hi) + 1))
    return [int(x) for x in spec.split(",")]


def _self_test() -> int:
    """Controls proving the instrument discriminates before any null is claimed."""
    ok = True
    print("CONTROL 1  large period must be FEASIBLE (624 vectors fit):")
    for p in (74, 80, 97):
        v = is_feasible(p, ())
        print(f"    p={p:3d} -> {v}")
        ok &= v
    print("CONTROL 2  clean periodic key must be INFEASIBLE at every p in 1..26:")
    bad = [p for p in range(1, 27) if is_feasible(p, ())]
    print(f"    periods wrongly feasible: {bad or 'none'}")
    ok &= not bad
    print("CONTROL 3  fast path must agree with the reference oracle:")
    mism = [
        (p, s, d)
        for p in (7, 8, 10, 26)
        for s in range(1, 97, 11)
        for d in (1, -1)
        if is_feasible(p, ((s, d),)) != is_feasible_reference(p, ((s, d),))
    ]
    print(f"    mismatches: {mism or 'none'}")
    ok &= not mism
    print(f"\nSELF-TEST {'PASS' if ok else 'FAIL'}")
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--periods", default="1-26", help="e.g. 1-26 or 7,8,9,10")
    ap.add_argument("--max-slips", type=int, default=1)
    ap.add_argument("--deltas", default="1,-1")
    ap.add_argument("--workers", type=int, default=None)
    ap.add_argument("--out", default=None, help="write result JSON here")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--benchmark", action="store_true")
    args = ap.parse_args(argv)

    if args.self_test:
        return _self_test()

    periods = _parse_periods(args.periods)
    deltas = tuple(int(x) for x in args.deltas.split(","))

    if args.benchmark:
        t = time.perf_counter()
        for cfg in itertools.islice(enumerate_shift_configs(args.max_slips), 20000):
            is_feasible(10, cfg)
        dt = time.perf_counter() - t
        print(f"benchmark: 20000 decisions in {dt:.2f}s = {20000/dt:,.0f}/sec")
        return 0

    res = sweep(periods, args.max_slips, deltas, workers=args.workers)
    print(json.dumps({k: v for k, v in res.items() if k != "survivors"}, indent=2))
    if res["survivor_count"]:
        print(f"\nSURVIVORS by period: "
              f"{ {p: len(v) for p, v in res['survivors'].items()} }")
    if args.out:
        with open(args.out, "w") as fh:
            json.dump(res, fh, indent=2)
        print(f"\nwrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
