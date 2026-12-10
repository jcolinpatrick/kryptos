#!/usr/bin/env python3
"""The ragged-rectangle turn: Sanborn's measured K3 primitive, applied to K4.

ID:     f_ragged_turn_v1
Family: campaigns
Status: active
Origin: 2026-08-24, procedural (artist-executed) line

HYPOTHESIS

scripts/_infra/k3_procedural_grammar.py MEASURED Sanborn's procedural vocabulary
by fitting a physical-procedure grammar to K3. The answer was two primitives:

    rectangle(rows, cols)  and  turn90cw()

where turn90cw is exactly "fill ROW_LR / read COL_BU". K3 is
"write the text into a rectangle, turn the sheet 90 degrees clockwise, copy the
letters out; do it twice". No keyword, no column ordering, no cryptographic
vocabulary at all. K1/K2 use a disjoint vocabulary (tableau lookup, periods 10
and 8) with no geometric step.

K4 is 97 characters, which is PRIME and admits no exact rectangle. That is in
tension with Sanborn's demonstrated habit of PADDING THE PLAINTEXT so the
geometry works (K3's terminal Q makes 336 composite). The resolution proposed
here is the third branch: a novice does not pad and does not care. He rules a
grid of width w, writes 97 letters in row-wise leaving the LAST ROW SHORT,
physically turns the sheet, and copies off what he sees, skipping the blanks.

WHAT MAKES THIS DIFFERENT FROM A KEYED COLUMNAR

There is NO KEY. The permutation is parameterised by width alone, so the whole
universe is 97 widths x 2 directions per turn. A keyed columnar reads columns in
a secret order; a physical turn reads them in the order they lie on the paper.
The corrected columnar campaign (f_columnar_periodic_rederived_v1) searched
w! orderings and is a different, larger permutation set; a ragged turn at width w
is not generally a member of it because the blanks displace the column boundaries.

METHOD

No Bean filter. Under direct crib alignment the keystream at the 24 crib
positions is DETERMINED once the frame is fixed, so it is additive-consistent by
construction and re-derived Bean is vacuous (see the 2026-08-24 frame-error
retraction). The only real constraint is PERIODICITY: a period-p key must be
constant on each residue class mod p.

Two composition orders, which index the key DIFFERENTLY:

    (A) PT --sub--> X --turn--> CT      key index = plaintext position
    (B) PT --turn--> X --sub--> CT      key index = post-turn position

Both take their value from f(CT[inv[p]], crib[p]); only the index differs.

PRE-REGISTERED

  Primary   : periods 7-11, Sanborn's demonstrated band (K1=10, K2=8).
  Secondary : periods 1-26.
  Null      : forced-equality counts collapse at high periods, so report
              E[survivors] = configs * (1/26)**forced_equalities alongside every
              raw count. A survivor at p=25/26 is the parameter count, not a
              cipher.
  Interesting: a survivor at a period in the PRIMARY band, at a ratio materially
              above the matched null. Nothing else counts.
  Stop rule : exhaustive over the declared universe.

Run:
    PYTHONPATH=src python3 scripts/campaigns/f_ragged_turn_v1.py
    PYTHONPATH=src python3 scripts/campaigns/f_ragged_turn_v1.py --turns 2 --workers 14
"""
from __future__ import annotations

import argparse
import itertools
import json
import math
import os
import sys
import time
from typing import Iterable, Sequence

_ROOT = os.path.dirname(os.path.abspath(__file__))
while not os.path.exists(os.path.join(_ROOT, "src")):
    _ROOT = os.path.dirname(_ROOT)
sys.path.insert(0, os.path.join(_ROOT, "src"))

from kryptos.kernel.constants import (  # noqa: E402
    ALPH_IDX, CRIB_DICT, CRIB_POSITIONS, CT, CT_LEN, MOD,
)

CRIBS: tuple[int, ...] = tuple(sorted(CRIB_POSITIONS))
_CRIB_VALS: tuple[int, ...] = tuple(ALPH_IDX[CRIB_DICT[p]] for p in CRIBS)
VARIANTS = ("vigenere", "beaufort", "var_beaufort")
DIRECTIONS = ("cw", "ccw")

# The FOUR traversal orders the K3 grammar actually needed. Boustrophedon,
# diagonal and spiral never appear in Sanborn's measured vocabulary, so the
# operation set is built from these and nothing else.
ORDERS4 = ("ROW_LR", "ROW_RL", "COL_TD", "COL_BU")


def _cell_sequence(rows: int, cols: int, order: str) -> list[tuple[int, int]]:
    if order == "ROW_LR":
        return [(r, c) for r in range(rows) for c in range(cols)]
    if order == "ROW_RL":
        return [(r, c) for r in range(rows) for c in range(cols - 1, -1, -1)]
    if order == "COL_TD":
        return [(r, c) for c in range(cols) for r in range(rows)]
    if order == "COL_BU":
        return [(r, c) for c in range(cols) for r in range(rows - 1, -1, -1)]
    raise ValueError(f"unknown traversal order: {order!r}")


def grid_op_perm(n: int, width: int, fill: str, read: str) -> list[int]:
    """Write n letters into a width-column grid following `fill`, then read them
    off following `read`, skipping cells that never received a letter.

    Raggedness is handled physically: he writes n letters in fill order and
    stops, so the FILLED cells are the first n of the fill sequence. A short
    final row (or column) is the normal case when width does not divide n.

    fill=ROW_LR, read=COL_BU is the 90-degree clockwise turn that K3 measures.
    """
    rows = math.ceil(n / width)
    fseq = _cell_sequence(rows, cols=width, order=fill)
    filled = {cell: i for i, cell in enumerate(fseq[:n])}
    return [filled[cell] for cell in _cell_sequence(rows, width, read) if cell in filled]



def ragged_turn_perm(n: int, width: int, direction: str = "cw") -> list[int]:
    """Physical 90-degree turn of a row-filled grid with a possibly short last row.

    Fill ROW_LR into ceil(n/width) rows of `width` columns; cell (row, col) holds
    index row*width + col and is FILLED only if that index is < n. Turning the
    sheet 90 degrees clockwise and reading the result row-wise is equivalent to
    reading the original COL_BU (columns left to right, each bottom to top),
    skipping the blanks. Counter-clockwise reads the columns right to left, each
    top to bottom.

    Returns perm with perm[k] = source index, i.e. output[k] = input[perm[k]].
    """
    if width < 1:
        raise ValueError("width must be >= 1")
    rows = math.ceil(n / width)
    out: list[int] = []
    if direction == "cw":
        col_iter = range(width)
        row_iter = range(rows - 1, -1, -1)
    elif direction == "ccw":
        col_iter = range(width - 1, -1, -1)
        row_iter = range(rows)
    else:
        raise ValueError(f"direction must be cw or ccw, got {direction!r}")
    for col in col_iter:
        for row in row_iter:
            idx = row * width + col
            if idx < n:
                out.append(idx)
    return out


def compose(perms: Sequence[Sequence[int]]) -> list[int]:
    """Sequential application: out = apply(apply(text, p0), p1) == apply(text, c)."""
    if not perms:
        raise ValueError("need at least one permutation")
    cur = list(perms[0])
    for p in perms[1:]:
        cur = [cur[k] for k in p]
    return cur


def apply_perm_seq(text: str, perms: Sequence[Sequence[int]]) -> str:
    c = compose(perms)
    return "".join(text[i] for i in c)


def _invert(perm: Sequence[int]) -> list[int]:
    inv = [0] * len(perm)
    for i, p in enumerate(perm):
        inv[p] = i
    return inv


def determined_pairs(
    perms: Sequence[Sequence[int]], variant: str, order: str = "A", ct: str = CT,
) -> list[tuple[int, int]]:
    """(key_index, forced key value) at each of the 24 crib positions."""
    inv = _invert(compose(perms))
    if variant == "vigenere":
        f = lambda c, v: (c - v) % MOD                      # noqa: E731
    elif variant == "beaufort":
        f = lambda c, v: (v - c) % MOD                      # noqa: E731
    elif variant == "var_beaufort":
        f = lambda c, v: (c + v) % MOD                      # noqa: E731
    else:
        raise ValueError(f"unknown variant: {variant!r}")

    pairs: list[tuple[int, int]] = []
    for pos, val in zip(CRIBS, _CRIB_VALS):
        ct_idx = inv[pos]
        value = f(ALPH_IDX[ct[ct_idx]], val)
        key_index = pos if order == "A" else ct_idx
        pairs.append((key_index, value))
    return pairs


def valid_periods_indexed(
    pairs: Sequence[tuple[int, int]], max_period: int = 26,
) -> frozenset[int]:
    """Periods for which the forced values are constant on each residue class."""
    ok = []
    for p in range(1, max_period + 1):
        seen: dict[int, int] = {}
        good = True
        for idx, val in pairs:
            r = idx % p
            if r in seen:
                if seen[r] != val:
                    good = False
                    break
            else:
                seen[r] = val
        if good:
            ok.append(p)
    return frozenset(ok)


def forced_equalities(pairs: Sequence[tuple[int, int]], period: int) -> int:
    """How many equalities a period imposes on these 24 values (24 - #classes)."""
    return len(pairs) - len({idx % period for idx, _ in pairs})


def attainable_ceiling(pairs: Sequence[tuple[int, int]], period: int) -> int:
    """Maximum cribs satisfiable by ANY period-p key under this permutation.

    Positions sharing a key residue class must take the same key value, so within
    each class only the single most common determined value can be honoured; the
    rest are contradictions no key choice can repair. Summing those gives a hard
    ceiling. A solve needs 24.

    This is the cheap structural pre-filter that should be run BEFORE any
    sub-over-transposition campaign (cf. scripts/_infra/attainable_crib_ceiling.py).
    It settles in seconds what a full sweep takes minutes to confirm.
    """
    from collections import Counter
    classes: dict[int, list[int]] = {}
    for idx, val in pairs:
        classes.setdefault(idx % period, []).append(val)
    return sum(Counter(v).most_common(1)[0][1] for v in classes.values())


def ceiling_profile(max_period: int = 26, steps: int = 1) -> dict[int, int]:
    """Best attainable crib count per period over the whole 1-step universe."""
    ops = [(f, r) for f in ORDERS4 for r in ORDERS4]
    best = {p: 0 for p in range(1, max_period + 1)}
    for (f, r) in ops:
        for w in range(1, CT_LEN + 1):
            perm = grid_op_perm(CT_LEN, w, f, r)
            for order in ("A", "B"):
                for variant in VARIANTS:
                    pairs = determined_pairs([perm], variant, order)
                    for p in range(1, max_period + 1):
                        c = attainable_ceiling(pairs, p)
                        if c > best[p]:
                            best[p] = c
    return best


def _scan(args: tuple) -> dict:
    turns, widths, directions, variants, orders, max_period = args
    survivors: list[dict] = []
    n_cfg = 0
    shapes = [tuple(zip(ws, ds))
              for ws in itertools.product(widths, repeat=turns)
              for ds in itertools.product(directions, repeat=turns)]
    # Exact matched null: sum (1/26)**forced_equalities over EVERY configuration,
    # not just survivors. Using survivors only would bias the expectation upward,
    # because survivors are exactly the configurations with few forced equalities.
    expected_by_period: dict[int, float] = {p: 0.0 for p in range(1, max_period + 1)}
    for shape in shapes:
        perms = [ragged_turn_perm(CT_LEN, w, d) for w, d in shape]
        for order in orders:
            for variant in variants:
                pairs = determined_pairs(perms, variant, order)
                n_cfg += max_period
                valid = valid_periods_indexed(pairs, max_period)
                for p in range(1, max_period + 1):
                    fe = forced_equalities(pairs, p)
                    expected_by_period[p] += (1.0 / MOD) ** fe
                    if p in valid:
                        survivors.append({
                            "shape": [[w, d] for w, d in shape],
                            "order": order, "variant": variant, "period": p,
                            "forced_equalities": fe,
                        })
    return {"turns": turns, "shapes": len(shapes), "configurations": n_cfg,
            "survivors": survivors, "expected_by_period": expected_by_period}


def run(turns: int = 1, widths: Iterable[int] | None = None,
        directions: Sequence[str] = DIRECTIONS, variants: Sequence[str] = VARIANTS,
        orders: Sequence[str] = ("A", "B"), max_period: int = 26,
        workers: int | None = None) -> dict:
    widths = list(widths) if widths is not None else list(range(1, CT_LEN + 1))
    started = time.perf_counter()
    res = _scan((turns, widths, tuple(directions), tuple(variants),
                 tuple(orders), max_period))

    by_period: dict[int, int] = {}
    for s in res["survivors"]:
        by_period[s["period"]] = by_period.get(s["period"], 0) + 1
    # matched null: configs at this period * (1/26)**forced_equalities
    exp = res["expected_by_period"]
    tot_exp = sum(exp.values()) or 1e-12

    primary = [s for s in res["survivors"] if 7 <= s["period"] <= 11]
    return {
        "campaign_id": "f_ragged_turn_v1",
        "model": "ragged rectangle + physical 90-degree turn (K3's measured primitive)",
        "k3_anchor": "two turns at widths 14 then 42 reproduce K3 exactly",
        "turns": turns,
        "widths": [widths[0], widths[-1]],
        "directions": list(directions),
        "orders": list(orders),
        "variants": list(variants),
        "max_period": max_period,
        "stop_rule": "exhaustive",
        "shapes": res["shapes"],
        "configurations_tested": res["configurations"],
        "survivor_count": len(res["survivors"]),
        "survivors_by_period": dict(sorted(by_period.items())),
        "expected_at_chance_by_period": {p: round(v, 3) for p, v in sorted(exp.items())
                                         if v > 1e-6 or p in by_period},
        "ratio_by_period": {p: (round(by_period.get(p, 0) / exp[p], 2)
                                if exp.get(p, 0) > 1e-9 else None)
                            for p in sorted(set(by_period) | {7, 8, 9, 10, 11})},
        "total_expected_at_chance": round(tot_exp, 2),
        "overall_ratio": round(len(res["survivors"]) / tot_exp, 3),
        "PRIMARY_band_7_to_11_survivors": len(primary),
        "primary_examples": primary[:10],
        "elapsed_sec": round(time.perf_counter() - started, 2),
        "reproduction_command": (
            f"PYTHONPATH=src python3 scripts/campaigns/f_ragged_turn_v1.py "
            f"--turns {turns}"),
        "_survivors": res["survivors"],
    }


def run_vocab(steps: int = 1, same_op: bool = True, max_period: int = 26,
              widths: Iterable[int] | None = None, workers: int | None = None) -> dict:
    """Sweep K3's full measured traversal vocabulary (4 fill x 4 read orders).

    `same_op=True` mirrors K3, where 24 of the 48 equivalent descriptions use the
    IDENTICAL operation for both steps, at two different widths.
    """
    widths = list(widths) if widths is not None else list(range(1, CT_LEN + 1))
    ops = [(f, r) for f in ORDERS4 for r in ORDERS4]
    started = time.perf_counter()

    if steps == 1:
        shapes = [((f, r, w),) for (f, r) in ops for w in widths]
    elif same_op and steps == 2:
        shapes = [((f, r, w1), (f, r, w2))
                  for (f, r) in ops for w1 in widths for w2 in widths]
    else:
        raise ValueError("steps must be 1, or 2 with same_op=True")

    survivors: list[dict] = []
    expected: dict[int, float] = {p: 0.0 for p in range(1, max_period + 1)}
    by_period: dict[int, int] = {}
    n_cfg = 0
    for shape in shapes:
        perms = [grid_op_perm(CT_LEN, w, f, r) for (f, r, w) in shape]
        for order in ("A", "B"):
            for variant in VARIANTS:
                pairs = determined_pairs(perms, variant, order)
                n_cfg += max_period
                valid = valid_periods_indexed(pairs, max_period)
                for p in range(1, max_period + 1):
                    expected[p] += (1.0 / MOD) ** forced_equalities(pairs, p)
                for p in sorted(valid):
                    by_period[p] = by_period.get(p, 0) + 1
                    if p <= 20:
                        survivors.append({"shape": [list(x) for x in shape],
                                          "order": order, "variant": variant,
                                          "period": p})
    tot_e = sum(expected.values()) or 1e-12
    tot_o = sum(by_period.values())
    primary = [s for s in survivors if 7 <= s["period"] <= 11]
    return {
        "campaign_id": "f_ragged_turn_v1/vocab",
        "vocabulary": "K3 measured: 4 fill x 4 read traversal orders",
        "steps": steps, "same_op": same_op,
        "shapes": len(shapes), "configurations_tested": n_cfg,
        "survivor_count": tot_o,
        "survivors_by_period": dict(sorted(by_period.items())),
        "expected_at_chance_by_period": {p: round(v, 3) for p, v in sorted(expected.items()) if v > 1e-6},
        "total_expected_at_chance": round(tot_e, 2),
        "overall_ratio": round(tot_o / tot_e, 3),
        "PRIMARY_band_7_to_11_survivors": len(primary),
        "primary_examples": primary[:20],
        "survivors_at_period_le_20": len(survivors),
        "elapsed_sec": round(time.perf_counter() - started, 2),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--turns", type=int, default=1)
    ap.add_argument("--max-period", type=int, default=26)
    ap.add_argument("--workers", type=int, default=None)
    ap.add_argument("--out", default=None)
    ap.add_argument("--vocab", action="store_true",
                    help="sweep K3's full 4x4 traversal vocabulary")
    args = ap.parse_args(argv)
    if args.vocab:
        res = run_vocab(steps=args.turns, same_op=True, max_period=args.max_period)
        print(json.dumps(res, indent=2))
        if args.out:
            with open(args.out, "w") as fh:
                json.dump(res, fh, indent=1)
            print(f"\nwrote {args.out}")
        return 0
    res = run(turns=args.turns, max_period=args.max_period, workers=args.workers)
    print(json.dumps({k: v for k, v in res.items() if k != "_survivors"}, indent=2))
    if args.out:
        with open(args.out, "w") as fh:
            json.dump(res, fh, indent=1)
        print(f"\nwrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
