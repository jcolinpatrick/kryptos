"""run_sweep: the single entry point for K4, the null and every gate (spec section 5, item 1)."""
from __future__ import annotations

import itertools
import math
from collections import Counter
from dataclasses import dataclass
from typing import Collection, Iterable, Mapping, Optional

from keydisc.cipher import Layer
from keydisc.labels import consistency_significant, identification, phase_label, tier
from keydisc.prereg import KA
from keydisc.screen import DictIndex, screen_one, screen_two
from keydisc.solver import build_equations, solve
from keydisc.transpo import crib_key, typo_engine
from keydisc.verify_path import verify_survivor


@dataclass(frozen=True)
class Universe:
    one_layer_periods: tuple
    two_layer_periods: tuple
    rotations: bool = True


_PLACEMENTS = {"F0": ("before",), "F1s": ("before", "after"), "F2A": ("before", "after"),
               "F2D": ("before", "after"), "F1u": ("before", "between", "after"),
               "F1k": ("before", "between", "after")}


def placements_for(family: str) -> tuple:
    return _PLACEMENTS[family]


def systems_for(family: str, universe: Universe) -> list[tuple]:
    pls = placements_for(family)
    out: list[tuple] = [((pl, p),) for pl in pls for p in universe.one_layer_periods]
    tp = list(universe.two_layer_periods)
    for pl in pls:
        for i, p1 in enumerate(tp):
            for p2 in tp[i:]:
                out.append(((pl, p1), (pl, p2)))
    for a, b in itertools.combinations(pls, 2):
        for p1 in tp:
            for p2 in tp:
                out.append(((a, p1), (b, p2)))
    return out


def cell_base(t) -> str:
    """The family descriptor part of a cell id: every field `cell_id` keeps except the system."""
    f = t.family
    if f == "F0":
        return "F0"
    if f == "F1s":
        _, o, d = t.params
        return f"F1s|{o},{d}"
    if f == "F1u":
        _, o1, d1, _, o2, d2 = t.params
        return f"F1u|{o1},{d1}|{o2},{d2}"
    if f == "F1k":
        w1, _, d1, w2, _, d2 = t.params
        return f"F1k|w={w1},{w2}|{d1},{d2}"
    return f"{f}|w={t.params[0]}|{t.params[1]}"


def system_str(system) -> str:
    return "+".join(f"{pl}:{p}" for pl, p in system)


def cell_id(t, system) -> str:
    return cell_base(t) + "|" + system_str(system)


def split_cell_id(cid: str) -> tuple[str, str]:
    """(descriptor, system string). The system string never contains '|'."""
    base, ss = cid.rsplit("|", 1)
    return base, ss


def periods_of_cell(cid: str) -> tuple:
    return tuple(int(part.split(":")[1]) for part in split_cell_id(cid)[1].split("+"))


def cell_periods(system) -> tuple:
    return tuple(p for _, p in system)


def expected_from_hist(hist: Mapping) -> float:
    """sum over systems of 26^-checks, from an integer histogram {checks: n_systems} (FR-1).

    Accumulating integer histograms instead of floats makes every merge exact and
    order-independent; the float is formed once, in sorted-checks order."""
    return math.fsum(int(n) * 26.0 ** -int(k) for k, n in sorted(hist.items(), key=lambda kv: int(kv[0])))


def new_cell(system) -> dict:
    return {"periods": list(cell_periods(system)), "n_raw": 0, "n_systems": 0, "n_consistent": 0,
            "n_consistent_raw": 0, "hist_checks": {}, "hist_cons_sig": {}, "n_survivors": 0,
            "n_tuples": 0, "n_cons_significant": 0, "n_verify_fail": 0, "examples": []}


def make_layers(system, words, rhos, T) -> list[Layer]:
    layers = []
    for i, ((pl, _), w, rho) in enumerate(zip(system, words, rhos)):
        layers.append(Layer(w, pl, phase=rho, indicator=KA[T % 26] if i == 0 else "K"))
    return layers


def _jsonable(params) -> list:
    return [list(x) if isinstance(x, tuple) else x for x in params]


def _cell_size(cell_sizes: Optional[Mapping[str, int]], cid: str, fallback: int) -> int:
    """Resolve the declared population of cell `cid`.

    When `cell_sizes` is provided (not None), it is treated as the exhaustive map
    built by a prior full pass: a missing `cid` is a bug in the caller, not a cell
    with zero members, so it raises `KeyError` rather than silently falling back.
    When `cell_sizes` is None, fall back to `fallback` (the raw member count seen
    in *this* call's `trans_iter`) -- this fallback is test-only: it undercounts
    whenever the true cell population extends beyond the members visible here.
    """
    if cell_sizes is None:
        return fallback
    return cell_sizes[cid]


def run_sweep(ct: str, cribs: Mapping[int, str], universe: Universe, index: DictIndex, motivated,
              trans_iter: Iterable, *, cell_sizes: Optional[Mapping[str, int]] = None, examples_cap: int = 200,
              verify_survivors: bool = True, flag: float = 1e-3,
              cell_filter: Optional[Collection[str]] = None) -> dict:
    """Sweep `trans_iter` against `cribs`, the single entry point for K4, the null and every gate.

    `cell_sizes`, when given, must be an exhaustive `cell_id -> population` map from a prior
    full pass; a `cid` missing from it raises `KeyError` (no silent fallback). When `cell_sizes`
    is None -- the gates and unit tests in this module -- the per-call raw member count is used
    instead, which is a test-only convenience, not a substitute for a real population count.

    `cell_filter` (FR-2), when given, restricts the sweep to those cell ids: a (group, system)
    pair is solved only if at least one member's cell is in the filter, and only those members
    are counted, flagged and screened. The null of the heavy families uses it so a null task
    costs the selected systems, not every system of the block. None evaluates every cell.

    Per cell, `hist_checks` / `hist_cons_sig` are integer histograms {checks: n_systems} (FR-1);
    `exp_consistent` / `exp_cons_sig` are derived from them. `n_solves` counts solve() calls and
    `n_screens` counts dictionary-screen calls (FR-9).
    """
    cps = sorted(cribs)
    groups: dict[tuple, list] = {}
    for t in trans_iter:
        groups.setdefault((t.family, crib_key(t, cps)), []).append(t)
    sizes = {p: index.size(p) for p in index.words}
    lang = typo_engine().language_gate
    allowed_by_sys: Optional[dict[str, set]] = None
    if cell_filter is not None:
        allowed_by_sys = {}
        for fcid in cell_filter:
            base, ss = split_cell_id(fcid)
            allowed_by_sys.setdefault(ss, set()).add(base)
    fam_systems: dict[str, list] = {}
    cells: dict[str, dict] = {}
    survivors: list[dict] = []
    flagged: list[dict] = []
    n_solves = n_screens = 0
    for members in groups.values():
        rep = members[0]
        if rep.family not in fam_systems:
            fam_systems[rep.family] = [(s, system_str(s)) for s in systems_for(rep.family, universe)]
        pairs = [(m, cell_base(m)) for m in members]
        base_counts = Counter(b for _, b in pairs)
        for system, ss in fam_systems[rep.family]:
            if allowed_by_sys is None:
                sel, sel_counts = pairs, base_counts
            else:
                allowed = allowed_by_sys.get(ss)
                if not allowed:
                    continue
                sel = [(m, b) for m, b in pairs if b in allowed]
                if not sel:
                    continue
                sel_counts = Counter(b for _, b in sel)
            # Every member of a group shares the crib key, so rep's equations are every member's.
            eqs = build_equations(ct, cribs, rep, system)
            solved = solve(eqs, len(system))
            n_solves += 1
            member_cells = {b + "|" + ss: cnt for b, cnt in sel_counts.items()}
            for cid, cnt in member_cells.items():
                cell = cells.get(cid) or cells.setdefault(cid, new_cell(system))
                cell["n_raw"] += cnt
                cell["n_systems"] += 1
                hist = cell["hist_checks"]
                hist[solved.checks] = hist.get(solved.checks, 0) + 1
                n_cell = _cell_size(cell_sizes, cid, cnt)
                if consistency_significant(n_cell, solved.checks, flag):
                    hs = cell["hist_cons_sig"]
                    hs[solved.checks] = hs.get(solved.checks, 0) + 1
                if solved.consistent:
                    cell["n_consistent"] += 1
                    cell["n_consistent_raw"] += cnt
            if not solved.consistent:
                continue
            for m, b in sel:
                cid = b + "|" + ss
                n_cell = _cell_size(cell_sizes, cid, member_cells[cid])
                if consistency_significant(n_cell, solved.checks, flag):
                    cells[cid]["n_cons_significant"] += 1
                    flagged.append({"cell": cid, "family": m.family, "params": _jsonable(m.params),
                                    "system": [list(s) for s in system], "checks": solved.checks,
                                    "rank": solved.rank})
            n_screens += 1
            if len(system) == 1:
                (_, p), = system
                tuples = [((w,), (rho,), T) for w, rho, T in screen_one(index, p, solved.values, universe.rotations)]
            else:
                (pl1, p1), (pl2, p2) = system
                tuples = [((w1, w2), (r1, r2), T) for w1, r1, w2, r2, T in
                          screen_two(index, p1, p2, solved, universe.rotations, symmetric=(pl1 == pl2 and p1 == p2))]
            if not tuples:
                continue
            ident = identification(system, solved, sizes, universe.rotations)
            for m, b in sel:
                cid = b + "|" + ss
                cell = cells[cid]
                cell["n_survivors"] += 1
                cell["n_tuples"] += len(tuples)
                for words, rhos, T in tuples:
                    rec = {"cell": cid, "family": m.family, "params": _jsonable(m.params),
                           "system": [list(s) for s in system], "words": list(words), "rotations": list(rhos),
                           "T": T, "rank": solved.rank, "checks": solved.checks,
                           "components": solved.n_components, "tier": tier(words, motivated),
                           "phase": phase_label(rhos), **ident}
                    if verify_survivors:
                        v = verify_survivor(ct, cribs, m.family, m.params, make_layers(system, words, rhos, T))
                        rec["verified"] = v["ok"]
                        rec["plaintext"] = v["plaintext"]
                        ok, reason, sc = lang(v["plaintext"], cps)
                        rec["language_pass"] = ok
                        rec["language_mean"] = sc.get("mean")
                        if not v["ok"]:
                            cell["n_verify_fail"] += 1
                    survivors.append(rec)
                    if len(cell["examples"]) < examples_cap:
                        cell["examples"].append({k: rec[k] for k in ("words", "rotations", "T", "params", "key_identified")})
    for cell in cells.values():
        cell["exp_consistent"] = expected_from_hist(cell["hist_checks"])
        cell["exp_cons_sig"] = expected_from_hist(cell["hist_cons_sig"])
    return {"cells": cells, "survivors": survivors, "flagged": flagged,
            "n_solves": n_solves, "n_screens": n_screens}
