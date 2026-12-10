#!/usr/bin/env python3
"""Verify SBP-015 (AMSCO / Nihilist / Swapped w8-13) with the corrected method.

ID:     audit_sbp015_amsco_recheck
Family: audit
Origin: 2026-08-24, closing the last loose end of the Bean frame-error retraction

THE CLAIM UNDER AUDIT

  SBP-015 / docs/elimination_tiers.md (E-FRAC-48):
    "AMSCO / Nihilist / Swapped transposition widths 8-13: ZERO Bean passes."
    "361,280 permutations ... max 14/24, matches random. ZERO Bean passes (0.0%)
     -- structurally Bean-incompatible."

  It was marked DISPUTED on 2026-08-24 by signature match with the retracted
  SBP-009, without individual verification. This audit performs that verification.

TWO CLAIMS ARE CONFLATED AND THEY HAVE DIFFERENT FATES

  (1) "max 14/24, matches random" -- SOUND. e_frac_48's `strict_periodic_score`
      is majority-voting per residue class, which is exactly the attainable-crib
      ceiling. No Bean is involved, so the frame error cannot touch it.
  (2) "ZERO Bean passes / structurally Bean-incompatible" -- FALSE. `check_bean`
      (e_frac_48:175-216) applies the FROZEN BEAN_EQ / BEAN_INEQ pair lists to
      keys built from `transposed_ct = [CT_NUM[inv[j]] ...]`. Those frozen sets
      describe the direct-frame (CT, crib) pairing; after a transposition moves
      crib coordinates they do not apply, so a "Bean failure" there is a false
      rejection and "structurally Bean-incompatible" has no content.

WHAT THIS AUDIT ADDS

  The prior test scored only the "discriminating periods" 2-7, leaving periods
  8-26 untested. This computes the attainable-crib ceiling across ALL periods
  1-26, which is the cheap structural filter that should precede any such
  campaign. A ceiling below 24 at a period is a deductive impossibility for ANY
  key, and needs no search.

Run:
    PYTHONPATH=src python3 scripts/audit/audit_sbp015_amsco_recheck.py
    PYTHONPATH=src python3 scripts/audit/audit_sbp015_amsco_recheck.py --samples 20000
"""
from __future__ import annotations

import argparse
import importlib.util
import itertools
import json
import os
import random
import sys
from collections import Counter

_ROOT = os.path.dirname(os.path.abspath(__file__))
while not os.path.exists(os.path.join(_ROOT, "src")):
    _ROOT = os.path.dirname(_ROOT)
sys.path.insert(0, os.path.join(_ROOT, "src"))

from kryptos.kernel.constants import (  # noqa: E402
    ALPH_IDX, CRIB_DICT, CRIB_POSITIONS, CT, CT_LEN, MOD,
)

CRIBS = tuple(sorted(CRIB_POSITIONS))
_CRIB_VALS = tuple(ALPH_IDX[CRIB_DICT[p]] for p in CRIBS)
CT_NUM = tuple(ALPH_IDX[c] for c in CT)


def _load_e_frac_48():
    """Reuse the ORIGINAL permutation builders so this audits the real families."""
    path = os.path.join(_ROOT, "scripts", "fractionation",
                        "e_frac_48_amsco_disrupted.py")
    spec = importlib.util.spec_from_file_location("e_frac_48_src", path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["e_frac_48_src"] = mod
    spec.loader.exec_module(mod)
    return mod


def families(mod):
    return {
        "amsco1": lambda w, o: mod.amsco_perm(w, o, CT_LEN, 1),
        "amsco2": lambda w, o: mod.amsco_perm(w, o, CT_LEN, 2),
        "nihilist": lambda w, o: mod.nihilist_perm(w, o, CT_LEN),
        "swapped": lambda w, o: mod.swapped_columnar_perm(w, o, CT_LEN),
    }


def _invert(perm):
    inv = [0] * len(perm)
    for i, p in enumerate(perm):
        inv[p] = i
    return inv


# Residue-class membership of the 24 crib positions depends only on the period,
# never on the permutation, so precompute it once.
_CLASSES = {p: [[j for j, pos in enumerate(CRIBS) if pos % p == r]
                for r in sorted({pos % p for pos in CRIBS})]
            for p in range(1, 27)}


def _key_values(perm, variant="vig") -> list[int]:
    """The 24 determined key values in the transposed frame. Computed ONCE per
    (perm, variant); the previous version recomputed them for every period."""
    inv = _invert(perm)
    if variant == "vig":
        return [(CT_NUM[inv[pos]] - pv) % MOD for pos, pv in zip(CRIBS, _CRIB_VALS)]
    return [(CT_NUM[inv[pos]] + pv) % MOD for pos, pv in zip(CRIBS, _CRIB_VALS)]


def ceiling_profile_for_perm(perm, variant="vig", max_period: int = 26) -> list[int]:
    """Attainable ceiling at every period 1..max_period for one permutation."""
    kv = _key_values(perm, variant)
    out = []
    for p in range(1, max_period + 1):
        tot = 0
        for cls in _CLASSES[p]:
            best = 0
            counts: dict[int, int] = {}
            for j in cls:
                v = counts.get(kv[j], 0) + 1
                counts[kv[j]] = v
                if v > best:
                    best = v
            tot += best
        out.append(tot)
    return out


def attainable_ceiling(perm, period, variant="vig") -> int:
    """Max cribs satisfiable by ANY period-p key. Identical in form to
    e_frac_48.strict_periodic_score, restated as the structural bound it is."""
    inv = _invert(perm)
    classes: dict[int, list[int]] = {}
    for pos, pv in zip(CRIBS, _CRIB_VALS):
        cv = CT_NUM[inv[pos]]
        k = (cv - pv) % MOD if variant == "vig" else (cv + pv) % MOD
        classes.setdefault(pos % period, []).append(k)
    return sum(Counter(v).most_common(1)[0][1] for v in classes.values())


def frozen_bean_would_pass(perm, period, variant="vig") -> bool:
    """The DISCREDITED check, reproduced so its output can be shown to be an
    artifact rather than a fact. Applies frozen Bean across a moved frame."""
    from kryptos.kernel.constants import BEAN_EQ, BEAN_INEQ
    inv = _invert(perm)
    key_at: dict[int, int] = {}
    classes: dict[int, list[tuple[int, int]]] = {}
    for pos, pv in zip(CRIBS, _CRIB_VALS):
        cv = CT_NUM[inv[pos]]
        k = (cv - pv) % MOD if variant == "vig" else (cv + pv) % MOD
        classes.setdefault(pos % period, []).append((pos, k))
    for entries in classes.values():
        maj = Counter(k for _, k in entries).most_common(1)[0][0]
        for pos, _ in entries:
            key_at[pos] = maj
    for a, b in BEAN_EQ:
        if a in key_at and b in key_at and key_at[a] != key_at[b]:
            return False
    for a, b in BEAN_INEQ:
        if a in key_at and b in key_at and key_at[a] == key_at[b]:
            return False
    return True


def _scan_width(args: tuple) -> dict:
    w, samples, seed, max_period = args
    mod = _load_e_frac_48()
    fams = families(mod)
    rnd = random.Random(seed)
    bw = {p: 0 for p in range(1, max_period + 1)}
    perms = frozen_checked = frozen_pass = 0
    if w <= 8:
        orders = itertools.permutations(range(w))
    else:
        orders = (tuple(rnd.sample(range(w), w)) for _ in range(samples))
    for order in orders:
        for fn in fams.values():
            perm = fn(w, list(order))
            perms += 1
            for variant in ("vig", "beau"):
                prof = ceiling_profile_for_perm(perm, variant, max_period)
                for i, c in enumerate(prof):
                    if c > bw[i + 1]:
                        bw[i + 1] = c
            if perms % 97 == 0:
                for p in range(2, 8):
                    frozen_checked += 1
                    if frozen_bean_would_pass(perm, p):
                        frozen_pass += 1
    return {"width": w, "ceiling": bw, "perms": perms,
            "frozen_checked": frozen_checked, "frozen_pass": frozen_pass}


def run_audit(samples: int = 20000, seed: int = 20260824,
              widths=range(8, 14), max_period: int = 26) -> dict:
    fams = families(_load_e_frac_48())

    best_ceiling = {p: 0 for p in range(1, max_period + 1)}
    best_by_width: dict[int, dict[int, int]] = {}
    frozen_pass = 0
    checked = 0
    perms_scanned = 0

    tasks = [(w, samples, seed + w, max_period) for w in widths]
    import multiprocessing as mp
    with mp.Pool(min(len(tasks), max(1, (os.cpu_count() or 2) - 2))) as pool:
        for res in pool.map(_scan_width, tasks):
            w = res["width"]
            best_by_width[w] = res["ceiling"]
            for p, c in res["ceiling"].items():
                if c > best_ceiling[p]:
                    best_ceiling[p] = c
            perms_scanned += res["perms"]
            checked += res["frozen_checked"]
            frozen_pass += res["frozen_pass"]

    solvable = [p for p, c in best_ceiling.items() if c >= 24]
    return {
        "audit_id": "audit_sbp015_amsco_recheck",
        "claim_under_audit": "SBP-015 / E-FRAC-48 AMSCO/Nihilist/Swapped w8-13",
        "families": sorted(fams),
        "widths": list(widths),
        "w8_exhaustive": True,
        "samples_per_width_above_8": samples,
        "permutations_scanned": perms_scanned,
        "max_period": max_period,
        "attainable_ceiling_by_period": best_ceiling,
        "attainable_ceiling_by_width": best_by_width,
        "periods_where_a_solve_is_even_possible": solvable,
        "frozen_bean_checks_sampled": checked,
        "frozen_bean_passes": frozen_pass,
        "verdict_claim_1_max_score": (
            "SOUND. strict_periodic_score is majority-voting per residue class, "
            "i.e. the attainable-crib ceiling. No Bean involved."),
        "verdict_claim_2_zero_bean_passes": (
            "FALSE / VACUOUS. check_bean applies frozen BEAN_EQ/BEAN_INEQ to keys "
            "built in the TRANSPOSED frame, where those sets do not hold. "
            "'structurally Bean-incompatible' has no content."),
        "reproduction_command": (
            "PYTHONPATH=src python3 scripts/audit/audit_sbp015_amsco_recheck.py"),
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--samples", type=int, default=20000)
    ap.add_argument("--max-period", type=int, default=26)
    ap.add_argument("--out", default=None)
    args = ap.parse_args(argv)
    r = run_audit(samples=args.samples, max_period=args.max_period)
    print(json.dumps({k: v for k, v in r.items() if k != "attainable_ceiling_by_width"},
                     indent=2))
    if args.out:
        with open(args.out, "w") as fh:
            json.dump(r, fh, indent=1)
        print(f"\nwrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
