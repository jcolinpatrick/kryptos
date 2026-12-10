#!/usr/bin/env python3
"""Audit: does the frozen Bean equality transfer across a transposition?

ID:     audit_bean_equality_frame_transfer
Family: audit
Origin: 2026-08-24 Bean-frame sweep

CLAIM UNDER AUDIT

  SBP-009 (docs/session_briefing_claims.json), evidence_class
  "structural_proof", retest_rule "do not retest standalone":
      "Columnar widths 5 and 7: ZERO Bean passes across all column orderings."
  and the matching rows in docs/elimination_tiers.md (E-FRAC-26/27), which
  eliminate width-5 and width-7 columnar + ANY periodic substitution.

THE DEFECT

  Those results gate candidate orderings on the frozen canonical BEAN_EQ,
  k[27] == k[65], via `check_bean_equality(inv_perm)` in
  scripts/fractionation/e_frac_27_bean_width_profile.py:87, which reduces it to
  CT[inv(27)] == CT[inv(65)] because PT[27] == PT[65] == 'R'.

  In the DIRECT frame k[27] == k[65] is a derived FACT: CT[27] == CT[65] == 'P'
  and PT[27] == PT[65] == 'R', so the implied keys coincide. Under the two-layer
  model K4 = Trans(Sub(PT)) the implied key is

      k[i] = f(CT[inv_perm[i]], PT[i])

  and k[27] == k[65] is no longer a fact. It is an ASSUMPTION ABOUT THE KEY. For
  a periodic inner key of period p it holds iff key[27 % p] == key[65 % p], i.e.
  iff p divides 65 - 27 = 38 = 2 x 19.

  Periods <= 26 dividing 38: {1, 2, 19}. For the other 23 periods the gate has
  no justification, and it discards orderings before periodicity is ever tested.

  The project already knows this transfer condition in another context: the
  Polybius grid-shift campaign records "Bean H1 transfers only when P|38".

WHAT THIS AUDIT PROVES

  1. A CONSTRUCTIVE COUNTEREXAMPLE. It builds a ground-truth configuration
     (width 5, period 7, a specific column ordering, a specific key) whose
     decryption recovers all 24 real cribs, and shows the gate REJECTS it.
     A filter that discards a configuration which produces the cribs is a
     false filter, not a structural proof.
  2. THE PRUNING RATE. At widths 5 and 7 the gate admits ZERO of 120 and ZERO
     of 5,040 orderings respectively, so those "exhaustive" searches tested
     nothing at all for periods outside {1, 2, 19}.

SCOPE OF THE RETRACTION

  Invalidated: the width-5 / width-7 columnar Bean-impossibility claims for any
  inner period NOT dividing 38.
  Still standing: the same claims restricted to periods in {1, 2, 19}, where the
  equality genuinely transfers. Score-based (non-Bean-gated) columnar results
  such as the widths 6/8/9 quadgram searches are untouched by this audit.

Run:
    PYTHONPATH=src python3 scripts/audit/audit_bean_equality_frame_transfer.py
"""
from __future__ import annotations

import json
import os
import random
import sys

_ROOT = os.path.dirname(os.path.abspath(__file__))
while not os.path.exists(os.path.join(_ROOT, "src")):
    _ROOT = os.path.dirname(_ROOT)
sys.path.insert(0, os.path.join(_ROOT, "src"))

from kryptos.kernel.constants import (  # noqa: E402
    ALPH_IDX, BEAN_EQ, CRIB_DICT, CT, CT_LEN, MOD,
)

EQ_A, EQ_B = BEAN_EQ[0]
GAP = EQ_B - EQ_A


def transferring_periods(max_period: int = 26) -> list[int]:
    """Periods for which frozen BEAN_EQ legitimately transfers: p | (65-27)."""
    return [p for p in range(1, max_period + 1) if GAP % p == 0]


def _columnar_inv_perm(width: int, col_order: tuple[int, ...], n: int = CT_LEN) -> list[int]:
    """inv_perm[pos] = index in carved CT holding the value at PT position pos."""
    n_full, n_extra = n // width, n % width
    col_len = [n_full + (1 if c < n_extra else 0) for c in range(width)]
    col_start = [0] * width
    off = 0
    for read_idx in range(width):
        ci = col_order[read_idx]
        col_start[ci] = off
        off += col_len[ci]
    return [col_start[p % width] + p // width for p in range(n)]


def gate_admits(ct_nums: list[int], inv_perm: list[int]) -> bool:
    """The frozen Bean-equality gate as used by e_frac_27 / f_columnar_sub."""
    return ct_nums[inv_perm[EQ_A]] == ct_nums[inv_perm[EQ_B]]


def build_counterexample(width: int = 5, period: int = 7, seed: int = 20260824) -> dict:
    """Ground-truth Trans(Sub(PT)) config that yields all 24 cribs."""
    rnd = random.Random(seed)
    pt = [rnd.randrange(MOD) for _ in range(CT_LEN)]
    for pos, ch in CRIB_DICT.items():
        pt[pos] = ALPH_IDX[ch]
    key = [rnd.randrange(MOD) for _ in range(period)]
    x = [(pt[i] + key[i % period]) % MOD for i in range(CT_LEN)]

    col_order = tuple(rnd.sample(range(width), width))
    inv_perm = _columnar_inv_perm(width, col_order)
    ct_nums = [0] * CT_LEN
    for p in range(CT_LEN):
        ct_nums[inv_perm[p]] = x[p]

    recovered = [(ct_nums[inv_perm[p]] - key[p % period]) % MOD for p in range(CT_LEN)]
    cribs_ok = all(recovered[pos] == ALPH_IDX[ch] for pos, ch in CRIB_DICT.items())
    return {
        "width": width, "period": period, "col_order": list(col_order),
        "all_24_cribs_recovered": cribs_ok,
        "gate_admits_true_config": gate_admits(ct_nums, inv_perm),
        "period_divides_38": GAP % period == 0,
    }


def gate_survival_on_real_ct(width: int) -> dict:
    """How many real-CT orderings survive the gate at this width."""
    from itertools import permutations
    ct_nums = [ALPH_IDX[c] for c in CT]
    total = passed = 0
    for col_order in permutations(range(width)):
        total += 1
        if gate_admits(ct_nums, _columnar_inv_perm(width, col_order)):
            passed += 1
    return {"width": width, "orderings": total, "gate_passed": passed,
            "pruned_fraction": round(1 - passed / total, 4)}


BEAN_SURVIVING = frozenset({8, 13, 16, 19, 20, 23, 24, 26})


def falsify_universal_period_claim(period: int = 2) -> dict:
    """Falsify E-FRAC-35's universal period-impossibility theorem.

    That result persisted "for ANY transposition sigma ... holds for all 97!
    permutations", producing the BEAN_SURVIVING period doctrine that went on to
    prune the search universe of at least six further campaigns.

    Under PT --sub(periodic key)--> X --transpose--> CT the implied key is
    k[pos] = CT[inv_perm[pos]] - PT[pos], and inv_perm is FREE: we may choose
    which ciphertext position feeds each crib position. So a period-p config is
    admissible whenever the ciphertext holds enough letters of the required
    values. That is a counting question, and for p=2 the answer is yes.
    """
    from collections import Counter
    cribs = sorted(CRIB_DICT)
    pool = Counter(CT)
    classes: dict[int, list[int]] = {}
    for pos in cribs:
        classes.setdefault(pos % period, []).append(pos)

    admissible = []
    import itertools
    for key in itertools.product(range(MOD), repeat=len(classes)):
        need: Counter = Counter()
        for kv, residue in zip(key, sorted(classes)):
            for pos in classes[residue]:
                need[chr(65 + (kv + ALPH_IDX[CRIB_DICT[pos]]) % MOD)] += 1
        if all(pool[ch] >= n for ch, n in need.items()):
            admissible.append(key)
        if len(admissible) > 500:
            break

    consistent = False
    if admissible:
        key = admissible[0]
        kv_of = {r: key[i] for i, r in enumerate(sorted(classes))}
        used: set[int] = set()
        inv_perm: dict[int, int] = {}
        for pos in cribs:
            want = chr(65 + (kv_of[pos % period] + ALPH_IDX[CRIB_DICT[pos]]) % MOD)
            idx = next(i for i, c in enumerate(CT) if c == want and i not in used)
            used.add(idx); inv_perm[pos] = idx
        consistent = (
            len(set(inv_perm.values())) == len(cribs)
            and all((ALPH_IDX[CT[inv_perm[p]]] - ALPH_IDX[CRIB_DICT[p]]) % MOD
                    == kv_of[p % period] for p in cribs)
        )
    return {
        "period": period,
        "period_in_bean_surviving": period in BEAN_SURVIVING,
        "admissible_key_tuples": len(admissible),
        "example_key": list(admissible[0]) if admissible else None,
        "constructed_config_is_consistent": consistent,
        "conclusion": (
            "universal claim FALSE: a valid transposition exists for this period"
            if consistent else "no counterexample found at this period"
        ),
    }


def run_audit() -> dict:
    ce = build_counterexample()
    survival = [gate_survival_on_real_ct(w) for w in (5, 6, 7)]
    false_filter = ce["all_24_cribs_recovered"] and not ce["gate_admits_true_config"]
    return {
        "audit_id": "audit_bean_equality_frame_transfer",
        "claim_under_audit": "SBP-009 / E-FRAC-26/27 columnar w5,w7 Bean impossibility",
        "bean_eq_pair": [EQ_A, EQ_B],
        "gap": GAP,
        "transferring_periods_le_26": transferring_periods(),
        "counterexample": ce,
        "gate_is_a_false_filter": false_filter,
        "gate_survival_on_real_ct": survival,
        "verdict": (
            "RETRACT for inner periods not dividing 38"
            if false_filter else "claim stands"
        ),
        "universal_period_claim": falsify_universal_period_claim(2),
        "scope_retracted": (
            "CORRECTED 2026-08-24, the first statement here was too narrow. The "
            "defect is not confined to BEAN_EQ: the 242 INEQUALITIES are equally "
            "a property of the direct-frame (CT, crib) pairing and do the bulk of "
            "the pruning. Requiring a transposed-frame keystream to reproduce the "
            "frozen equality/inequality pattern has no justification at all. "
            "Retracted: every transposition-bearing result that gates on frozen "
            "BEAN_EQ / BEAN_INEQ / BEAN_LINEAR without re-deriving, including the "
            "width-5/7 columnar claims AND E-FRAC-35's universal period theorem "
            "with the BEAN_SURVIVING doctrine derived from it."
        ),
        "scope_still_standing": (
            "results that re-derive Bean for the moved frame; results that guard "
            "with an identity-at-cribs check; and score-based results that never "
            "gate on the frozen sets. For BEAN_EQ specifically the equality does "
            "transfer when the inner period divides 38, so that sub-case survives."
        ),
        "reproduction_command": (
            "PYTHONPATH=src python3 scripts/audit/audit_bean_equality_frame_transfer.py"
        ),
    }


def main() -> int:
    r = run_audit()
    print(json.dumps(r, indent=2))
    return 0 if r["gate_is_a_false_filter"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
