"""Swing K-1 keystream recovery and Bean filter wrapper.

CT97 path (M2 / M4 / M5): cribs stay at their disclosed positions.
CT73 path (M3): cribs re-project after null extraction; see derive_keystream_ct73.

The Bean gate is alphabet-aware (fix 2026-09-29): the constraint sets are
derived with ``derive_bean_constraints(CT, CRIB_DICT, alphabet=...)`` in the
config's own index space. The frozen kernel ``BEAN_*`` sets are AZ-derived;
applied to KA-index keystream values they reject the TRUE direct-frame
keystream (docs/audits/bean_alphabet_audit_2026_09_28.md). The AZ-derived sets
are tuple-identical to the frozen sets, so AZ verdicts are unchanged.
"""
from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from typing import Dict, FrozenSet, Literal, Tuple

from kryptos.kernel.alphabet import AZ, KA, Alphabet
from kryptos.kernel.constants import CT, CRIB_DICT
from kryptos.kernel.constraints.bean import check_bean, derive_bean_constraints

Variant = Literal["vigenere", "beaufort", "var_beaufort"]
AlphaName = Literal["AZ", "KA"]

_ALPHA: Dict[AlphaName, Alphabet] = {"AZ": AZ, "KA": KA}


def _ks_value(ct_idx: int, pt_idx: int, variant: Variant) -> int:
    """Derive single keystream symbol from (CT idx, PT idx) under variant."""
    if variant == "vigenere":
        return (ct_idx - pt_idx) % 26
    if variant == "beaufort":
        return (ct_idx + pt_idx) % 26
    if variant == "var_beaufort":
        return (pt_idx - ct_idx) % 26
    raise ValueError(f"unknown variant {variant!r}")


def derive_keystream_ct97(
    variant: Variant,
    alphabet: AlphaName,
    null_positions: FrozenSet[int],
) -> Dict[int, int]:
    """Derive partial keystream {position: keystream_value} at crib positions in CT97 space.

    Crib positions that coincide with null positions are dropped.
    """
    alpha = _ALPHA[alphabet]
    out: Dict[int, int] = {}
    for pos, pt_char in CRIB_DICT.items():
        if pos in null_positions:
            continue
        ct_char = CT[pos]
        ct_idx = alpha.char_to_idx(ct_char)
        pt_idx = alpha.char_to_idx(pt_char)
        out[pos] = _ks_value(ct_idx, pt_idx, variant)
    return out


def project_crib_positions_ct73(null_positions: FrozenSet[int]) -> Dict[int, int]:
    """Map each crib CT97 position to its CT73 index after null extraction.

    Crib positions that coincide with nulls are NOT in the output (they are dropped).
    """
    sorted_nulls = sorted(null_positions)
    projection: Dict[int, int] = {}
    for ct97_pos in sorted(CRIB_DICT.keys()):
        if ct97_pos in null_positions:
            continue
        # Count nulls strictly less than ct97_pos to compute the shift.
        n_lt = sum(1 for n in sorted_nulls if n < ct97_pos)
        projection[ct97_pos] = ct97_pos - n_lt
    return projection


def derive_keystream_ct73(
    variant: Variant,
    alphabet: AlphaName,
    null_positions: FrozenSet[int],
) -> Dict[int, int]:
    """Derive 24-position keystream in CT73 space (M3, null-skip semantics).

    The dict keys are CT73 indices. Crib positions that coincide with nulls are dropped.
    """
    alpha = _ALPHA[alphabet]
    projection = project_crib_positions_ct73(null_positions)
    out: Dict[int, int] = {}
    # CT73 is CT97 with null positions removed
    ct97_positions_kept = sorted(p for p in range(len(CT)) if p not in null_positions)
    ct73 = "".join(CT[p] for p in ct97_positions_kept)
    for ct97_pos, ct73_idx in projection.items():
        pt_char = CRIB_DICT[ct97_pos]
        ct_char = ct73[ct73_idx]
        ct_idx = alpha.char_to_idx(ct_char)
        pt_idx = alpha.char_to_idx(pt_char)
        out[ct73_idx] = _ks_value(ct_idx, pt_idx, variant)
    return out


@dataclass(frozen=True)
class BeanVerdict:
    passed: bool
    eq_checked: int
    ineq_checked: int
    linear_checked: int
    failures: Tuple[str, ...]


BeanSets = Tuple[
    Tuple[Tuple[int, int], ...],
    Tuple[Tuple[int, int], ...],
    Tuple[Tuple[int, int, int, int], ...],
]


@lru_cache(maxsize=None)
def bean_constraint_sets(alphabet: AlphaName) -> BeanSets:
    """(EQ, INEQ, LINEAR) Bean sets for the direct CT97 frame in ``alphabet``'s index space.

    AZ reproduces the frozen kernel sets exactly (1 / 242 / 101); KA gives
    1 / 254 / 92. Cached: the sets depend only on CT, the cribs and the alphabet.
    """
    if alphabet not in _ALPHA:
        raise ValueError(f"unknown alphabet {alphabet!r}; expected one of {sorted(_ALPHA)}")
    return derive_bean_constraints(CT, CRIB_DICT, alphabet=_ALPHA[alphabet])


def _checkable(constraints, available_positions):
    """Constraints whose required positions are ALL present in available_positions."""
    return tuple(c for c in constraints if set(c).issubset(available_positions))


def bean_filter(implied: Dict[int, int], alphabet: AlphaName) -> BeanVerdict:
    """Alphabet-aware Bean gate over a sparse implied keystream, with per-constraint accounting.

    ``alphabet`` MUST be the alphabet the implied values were derived in (the
    config's alphabet). It is required, not defaulted, because a silent AZ
    default is exactly how the frozen AZ sets came to be applied to KA values.

    Semantics match ``kryptos.kernel.constraints.bean.verify_bean_from_implied``:
    a constraint is checked only when every position it references is present
    in ``implied``; the rest are skipped. With ``alphabet="AZ"`` the verdict and
    the checked counts are identical to the pre-fix frozen-set gate.

    Known limitation (NOT fixed here): for M3 the implied dict is keyed by
    CT73 indices, but these sets are in the CT97 crib frame, so the M3 gate
    compares values at mismatched positions (frame defect; see the audit's
    side findings).
    """
    eq, ineq, linear = bean_constraint_sets(alphabet)
    available = set(implied.keys())
    eq_c = _checkable(eq, available)
    ineq_c = _checkable(ineq, available)
    linear_c = _checkable(linear, available)
    result = check_bean(implied, eq_c, ineq_c, linear_c)
    return BeanVerdict(
        passed=result.passed,
        eq_checked=len(eq_c),
        ineq_checked=len(ineq_c),
        linear_checked=len(linear_c),
        failures=tuple(),  # populated by escalation if/when needed
    )
