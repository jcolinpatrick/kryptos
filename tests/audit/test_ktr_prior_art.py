"""H-KTR prior art: distinct-value bound and the untested transposition direction."""
from __future__ import annotations

from scripts.audit import audit_ktr_prior_art_2026_10_02 as a


def test_distinct_value_bound_matches_recorded_values() -> None:
    """A key read in any order needs at least as many letters as the cribs show distinct values."""
    assert a.min_period_any_order() == {
        "AZ_vig": 14, "AZ_beau": 12, "AZ_varbeau": 14,
        "KA_vig": 16, "KA_beau": 14, "KA_varbeau": 16,
    }


def test_esolve12_consistency_test_rejects_the_natural_direction() -> None:
    """E-SOLVE-12's map accepts every true config of its own direction and none of the natural one."""
    r = a.direction_check(trials=60)
    assert r["esolve12_direction"] == [60, 0]
    assert r["natural"] == [0, 60]


def test_columnar_and_inverse_columnar_families_are_disjoint() -> None:
    """So the natural direction is not covered by E-SOLVE-12's permutations either."""
    r = a.family_overlap(range(3, 7))
    assert r["forward"] == r["inverse"] > 0
    assert r["overlap"] == 0
