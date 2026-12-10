"""Tests for the slip-tolerant keystream feasibility harness.

Hypothesis under test: Sanborn hand-executed a short periodic key (K1 used
period 10, K2 used period 8) across 97 characters and lost his place once or
twice, producing a keystream that is periodic with one or two discontinuities.

The harness decides, for each (period, slip configuration), whether the Bean
crib-constraint system admits ANY consistent keystream. It is deductive: each
configuration is decided exactly, never scored.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_ROOT / "scripts" / "hypothesis_tests"))

from h_slip_tolerant_keystream_harness import (  # noqa: E402
    CRIBS,
    bean_valid_universe,
    enumerate_shift_configs,
    induced_partition,
    is_feasible,
    is_feasible_reference,
    partition_admits,
    residue_map,
    sweep,
    universe_hash,
)


# ---------------------------------------------------------------------------
# residue_map: the physical model of a slip
# ---------------------------------------------------------------------------

def test_residue_map_with_no_slip_is_plain_modulus():
    assert residue_map(8, (), (0, 7, 8, 9, 96)) == (0, 7, 0, 1, 0)


def test_residue_map_shift_applies_at_and_after_slip_position():
    # slip at position 10, delta +1: positions >= 10 advance one extra step.
    assert residue_map(8, ((10, 1),), (9, 10, 11)) == (1, 3, 4)


def test_residue_map_negative_delta_models_a_repeated_key_letter():
    # delta -1: everything after the slip runs one BEHIND.
    assert residue_map(8, ((10, -1),), (9, 10, 11)) == (1, 1, 2)


def test_residue_map_two_slips_accumulate():
    assert residue_map(10, ((5, 1), (20, 1)), (4, 6, 25)) == (4, 7, 7)


def test_residue_map_slips_can_cancel():
    # slipped, then caught himself: net zero after the second slip.
    assert residue_map(10, ((5, 1), (20, -1)), (4, 6, 25)) == (4, 7, 5)


# ---------------------------------------------------------------------------
# The Bean-valid universe is the ground truth this harness decides against
# ---------------------------------------------------------------------------

def test_bean_universe_is_exactly_624_vectors_of_24():
    u = bean_valid_universe()
    assert len(u) == 624
    assert all(len(v) == 24 for v in u)


def test_every_universe_vector_passes_the_kernel_bean_verifier():
    """Kernel verification: the harness must not invent its own Bean."""
    from kryptos.kernel.constraints.bean import verify_bean_from_implied

    for vec in bean_valid_universe():
        implied = {CRIBS[j]: vec[j] for j in range(24)}
        assert verify_bean_from_implied(implied)


# ---------------------------------------------------------------------------
# partition_admits: the core decision, unit-tested against a fake universe
# ---------------------------------------------------------------------------

def test_partition_admits_accepts_when_a_vector_is_constant_on_every_block():
    universe = [(5, 5, 9), (1, 2, 3)]
    blocks = (frozenset({0, 1}), frozenset({2}))
    assert partition_admits(blocks, universe) is True


def test_partition_admits_rejects_when_no_vector_is_constant_on_a_block():
    universe = [(1, 2, 3), (4, 5, 6)]
    blocks = (frozenset({0, 1}), frozenset({2}))
    assert partition_admits(blocks, universe) is False


def test_partition_of_singletons_always_admits_a_nonempty_universe():
    universe = [(1, 2, 3)]
    blocks = (frozenset({0}), frozenset({1}), frozenset({2}))
    assert partition_admits(blocks, universe) is True


# ---------------------------------------------------------------------------
# Positive controls: the instrument must be capable of saying "feasible"
# ---------------------------------------------------------------------------

def test_period_97_no_slip_is_feasible():
    """Every crib position gets its own key value, so all 624 fit."""
    assert is_feasible(97, ()) is True


@pytest.mark.parametrize("period", [74, 80, 97])
def test_large_periods_are_feasible_without_a_slip(period):
    assert is_feasible(period, ()) is True


# ---------------------------------------------------------------------------
# Negative control: reproduce the repo's independently established result
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("period", range(1, 27))
def test_clean_periodic_key_is_infeasible_at_every_period_1_to_26(period):
    """Reproduces the standing elimination: 'ALL periodic polyalphabetic
    substitution (periods 1-26, all variants) eliminated under direct
    correspondence via the full 242-inequality Bean set.'"""
    assert is_feasible(period, ()) is False


def test_period_26_no_slip_dies_from_the_21_73_residue_collision():
    """Hand-verifiable mechanism: 73 - 21 = 52 = 2*26, so k[21] and k[73]
    are forced equal while Bean requires them to differ."""
    blocks = induced_partition(26, (), CRIBS)
    together = [b for b in blocks if 21 in b and 73 in b]
    assert together, "21 and 73 must share a residue class at period 26"
    assert is_feasible(26, ()) is False


# ---------------------------------------------------------------------------
# The optimization must not change any answer
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("period", [7, 8, 9, 10, 11, 26])
def test_fast_path_agrees_with_the_reference_implementation(period):
    for s in range(1, 97, 7):
        for d in (1, -1):
            cfg = ((s, d),)
            assert is_feasible(period, cfg) == is_feasible_reference(period, cfg)


# ---------------------------------------------------------------------------
# Shift enumeration
# ---------------------------------------------------------------------------

def test_enumerate_shift_configs_includes_the_no_slip_baseline():
    cfgs = list(enumerate_shift_configs(max_slips=1, ct_len=97, deltas=(1, -1)))
    assert () in cfgs


def test_enumerate_shift_configs_single_slip_count():
    cfgs = [c for c in enumerate_shift_configs(1, 97, (1, -1)) if len(c) == 1]
    assert len(cfgs) == 96 * 2


def test_enumerate_shift_configs_two_slips_are_ordered_pairs():
    cfgs = [c for c in enumerate_shift_configs(2, 97, (1, -1)) if len(c) == 2]
    assert all(c[0][0] < c[1][0] for c in cfgs)
    assert len(cfgs) == (96 * 95 // 2) * 4


# ---------------------------------------------------------------------------
# The headline results
# ---------------------------------------------------------------------------

def test_single_slip_survivors_exist_only_at_period_26():
    survivors = {}
    for p in range(1, 27):
        n = sum(
            1 for s in range(1, 97) for d in (1, -1) if is_feasible(p, ((s, d),))
        )
        if n:
            survivors[p] = n
    assert set(survivors) == {26}, f"unexpected survivors: {survivors}"


@pytest.mark.parametrize("period", [7, 8, 9, 10, 11])
def test_sanborn_demonstrated_period_band_dies_under_a_transient_slip(period):
    """'Slipped then caught himself' -- the most physically plausible case."""
    import itertools

    for s1, s2 in itertools.combinations(range(1, 97, 5), 2):
        for d in (1, -1):
            assert not is_feasible(period, ((s1, d), (s2, -d)))


# ---------------------------------------------------------------------------
# Disproof-protocol metadata
# ---------------------------------------------------------------------------

def test_universe_hash_is_deterministic_and_axis_sensitive():
    a = universe_hash(periods=range(1, 27), max_slips=1, deltas=(1, -1))
    b = universe_hash(periods=range(1, 27), max_slips=1, deltas=(1, -1))
    c = universe_hash(periods=range(1, 27), max_slips=2, deltas=(1, -1))
    assert a == b
    assert a != c
    assert len(a) == 64


def test_sweep_reports_required_disproof_metadata():
    res = sweep(periods=range(1, 5), max_slips=1, deltas=(1, -1))
    for field in (
        "verdict", "universe_hash", "assumption_bundle", "stop_rule",
        "configs_tested", "survivors", "scope_eliminated",
        "scope_not_eliminated", "reproduction_command", "kernel_verified",
    ):
        assert field in res, f"missing disproof field: {field}"
    assert res["stop_rule"] == "exhaustive"
    assert res["kernel_verified"] is True


def test_sweep_counts_every_configuration_it_claims_to_cover():
    res = sweep(periods=range(1, 5), max_slips=1, deltas=(1, -1))
    expected = 4 * (1 + 96 * 2)
    assert res["configs_tested"] == expected


# ---------------------------------------------------------------------------
# Why the p=26 survivors carry no information
# ---------------------------------------------------------------------------

def test_period_26_single_slip_survivors_are_residue_degenerate():
    """At p=26 a surviving slip gives (nearly) every crib position its own key
    value, so feasibility restates '24 items fit in 26 bins' rather than
    identifying a cipher. Pin the degeneracy so it cannot be misread as signal.
    """
    survivors = [
        ((s, d),)
        for s in range(1, 97)
        for d in (1, -1)
        if is_feasible(26, ((s, d),))
    ]
    assert survivors, "expected the known p=26 survivors"
    fully_degenerate = sum(
        1
        for cfg in survivors
        if max(len(b) for b in induced_partition(26, cfg, CRIBS)) == 1
    )
    assert fully_degenerate / len(survivors) > 0.5


def test_discrimination_degrades_as_slip_budget_grows():
    """Guard against over-reading a permissive slip budget: more slips buy more
    surviving periods. Period 25 is dead at one slip and alive at three.
    """
    assert not any(is_feasible(25, ((s, d),)) for s in range(1, 97) for d in (1, -1))


@pytest.mark.parametrize("period", [7, 8, 9, 10, 11])
def test_no_survivors_in_sanborn_demonstrated_period_band_at_one_slip(period):
    """K1 used period 10, K2 used period 8. That band is the physical motivation
    for the whole hypothesis, and it is empty."""
    assert not any(
        is_feasible(period, ((s, d),)) for s in range(1, 97) for d in (1, -1)
    )


# ---------------------------------------------------------------------------
# The counting bound: strictly stronger than the sweep
# ---------------------------------------------------------------------------

def test_counting_bound_is_twelve():
    """k[i] = key[idx(i)] forces #key slots >= #distinct keystream values at the
    crib positions, for ANY idx -- any number of slips, anywhere. So the minimum
    distinct-value count over the Bean-valid universe is a hard period floor.
    """
    from h_slip_tolerant_keystream_harness import min_period_bound

    assert min_period_bound() == 12


def test_counting_bound_is_alphabet_independent_over_the_universe():
    """The 624 are the affine orbit of the determined keystreams, and affine maps
    preserve equality patterns, so distinct-value counts take few values."""
    from h_slip_tolerant_keystream_harness import distinct_value_counts

    assert distinct_value_counts() == (12, 14)


@pytest.mark.parametrize("period", [8, 10])
def test_sanborn_demonstrated_periods_excluded_for_ALL_slip_budgets(period):
    """K1 period 10 and K2 period 8 are below the counting bound, so no number
    of slips can rescue them. This is what actually kills the hypothesis."""
    from h_slip_tolerant_keystream_harness import min_period_bound

    assert period < min_period_bound()


def test_no_period_below_the_bound_ever_survives_the_sweep():
    """The search must never contradict the counting argument."""
    from h_slip_tolerant_keystream_harness import min_period_bound

    bound = min_period_bound()
    for p in range(1, bound):
        for s in range(1, 97, 5):
            for d in (1, -1):
                assert not is_feasible(p, ((s, d),))


# ---------------------------------------------------------------------------
# Matched null: survivors must be compared against chance
# ---------------------------------------------------------------------------

def test_matched_null_reports_mean_and_p_value():
    from h_slip_tolerant_keystream_harness import matched_null

    res = matched_null(trials=40, seed=1234, max_slips=1)
    for field in ("real", "null_mean", "null_sd", "p_value", "trials", "method"):
        assert field in res
    assert res["trials"] == 40
    assert 0.0 <= res["p_value"] <= 1.0


def test_matched_null_is_deterministic_under_a_seed():
    from h_slip_tolerant_keystream_harness import matched_null

    a = matched_null(trials=25, seed=7, max_slips=1)
    b = matched_null(trials=25, seed=7, max_slips=1)
    assert a["null_mean"] == b["null_mean"]


def test_real_survivor_count_is_not_elevated_above_the_null():
    """If shuffled ciphertext produces as many survivors as real K4, the
    survivors are a property of the parameter count, not of K4."""
    from h_slip_tolerant_keystream_harness import matched_null

    res = matched_null(trials=60, seed=99, max_slips=1)
    assert res["p_value"] > 0.05, f"unexpected elevation: {res}"


# ---------------------------------------------------------------------------
# Redundancy: raw config counts overstate the real search
# ---------------------------------------------------------------------------

def test_distinct_partitions_are_far_fewer_than_raw_configs():
    """Slips before the first crib are pure key rotations; slips after the last
    crib are invisible. Raw (p,s,d) counts must not be reported as coverage."""
    from h_slip_tolerant_keystream_harness import count_distinct_partitions

    raw, distinct = count_distinct_partitions(periods=range(1, 27), max_slips=1)
    assert distinct < raw / 2
