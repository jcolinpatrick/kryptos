import math
import time

import tests.keydisc_util  # noqa: F401
from keydisc import labels as Lb, stats as St
from keydisc.solver import solve_one, solve_two


def test_espur_formulas():
    assert math.isclose(Lb.espur_one(1000, 10, 3), 1000 * 10 * 26.0 ** -2)
    assert math.isclose(Lb.espur_two_joint(100, 5, 200, 6, 5, 6, 2), 100 * 5 * 200 * 6 * 26.0 ** -(5 + 6 - 2 - 1))
    assert math.isclose(Lb.espur_layer(100, 5, [3, 1, 2]), 100 * 5 * 26.0 ** -3)


def test_single_residue_layer_is_underdetermined():
    s = solve_one([(0, 4)] * 24)
    ident = Lb.identification(((("before", 10),)), s, {10: 127664}, True)
    assert not ident["key_identified"] and ident["espur"] > 1


def test_k1_like_system_is_identified():
    # Controller ruling R-P2: the brief's original equations, [(r % 10, r) for r
    # in range(24)], build an INCONSISTENT system (residue r % 10 repeats every
    # 10 steps while r itself keeps climbing to 23, so e.g. r=0 and r=10 both
    # land on residue 0 but demand different d values). Use this consistent
    # system instead; the expected label is unchanged (key_identified == True).
    s = solve_one([(r % 10, (3 * (r % 10)) % 26) for r in range(24)])
    ident = Lb.identification(((("before", 10),)), s, {10: 127664}, True)
    assert ident["key_identified"]


def test_two_layer_identification_fields():
    eqs = [(i % 9, (2 * i) % 5, (i * 7) % 26) for i in range(24)]
    s = solve_two(eqs)
    ident = Lb.identification((("before", 9), ("after", 5)), s, {9: 135880, 5: 41309}, True)
    assert set(ident) >= {"espur", "key_identified", "espur_layers", "layers_identified"}


def test_tier_phase_and_consistency_flag():
    assert Lb.tier(("PALIMPSEST",), {"PALIMPSEST"}) == "PRIMARY"
    assert Lb.tier(("PALIMPSEST", "ZYZZYVA"), {"PALIMPSEST"}) == "EXPLORATORY"
    assert Lb.phase_label((0, 0)) == "PHASE0" and Lb.phase_label((0, 3)) == "ROTATED"
    assert Lb.consistency_significant(1000, 5, 1e-3) is (1000 * 26.0 ** -5 <= 1e-3)


def test_expected_false_identity():
    e = St.expected_false_per_system((10,), {10: 127664}, True, 24)
    assert math.isclose(e, 127664 * 10 * 26.0 ** -23)


def test_poisson_bounds():
    assert St.poisson_upper(0.0, 0.999) == 0
    up = St.poisson_upper(10.0, 0.999)
    assert St.poisson_cdf(up, 10.0) >= 0.999 > St.poisson_cdf(up - 1, 10.0)
    lo, hi = St.poisson_interval(50.0, 0.001)
    assert lo < 50 < hi


def _ref_logpmf(k, mu):
    """Old (pre-FR-12) direct-summation implementation, copied verbatim as the reference oracle."""
    return k * math.log(mu) - mu - math.lgamma(k + 1)


def _ref_poisson_cdf(k, mu):
    if k < 0:
        return 0.0
    if mu <= 0:
        return 1.0
    return min(1.0, sum(math.exp(_ref_logpmf(i, mu)) for i in range(k + 1)))


def _ref_poisson_upper(mu, q):
    if mu <= 0:
        return 0
    k, acc = 0, 0.0
    while True:
        acc += math.exp(_ref_logpmf(k, mu))
        if acc >= q:
            return k
        k += 1


def _ref_poisson_interval(mu, alpha):
    lo = 0
    if mu > 0:
        acc = 0.0
        k = 0
        while True:
            acc += math.exp(_ref_logpmf(k, mu))
            if acc > alpha / 2:
                lo = k
                break
            k += 1
    return lo, _ref_poisson_upper(mu, 1 - alpha / 2)


def test_poisson_quantiles_match_reference_loop():
    """FR-12: the regularized-incomplete-gamma poisson_cdf/poisson_upper/poisson_interval equal
    the old O(mu) loop-based implementation, over the mu/q grid the loop is still cheap enough
    to run directly."""
    mus = (0, 1e-12, 1e-6, 0.3, 1, 5, 20, 100, 1000, 10000)
    qs = (0.999, 0.9995, 0.0005)
    for mu in mus:
        for q in qs:
            assert St.poisson_upper(mu, q) == _ref_poisson_upper(mu, q), (mu, q)
        assert St.poisson_interval(mu, 0.001) == _ref_poisson_interval(mu, 0.001), mu
        # poisson_cdf itself, at a spread of k around 0 and the 0.999 quantile: the gamma-function
        # form's convergence tolerance (_GAMMA_EPS) is looser than exact float equality, so this
        # checks close agreement rather than a bit-for-bit match.
        up = _ref_poisson_upper(mu, 0.999) if mu > 0 else 1
        for k in {-1, 0, 1, 2, up - 1, up, up + 1, up + 2}:
            if k < -1:
                continue
            assert math.isclose(St.poisson_cdf(k, mu), _ref_poisson_cdf(k, mu), rel_tol=1e-6, abs_tol=1e-9), (mu, k)


def test_poisson_upper_fast_at_phase4_scale():
    """FR-12 + F1 (task-18 fix round 1): phase-4 cells have mu up to ~2.5e7, where the old loop
    cost 10-20s per cell. The regularized-incomplete-gamma form must answer in well under a
    second, and land in the band the 0.999 normal quantile (z=3.09) implies
    (mu + 3*sqrt(mu), mu + 3.2*sqrt(mu)). F5: measured as the MINIMUM over 5 repeated calls in
    the same process, not a single call, because this VM is shared and contended -- a single slow
    call under transient load would be a false flake, not a real regression; the minimum is the
    call's own cost with contention noise subtracted out as much as a same-process repeat can."""
    mu = 2.5e7
    times = []
    k = None
    for _ in range(5):
        t0 = time.perf_counter()
        k = St.poisson_upper(mu, 0.999)
        times.append(time.perf_counter() - t0)
    assert min(times) < 0.05, times
    assert mu + 3 * math.sqrt(mu) <= k <= mu + 3.2 * math.sqrt(mu), k


# F1 (task-18 fix round 1, residual finding): pinned exact values at phase-4 scale, generated
# ONCE offline from an independent high-precision reference (mpmath at 50 decimal digits, well
# above the required 40), never imported at test time (tests import only stdlib + keydisc).
# Generating snippet (also cross-checked against `scipy.stats.poisson.ppf`, which agreed on every
# `k` below):
#
#   import mpmath as mp
#   mp.mp.dps = 50
#   def cdf(k, mu):
#       return mp.gammainc(k + 1, mu, mp.inf, regularized=True)  # P(X<=k) = Q(k+1, mu)
#   def upper(mu, q):  # smallest k with cdf(k, mu) >= q: Cornish-Fisher seed, unit steps
#       z = mp.sqrt(2) * mp.erfinv(2 * mp.mpf(q) - 1)
#       k = int(mp.floor(mu + z * mp.sqrt(mu) + (z * z - 1) / 6))
#       while cdf(k, mu) < q:
#           k += 1
#       while k > 0 and cdf(k - 1, mu) >= q:
#           k -= 1
#       return k, cdf(k, mu)
#   for mu in (10**7, 15250000, 2 * 10**7, 25 * 10**6):
#       for q in ("0.999", "0.9995", "0.0005"):
#           k, c = upper(mu, mp.mpf(q)); print((mu, q), (k, mp.nstr(c, 18)))
#
# (Rerun 2026-09-28 with mpmath 1.3.0: reproduces all 12 pins below, every printed digit.)
#
# poisson_upper(2.5e7, 0.999) == 25015453 is the exact value from finding F1: the pre-fix code
# (fixed _GAMMA_ITMAX=8000) returned 25015451, two counts low, because the series truncated
# before converging near this quantile.
_PHASE4_PINS = {
    # (mu, q): (exact poisson_upper(mu, q), exact poisson_cdf(that k, mu))
    (1e7, 0.999): (10009774, 0.999000960373240588),
    (1e7, 0.9995): (10010407, 0.999500170246644419),
    (1e7, 0.0005): (9989596, 0.000500236768454972782),
    (1.525e7, 0.999): (15262069, 0.999000286378162247),
    (1.525e7, 0.9995): (15262852, 0.999500429566855484),
    (1.525e7, 0.0005): (15237152, 0.000500355001898801006),
    (2e7, 0.999): (20013821, 0.999000102503942555),
    (2e7, 0.9995): (20014717, 0.99950007122882975),
    (2e7, 0.0005): (19985286, 0.000500216614691542135),
    (2.5e7, 0.999): (25015453, 0.999000614965119438),
    (2.5e7, 0.9995): (25016454, 0.999500081205079892),
    (2.5e7, 0.0005): (24983549, 0.000500176226947714662),
}


def test_poisson_quantiles_pinned_at_phase4_scale():
    """F1 (task-18 fix round 1): `poisson_upper` is EXACT (not merely fast) at phase-4 scale,
    pinned against an independent 50-digit mpmath reference at every (mu, q) the pre-fix bug
    (F1) actually affected -- mu in {1e7, 1.525e7, 2e7, 2.5e7} (the pre-fix mismatch's first
    occurrence was at mu=1.525e7) x q in {0.999, 0.9995, 0.0005}. `poisson_cdf` at the pinned k
    must also agree with the reference within 1e-10."""
    for (mu, q), (k_ref, cdf_ref) in _PHASE4_PINS.items():
        k = St.poisson_upper(mu, q)
        assert k == k_ref, (mu, q, k, k_ref)
        assert math.isclose(St.poisson_cdf(k, mu), cdf_ref, rel_tol=0, abs_tol=1e-10), (mu, q)


def test_null_status_and_canary():
    clean = [{"n_survivors": 0, "n_verify_fail": 0, "complete": True}] * 20
    assert St.null_status(clean, 20) == "NULL_CLEAN"
    assert St.null_status(clean[:5], 20) == "NULL_NOT_RUN"
    assert St.null_status(None, 20) == "NULL_NOT_RUN"
    bad = clean[:19] + [{"n_survivors": 1, "n_verify_fail": 0, "complete": True}]
    assert St.null_status(bad, 20) == "NULL_SURVIVOR"
    ids = [f"c{i}" for i in range(100)]
    assert St.canary_cells(ids, 20260927, 0.05) == St.canary_cells(list(reversed(ids)), 20260927, 0.05)
    assert len(St.canary_cells(ids, 20260927, 0.05)) == 5
