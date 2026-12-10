"""Statistics (spec section 7): the expected-false identity, Poisson bounds, null status, and the canary sample.

FR-12: `poisson_cdf`/`poisson_upper`/`poisson_interval` are exact via the regularized
incomplete gamma function (stdlib `math.lgamma` only), not the old O(mu) direct-summation
loop. Phase-4 cells have mu up to about 2.5e7, where the loop cost 10-20s per cell; the
gamma-function form answers in well under a second regardless of mu.

F1 (task-18 fix round 1, residual finding): a FIXED iteration cap (the original FR-12 landed
with `_GAMMA_ITMAX = 8000`) silently truncates the series near the 0.999 quantile once
mu gets into the phase-4 range -- the series needs roughly 3.7*sqrt(a) terms there (~18,600
at mu=2.5e7), so an 8000-term cap stops partway with no error, `_gammainc_series` reads P(a,x)
LOW, and `poisson_cdf` (= 1 - P there) reads HIGH: `poisson_upper(2.5e7, 0.999)` returned
25015451 instead of the exact 25015453. That is the pre-registered CONSISTENCY_EXCESS bound,
so a truncated series would flag cells whose n_consistent is 1-2 counts too low. Two changes
fix this: (1) both the series and the continued fraction scale their iteration cap with
sqrt(a) (`_gamma_itmax`) and RAISE `GammaConvergenceError` instead of truncating if they still
fail to converge; (2) `_GAMMA_EPS` tightened from 1e-8 to 1e-14 -- near x == a (always the
regime a phase-4 quantile lands in, since a Poisson quantile's deviation from mu is only
O(sqrt(mu)) while a and x are both O(mu)), the series' term-to-term ratio stays close to 1 for
a long stretch, so a loose eps like 1e-8 stops the series while a still-material geometric tail
remains (observed: ~5e-9 absolute error in poisson_cdf at mu=1e7, enough to matter at the
1e-10 tolerance this project now holds itself to). At eps=1e-14 the series stops with a
relative unsummed tail of about 4-7e-12 (measured at a=25015454, x=2.5e7: 23,097 terms, 6.4e-12
relative to a 400k-term sum), i.e. about 1e-14 absolute in poisson_cdf -- negligible, but not
bit-for-bit identical to a longer run. Near x == a, the worst case, the series needs about
6.9*sqrt(a) terms (34,279 at a=2.5e7), so `_gamma_itmax` leaves about 1.46x headroom there and
more elsewhere; exceeding it raises rather than truncates.

Precision limit (N3): the prefactor exp(-x + a*log(x) - lgamma(a)) carries about 5e-11 absolute
float64 error in poisson_cdf at a ~ 2.5e7. The results match a 50-digit mpmath reference within
1e-10 at every pinned phase-4 (mu, q) (see `tests/test_keydisc_labels_stats.py`), so a bound can
differ from the exact quantile by one count only when the true CDF lies within about 1e-10 of q.
"""
from __future__ import annotations

import math
import random
from typing import Iterable, Mapping, Optional, Sequence

_GAMMA_EPS = 1e-14
_GAMMA_TINY = 1e-300


class GammaConvergenceError(RuntimeError):
    """The incomplete-gamma series or continued fraction failed to converge within its
    sqrt(a)-scaled iteration cap (F1). Never silently truncate and return a wrong value --
    a truncated series is exactly how the pre-fix code read Poisson quantiles high near
    mu ~ 1.5e7+ at the 0.999 quantile."""


def _gamma_itmax(a: float) -> int:
    """Iteration cap for `_gammainc_series`/`_gammaincc_cf`, scaled to the argument `a` (F1).
    The series needs about 3.7*sqrt(a) terms near the tail this project's quantiles land in
    (observed at mu up to 2.5e7); `10*sqrt(a) + 100` leaves comfortable margin so normal
    convergence finishes well before the cap, which exists only to catch genuine
    non-convergence and raise rather than truncate."""
    return max(100, int(10.0 * math.sqrt(max(a, 0.0)) + 100.0))


def expected_false_per_system(periods: Sequence[int], w_table: Mapping[int, int], rotations: bool, n_eq: int) -> float:
    e = 26.0 ** -(n_eq - 1)
    for p in periods:
        e *= w_table.get(p, 0) * (p if rotations else 1)
    return e


def _gammainc_series(a: float, x: float) -> float:
    """Lower regularized incomplete gamma P(a, x), series form (converges fastest for x < a + 1).

    Standard series (e.g. Numerical Recipes `gser`): P(a, x) = x^a e^-x / Gamma(a+1) *
    sum_{n>=0} x^n / ((a+1)(a+2)...(a+n)), accumulated as a running ratio to avoid overflow.
    """
    gln = math.lgamma(a)
    if x <= 0.0:
        return 0.0
    itmax = _gamma_itmax(a)
    ap = a
    total = 1.0 / a
    delta = total
    for _ in range(itmax):
        ap += 1.0
        delta *= x / ap
        total += delta
        if abs(delta) < abs(total) * _GAMMA_EPS:
            break
    else:
        raise GammaConvergenceError(
            f"_gammainc_series(a={a!r}, x={x!r}) did not converge within {itmax} terms")
    return total * math.exp(-x + a * math.log(x) - gln)


def _gammaincc_cf(a: float, x: float) -> float:
    """Upper regularized incomplete gamma Q(a, x), Lentz continued-fraction form (x >= a + 1)."""
    gln = math.lgamma(a)
    b = x + 1.0 - a
    c = 1.0 / _GAMMA_TINY
    d = 1.0 / b
    h = d
    itmax = _gamma_itmax(a)
    for i in range(1, itmax + 1):
        an = -i * (i - a)
        b += 2.0
        d = an * d + b
        if abs(d) < _GAMMA_TINY:
            d = _GAMMA_TINY
        c = b + an / c
        if abs(c) < _GAMMA_TINY:
            c = _GAMMA_TINY
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < _GAMMA_EPS:
            break
    else:
        raise GammaConvergenceError(
            f"_gammaincc_cf(a={a!r}, x={x!r}) did not converge within {itmax} terms")
    return math.exp(-x + a * math.log(x) - gln) * h


def _regularized_gammaq(a: float, x: float) -> float:
    """Q(a, x) = Gamma(a, x) / Gamma(a), the regularized upper incomplete gamma function, a > 0, x >= 0."""
    if x <= 0.0:
        return 1.0
    if x < a + 1.0:
        return max(0.0, min(1.0, 1.0 - _gammainc_series(a, x)))
    return max(0.0, min(1.0, _gammaincc_cf(a, x)))


def poisson_cdf(k: int, mu: float) -> float:
    """P(X <= k) for X ~ Poisson(mu), via P(X <= k) = Q(k + 1, mu) (the regularized upper
    incomplete gamma function). Edge cases (unchanged from the old loop-based version):
    k < 0 gives 0.0; mu <= 0 (a degenerate distribution at 0) gives 1.0."""
    if k < 0:
        return 0.0
    if mu <= 0:
        return 1.0
    return _regularized_gammaq(k + 1.0, mu)


def _norm_ppf(q: float) -> float:
    """Inverse standard normal CDF (Acklam's rational approximation, |error| < 1.15e-9 on (0, 1)).
    Used only to seed the search in `_poisson_smallest_k`; the result is always verified against
    the exact `poisson_cdf`, so approximation error here only costs a few extra gallop steps."""
    a = (-3.969683028665376e+01, 2.209460984245205e+02, -2.759285104469687e+02,
         1.383577518672690e+02, -3.066479806614716e+01, 2.506628277459239e+00)
    b = (-5.447609879822406e+01, 1.615858368580409e+02, -1.556989798598866e+02,
         6.680131188771972e+01, -1.328068155288572e+01)
    c = (-7.784894002430293e-03, -3.223964580411365e-01, -2.400758277161838e+00,
         -2.549732539343734e+00, 4.374664141464968e+00, 2.938163982698783e+00)
    d = (7.784695709041462e-03, 3.224671290700398e-01, 2.445134137142996e+00, 3.754408661907416e+00)
    p_low = 0.02425
    if q < p_low:
        t = math.sqrt(-2.0 * math.log(q))
        return (((((c[0] * t + c[1]) * t + c[2]) * t + c[3]) * t + c[4]) * t + c[5]) / \
               ((((d[0] * t + d[1]) * t + d[2]) * t + d[3]) * t + 1.0)
    if q <= 1.0 - p_low:
        t = q - 0.5
        r = t * t
        return (((((a[0] * r + a[1]) * r + a[2]) * r + a[3]) * r + a[4]) * r + a[5]) * t / \
               (((((b[0] * r + b[1]) * r + b[2]) * r + b[3]) * r + b[4]) * r + 1.0)
    t = math.sqrt(-2.0 * math.log(1.0 - q))
    return -(((((c[0] * t + c[1]) * t + c[2]) * t + c[3]) * t + c[4]) * t + c[5]) / \
            ((((d[0] * t + d[1]) * t + d[2]) * t + d[3]) * t + 1.0)


def _poisson_smallest_k(mu: float, q: float, strict: bool = False) -> int:
    """Smallest k >= 0 with P(X <= k) >= q (or > q when `strict`), mu > 0, 0 < q < 1.

    Seeds near a Cornish-Fisher-corrected normal approximation to the quantile
    (mu + z*sqrt(mu) + (z^2 - 1)/6, correcting for the Poisson's skewness ~1/sqrt(mu)), then
    gallops OUTWARD IN WHICHEVER DIRECTION THE SEED NEEDS (F5, task-18 fix round 1): if the
    seed already satisfies the condition, gallop downward in doubling steps looking for a k
    that does not, instead of bisecting the whole `[-1, seed]` range -- the pre-fix version
    always bisected that full range on this branch, costing ~log2(mu) `poisson_cdf` calls
    (~25 at mu=2.5e7) even when the true crossing sat a few hundred below the seed. If the seed
    does not satisfy the condition, gallop upward as before. Either way, doubling brackets the
    true crossing within a few calls when the Cornish-Fisher seed is close (the usual case),
    then binary search finds the exact boundary. Correctness never depends on the seed's
    accuracy or which direction is galloped (`poisson_cdf(-1, mu) == 0.0` is always a valid
    lower bracket) -- only the number of `poisson_cdf` calls does.
    """
    def ok(k: int) -> bool:
        c = poisson_cdf(k, mu)
        return c > q if strict else c >= q

    z = _norm_ppf(min(max(q, 1e-12), 1.0 - 1e-12))
    seed = max(0, int(round(mu + z * math.sqrt(mu) + (z * z - 1.0) / 6.0)))
    # Start the gallop at step=1, not sqrt(mu): the Cornish-Fisher-corrected seed is typically
    # within a handful of integers of the true quantile (it lands exactly on it in the phase-4
    # case this was tuned against), so doubling from 1 finds the bracket in a few calls; doubling
    # still finds a far-off seed's bracket in O(log(distance)) calls if the seed is ever off by a
    # lot, so this never costs correctness, only (rarely) a few extra `poisson_cdf` calls.
    step = 1
    if ok(seed):
        hi = seed
        cand = seed - step
        while cand >= 0 and ok(cand):
            hi = cand
            step *= 2
            cand = hi - step
        lo = cand if cand >= 0 else -1
    else:
        lo = seed
        hi = seed + step
        while not ok(hi):
            step *= 2
            lo = hi
            hi += step
    while hi - lo > 1:
        mid = (lo + hi) // 2
        if ok(mid):
            hi = mid
        else:
            lo = mid
    return hi


def poisson_upper(mu: float, q: float) -> int:
    """Smallest k with P(X <= k) >= q."""
    if mu <= 0:
        return 0
    return _poisson_smallest_k(mu, q, strict=False)


def poisson_interval(mu: float, alpha: float) -> tuple[int, int]:
    """Two-sided (alpha) Poisson acceptance interval [lo, hi] for an observed count."""
    lo = 0
    if mu > 0:
        lo = _poisson_smallest_k(mu, alpha / 2, strict=True)
    return lo, poisson_upper(mu, 1 - alpha / 2)


def null_status(runs: Optional[Sequence[Mapping]], required: int) -> str:
    if not runs:
        return "NULL_NOT_RUN"
    if any(r["n_survivors"] > 0 or r["n_verify_fail"] > 0 for r in runs):
        return "NULL_SURVIVOR"
    if len(runs) < required or not all(r["complete"] for r in runs):
        return "NULL_NOT_RUN"
    return "NULL_CLEAN"


def canary_cells(cell_ids: Iterable[str], seed: int, fraction: float) -> list[str]:
    ids = sorted(set(cell_ids))
    return sorted(random.Random(seed).sample(ids, math.ceil(fraction * len(ids)))) if ids else []
