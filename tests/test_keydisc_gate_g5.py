"""Gate G5: screen correctness (indexed == naive) and the expected-false-survivor identity.

For a synthetic system of k crib equations with uniform right-hand sides, the expected
number of (word, rotation, offset) survivors is W * p * 26^-(k-1) per layer product.
The expectation holds whether or not residues repeat. The Poisson shape only holds for
full-rank systems.

Controller ruling R-G5 splits the gate:
- Tests 1-2 sample residues WITHOUT replacement, so every system has full rank
  (two layers: every equation is its own component). They check the summed count
  against the Poisson 99.9% band.
- Tests 3-4 keep the original WITH-replacement generators. There, duplicate residues
  collapse the rank and the counts are heavy-tailed, so they check only the mean
  identity, to 4 sample standard errors.
Every test also checks that the fast screen equals the naive screen on every trial.

Controller ruling R-G5b (replaces R-P3's first-40-sorted rule): each per-length
sub-dictionary is a seeded random sample of 40 words from the sorted words of D whose
cyclic rotations are pairwise distinct, drawn with random.Random(20261001 + p). A
first-N-sorted slice is prefix-clustered, which over-disperses the two-layer counts
relative to Poisson.

Synthetic equations only: no real K4 ciphertext is used here.
"""
import math
import random
import statistics

import tests.keydisc_util  # noqa: F401  (sys.path side effect: adds src/, scripts/campaigns/)
from keydisc.prereg import build_dictionary
from keydisc.screen import DictIndex, naive_one, naive_two, screen_one, screen_two
from keydisc.solver import solve_one, solve_two
from keydisc.stats import poisson_interval


SUBDICT_SEED_BASE = 20261001  # R-G5b: frozen seed family, one stream per length p


def _is_aperiodic(w):
    """True iff the cyclic rotations w[i:] + w[:i] (i in range(len(w))) are pairwise distinct."""
    return len({w[i:] + w[:i] for i in range(len(w))}) == len(w)


def _aperiodic_words(lengths, per_len):
    """R-G5b: for each length p, a seeded random sample of `per_len` words drawn from the
    sorted aperiodic words of D, via random.Random(SUBDICT_SEED_BASE + p).sample(...)."""
    D, _ = build_dictionary()
    out = []
    for p in lengths:
        pool = sorted(w for w in D if len(w) == p and _is_aperiodic(w))
        out.extend(random.Random(SUBDICT_SEED_BASE + p).sample(pool, per_len))
    return sorted(out)


WORDS = _aperiodic_words((4, 5, 6), 40)
IDX = DictIndex(WORDS)
BYLEN = {p: IDX.words[p] for p in IDX.words}


def _one_layer_count(p, eqs):
    """Fast one-layer screen, asserted equal to the naive screen; returns the survivor count."""
    s = solve_one(eqs)
    fast = sorted(screen_one(IDX, p, s.values, True)) if s.consistent else []
    assert fast == sorted(naive_one(BYLEN, p, eqs, True)), eqs
    return len(fast)


def _two_layer_count(p1, p2, eqs, s):
    """Fast two-layer screen, asserted equal to the naive screen; returns the survivor count."""
    fast = sorted(screen_two(IDX, p1, p2, s, True)) if s.consistent else []
    assert fast == sorted(naive_two(BYLEN, p1, p2, eqs, True)), eqs
    return len(fast)


def _assert_in_poisson_band(observed, mu_total):
    assert mu_total >= 10, mu_total
    lo, hi = poisson_interval(mu_total, 0.001)
    assert lo <= observed <= hi, (observed, mu_total, lo, hi)


def _assert_mean_identity(counts, mu):
    n = len(counts)
    m = statistics.fmean(counts)
    s = statistics.stdev(counts)
    if s == 0:
        assert m == mu, (m, mu, n)
    else:
        assert abs(m - mu) <= 4 * s / math.sqrt(n), (m, mu, s, n)


def test_one_layer_poisson_identity_distinct_residues():
    rng = random.Random(20260927)
    p, k, trials = 6, 4, 800
    expected_per = IDX.size(p) * p * 26.0 ** -(k - 1)
    observed = 0
    for _ in range(trials):
        eqs = [(r, rng.randrange(26)) for r in rng.sample(range(p), k)]
        s = solve_one(eqs)
        assert s.consistent and s.rank == k, eqs
        observed += _one_layer_count(p, eqs)
    _assert_in_poisson_band(observed, expected_per * trials)


def test_two_layer_poisson_identity_distinct_residues():
    rng = random.Random(20260928)
    p1, p2, k, trials = 4, 5, 4, 120
    expected_per = IDX.size(p1) * p1 * IDX.size(p2) * p2 * 26.0 ** -(k - 1)
    observed = 0
    for _ in range(trials):
        r1s, r2s = rng.sample(range(p1), k), rng.sample(range(p2), k)
        eqs = [(r1, r2, rng.randrange(26)) for r1, r2 in zip(r1s, r2s)]
        s = solve_two(eqs)
        assert s.consistent and s.n_components == k and s.rank == k, eqs
        observed += _two_layer_count(p1, p2, eqs, s)
    _assert_in_poisson_band(observed, expected_per * trials)


def test_one_layer_mean_identity_with_replacement():
    rng = random.Random(20260929)
    p, k, trials = 6, 4, 2000
    mu = IDX.size(p) * p * 26.0 ** -(k - 1)
    counts = []
    for _ in range(trials):
        eqs = [(rng.randrange(p), rng.randrange(26)) for _ in range(k)]
        counts.append(_one_layer_count(p, eqs))
    _assert_mean_identity(counts, mu)


def test_two_layer_mean_identity_with_replacement_multicomponent():
    rng = random.Random(20260930)
    p1, p2, k, trials = 4, 5, 5, 300
    mu = IDX.size(p1) * p1 * IDX.size(p2) * p2 * 26.0 ** -(k - 1)
    counts, comps_seen = [], set()
    for _ in range(trials):
        eqs = [(rng.randrange(p1), rng.randrange(p2), rng.randrange(26)) for _ in range(k)]
        s = solve_two(eqs)
        comps_seen.add(s.n_components)
        counts.append(_two_layer_count(p1, p2, eqs, s))
    _assert_mean_identity(counts, mu)
    assert max(comps_seen) >= 4, sorted(comps_seen)
