import random

import pytest

import tests.keydisc_util as U
from keydisc.prereg import KA, KA_IDX
from keydisc.screen import DictIndex, iter_bits, naive_one, naive_two, screen_one, screen_two
from keydisc.solver import solve_one, solve_two

WORDS = U.small_words((3, 4, 5, 6, 7), 60, must=("CLOCK", "SHADOW", "BERLIN", "NORTH", "EAST"))
IDX = DictIndex(WORDS)
BYLEN = {p: IDX.words[p] for p in IDX.words}

def _planted_one(rng, word, rho, T, residues):
    p = len(word)
    return [(r, (KA_IDX[word[(r + rho) % p]] - T) % 26) for r in residues]

def test_screen_one_recovers_plant_and_equals_naive():
    rng = random.Random(1)
    for _ in range(40):
        word = rng.choice(WORDS); p = len(word)
        rho, T = rng.randrange(p), rng.randrange(26)
        res = [rng.randrange(p) for _ in range(rng.randint(1, 8))]
        eqs = _planted_one(rng, word, rho, T, res)
        s = solve_one(eqs)
        fast = sorted(screen_one(IDX, p, s.values, True))
        assert (word, rho, T) in fast
        assert fast == sorted(naive_one(BYLEN, p, eqs, True))

def _planted_two(rng, w1, rho1, w2, rho2, T, n, x1, x2):
    p1, p2 = len(w1), len(w2)
    eqs = []
    for q in range(n):
        r1, r2 = x1(q) % p1, x2(q) % p2
        eqs.append((r1, r2, (KA_IDX[w1[(r1 + rho1) % p1]] + KA_IDX[w2[(r2 + rho2) % p2]] - T) % 26))
    return eqs

def test_screen_two_equals_naive_with_T_and_rotations():
    rng = random.Random(2)
    for _ in range(25):
        w1, w2 = rng.choice(WORDS), rng.choice(WORDS)
        rho1, rho2, T = rng.randrange(len(w1)), rng.randrange(len(w2)), rng.randrange(1, 26)
        perm = list(range(40)); rng.shuffle(perm)
        eqs = _planted_two(rng, w1, rho1, w2, rho2, T, rng.randint(3, 9), lambda q: q, lambda q: perm[q])
        s = solve_two(eqs)
        fast = sorted(screen_two(IDX, len(w1), len(w2), s, True))
        assert (w1, rho1, w2, rho2, T) in fast
        assert fast == sorted(naive_two(BYLEN, len(w1), len(w2), eqs, True))

def test_screen_two_many_components_equals_naive():
    rng = random.Random(3)
    w1, w2 = "SHADOW", "CLOCK"
    # residue pairs chosen so the bipartite graph splits into >= 5 components
    pairs = [(0, 0), (1, 1), (2, 2), (3, 3), (4, 4), (5, 0)]
    eqs = [(r1, r2, (KA_IDX[w1[r1]] + KA_IDX[w2[r2]] - 7) % 26) for r1, r2 in pairs]
    s = solve_two(eqs)
    assert s.n_components >= 5
    fast = sorted(screen_two(IDX, 6, 5, s, True))
    assert (w1, 0, w2, 0, 7) in fast and fast == sorted(naive_two(BYLEN, 6, 5, eqs, True))

def test_screen_missing_length_returns_empty():
    s = solve_one([(0, 3), (1, 4)])
    assert screen_one(IDX, 21, s.values, True) == []
    s2 = solve_two([(0, 0, 1), (1, 1, 2)])
    assert screen_two(IDX, 21, 5, s2, True) == []

def test_symmetric_equal_periods_counted_once():
    eqs = [(r, r, (KA_IDX["NORTH"[r]] + KA_IDX["CLOCK"[r]]) % 26) for r in range(5)]
    s = solve_two(eqs)
    out = screen_two(IDX, 5, 5, s, False, symmetric=True)
    hits = [t for t in out if {t[0], t[2]} == {"NORTH", "CLOCK"}]
    assert len(hits) == 1


def _naive_bits(x: int) -> list[int]:
    return [i for i in range(x.bit_length()) if x >> i & 1]


def test_iter_bits_matches_naive_reference():
    rng = random.Random(5)

    # Zero.
    assert list(iter_bits(0)) == _naive_bits(0) == []

    # Random sparse ints: few bits set over a moderate width, well under the
    # dense threshold, so this exercises the plain int-loop path.
    for _ in range(30):
        width = rng.randint(1, 4000)
        nbits = rng.randint(0, min(40, width))
        x = 0
        for _ in range(nbits):
            x |= 1 << rng.randrange(width)
        assert list(iter_bits(x)) == _naive_bits(x)

    # Ints straddling the 256-bit-count threshold on both sides, so the
    # int-loop and numpy paths are both exercised right at the boundary.
    for popcount in (1, 255, 256, 257, 300, 512):
        bits = rng.sample(range(4000), popcount)
        x = 0
        for b in bits:
            x |= 1 << b
        assert x.bit_count() == popcount
        assert list(iter_bits(x)) == _naive_bits(x)

    # Dense int of ~130,000 bits (all bits set): the case the fix targets.
    width = 130_000
    dense_full = (1 << width) - 1
    assert list(iter_bits(dense_full)) == _naive_bits(dense_full) == list(range(width))

    # Dense but not maximal: ~80% fill over the same ~130,000-bit width.
    x = 0
    for i in range(width):
        if rng.random() < 0.8:
            x |= 1 << i
    assert list(iter_bits(x)) == _naive_bits(x)


def test_screen_two_symmetric_requires_equal_periods():
    eqs = [(0, 0, 1), (1, 1, 2)]
    s = solve_two(eqs)
    with pytest.raises(ValueError):
        screen_two(IDX, 6, 5, s, True, symmetric=True)
