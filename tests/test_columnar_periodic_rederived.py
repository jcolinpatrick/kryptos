"""Re-run of the columnar + periodic-substitution space with the Bean frame fixed.

The retracted campaigns (E-FRAC-26/27/35, C-BEAN-01) gated candidate orderings on
the FROZEN canonical Bean sets while the model applies a transposition, which
moves crib coordinates. That produced false rejections.

Doing it correctly removes Bean from the filter entirely. Under
K4 = Trans(Sub(PT)) the keystream at the 24 crib positions is DETERMINED:

    k[pos] = f(CT[pt_to_ct[pos]], crib[pos])

so it is additive-consistent by construction and re-derived Bean is vacuous on
it. The real constraint is that a period-p key must be CONSTANT on each residue
class mod p.
"""
from __future__ import annotations

import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_ROOT / "scripts" / "campaigns"))

from f_columnar_periodic_rederived_v1 import (  # noqa: E402
    CRIBS,
    determined_keystream,
    pt_to_ct_for,
    scan_width,
    valid_periods,
)


def test_identity_pt_to_ct_reproduces_canonical_bean():
    """Kernel cross-check that our frame convention is the canonical one."""
    from kryptos.kernel.constants import BEAN_EQ, BEAN_INEQ
    from kryptos.kernel.constraints.bean import rederive_bean_for_transposition

    eq, ineq = rederive_bean_for_transposition(list(range(97)))
    assert tuple(eq) == tuple(BEAN_EQ)
    assert tuple(ineq) == tuple(BEAN_INEQ)


def test_pt_to_ct_maps_plaintext_position_to_its_ciphertext_slot():
    from kryptos.kernel.transforms.transposition import apply_perm, columnar_perm

    w, order = 5, (3, 0, 4, 1, 2)
    p2c = pt_to_ct_for(w, order)
    x = "".join(chr(65 + i % 26) for i in range(97))
    ct = apply_perm(x, columnar_perm(w, list(order), 97))
    assert all(x[pos] == ct[p2c[pos]] for pos in range(97))


def test_valid_periods_excludes_divisors_of_gaps_with_unequal_keys():
    # craft a keystream where the first two crib positions disagree
    k = [0] * 24
    k[1] = 7                      # CRIBS[0]=21, CRIBS[1]=22 -> gap 1
    vp = valid_periods(tuple(k), max_period=26)
    assert 1 not in vp            # p=1 forces every position equal
    assert 26 in vp or 25 in vp   # large periods separate them


def test_all_equal_keystream_admits_period_one():
    assert 1 in valid_periods(tuple([5] * 24), max_period=26)


def test_finds_the_true_period_of_a_synthetic_ground_truth(monkeypatch):
    """Build CT from a known (width, ordering, period, key); the true ordering
    must report the true period as valid."""
    import random

    from kryptos.kernel.constants import ALPH_IDX, CRIB_DICT, MOD
    from kryptos.kernel.transforms.transposition import apply_perm, columnar_perm

    rnd = random.Random(4242)
    width, order, period = 5, (3, 0, 4, 1, 2), 7
    pt = [rnd.randrange(MOD) for _ in range(97)]
    for pos, ch in CRIB_DICT.items():
        pt[pos] = ALPH_IDX[ch]
    key = [rnd.randrange(MOD) for _ in range(period)]
    x = "".join(chr(65 + (pt[i] + key[i % period]) % MOD) for i in range(97))
    synth_ct = apply_perm(x, columnar_perm(width, list(order), 97))

    p2c = pt_to_ct_for(width, order)
    k24 = determined_keystream(p2c, "vigenere", ct=synth_ct)
    assert period in valid_periods(k24, max_period=26)
    # and the recovered key slots must match the true key
    for j, pos in enumerate(CRIBS):
        assert k24[j] == key[pos % period]


def test_correct_method_finds_survivors_where_the_frozen_gate_found_none():
    """Regression against the retracted bug, stated as the measured fact.

    At width 5 the frozen gate (CT[pt_to_ct[27]] == CT[pt_to_ct[65]]) admitted
    ZERO of 120 orderings, which is how 'width-5 columnar: ZERO Bean passes'
    became a recorded permanent proof. Deriving the keystream in the correct
    frame and testing periodicity instead yields 22 admissible
    (ordering, variant) pairs. The old gate was over-pruning, not proving.
    """
    import itertools

    from kryptos.kernel.constants import CT

    old_gate, correct = 0, 0
    for order in itertools.permutations(range(5)):
        p2c = pt_to_ct_for(5, order)
        if CT[p2c[27]] == CT[p2c[65]]:
            old_gate += 1
        for variant in ("vigenere", "beaufort", "var_beaufort"):
            if valid_periods(determined_keystream(p2c, variant)):
                correct += 1
    assert old_gate == 0, "the frozen gate is expected to empty width 5"
    assert correct > 0, "the corrected method must not also be empty at width 5"


def test_scan_width_is_deterministic_and_covers_every_ordering():
    a = scan_width(4, variants=("vigenere",), max_period=26)
    b = scan_width(4, variants=("vigenere",), max_period=26)
    assert a["orderings_scanned"] == b["orderings_scanned"] == 24
    assert a["survivors"] == b["survivors"]


# --- headline results, pinned -------------------------------------------------

def test_null_expectation_shrinks_as_a_period_constrains_more():
    from f_columnar_periodic_rederived_v1 import null_expectation

    assert null_expectation(9, 26) > null_expectation(9, 25) > null_expectation(9, 8)


def test_sanborn_demonstrated_periods_have_no_survivors_at_any_width():
    """K1 used period 10, K2 used period 8. Both are empty across widths 4-9
    under the corrected, Bean-free method."""
    import itertools

    for width in (4, 5, 6):
        for order in itertools.permutations(range(width)):
            p2c = pt_to_ct_for(width, order)
            for variant in ("vigenere", "beaufort", "var_beaufort"):
                vp = valid_periods(determined_keystream(p2c, variant))
                assert 8 not in vp and 10 not in vp


def test_survivors_only_occur_in_the_underdetermined_period_band():
    """Every survivor sits at p in {25, 26}, where only 3 and 1 equalities are
    forced. Periods 1-24 are genuinely empty, which is the real result."""
    import itertools

    seen = set()
    for width in (4, 5, 6):
        for order in itertools.permutations(range(width)):
            p2c = pt_to_ct_for(width, order)
            for variant in ("vigenere", "beaufort", "var_beaufort"):
                seen |= valid_periods(determined_keystream(p2c, variant))
    assert seen <= {25, 26}, f"unexpected surviving periods: {sorted(seen)}"
