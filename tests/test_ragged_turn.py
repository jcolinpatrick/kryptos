"""The ragged-rectangle turn: Sanborn's measured K3 primitive applied to K4.

K3's procedural grammar reduces to two primitives, rectangle(rows, cols) and
turn90cw(), where turn90cw is exactly "fill ROW_LR / read COL_BU". K4 is 97
characters, which is PRIME and admits no exact rectangle. The hypothesis is that
a novice does not pad: he rules a grid of width w, writes 97 letters in row-wise
leaving the last row SHORT, turns the sheet, and copies off what he sees,
skipping the blanks.

Unlike a keyed columnar this has NO key. It is parameterised by width alone.
"""
from __future__ import annotations

import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_ROOT / "scripts" / "campaigns"))

from f_ragged_turn_v1 import (  # noqa: E402
    apply_perm_seq,
    determined_pairs,
    ragged_turn_perm,
    valid_periods_indexed,
)


# --- the K3 known-answer oracle: this anchors the whole model ------------------

def test_two_turns_reproduce_K3_ciphertext():
    """The decisive validation. K3 is 336 = 24x14 exactly, so it is not ragged,
    and the ragged implementation must degenerate to the plain turn and
    reproduce Sanborn's actual output."""
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "k3g", str(_ROOT / "scripts" / "_infra" / "k3_procedural_grammar.py"))
    m = importlib.util.module_from_spec(spec)
    sys.modules["k3g"] = m
    spec.loader.exec_module(m)
    pt, ct = m.K3_PT, m.load_k3_ct()
    assert len(pt) == len(ct) == 336

    out = apply_perm_seq(pt, [ragged_turn_perm(336, 14, "cw"),
                              ragged_turn_perm(336, 42, "cw")])
    assert out == ct, "ragged turn must reproduce K3 at its exact shapes"


def test_k3_shapes_are_the_widths_the_grammar_reports():
    """width = number of COLUMNS; rows = ceil(n/width). K3: w14 -> 24 rows,
    w42 -> 8 rows, both exact."""
    assert 336 // 14 == 24 and 336 % 14 == 0
    assert 336 // 42 == 8 and 336 % 42 == 0


# --- permutation sanity -------------------------------------------------------

def test_ragged_turn_is_a_bijection_at_every_width():
    for w in range(1, 98):
        perm = ragged_turn_perm(97, w, "cw")
        assert sorted(perm) == list(range(97)), f"width {w} is not a bijection"


def test_single_row_width_is_the_identity():
    assert ragged_turn_perm(97, 97, "cw") == list(range(97))


def test_single_column_width_is_the_reversal():
    assert ragged_turn_perm(97, 1, "cw") == list(range(96, -1, -1))


def test_ccw_inverts_cw_on_an_exact_grid():
    n, w = 336, 14
    cw = ragged_turn_perm(n, w, "cw")
    rows = n // w
    ccw = ragged_turn_perm(n, rows, "ccw")   # turning back uses the new width
    text = "".join(chr(65 + i % 26) for i in range(n))
    assert apply_perm_seq(text, [cw, ccw]) == text


# --- keystream indexing for both composition orders ---------------------------

def test_order_A_and_order_B_index_the_key_differently():
    """(A) PT--sub-->X--turn-->CT keys by PLAINTEXT position.
       (B) PT--turn-->X--sub-->CT keys by the POST-TURN position.
    Conflating them is the easy mistake."""
    perm = ragged_turn_perm(97, 7, "cw")
    a = determined_pairs([perm], "vigenere", order="A")
    b = determined_pairs([perm], "vigenere", order="B")
    assert [i for i, _ in a] != [i for i, _ in b]
    assert sorted(v for _, v in a) == sorted(v for _, v in b)


def test_recovers_a_synthetic_ground_truth_order_A():
    import random

    from kryptos.kernel.constants import ALPH_IDX, CRIB_DICT, MOD

    rnd = random.Random(99)
    width, period = 7, 9
    perm = ragged_turn_perm(97, width, "cw")
    pt = [rnd.randrange(MOD) for _ in range(97)]
    for pos, ch in CRIB_DICT.items():
        pt[pos] = ALPH_IDX[ch]
    key = [rnd.randrange(MOD) for _ in range(period)]
    x = "".join(chr(65 + (pt[i] + key[i % period]) % MOD) for i in range(97))
    synth = apply_perm_seq(x, [perm])

    pairs = determined_pairs([perm], "vigenere", order="A", ct=synth)
    assert period in valid_periods_indexed(pairs, 26)
    for idx, val in pairs:
        assert val == key[idx % period]


def test_recovers_a_synthetic_ground_truth_order_B():
    import random

    from kryptos.kernel.constants import ALPH_IDX, CRIB_DICT, MOD

    rnd = random.Random(1234)
    width, period = 11, 8
    perm = ragged_turn_perm(97, width, "cw")
    pt = [rnd.randrange(MOD) for _ in range(97)]
    for pos, ch in CRIB_DICT.items():
        pt[pos] = ALPH_IDX[ch]
    x = [pt[perm[i]] for i in range(97)]          # turn first
    key = [rnd.randrange(MOD) for _ in range(period)]
    synth = "".join(chr(65 + (x[i] + key[i % period]) % MOD) for i in range(97))

    pairs = determined_pairs([perm], "vigenere", order="B", ct=synth)
    assert period in valid_periods_indexed(pairs, 26)


# --- periodicity filter -------------------------------------------------------

def test_valid_periods_indexed_requires_constant_residue_classes():
    assert 1 in valid_periods_indexed([(0, 5), (3, 5), (7, 5)], 26)
    assert 1 not in valid_periods_indexed([(0, 5), (3, 6)], 26)
    # gap 3 with unequal values kills every p dividing 3
    vp = valid_periods_indexed([(0, 5), (3, 6)], 26)
    assert 3 not in vp and 1 not in vp


# --- the full K3 traversal vocabulary ----------------------------------------

def test_grid_op_row_lr_col_bu_is_the_clockwise_turn():
    """The generalised operation must agree with the dedicated CW turn."""
    from f_ragged_turn_v1 import grid_op_perm

    for w in (1, 5, 7, 14, 42, 96, 97):
        assert grid_op_perm(97, w, "ROW_LR", "COL_BU") == ragged_turn_perm(97, w, "cw")


def test_grid_op_reproduces_K3_via_the_generalised_path():
    import importlib.util

    from f_ragged_turn_v1 import grid_op_perm

    spec = importlib.util.spec_from_file_location(
        "k3g2", str(_ROOT / "scripts" / "_infra" / "k3_procedural_grammar.py"))
    m = importlib.util.module_from_spec(spec)
    sys.modules["k3g2"] = m
    spec.loader.exec_module(m)
    out = apply_perm_seq(m.K3_PT, [grid_op_perm(336, 14, "ROW_LR", "COL_BU"),
                                   grid_op_perm(336, 42, "ROW_LR", "COL_BU")])
    assert out == m.load_k3_ct()


def test_every_grid_op_is_a_bijection():
    from f_ragged_turn_v1 import ORDERS4, grid_op_perm

    for w in (1, 3, 7, 13, 50, 97):
        for f in ORDERS4:
            for r in ORDERS4:
                perm = grid_op_perm(97, w, f, r)
                assert sorted(perm) == list(range(97)), (w, f, r)


def test_identical_fill_and_read_is_the_identity():
    from f_ragged_turn_v1 import ORDERS4, grid_op_perm

    for o in ORDERS4:
        assert grid_op_perm(97, 7, o, o) == list(range(97))


# --- the structural ceiling: stronger than any search result ------------------

def test_attainable_ceiling_counts_the_best_case_per_residue_class():
    from f_ragged_turn_v1 import attainable_ceiling

    # two classes mod 2; class 0 has values {5,5,9}, class 1 has {3,4}
    pairs = [(0, 5), (2, 5), (4, 9), (1, 3), (3, 4)]
    assert attainable_ceiling(pairs, 2) == 2 + 1  # keep 5,5 and one of 3/4


def test_ceiling_is_24_when_every_key_index_is_distinct():
    from f_ragged_turn_v1 import attainable_ceiling

    pairs = [(i, i) for i in range(24)]
    assert attainable_ceiling(pairs, 97) == 24


def test_sanborn_period_band_cannot_reach_24_for_any_key():
    """The decisive structural result: at K2's period 8 the best attainable is
    13/24 and at K1's period 10 it is 14/24, over the ENTIRE 1-step universe.
    No key exists that solves K4 this way; this is geometry, not search."""
    from f_ragged_turn_v1 import ceiling_profile

    prof = ceiling_profile(max_period=26)
    assert prof[8] == 13
    assert prof[10] == 14
    assert all(prof[p] < 24 for p in range(1, 24)), (
        "no period below 24 may reach a solvable ceiling")
    assert prof[26] == 24, "the underdetermined tail must still be reachable"
