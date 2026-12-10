#!/usr/bin/env python3
"""K3 known-answer oracle for the ragged-turn (prime-length rectangle) hypothesis.

WRITE THIS TEST BEFORE THE IMPLEMENTATION.

WHAT THIS FILE IS FOR

`scripts/_infra/k3_procedural_grammar.py` measured Sanborn's only demonstrated
transposition procedure: K3 is "write the text into a rectangle, turn the sheet
90 degrees clockwise, copy the letters out -- twice".  K3 is 336 = 14x24 EXACTLY,
so it is not ragged.  A ragged-turn implementation for K4 (97 is prime, so no
rectangle is exact) must therefore DEGENERATE to that measured procedure, and
this file pins it to the carved ground truth rather than to any prose
description of it.

WHAT THIS ORACLE CAN AND CANNOT PROVE  (read before trusting a green run)

  CAN   -- it fixes the traversal (fill ROW_LR / read COL_BU), the handedness
           (clockwise), the shape sequence, and the DIRECTION (see below).
           It kills any rule that changes the FILL order: `ragged_colfill`
           in test_k3_kills_wrong_fill_order is a worked counter-example that
           this oracle correctly rejects.
  CANNOT -- it has EXACTLY ZERO power over the ragged rule itself.  Every rule
           that agrees on exact rectangles passes K3 identically, because K3 is
           an exact rectangle.  test_oracle_has_no_power_over_blank_placement
           proves this by exhibiting `ragged_right`, which passes all six K3
           shape pairs and yet differs from the proposed rule at 95 of the 95
           non-trivial K4 widths.  A green run here is NOT evidence for the
           ragged hypothesis; it is only evidence that the code degenerates
           correctly.

THE DIRECTION TRAP (this is the one that will silently corrupt a K4 sweep)

  The grammar fit runs CT -> PT.  Measured on K3:

      CW turn at width 4, then CW turn at width 48   maps K3 CT -> K3 PT
      CW turn at width 7, then CW turn at width 84   maps K3 PT -> K3 CT

  So the CW turn as written is the DECRYPTION direction.  The hypothesis text
  writes the composition as `PT --turn--> X --sub--> CT`; applying the CW
  formula in that direction is the INVERSE of what Sanborn demonstrably did.
  On exact rectangles this is harmless -- both directions live in the same
  width-parameterised CW family, just at complementary widths (4/48 vs 7/84).
  On ragged widths the closure BREAKS: of the 97 one-turn ragged permutations
  at n=97, only w=1 and w=97 have their inverse anywhere in the family, and of
  the 9312 distinct two-turn compositions only 14 do.  The two directions are
  therefore two DIFFERENT universes of 97 permutations sharing 2 elements, and
  a K4 campaign must sweep both or justify one in writing.

Run:
    PYTHONPATH=src pytest tests/test_ragged_turn_k3_oracle.py -q
"""
from __future__ import annotations

import hashlib
import math
import os
import re
import sys

import pytest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# ---------------------------------------------------------------------------
# IMPLEMENTATION UNDER TEST
#
# Point these two names at the real implementation when it exists, e.g.
#     from kryptos.kernel.transforms.ragged_turn import ragged_turn_cw, ragged_turn_ccw
# Until then they resolve to the reference below, which IS the specification.
# Every expected value in this file is a hard-coded literal, never a call to the
# reference, so swapping the import cannot make a test pass vacuously.
# ---------------------------------------------------------------------------


def _reference_ragged_turn_cw(n: int, w: int) -> list[int]:
    """Turn a ragged sheet 90 degrees CLOCKWISE and copy off, skipping blanks.

    Grid is r = ceil(n / w) rows by w columns, filled ROW_LR, so the LAST ROW is
    short and its blanks sit at the right.  Cell (row, col) holds source index
    row * w + col, present iff that index < n.  Rotating clockwise sends
    (row, col) -> (col, r - 1 - row); reading the rotated sheet ROW_LR and
    skipping the blanks is the loop below.

    Returns a "gather" permutation: out[j] = src[perm[j]].
    """
    r = math.ceil(n / w)
    return [row * w + c
            for c in range(w)
            for row in range(r - 1, -1, -1)
            if row * w + c < n]


def _reference_ragged_turn_ccw(n: int, w: int) -> list[int]:
    """The same sheet turned 90 degrees COUNTER-clockwise.  NOT the inverse of
    the CW turn at any width -- see test_ragged_breaks_inverse_closure."""
    r = math.ceil(n / w)
    return [row * w + c
            for c in range(w - 1, -1, -1)
            for row in range(r)
            if row * w + c < n]


try:                                                     # implementation under test
    sys.path.insert(0, os.path.join(_ROOT, "scripts", "campaigns"))
    from f_ragged_turn_v1 import ragged_turn_perm as _impl

    def ragged_turn_cw(n: int, w: int) -> list[int]:
        return list(_impl(n, w, "cw"))

    def ragged_turn_ccw(n: int, w: int) -> list[int]:
        return list(_impl(n, w, "ccw"))

    USING_REFERENCE = False
except Exception:                                        # spec-only mode
    ragged_turn_cw = _reference_ragged_turn_cw
    ragged_turn_ccw = _reference_ragged_turn_ccw
    USING_REFERENCE = True


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def apply_perm(perm: list[int], text: str) -> str:
    return "".join(text[p] for p in perm)


def compose(first: list[int], second: list[int]) -> list[int]:
    """Permutation for: apply `first`, then apply `second`."""
    return [first[i] for i in second]


def invert(perm: list[int]) -> list[int]:
    out = [0] * len(perm)
    for j, src in enumerate(perm):
        out[src] = j
    return out


def plain_turn90cw(rows: int, cols: int) -> list[int]:
    """Exact-rectangle turn, copied from scripts/_infra/k3_procedural_grammar.py."""
    return [(rows - 1 - j) * cols + i for i in range(cols) for j in range(rows)]


def load_k3_ct() -> str:
    src = open(os.path.join(_ROOT, "kryptosbot", "panel_cribs.py"), encoding="utf-8").read()
    m = re.search(r"_K3_CT\s*=\s*\((.*?)\)\s*\n", src, re.S)
    assert m, "could not locate _K3_CT in kryptosbot/panel_cribs.py"
    return "".join(re.findall(r'"([A-Z]*)"', m.group(1)))


K3_PT = (
    "SLOWLYDESPARATLYSLOWLYTHEREMAINSOFPASSAGEDEBRISTHATENCUMBEREDTHELOWERPARTOFTHEDOORWAY"
    "WASREMOVEDWITHTREMBLINGHANDSIMADEATINYBREACHINTHEUPPERLEFTHANDCORNERANDTHENWIDENINGTHE"
    "HOLEALITTLEIINSERTEDTHECANDLEANDPEEREDINTHEHOTAIRESCAPINGFROMTHECHAMBERCAUSEDTHEFLAMETO"
    "FLICKERBUTPRESENTLYDETAILSOFTHEROOMWITHINEMERGEDFROMTHEMISTXCANYOUSEEANYTHINGQ"
)

# ---------------------------------------------------------------------------
# GROUND TRUTH -- expected values, all literal
# ---------------------------------------------------------------------------

K3_LEN = 336
K3_CT_SHA256 = "db8807dfc8354a42dc2f52aed3f0b54ac938873372c6b504b4c8d69fdfc85c35"
K3_PT_SHA256 = "ea07f4ff5bc4ffcf6cd2a3e33263d25543ea81d1089ed9a413021d75db46aafc"
K3_CT_HEAD = "ENDYAHROHNLSRHEOCPTEOIBI"
K3_PT_HEAD = "SLOWLYDESPARATLYSLOWLYTH"
K3_PT_TAIL = "EMISTXCANYOUSEEANYTHINGQ"

# CT -> PT.  Six equivalent (width1, width2) pairs; the two turns commute.
K3_DECRYPT_WIDTH_PAIRS = [(4, 48), (8, 24), (12, 16), (16, 12), (24, 8), (48, 4)]
# PT -> CT.  The complementary widths.
K3_ENCRYPT_WIDTH_PAIRS = [(7, 84), (14, 42), (21, 28), (28, 21), (42, 14), (84, 7)]

K4_LEN = 97
K4_CT = "OBKRUOXOGHULBSOLIFBBWFLRVQQPRNGKSSOTWTQSJQSSEKZZWATJKLUDIAWINFBNYPVTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR"


# ---------------------------------------------------------------------------
# TIER 0 -- hand-checkable vectors.  Verify these on paper before running.
# ---------------------------------------------------------------------------

def test_tier0_exact_two_by_three_by_hand():
    """    A B C          D A
           D E F   --CW-> E B   -> read ROW_LR -> DAEBFC
                          F C
    """
    assert apply_perm(ragged_turn_cw(6, 3), "ABCDEF") == "DAEBFC"
    assert ragged_turn_cw(6, 3) == [3, 0, 4, 1, 5, 2]


def test_tier0_ragged_five_by_three_by_hand():
    """    A B C          D A
           D E .   --CW-> E B   -> skip the blank -> DAEBC
                          . C
    """
    assert ragged_turn_cw(5, 3) == [3, 0, 4, 1, 2]
    assert apply_perm(ragged_turn_cw(5, 3), "ABCDE") == "DAEBC"


def test_tier0_ragged_seven_by_three_by_hand():
    """    A B C
           D E F          G D A
           G . .   --CW-> . E B  -> skip blanks -> GDAEBFC
                          . F C
    """
    assert ragged_turn_cw(7, 3) == [6, 3, 0, 4, 1, 5, 2]
    assert apply_perm(ragged_turn_cw(7, 3), "ABCDEFG") == "GDAEBFC"


def test_tier0_ccw_five_by_three_by_hand():
    """Counter-clockwise on the same ragged sheet -> C F . / B E . / A D G ... i.e.
    read the columns right-to-left, top-down: C, BE, ADG."""
    assert ragged_turn_ccw(5, 3) == [2, 1, 4, 0, 3]
    assert apply_perm(ragged_turn_ccw(5, 3), "ABCDE") == "CBEAD"


def test_tier0_degenerate_widths_on_a_prime_length():
    """97 is prime: the ONLY exact widths are 1 and 97, so degeneracy can be
    exercised at no useful width on K4 itself.  That is the point -- the
    degeneracy test MUST be run at other lengths (test_degeneracy_all_lengths)."""
    assert [w for w in range(1, K4_LEN + 1) if K4_LEN % w == 0] == [1, 97]
    assert ragged_turn_cw(97, 97) == list(range(97))            # one row -> identity
    assert ragged_turn_cw(97, 1) == list(range(96, -1, -1))     # one column -> reversal


# ---------------------------------------------------------------------------
# TIER 1 -- structural invariants
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("n", [5, 6, 7, 63, 96, 97, 100, 120, 336, 369])
def test_is_a_permutation_at_every_width(n):
    for w in range(1, n + 1):
        for fn in (ragged_turn_cw, ragged_turn_ccw):
            perm = fn(n, w)
            assert sorted(perm) == list(range(n)), f"{fn.__name__}(n={n}, w={w}) is not a permutation"


@pytest.mark.parametrize("n", [63, 96, 100, 120, 336, 369])
def test_degeneracy_all_lengths(n):
    """THE decisive degeneracy check: wherever the width divides the length the
    ragged turn must equal the plain exact turn measured on K3, bit for bit."""
    for w in range(1, n + 1):
        if n % w:
            continue
        assert ragged_turn_cw(n, w) == plain_turn90cw(n // w, w), f"n={n} w={w}"


def test_degeneracy_at_the_k3_shapes_specifically():
    for w in (4, 7, 8, 12, 14, 16, 21, 24, 28, 42, 48, 84):
        assert ragged_turn_cw(336, w) == plain_turn90cw(336 // w, w)


def test_four_turns_return_to_start_on_an_exact_square():
    """A physical sheet turned four times is back where it started.  True on a
    square; the ragged case is checked separately because it is NOT true there."""
    perm = list(range(36))
    for _ in range(4):
        perm = compose(perm, ragged_turn_cw(36, 6))
    assert perm == list(range(36))


# ---------------------------------------------------------------------------
# TIER 2 -- THE K3 KNOWN-ANSWER ORACLE
# ---------------------------------------------------------------------------

def test_k3_ground_truth_is_intact():
    ct = load_k3_ct()
    assert len(ct) == K3_LEN and len(K3_PT) == K3_LEN
    assert hashlib.sha256(ct.encode()).hexdigest() == K3_CT_SHA256
    assert hashlib.sha256(K3_PT.encode()).hexdigest() == K3_PT_SHA256
    assert ct[:24] == K3_CT_HEAD
    assert K3_PT[:24] == K3_PT_HEAD and K3_PT[-24:] == K3_PT_TAIL
    assert sorted(ct) == sorted(K3_PT), "K3 must be a pure transposition"


@pytest.mark.parametrize("w1,w2", K3_DECRYPT_WIDTH_PAIRS)
def test_k3_decrypts_ct_to_pt(w1, w2):
    """Two clockwise turns, parameterised by WIDTH ALONE, recover K3 plaintext."""
    ct = load_k3_ct()
    assert apply_perm(ragged_turn_cw(336, w2),
                      apply_perm(ragged_turn_cw(336, w1), ct)) == K3_PT


@pytest.mark.parametrize("w1,w2", K3_ENCRYPT_WIDTH_PAIRS)
def test_k3_encrypts_pt_to_ct(w1, w2):
    """The SAME clockwise operation at the complementary widths runs PT -> CT."""
    ct = load_k3_ct()
    assert apply_perm(ragged_turn_cw(336, w2),
                      apply_perm(ragged_turn_cw(336, w1), K3_PT)) == ct


def test_direction_trap_cw_at_the_decrypt_widths_does_not_encrypt():
    """Guard against silently running the composition backwards."""
    ct = load_k3_ct()
    got = apply_perm(ragged_turn_cw(336, 48), apply_perm(ragged_turn_cw(336, 4), K3_PT))
    assert got != ct
    assert got[:24] == "TSMEFEIREEEIPNIAOWDHSTPN"   # garbage, not the carved K3 CT
    # running the DECRYPT widths on the plaintext is exactly the inverse of the
    # encryption, which is what makes it wrong.
    assert got == apply_perm(
        invert(compose(ragged_turn_cw(336, 7), ragged_turn_cw(336, 84))), K3_PT)


def test_one_turn_is_not_enough_for_k3():
    """The grammar found ZERO depth-1 solutions.  A single-turn K4 model is
    therefore OFF the measured grammar; two turns is the demonstrated habit."""
    ct = load_k3_ct()
    for w in range(1, 337):
        if 336 % w == 0:
            assert apply_perm(ragged_turn_cw(336, w), ct) != K3_PT


def test_k3_kills_wrong_fill_order():
    """The oracle DOES have power over the fill order.  A rule that fills the
    grid down the columns instead of across the rows fails K3 at every shape."""
    def ragged_colfill(n, w):
        r = math.ceil(n / w)
        idx, k = {}, 0
        for c in range(w):
            for row in range(r):
                if k < n:
                    idx[(row, c)] = k
                    k += 1
        return [idx[(row, c)] for c in range(w) for row in range(r - 1, -1, -1)
                if (row, c) in idx]

    ct = load_k3_ct()
    for w1, w2 in K3_DECRYPT_WIDTH_PAIRS:
        assert apply_perm(ragged_colfill(336, w2),
                          apply_perm(ragged_colfill(336, w1), ct)) != K3_PT


# ---------------------------------------------------------------------------
# TIER 3 -- what the oracle CANNOT do.  These tests assert the LIMITATION, so it
#           cannot be quietly forgotten when the K4 sweep is written up.
# ---------------------------------------------------------------------------

def _ragged_right(n: int, w: int) -> list[int]:
    """Rival ragged rule: the short last row is written RIGHT-aligned, so the
    blanks sit at the LEFT of the last row.  Equally plausible for a novice."""
    r = math.ceil(n / w)
    rem = n % w or w
    shift = w - rem
    idx, k = {}, 0
    for row in range(r):
        for c in range(w):
            if row == r - 1 and c < shift:
                continue
            idx[(row, c)] = k
            k += 1
    return [idx[(row, c)] for c in range(w) for row in range(r - 1, -1, -1)
            if (row, c) in idx]


def test_oracle_has_no_power_over_blank_placement():
    """DECISIVE LIMITATION.  `_ragged_right` reproduces K3 on all six shape
    pairs exactly as the proposed rule does -- because K3 has no blanks -- yet
    it is a DIFFERENT permutation at all 95 non-trivial K4 widths.  K3 cannot
    choose between them.  Any K4 campaign must sweep both, or state in the
    pre-registration which one it assumes and why."""
    ct = load_k3_ct()
    for w1, w2 in K3_DECRYPT_WIDTH_PAIRS:
        assert apply_perm(_ragged_right(336, w2),
                          apply_perm(_ragged_right(336, w1), ct)) == K3_PT
    differing = [w for w in range(2, 97) if _ragged_right(97, w) != ragged_turn_cw(97, w)]
    assert len(differing) == 95
    assert differing == list(range(2, 97))


def test_ragged_breaks_commutation_that_the_exact_turn_has():
    """On K3 the two turns COMMUTE -- all 400 ordered divisor-width pairs.  At
    n=97 raggedness destroys that: 8930 of 9216 ordered pairs do not commute.
    Order of the two turns is a free parameter on K4 and is not on K3."""
    widths_336 = [336 // r for r in range(1, 337) if 336 % r == 0]
    noncomm_336 = sum(1 for a in widths_336 for b in widths_336
                      if compose(ragged_turn_cw(336, a), ragged_turn_cw(336, b))
                      != compose(ragged_turn_cw(336, b), ragged_turn_cw(336, a)))
    assert noncomm_336 == 0
    noncomm_97 = sum(1 for a in range(2, 98) for b in range(2, 98)
                     if compose(ragged_turn_cw(97, a), ragged_turn_cw(97, b))
                     != compose(ragged_turn_cw(97, b), ragged_turn_cw(97, a)))
    assert noncomm_97 == 8930


def test_ragged_breaks_inverse_closure_that_the_exact_turn_has():
    """On exact rectangles the inverse of a two-turn CW composition is itself a
    two-turn CW composition (K3 decrypt 4/48 <-> encrypt 7/84).  At n=97 that
    closure collapses, so `apply` and `unapply` explore DIFFERENT universes."""
    fam_cw = {tuple(ragged_turn_cw(97, w)) for w in range(1, 98)}
    fam_ccw = {tuple(ragged_turn_ccw(97, w)) for w in range(1, 98)}
    assert len(fam_cw) == 97 and len(fam_ccw) == 97
    assert len(fam_cw & fam_ccw) == 2          # only w=1 (reversal) and w=97 (identity)
    assert len(fam_cw | fam_ccw) == 192
    self_inverting = [w for w in range(1, 98)
                      if tuple(invert(ragged_turn_cw(97, w))) in fam_cw]
    assert self_inverting == [1, 97]


def test_k4_regression_anchors():
    """Freeze the exact K4 permutations so a later refactor cannot drift them."""
    expected = {
        7:  ([91, 84, 77, 70, 63, 56, 49, 42, 35, 28, 21, 14], "39bc4c375ed97386"),
        8:  ([96, 88, 80, 72, 64, 56, 48, 40, 32, 24, 16, 8],  "8906c098f7c46035"),
        12: ([96, 84, 72, 60, 48, 36, 24, 12, 0, 85, 73, 61],  "e0124fade316e534"),
        14: ([84, 70, 56, 42, 28, 14, 0, 85, 71, 57, 43, 29],  "8f3e86d2a7dc3ee2"),
    }
    for w, (head, digest) in expected.items():
        perm = ragged_turn_cw(97, w)
        assert perm[:12] == head, f"w={w}"
        assert hashlib.sha256(",".join(map(str, perm)).encode()).hexdigest()[:16] == digest

    assert apply_perm(ragged_turn_cw(97, 7), K4_CT) == (
        "UIKZNIASTRFOOOEGZFYATSWNLLGBKKXPPWJETGRIHKCUTKVIKKQKVFURAHJWTNLZSSQBLURUCGTFUZJSQBBOADDMBDWQOPWSX")
    assert apply_perm(ragged_turn_cw(97, 14), K4_CT) == (
        "IZISROOGFASNLBKPWEGIKUKIKKFRHWNZSBUUGFZSBOADBWOWXUKNATFOEZYTWLGKXPJTRHCTVKQVUAJTLSQLRCTUJQBDMDQPS")


def test_implementation_under_test_is_wired_up():
    """Fails loudly if the real implementation went missing and the file silently
    fell back to grading the specification against itself."""
    assert not USING_REFERENCE, (
        "f_ragged_turn_v1.ragged_turn_perm did not import; this run graded the "
        "reference implementation against itself and proves nothing")


def test_k4_ciphertext_matches_the_kernel():
    sys.path.insert(0, os.path.join(_ROOT, "src"))
    from kryptos.kernel.constants import CT
    assert CT == K4_CT and len(CT) == K4_LEN


def test_crib_coordinates_move_so_frozen_bean_is_inadmissible():
    """Every non-trivial ragged width relocates both crib blocks.  The frozen
    BEAN_EQ / BEAN_INEQ sets are a property of the unmoved pairing and MUST NOT
    be applied across this layer -- see scripts/audit/audit_bean_frame_static.py."""
    cribs = list(range(21, 34)) + list(range(63, 74))
    for w in range(2, 97):
        perm = ragged_turn_cw(97, w)
        assert sorted(perm[i] for i in cribs) != cribs, f"w={w}"


# ---------------------------------------------------------------------------
# TIER 4 -- traps found in the first implementation pass.  Both of these are
#           true-but-misleading facts that a reader will generalise wrongly.
# ---------------------------------------------------------------------------

def test_shape_vs_width_transposition_trap():
    """`k3_procedural_grammar.py` reports SHAPES as rows x cols: 14x24 then 42x8.
    A width-only API takes the COLUMN count, so those shapes are widths 24 then 8
    -- and they run CT -> PT.  Widths 14 then 42 also reproduce K3, but in the
    OTHER direction.  Reading "14x24 then 42x8" as "widths 14 then 42" is right
    by accident and wrong in reasoning; it silently flips encrypt and decrypt."""
    ct = load_k3_ct()
    def two(t, a, b):
        return apply_perm(ragged_turn_cw(336, b),
                          apply_perm(ragged_turn_cw(336, a), t))

    # the grammar's literal column counts -> DECRYPTION
    assert two(ct, 24, 8) == K3_PT
    assert two(K3_PT, 24, 8) != ct
    # the transposed reading -> ENCRYPTION
    assert two(K3_PT, 14, 42) == ct
    assert two(ct, 14, 42) != K3_PT


def test_ccw_at_width_equals_rows_undoes_cw_only_on_exact_grids():
    """On an exact grid, turning back is `ccw` at width = rows.  That idiom is
    correct for K3 and WRONG for every ragged width on K4, because the blanks of
    the turned sheet are not where a fresh ragged grid would put them.  Inverting
    a ragged turn requires the scatter (`unapply`), not another turn."""
    for n, w in ((336, 14), (336, 42), (336, 24)):
        rows = math.ceil(n / w)
        text = "".join(chr(65 + i % 26) for i in range(n))
        assert apply_perm(ragged_turn_ccw(n, rows),
                          apply_perm(ragged_turn_cw(n, w), text)) == text

    for w in (7, 12, 14, 24):
        rows = math.ceil(97 / w)
        text = "".join(chr(65 + i % 26) for i in range(97))
        assert apply_perm(ragged_turn_ccw(97, rows),
                          apply_perm(ragged_turn_cw(97, w), text)) != text, f"w={w}"
        # the only correct inverse is the scatter
        perm = ragged_turn_cw(97, w)
        assert apply_perm(invert(perm), apply_perm(perm, text)) == text
