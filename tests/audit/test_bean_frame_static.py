"""Static detector for the Bean frame error.

The defect: deriving an implied keystream through a PERMUTED ciphertext index
and then checking it against the FROZEN canonical Bean constants. Those sets are
a function of the (CT, crib) pairing at the canonical positions, so once a layer
moves a crib coordinate they no longer apply, and a Bean "failure" is a false
rejection.

The first version of this detector matched only the direct syntactic form
`CT[inv_perm[i]]`. That missed the real-world cases, which route the permuted
index through a temporary:

    ct_pos = inv_perm[eq_a]
    if CT_NUM[ct_pos] != ...

These tests pin the behaviour that actually matters.
"""
from __future__ import annotations

import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(_ROOT / "scripts" / "audit"))

from audit_bean_frame_static import scan_source  # noqa: E402


def test_direct_permuted_ct_read_is_flagged():
    src = """
from kryptos.kernel.constants import BEAN_INEQ, CT_NUMS
def f(inv_perm):
    for a, b in BEAN_INEQ:
        if CT_NUMS[inv_perm[a]] == CT_NUMS[inv_perm[b]]:
            return False
    return True
"""
    assert scan_source(src)["suspect"] is True


def test_permuted_index_through_a_temporary_is_flagged():
    """The e_frac_27 / e_frac_26 shape. This is the case v1 missed."""
    src = """
from kryptos.kernel.constants import BEAN_EQ, CT_NUM
def check(inv_perm):
    for eq_a, eq_b in BEAN_EQ:
        ct_pos_a = inv_perm[eq_a]
        ct_pos_b = inv_perm[eq_b]
        if CT_NUM[ct_pos_a] != CT_NUM[ct_pos_b]:
            return False
    return True
"""
    res = scan_source(src)
    assert res["suspect"] is True, res


def test_temporary_chain_of_two_hops_is_flagged():
    src = """
from kryptos.kernel.constants import BEAN_INEQ, CT
def f(perm):
    p = perm[3]
    q = p
    v = CT[q]
    return v in BEAN_INEQ
"""
    assert scan_source(src)["suspect"] is True


def test_rederivation_clears_the_file():
    src = """
from kryptos.kernel.constants import BEAN_INEQ, CT_NUMS
from kryptos.kernel.constraints.bean import rederive_bean_for_transposition
def f(inv_perm, pt_to_ct):
    eq, ineq = rederive_bean_for_transposition(pt_to_ct)
    return CT_NUMS[inv_perm[0]], eq, ineq, BEAN_INEQ
"""
    assert scan_source(src)["suspect"] is False


def test_applicability_guard_clears_the_file():
    """The reference fix pattern from h_pretransposition_layer_harness."""
    src = """
from kryptos.kernel.constants import BEAN_EQ, CT
def f(inv_perm, cribs):
    bean_applicable = all(inv_perm[r] == r for r in cribs)
    if not bean_applicable:
        return None
    return CT[inv_perm[0]], BEAN_EQ
"""
    assert scan_source(src)["suspect"] is False


def test_direct_frame_bean_use_is_not_flagged():
    """No permutation anywhere: the normal, correct case."""
    src = """
from kryptos.kernel.constants import BEAN_INEQ, CT
def f():
    for a, b in BEAN_INEQ:
        if CT[a] == CT[b]:
            return False
    return True
"""
    assert scan_source(src)["suspect"] is False


def test_permutation_without_frozen_bean_is_not_flagged():
    src = """
from kryptos.kernel.constants import CT
def f(inv_perm):
    return [CT[inv_perm[i]] for i in range(97)]
"""
    assert scan_source(src)["suspect"] is False


def test_permutation_mentioned_only_in_a_comment_is_not_flagged():
    src = """
from kryptos.kernel.constants import BEAN_INEQ, CT
def f():
    # we could apply inv_perm here but do not
    return CT[0], BEAN_INEQ
"""
    assert scan_source(src)["suspect"] is False


def test_reports_the_deciding_lines():
    src = """
from kryptos.kernel.constants import BEAN_EQ, CT_NUM
def check(inv_perm):
    ct_pos = inv_perm[27]
    return CT_NUM[ct_pos], BEAN_EQ
"""
    res = scan_source(src)
    assert res["permuted_ct_reads"], res
    line, ct_name, via = res["permuted_ct_reads"][0]
    assert ct_name == "CT_NUM"
    assert "perm" in via.lower()


# --- the real-world regression cases -----------------------------------------

def test_detector_catches_the_two_confirmed_source_files():
    """e_frac_27 is the source of SBP-009; e_frac_26 is its co-source.
    Both must be caught or the detector is not fit to be a standing guard."""
    from audit_bean_frame_static import scan_file

    for rel in ("scripts/fractionation/e_frac_27_bean_width_profile.py",
                "scripts/fractionation/e_frac_26_w9_quadgram.py"):
        res = scan_file(str(_ROOT / rel))
        assert res["suspect"] is True, f"{rel} not detected: {res}"


def test_detector_clears_the_corrected_harness():
    """h_pretransposition_layer_harness was FIXED on 2026-08-24 and must pass."""
    from audit_bean_frame_static import scan_file

    res = scan_file(str(_ROOT / "scripts/hypothesis_tests/h_pretransposition_layer_harness.py"))
    assert res["suspect"] is False, res


# --- CT naming coverage -------------------------------------------------------

def test_ct_name_variants_are_recognised():
    """Real files use CT_IDX, CT_INT, ct_ints, ct_int_list. Missing any of these
    silently drops true positives (it dropped 2 of 14 in the 2026-08-24 sweep)."""
    for name in ("CT", "CT_NUM", "CT_NUMS", "CT_IDX", "CT_INT", "ct_ints",
                 "ct_int_list", "CT_VALS", "CT97"):
        src = f"""
from kryptos.kernel.constants import BEAN_INEQ, {name}
def f(inv_perm):
    return {name}[inv_perm[0]], BEAN_INEQ
"""
        assert scan_source(src)["suspect"] is True, f"{name} not recognised as ciphertext"


def test_non_ciphertext_names_are_not_treated_as_ct():
    """Guard against widening the CT pattern into everything starting with 'ct'."""
    for name in ("ctx", "ctrl", "counter"):
        src = f"""
from kryptos.kernel.constants import BEAN_INEQ
def f(inv_perm, {name}):
    return {name}[inv_perm[0]], BEAN_INEQ
"""
        assert scan_source(src)["suspect"] is False, f"{name} wrongly treated as ciphertext"


# --- documented blind spot ----------------------------------------------------

def test_known_limitation_frozen_pair_reuse_without_a_ct_read():
    """SECOND VARIANT of the frame error, which this detector CANNOT see.

    Instead of reading CT through a permutation, the code reuses the frozen
    BEAN_INEQ *pair list* as constraints under a model whose pairing changed:

        for a, b in BEAN_INEQ:
            if a % p == b % p:
                impossible = True

    There is no ciphertext subscript to match, so no syntactic detector can
    catch it. Deciding it requires knowing whether the model moves crib
    coordinates. This test exists so the blind spot is explicit and cannot be
    mistaken for coverage: scripts/campaigns/e_solve_16b_period5_deep.py was
    confirmed GUILTY by review while this detector clears it.
    """
    src = """
from kryptos.kernel.constants import BEAN_INEQ
def f(p):
    for a, b in BEAN_INEQ:
        if a % p == b % p:
            return "IMPOSSIBLE"
    return "ok"
"""
    assert scan_source(src)["suspect"] is False, (
        "if this now passes, the detector gained variant-B coverage -- update "
        "the docstring and the sweep guidance accordingly"
    )


def test_ciphertext_moved_through_a_call_is_detected():
    """Second blind spot found 2026-08-24: e_cfm_07_k3_rotational moves the
    ciphertext with `apply_perm(padded_ct, inv_combined)` rather than a
    subscript, and the subscript matcher missed it completely."""
    src = """
from kryptos.kernel.constants import BEAN_EQ
from kryptos.kernel.transforms.transposition import apply_perm
def f(padded_ct, inv_combined):
    pt_candidate = apply_perm(padded_ct, inv_combined)
    return pt_candidate, BEAN_EQ
"""
    assert scan_source(src)["suspect"] is True


def test_call_mover_without_frozen_bean_is_not_flagged():
    src = """
from kryptos.kernel.transforms.transposition import apply_perm
def f(ct, perm):
    return apply_perm(ct, perm)
"""
    assert scan_source(src)["suspect"] is False


def test_ct_as_a_trailing_word_is_recognised():
    """`padded_ct` and friends: the prefix-anchored regex missed these."""
    from audit_bean_frame_static import _is_ct_name

    for good in ("CT", "CT97", "CT_NUM", "ct_int_list", "padded_ct", "k4_ct", "ct"):
        assert _is_ct_name(good), good
    for bad in ("ctx", "ctrl", "counter", "select", "action"):
        assert not _is_ct_name(bad), bad
