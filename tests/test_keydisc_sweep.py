import random

import pytest

import tests.keydisc_util as U
from keydisc.prereg import PREREG, build_dictionary
from keydisc.screen import DictIndex
from keydisc import transpo as T
from keydisc.transpo import Trans
from keydisc.sweep import Universe, cell_id, run_sweep, systems_for

def _gate_index(lengths):
    D, M = build_dictionary()
    return DictIndex(D, lengths=lengths), M

def test_systems_for_counts():
    u = Universe(tuple(range(3, 26)), tuple(range(3, 16)))
    assert len(systems_for("F0", u)) == 23 + 91
    assert len(systems_for("F1s", u)) == 46 + 182 + 169
    assert len(systems_for("F1u", u)) == 69 + 273 + 507

def test_gate_g1_k1_palimpsest():
    pc = U.load_panel()
    cribs = {q: pc._K1_PT[q] for q in PREREG["k1_gate_positions"]}
    idx, M = _gate_index((10,))
    res = run_sweep(pc._K1_CT, cribs, Universe((10,), ()), idx, M, T.iter_f0(63))
    hits = [s for s in res["survivors"] if s["words"] == ["PALIMPSEST"]]
    assert hits and hits[0]["phase"] == "PHASE0" and hits[0]["key_identified"] and hits[0]["verified"]
    assert hits[0]["T"] == 0 and hits[0]["tier"] == "PRIMARY"

def test_gate_g2_k2_abscissa():
    pc = U.load_panel()
    cribs = {q: pc._K2_PT[q] for q in PREREG["k2_gate_positions"]}
    idx, M = _gate_index((8,))
    res = run_sweep(pc._K2_CT, cribs, Universe((8,), ()), idx, M, T.iter_f0(369))
    hits = [s for s in res["survivors"] if s["words"] == ["ABSCISSA"]]
    assert hits and hits[0]["phase"] == "PHASE0" and hits[0]["key_identified"] and hits[0]["verified"]

def test_dedupe_attribution_counts_raw_members():
    # Global Constraint: no test may call run_sweep on the real K4 CT before the Task 13
    # pre-registration commit. Letter-shuffle CT per the controller ruling so this stays a
    # bookkeeping check on a synthetic 97-char string, never the real ciphertext.
    from kryptos.kernel.constants import CT, CRIB_DICT
    letters = list(CT)
    random.Random(0).shuffle(letters)
    ct = "".join(letters)
    idx = DictIndex(U.small_words((5,), 50))
    trans = list(T.iter_f1s(97, range(2, 97)))
    res = run_sweep(ct, CRIB_DICT, Universe((5,), ()), idx, set(), iter(trans), verify_survivors=False)
    total_raw = sum(c["n_raw"] for cid, c in res["cells"].items() if cid.endswith("before:5"))
    assert total_raw == len(trans)


def test_cell_sizes_missing_cid_raises_keyerror():
    """Ruling (1): cell_sizes provided (even {}) means a missing cid is a caller bug, not a
    zero-population cell -- run_sweep must raise KeyError rather than silently falling back to
    the raw member count. cell_sizes=None keeps the test-only per-call fallback and must not
    raise."""
    ct = "ABCDE"
    cribs = {0: "A", 1: "B", 2: "C"}
    idx = DictIndex([], lengths=(3,))
    trans = list(T.iter_f0(5))
    res = run_sweep(ct, cribs, Universe((3,), ()), idx, set(), iter(trans), cell_sizes=None, verify_survivors=False)
    assert res["cells"]
    with pytest.raises(KeyError):
        run_sweep(ct, cribs, Universe((3,), ()), idx, set(), iter(trans), cell_sizes={}, verify_survivors=False)


def test_grouping_keys_on_family_not_crib_key_alone():
    """Ruling (3): group by (family, crib_key), not crib_key alone. An F0 transposition and a
    j1-None F1s transposition that coincide on the crib positions (but not elsewhere) must land
    in separate groups -- otherwise the F1s member inherits F0's single ("before",) placement
    list and silently loses its "after" system, undercounting n_raw for the F1s family."""
    L = 5
    cps = [2, 3, 4]
    cribs = {2: "A", 3: "B", 4: "C"}
    ct = "ABCDE"
    t_f0 = Trans("F0", (), tuple(range(L)))
    # Identity on the crib positions (2, 3, 4) but swaps 0 and 1 -- coincides with F0 on
    # crib_key while remaining a distinct, non-identity F1s permutation overall (j1=None,
    # i.e. a single-stage F1s transposition).
    t_f1s = Trans("F1s", (5, "identity", "down"), (1, 0, 2, 3, 4))
    assert T.crib_key(t_f0, cps) == T.crib_key(t_f1s, cps)
    idx = DictIndex([], lengths=(3,))
    res = run_sweep(ct, cribs, Universe((3,), ()), idx, set(), iter([t_f0, t_f1s]), verify_survivors=False)
    f0_raw = sum(c["n_raw"] for cid, c in res["cells"].items() if cid.startswith("F0"))
    f1s_raw = sum(c["n_raw"] for cid, c in res["cells"].items() if cid.startswith("F1s"))
    assert f0_raw == 1
    assert f1s_raw == 2
    f1s_cells = [cid for cid in res["cells"] if cid.startswith("F1s")]
    assert any(cid.endswith("before:3") for cid in f1s_cells)
    assert any(cid.endswith("after:3") for cid in f1s_cells)


def _shuffled_ct(seed=0):
    from kryptos.kernel.constants import CT
    letters = list(CT)
    random.Random(seed).shuffle(letters)
    return "".join(letters)


def test_cell_filter_matches_unfiltered_cells():
    """FR-2: with cell_filter, run_sweep evaluates exactly the selected cells -- each identical to the
    unfiltered sweep's cell -- and solves only the selected systems."""
    from kryptos.kernel.constants import CRIB_DICT
    idx = DictIndex(U.small_words((3, 5), 40))
    u = Universe((3, 5), (3,))
    trans = list(T.iter_f1s(97, range(2, 30)))
    full = run_sweep(_shuffled_ct(), CRIB_DICT, u, idx, set(), iter(trans), verify_survivors=False)
    pick = sorted(full["cells"])[::5]
    part = run_sweep(_shuffled_ct(), CRIB_DICT, u, idx, set(), iter(trans), verify_survivors=False, cell_filter=set(pick))
    assert sorted(part["cells"]) == pick
    assert all(part["cells"][cid] == full["cells"][cid] for cid in pick)
    assert 0 < part["n_solves"] < full["n_solves"]
    assert run_sweep(_shuffled_ct(), CRIB_DICT, u, idx, set(), iter(trans), cell_filter=frozenset())["n_solves"] == 0


def test_histograms_give_the_float_expectations():
    """FR-1: exp_consistent is the histogram's sum of 26^-checks (per deduplicated system)."""
    from kryptos.kernel.constants import CRIB_DICT
    from keydisc.sweep import expected_from_hist
    idx = DictIndex(U.small_words((3,), 20))
    res = run_sweep(_shuffled_ct(), CRIB_DICT, Universe((3, 4), (3,)), idx, set(), T.iter_f1s(97, range(2, 20)),
                    verify_survivors=False)
    for c in res["cells"].values():
        assert sum(c["hist_checks"].values()) == c["n_systems"]
        assert c["exp_consistent"] == expected_from_hist(c["hist_checks"])
        assert c["exp_consistent"] == pytest.approx(sum(n * 26.0 ** -k for k, n in c["hist_checks"].items()), rel=1e-12)


def test_between_stage_keeps_groups_apart():
    """Deferred T3-M1: two F1u transpositions with equal j on the cribs but different j1 on the cribs
    must land in different groups, and each one's 'between' system must be evaluated separately --
    otherwise a true 'between' solution of the second is lost behind the first."""
    from kryptos.kernel.constants import CRIB_DICT
    from keydisc.cipher import Layer, encrypt_model
    cps = sorted(CRIB_DICT)
    j = tuple(range(97))
    t1 = Trans("F1u", (5, "identity", "up", 7, "identity", "up"), j, tuple(range(97)))
    t2 = Trans("F1u", (6, "identity", "up", 7, "identity", "up"), j, tuple(range(96, -1, -1)))
    assert T.crib_key(t1, cps)[0] == T.crib_key(t2, cps)[0] and T.crib_key(t1, cps) != T.crib_key(t2, cps)
    rng = random.Random(3)
    pt = "".join(CRIB_DICT.get(q, rng.choice("ETAOINSHRDLU")) for q in range(97))
    ct = encrypt_model(pt, t2.j, t2.j1, [Layer("SHADOW", "between", 0, "K")])
    idx = DictIndex(U.small_words((6,), 60, must=("SHADOW",)))
    res = run_sweep(ct, CRIB_DICT, Universe((6,), ()), idx, set(), iter([t1, t2]), verify_survivors=False)
    cid = "F1u|identity,up|identity,up|between:6"
    assert res["cells"][cid]["n_systems"] == 2 and res["cells"][cid]["n_raw"] == 2
    hits = [s for s in res["survivors"] if s["words"] == ["SHADOW"] and s["system"] == [["between", 6]]]
    assert hits and all(h["params"] == list(t2.params) for h in hits)
