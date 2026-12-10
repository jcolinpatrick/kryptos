import random
import pytest
import tests.keydisc_util as U
from kryptos.kernel.constants import CRIB_DICT
from keydisc import transpo as T
from keydisc.cipher import Layer, encrypt_model
from keydisc.screen import DictIndex
from keydisc.sweep import Universe, run_sweep

WORDS = U.small_words((3, 4, 5, 6, 7, 8, 9, 10), 80,
                      must=("CAT", "LUCID", "SHADOW", "COMPASS", "LODESTONE", "MERIDIAN", "NUANCE", "EAST"))
IDX = DictIndex(WORDS)

def _pt(seed):
    rng = random.Random(seed)
    pt = [rng.choice("ETAOINSHRDLUCMFWYPGB") for _ in range(97)]
    for q, c in CRIB_DICT.items():
        pt[q] = c
    return "".join(pt)

def _trans(family):
    if family == "F0":
        return next(T.iter_f0(97))
    if family == "F1s":
        return next(t for t in T.iter_f1s(97, (14,)) if t.params == (14, "identity", "up"))
    if family == "F1u":
        return next(t for t in T.iter_f1u_block(97, 42, (14,)) if t.params == (42, "identity", "up", 14, "identity", "up"))
    if family == "F1k":
        return list(T.iter_f1k_block(97, 4, "up", 5, 5, "down"))[37]
    if family == "F2A":
        return next(t for t in T.iter_f2a_block(97, 6, "fill_cols_up", (2, 0)) if t.params[2] == (2, 0, 5, 1, 4, 3))
    if family == "F2D":
        orders = T.f2d_unique_orders(["LODESTONEXY"], 11)
        return next(T.iter_f2d_block(97, 11, "read_cols_down", orders))

PLANTS = [
    ("F0", [Layer("LUCID", "before", 0, "K")]),
    ("F0", [Layer("CAT", "before", 1, "Q"), Layer("SHADOW", "before", 2, "Z")]),
    ("F1s", [Layer("COMPASS", "after", 3, "M")]),
    ("F1s", [Layer("EAST", "before", 0, "K"), Layer("NUANCE", "after", 5, "B")]),
    # two-layer, C == 1, with untouched (wildcard) residues on layer 2 (wildB == [0, 3, 6] at
    # period 7 -- see test_wildcard_plant_recovered for the single-layer version of that fact);
    # the other two-layer plants above all have wildA == wildB == [], so this is gate G4's only
    # coverage of screen_two with partial nodes_a/nodes_b.
    ("F1s", [Layer("EAST", "before", 1, "Q"), Layer("COMPASS", "after", 2, "V")]),
    ("F1u", [Layer("MERIDIAN", "between", 0, "K")]),
    ("F1u", [Layer("SHADOW", "before", 1, "R"), Layer("LODESTONE", "after", 0, "Y")]),
    ("F1k", [Layer("CAT", "between", 0, "D"), Layer("COMPASS", "after", 2, "K")]),
    ("F2A", [Layer("LUCID", "before", 4, "S"), Layer("SHADOW", "before", 0, "K")]),
    ("F2D", [Layer("NUANCE", "after", 0, "K")]),
    # Deferred G4-2: spec G4 names periods 3 AND 4 -- a one-layer period-4 plant.
    ("F0", [Layer("EAST", "before", 0, "K")]),
]

@pytest.mark.parametrize("family,layers", PLANTS, ids=[f"{f}-{i}" for i, (f, _) in enumerate(PLANTS)])
def test_planted_recovered(family, layers):
    t = _trans(family)
    ct = encrypt_model(_pt(len(layers) * 13 + 5), t.j, t.j1, layers)
    periods = tuple(len(l.word) for l in layers)
    u = Universe(tuple(sorted(set(periods))) if len(layers) == 1 else (),
                 tuple(sorted(set(periods))) if len(layers) == 2 else ())
    res = run_sweep(ct, CRIB_DICT, u, IDX, set(), iter([t]))
    want_words = [l.word for l in layers]
    want_rot = [l.phase for l in layers]
    from keydisc.prereg import KA_IDX
    want_T = sum(KA_IDX[l.indicator] for l in layers) % 26
    hits = [s for s in res["survivors"] if s["words"] == want_words and s["rotations"] == want_rot
            and s["T"] == want_T and [pl for pl, _ in s["system"]] == [l.placement for l in layers]]
    assert hits, f"plant not recovered: {family} {layers}"
    assert all(h["verified"] for h in hits)

def test_suite_contains_multicomponent_plant():
    # F0 with periods (3, 6): q%6 determines q%3, so the residue graph splits into exactly 3 components
    from keydisc.solver import build_equations, solve_two
    t = _trans("F0")
    layers = [Layer("CAT", "before", 1, "Q"), Layer("SHADOW", "before", 2, "Z")]
    ct = encrypt_model(_pt(31), t.j, t.j1, layers)
    s = solve_two(build_equations(ct, CRIB_DICT, t, (("before", 3), ("before", 6))))
    assert s.consistent and s.n_components == 3

def test_wildcard_plant_recovered():
    # F1s (14, identity, up), 'after', period 7: crib positions map to residues missing {0, 3, 6}
    t = _trans("F1s")
    assert sorted(set(range(7)) - {t.j[q] % 7 for q in CRIB_DICT}) == [0, 3, 6]
    layers = [Layer("COMPASS", "after", 2, "V")]
    ct = encrypt_model(_pt(91), t.j, t.j1, layers)
    res = run_sweep(ct, CRIB_DICT, Universe((7,), ()), IDX, set(), iter([t]))
    hits = [h for h in res["survivors"] if h["words"] == ["COMPASS"] and h["rotations"] == [2]]
    assert hits and all(h["verified"] for h in hits)

def test_route_with_few_touched_residues_is_recovered():
    t = _trans("F1s")
    layers = [Layer("CAT", "after", 0, "K")]
    ct = encrypt_model(_pt(77), t.j, t.j1, layers)
    res = run_sweep(ct, CRIB_DICT, Universe((3,), ()), IDX, set(), iter([t]))
    assert any(s["words"] == ["CAT"] for s in res["survivors"])
