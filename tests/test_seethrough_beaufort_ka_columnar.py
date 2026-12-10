"""Tests for scripts/transposition/e_seethrough_beaufort_ka_columnar_01.py (H-A).

Independent oracles only; no test evaluates the real K4 ciphertext (the
pre-registered real-K4 run is the script's main mode):

1. the ST offset sets are re-derived here directly from the Code Room
   script's families and the campaign doc's formula 2(1-h)*ring + axis + c;
2. planted Beaufort-over-KA columnar solutions (both layer orders, key in
   one parity class or mixed, periods in both bands) are recovered;
3. the numpy engine matches a plain-Python brute force over every column
   order at small widths, for all four geometries, both layer orders, all
   26 periods, and every additive cell;
4. chunking, bit layouts, checkpoints, the band rule and the verdict rule;
5. the post-run additions: chance calibration over non-degenerate bands,
   the supplementary non-SIGNAL language gate and the pass-2 band split;
6. round 2: survey parity classes and the E2 example (E2r), the
   secondary-cell language gate on a planted secondary-cell solution (A2),
   crib-filter power, gate margin and the English reference (E4), and the
   pre-registration text extractors used as timing evidence (E3).
"""
from __future__ import annotations

import importlib.util
import itertools
import math
import os
import random
import sys

import pytest

_ROOT = os.path.dirname(os.path.abspath(__file__))
while not os.path.exists(os.path.join(_ROOT, "src")):
    _ROOT = os.path.dirname(_ROOT)
sys.path.insert(0, os.path.join(_ROOT, "src"))

from kryptos.kernel.alphabet import KA  # noqa: E402
from kryptos.kernel.constants import CRIB_DICT, CT  # noqa: E402

np = pytest.importorskip("numpy")

_PATH = os.path.join(_ROOT, "scripts", "transposition", "e_seethrough_beaufort_ka_columnar_01.py")
_SPEC = importlib.util.spec_from_file_location("e_seethrough_beaufort_ka_columnar_01", _PATH)
H = importlib.util.module_from_spec(_SPEC)
sys.modules["e_seethrough_beaufort_ka_columnar_01"] = H
_SPEC.loader.exec_module(H)  # type: ignore[union-attr]

CR = H.code_room()
KA_SEQ = KA.sequence
CRIB_Q = sorted(CRIB_DICT)


@pytest.fixture(scope="module")
def st_info():
    return H.derive_st_offset_sets()


@pytest.fixture(scope="module")
def masks(st_info):
    return st_info["masks"]


# ── 1. ST offset sets match the Code Room script ───────────────────────────
def test_st_sets_rederived_from_code_room_families(st_info):
    """Rebuild every primary ST family here and check sets, labels and provenance."""
    seen: dict[int, set] = {}
    for h in (-2, -1, 0, 1, 2):
        for wrap in CR.SWEEP_WRAP:
            for axis in range(26):
                cyl = CR.Cylinder(CR.build_carved_tableau(CR.IDEALIZED), CR.Geometry(cc=26, h=h, wrap=wrap))
                fam = CR.build_family(cyl, CR.LookupSpec("ST", "", "OUTSIDE", "INSIDE", "reflect", axis2=axis))
                offs = set()
                for k, row in zip(CR.BODY_ROWS, fam.rows):
                    assert CR.is_bijective(row)
                    sums = {(KA_SEQ.index(CR.AZ[p]) + KA_SEQ.index(CR.AZ[row[p]])) % 26 for p in range(26)}
                    assert len(sums) == 1, "every see-through row is Beaufort over KA"
                    o = sums.pop()
                    # campaign doc section 3: offset = 2(1-h)k + axis + c, c even (c = 22 here)
                    assert o == (2 * (1 - h) * cyl.ring_of[k] + axis + 22) % 26
                    offs.add(o)
                mask = sum(1 << o for o in offs)
                if h == 1:
                    assert offs == {(axis + 22) % 26}
                else:
                    assert offs == {v for v in range(26) if v % 2 == axis % 2}
                seen.setdefault(mask, set()).add((h, wrap, axis))
    assert set(st_info["masks"]) == set(seen)
    assert len(st_info["masks"]) == 28
    for m in st_info["masks"]:
        assert {tuple(x) for x in st_info["provenance"][H.set_label(m)]} == seen[m]
    assert st_info["sets"]["EVEN"] == list(range(0, 26, 2))
    assert st_info["sets"]["ODD"] == list(range(1, 26, 2))
    assert st_info["offset_formula_c"] == [22]
    assert st_info["labels_by_h"]["0"] == ["EVEN", "ODD"]
    assert st_info["distinct_rows_by_h"]["0"] == [13]
    assert st_info["distinct_rows_by_h"]["1"] == [1]


def test_st_sets_agree_with_code_room_property_checks():
    props = CR.property_checks()
    assert props["see_through_ka_sum_constant_per_row"] is True
    assert props["see_through_n_distinct_rows"] == 13


def test_carved_variant_rows_stay_inside_allowed_sets(st_info):
    for v in st_info["carved_variant_check_cc26"]:
        assert v["families_with_beaufort_rows"] == v["subset_of_an_allowed_set"]


def test_offsets_mask_counts_duplicates_once():
    assert H.offsets_mask([3, 3, None, 5]) == (1 << 3) | (1 << 5)


# ── 2. Planted recovery ────────────────────────────────────────────────────
PLANTED = [
    # (width, geometry, layer, key, order)
    (6, "read_cols_down", "key_then_trans", (0, 12, 4, 20, 8), (2, 0, 5, 1, 4, 3)),
    (7, "fill_cols_down", "trans_then_key", (1, 3, 25, 7, 9, 11), (6, 1, 3, 0, 5, 2, 4)),
    (5, "read_cols_up", "trans_then_key", (4, 17, 2, 9), (1, 4, 0, 3, 2)),               # mixed parity
    (6, "fill_cols_up", "key_then_trans", tuple((2 * i + 1) % 26 for i in range(17)), (5, 4, 3, 2, 1, 0)),  # p=17, odd
]


@pytest.mark.parametrize("w,geo,layer,key,order", PLANTED)
def test_planted_solution_recovered(w, geo, layer, key, order, masks):
    pt = H.TYPO.synth_plaintext(H.L)
    ct = H.plant_ciphertext(pt, order, w, geo, layer, key)
    p = len(key)
    # the plant really is Beaufort over KA: KA(X) = key - KA(P)
    g = H.columnar_gather(order, w, H.L, geo)
    for q in range(H.L):
        k = key[q % p] if layer == "key_then_trans" else key[g[q] % p]
        assert (KA_SEQ.index(ct[g[q]]) + KA_SEQ.index(pt[q])) % 26 == k
    counts, low, stl = H.engine_run(ct, w, geo, masks)
    single_parity = len({x % 2 for x in key}) == 1
    assert counts.get((layer, p, "F"), 0) >= 1
    if p <= H.DISCRIMINATING_MAX_P:
        assert any(r["order"] == list(order) and r["layer"] == layer and r["period"] == p
                   and r["arith"] == "KA/KA/-" for r in low)
    hit = [r for r in stl if r["order"] == list(order) and r["layer"] == layer and r["period"] == p]
    assert bool(hit) == single_parity
    if hit:
        assert ("EVEN" if key[0] % 2 == 0 else "ODD") in hit[0]["sets"]
    rec = H.verify_record(ct, w, geo, order, layer, p)
    for k in range(p):
        if rec["key"][k] is not None:
            assert rec["key"][k] == key[k]
    assert all(c == "." or c == pt[i] for i, c in enumerate(rec["plaintext"]))
    assert all(rec["plaintext"][q] == CRIB_DICT[q] for q in CRIB_Q)


def test_attack_contract_returns_planted_st_solution():
    pt = H.TYPO.synth_plaintext(H.L)
    order, key = (3, 1, 0, 2), (2, 6, 10)
    ct = H.plant_ciphertext(pt, order, 4, "read_cols_down", "key_then_trans", key)
    out = H.attack(ct, widths=[4], geometries=["read_cols_down"])
    assert any("order=[3, 1, 0, 2]" in m and "p=3 " in m for _s, _pt, m in out)
    assert all(s == 24.0 for s, _pt, _m in out)


# ── 3. Engine vs plain brute force ─────────────────────────────────────────
def _texts(width, geometry, arith=H.PRIMARY_ARITH):
    """Two shuffles plus two plants at this exact width / geometry (so no comparison is vacuous)."""
    pt = H.TYPO.synth_plaintext(H.L)
    order = tuple(reversed(range(width)))
    return {
        "shuf:3": H.TYPO.ct_variant("shuf:3"),
        "shuf:11": H.TYPO.ct_variant("shuf:11"),
        "planted_kt": H.plant_ciphertext(pt, order, width, geometry, "key_then_trans", (5, 9, 13), arith),
        "planted_tk": H.plant_ciphertext(pt, order[::-1], width, geometry, "trans_then_key", (2, 7, 4, 19), arith),
    }


@pytest.mark.parametrize("width", [2, 3, 4, 5, 6])
@pytest.mark.parametrize("geometry", H.GEOMETRIES)
def test_engine_matches_naive_primary(width, geometry, masks):
    for name, text in _texts(width, geometry).items():
        naive = H.naive_counts(text, width, geometry, masks)
        eng, _low, _st = H.engine_run(text, width, geometry, masks)
        assert naive == eng, (name, width, geometry)
        if name.startswith("planted"):
            assert naive, "comparison must not be vacuous"
            layer = "key_then_trans" if name == "planted_kt" else "trans_then_key"
            assert any(k[0] == layer and k[2] == "ST" for k in naive) == (name == "planted_kt")


@pytest.mark.parametrize("ci", range(1, 8))
def test_engine_matches_naive_secondary_cells(ci, masks):
    arith = H.CELLS[ci]
    for width in (3, 4):
        for geometry in H.GEOMETRIES:
            for name, text in _texts(width, geometry, arith).items():
                naive = {k: v for k, v in H.naive_counts(text, width, geometry, masks, arith=arith).items()
                         if k[2] == "F"}
                eng, _low, _st = H.engine_run(text, width, geometry, masks, cell_index=ci)
                assert naive == eng, (H.cell_label(arith), width, geometry, name)
                if name.startswith("planted"):
                    assert naive


def test_chunked_equals_unchunked(masks):
    text = _texts(6, "fill_cols_down")["planted_kt"]
    a = H.engine_run(text, 6, "fill_cols_down", masks, batch_size=40320)
    b = H.engine_run(text, 6, "fill_cols_down", masks, batch_size=24)
    assert a[0] == b[0]
    key = lambda r: (tuple(r["order"]), r["layer"], r["period"], r.get("arith", ""))  # noqa: E731
    assert sorted(map(key, a[1])) == sorted(map(key, b[1]))
    assert sorted(map(key, a[2])) == sorted(map(key, b[2]))


# ── 4. Plumbing ────────────────────────────────────────────────────────────
def test_crib_gather_matrix_is_typo_engine_gather():
    rng = random.Random(7)
    for w in (2, 5, 9, 10):
        for geo in H.GEOMETRIES:
            orders = [tuple(rng.sample(range(w), w)) for _ in range(20)]
            G = H.crib_gather_matrix(orders, w, geo)
            for o, row in zip(orders, G):
                g = H.TYPO.columnar_gather(o, w, H.L, geo)
                assert list(row) == [g[q] for q in CRIB_Q]


def test_div_and_period_bit_layout():
    for d in range(H.L):
        for p in H.PERIODS:
            assert bool(int(H.DIV_MASK[d]) >> (p - 1) & 1) == (d % p == 0)
    good = np.array([0b1, 1 << 25, (1 << 13) | (1 << 2)], dtype=np.uint32)
    bits = H.period_bits(good)
    assert bits.shape == (3, 26)
    assert bits[0].nonzero()[0].tolist() == [0]
    assert bits[1].nonzero()[0].tolist() == [25]
    assert bits[2].nonzero()[0].tolist() == [2, 13]


def test_tasks_partition_every_order_once():
    for w, batch in ((6, 24), (7, 720), (9, 40320), (10, 40320)):
        tasks = H.build_tasks([w], ["read_cols_down"], batch)
        assert sum(t.n_orders for t in tasks) == math.factorial(w)
        assert all(t.n_orders <= batch for t in tasks)
        if w <= 7:
            seen = [o for t in tasks for o in H.task_orders(t)]
            assert len(seen) == len(set(seen)) == math.factorial(w)
    full = H.build_tasks(list(H.WIDTHS), H.GEOMETRIES, H.DEFAULT_BATCH)
    assert sum(t.n_orders for t in full) == 4 * sum(math.factorial(w) for w in H.WIDTHS) == 4 * 4037912


def test_checkpoint_roundtrip(tmp_path, masks):
    task = H.build_tasks([4], ["read_cols_up"], H.DEFAULT_BATCH)[0]
    res = H.eval_task(task, ["shuf:1", "shuf:2"], masks)
    H.save_checkpoint(str(tmp_path), task, res, "abc")
    got = H.load_checkpoint(str(tmp_path), task, "abc")
    assert got is not None and np.array_equal(got["F"], res["F"]) and np.array_equal(got["STU"], res["STU"])
    assert H.load_checkpoint(str(tmp_path), task, "other-universe") is None


def test_band_rule_is_strict_and_verdicts():
    def fake(k4, nulls):
        F = np.zeros((1 + len(nulls), len(H.CELLS), 2, H.N_P), dtype=np.int64)
        F[0, 0, 0, 20] = k4
        for i, n in enumerate(nulls):
            F[1 + i, 0, 0, 20] = n
        return {(9, "read_cols_down"): {"F": F, "ST": np.zeros((1 + len(nulls), 2, H.N_P, 28), dtype=np.int64),
                                        "STU": np.zeros((1 + len(nulls), 2, H.N_P), dtype=np.int64),
                                        "n_orders": 1}}
    b = {(r["period"], r["family"]): r for r in H.band_table(fake(5, [5, 3, 0]))}
    assert b[(21, "F")]["signal"] is False and b[(21, "F")]["null_max"] == 5
    b = {(r["period"], r["family"]): r for r in H.band_table(fake(6, [5, 3, 0]))}
    assert b[(21, "F")]["signal"] is True and b[(21, "ST")]["signal"] is False
    ok_cross = {"mismatches": 0, "missing": []}
    assert H.verdict_of({}, 0, [], ok_cross, None, []) == "CLEAN_NULL"
    assert H.verdict_of({}, 1, [], ok_cross, None, []) == "ENGINE_INCONSISTENCY"
    assert H.verdict_of({}, 0, [], {"mismatches": 1, "missing": []}, None, []) == "ENGINE_INCONSISTENCY"
    assert H.verdict_of({}, 0, [], ok_cross, {"bands": [{"consistent_with_pass1": True}]}, [{"x": 1}]) == \
        "PROMOTED_FOR_RED_TEAM"
    assert H.verdict_of({"widths": 1}, 0, [], ok_cross, None, []) == "EXPLORATORY_NO_VERDICT"


def test_typo_reference_ledgers_are_zero_where_we_compare():
    ref, missing = H.load_typo_reference()
    if missing:
        pytest.skip(f"typo engine ledgers not present: {missing}")
    cells = [k for k in ref if k[0] <= 10 and k[4] <= 13]
    # widths 2-10 x 4 geometries x 8 cells x 2 layers x periods 1-13
    assert len(cells) == 9 * 4 * 8 * 2 * 13
    assert all(ref[k] == (0, 0) for k in cells)


def test_null_variants_are_letter_preserving_seeded_shuffles():
    v = H.text_variants()
    assert v[0] == "k4" and v[1:] == [f"shuf:{s}" for s in range(20)]
    for s in (0, 19):
        t = H.resolve_text(f"shuf:{s}")
        assert sorted(t) == sorted(CT)
        letters = list(CT)
        random.Random(s).shuffle(letters)
        assert t == "".join(letters)
    assert H.resolve_text("text:" + CT[::-1]) == CT[::-1]
    with pytest.raises(ValueError):
        H.resolve_text("text:ABC")


def test_universe_counts_match_prereg_header():
    n = sum(math.factorial(w) for w in H.WIDTHS)
    assert n == 4037912
    assert 4 * n == 16151648
    assert 4 * n * 2 * 26 == 839885696
    assert H.cell_label(H.PRIMARY_ARITH) == H.PREREG["primary_arith"]
    assert list(itertools.islice(H.CELLS, 1)) == [("KA", "KA", -1)]


def test_pass2_language_gate_on_planted_band(masks):
    """Pass 2 re-finds exactly the pass-1 survivors of a band and the planted English plaintext passes."""
    pt = H.TYPO.synth_plaintext(H.L)
    order, geo, key = (3, 0, 4, 1, 2), "read_cols_down", (4, 10, 16)
    ct = H.plant_ciphertext(pt, order, 5, geo, "key_then_trans", key)
    variants = [f"text:{ct}", "shuf:1"]
    tasks = H.build_tasks([5], [geo], H.DEFAULT_BATCH)
    band_rows = H.band_table(H.aggregate([H.eval_task(t, variants, masks) for t in tasks]))
    bands = [(3, "F"), (3, "ST"), (6, "F")]
    sc = H.run_pass2(tasks, variants, masks, bands, band_rows, None, H.DEFAULT_BLOCK)
    for b in sc["bands"]:
        assert b["consistent_with_pass1"], b
        assert b["k4_language_pass"] >= 1
        assert len(b["null_survivors_scored"]) == 1
    top = sc["k4_top_examples"][0]
    assert top["language_pass"] and top["order"] == list(order) and top["layer"] == "key_then_trans"
    assert top["plaintext"] == pt


# ── 5. Post-run additions: chance calibration (E1), supplementary gate (A1) ──
def _band_row(p, fam, k4, null):
    return {"period": p, "family": fam, "k4": k4, "null": list(null), "null_max": max(null),
            "null_mean": sum(null) / len(null), "signal": k4 > max(null)}


def test_chance_calibration_counts_only_nondegenerate_bands():
    rows = [_band_row(p, "F", 0, [0] * 20) for p in range(1, 20)]
    rows += [_band_row(20, "F", 0, [0] * 19 + [1]), _band_row(24, "F", 9, [5] * 20),
             _band_row(26, "F", 3, [4] * 20)]
    arith = [{"arith": c, "period": p, "k4": k, "null_max": m}
             for c, p, k, m in (("KA/KA/-", 24, 9, 5), ("AZ/AZ/+", 24, 2, 1), ("AZ/AZ/+", 25, 0, 0))]
    cal = H.chance_calibration(rows, arith)
    prim = cal["primary_bands"]
    assert prim["n_bands"] == 22 and prim["n_nondegenerate"] == 3
    assert prim["expected_exceedances_upper_bound"] == round(3 / 21, 4)
    assert prim["p_at_least_one_if_independent"] == round(1 - (20 / 21) ** 3, 4)
    assert prim["observed_exceedances"] == [[24, "F"]]
    sec = cal["secondary_cells_7"]
    assert sec["n_bands"] == 2 and sec["n_nondegenerate"] == 1 and sec["observed_exceedances"] == [["AZ/AZ/+", 24]]
    assert cal["all_cells_8_under_F"]["n_nondegenerate"] == 2
    assert H._binom_sf(0, 5, 0.3) == pytest.approx(1.0)
    assert H._binom_sf(2, 3, 0.5) == pytest.approx(0.5)


def test_supplementary_bands_are_nonsignal_nonzero_only():
    rows = [_band_row(19, "F", 0, [0] * 20), _band_row(21, "F", 0, [0] * 19 + [2]),
            _band_row(24, "F", 9, [5] * 20), _band_row(26, "F", 3, [4] * 20), _band_row(26, "ST", 0, [0] * 20)]
    assert H.supplementary_bands(rows) == [(21, "F"), (26, "F")]


def test_pass2_split_and_null_consistency_on_planted_text(masks):
    """One pass 2 over two groups of bands splits cleanly; null counts are re-found; best scores are recorded."""
    pt = H.TYPO.synth_plaintext(H.L)
    order, geo, key = (2, 4, 0, 3, 1), "fill_cols_up", (3, 9, 15, 21)
    ct = H.plant_ciphertext(pt, order, 5, geo, "trans_then_key", key)
    variants = [f"text:{ct}", "shuf:2", "shuf:3"]
    tasks = H.build_tasks([5], [geo], H.DEFAULT_BATCH)
    band_rows = H.band_table(H.aggregate([H.eval_task(t, variants, masks) for t in tasks]))
    group_a, group_b = [(4, "F")], [(4, "ST"), (24, "F")]
    both = H.run_pass2(tasks, variants, masks, group_a + group_b, band_rows, None, H.DEFAULT_BLOCK)
    for b in both["bands"]:
        assert b["consistent_with_pass1"] and b["nulls_consistent_with_pass1"], b
        assert len(b["null_best_quadgram_mean"]) == 2
    a, b = H.split_scoring(both, group_a), H.split_scoring(both, group_b)
    assert [(r["period"], r["family"]) for r in a["bands"]] == group_a
    assert [(r["period"], r["family"]) for r in b["bands"]] == group_b
    # the planted order passes (a column-swapped order can also fit every crib and read English-like)
    planted = [e for e in a["k4_top_examples"] if e["order"] == list(order)]
    assert len(planted) == 1 and planted[0]["language_pass"] and planted[0]["plaintext"] == pt
    assert a["bands"][0]["k4_language_pass"] >= 1
    assert a["bands"][0]["k4_best_quadgram_mean"] == pytest.approx(a["k4_top_examples"][0]["quadgram_mean"])
    assert all(e["period"] in (4, 24) for e in b["k4_top_examples"])
    # the same band scored alone gives identical numbers (grouping does not matter)
    alone = H.run_pass2(tasks, variants, masks, group_a, band_rows, None, H.DEFAULT_BLOCK)
    strip = ("k4_best_example",)
    assert {k: v for k, v in alone["bands"][0].items() if k not in strip} == \
        {k: v for k, v in a["bands"][0].items() if k not in strip}


def test_top_examples_rank_scored_survivors_before_short_ones():
    mk = lambda mean, n, ok=False: {"quadgram_mean": mean, "n_chars": n, "language_pass": ok}  # noqa: E731
    ranked = H._top_examples([mk(-4.0, 8), mk(-6.0, 40), mk(None, 0), mk(-5.9, 30), mk(-5.2, 25, True)])
    assert [(e["quadgram_mean"], e["n_chars"]) for e in ranked] == [(-5.2, 25), (-5.9, 30), (-6.0, 40),
                                                                    (-4.0, 8), (None, 0)]


# ── 6. Round 2: E2r survey parity classes, A2 secondary gate, E4, E3 ────────
def test_parity_class_and_e2_example():
    assert H.parity_class(0) == "empty"
    assert H.parity_class(H.EVEN_MASK) == "within_even" and H.parity_class(1 << 4) == "within_even"
    assert H.parity_class(H.ODD_MASK) == "within_odd" and H.parity_class((1 << 3) | (1 << 25)) == "within_odd"
    assert H.parity_class((1 << 4) | (1 << 15)) == "mixed_parity" and H.parity_class(H.FULL_SET) == "mixed_parity"
    # the family round-1 erratum E2 cited as a proper-subset example sits inside ODD (or is empty)
    chk = {r["axis2"]: r for r in H.e2_example_check()}
    assert chk[0]["parity_class"] == "within_odd" and len(chk[0]["values"]) == 12
    assert chk[31]["parity_class"] == "within_odd" and chk[31]["values"] == list(range(1, 26, 2))
    assert chk[1]["parity_class"] == "empty" and chk[1]["n_beaufort_rows"] == 0


def test_survey_task_parity_counts_are_a_partition():
    r = H._st_survey_task(("row_per_ring", 26))
    by = r["families_by_parity_class"]
    assert sum(by.values()) == r["n_families"] == 8 * len(CR.SWEEP_WRAP) * len(CR.SWEEP_H) * 26
    # Cc = 26 row_per_ring: the IDEALIZED families are all EVEN / ODD / singletons, so none is mixed there
    assert by["within_even"] + by["within_odd"] > 0
    for m in r["found"]:
        assert H.parity_class(m) != "empty"


def test_norm_band_and_band_key():
    assert H.norm_band((24, "F")) == (0, 24, "F")
    assert H.band_key((24, "F")) == "24|F" == H.band_key((0, 24, "F"))
    ci = H.CELLS.index(("AZ", "AZ", -1))
    assert H.band_key((ci, 26, "F")) == "AZ/AZ/-|26|F"
    with pytest.raises(ValueError):
        H.norm_band((ci, 26, "ST"))


def test_supplementary_arith_bands_are_secondary_nondegenerate_only():
    rows = [{"arith": "KA/KA/-", "period": 24, "k4": 9, "null_max": 5},
            {"arith": "AZ/AZ/-", "period": 20, "k4": 0, "null_max": 0},
            {"arith": "AZ/AZ/-", "period": 26, "k4": 3, "null_max": 4},
            {"arith": "KA/AZ/+", "period": 22, "k4": 0, "null_max": 1}]
    got = H.supplementary_arith_bands(rows)
    assert got == [(H.CELLS.index(("AZ", "AZ", -1)), 26, "F"), (H.CELLS.index(("KA", "AZ", 1)), 22, "F")]


def test_secondary_cell_pass2_on_planted_text(masks):
    """A2: a planted AZ/AZ/- columnar solution is re-found and passes the gate in its secondary band,
    in the same pass 2 as a primary band with the same (period, family), and the split keeps them apart."""
    arith = ("AZ", "AZ", -1)
    ci = H.CELLS.index(arith)
    pt = H.TYPO.synth_plaintext(H.L)
    order, geo, key = (4, 1, 3, 0, 2), "fill_cols_down", (7, 2, 19)
    ct = H.plant_ciphertext(pt, order, 5, geo, "key_then_trans", key, arith)
    variants = [f"text:{ct}", "shuf:4"]
    tasks = H.build_tasks([5], [geo], H.DEFAULT_BATCH)
    agg = H.aggregate([H.eval_task(t, variants, masks) for t in tasks])
    band_rows, arith_rows = H.band_table(agg), H.arith_band_table(agg)
    assert all(len(r["null"]) == 1 for r in arith_rows)
    prim, sec = [(3, "F")], [(ci, 3, "F")]
    allb = H.run_pass2(tasks, variants, masks, prim + sec, band_rows, None, H.DEFAULT_BLOCK, arith_rows=arith_rows)
    for b in allb["bands"]:
        assert b["consistent_with_pass1"] and b["nulls_consistent_with_pass1"], b
    a, s2 = H.split_scoring(allb, prim), H.split_scoring(allb, sec)
    assert [b["band_key"] for b in a["bands"]] == ["3|F"] and a["bands"][0]["arith"] == "KA/KA/-"
    assert [b["band_key"] for b in s2["bands"]] == ["AZ/AZ/-|3|F"]
    hit = [e for e in s2["k4_top_examples"] if e["order"] == list(order) and e["layer"] == "key_then_trans"]
    assert len(hit) == 1 and hit[0]["language_pass"] and hit[0]["plaintext"] == pt and hit[0]["arith"] == "AZ/AZ/-"
    assert s2["bands"][0]["k4_language_pass"] >= 1
    assert all(e["arith"] == "KA/KA/-" for e in a["k4_top_examples"])
    summ = H._summarize_gate(s2)
    assert summ["all_counts_consistent_with_pass1"] and summ["k4_language_pass"] >= 1
    with pytest.raises(ValueError):
        H.run_pass2(tasks, variants, masks, sec, band_rows, None, H.DEFAULT_BLOCK)


def test_crib_filter_power_counts_key_equalities():
    F = np.zeros((3, len(H.CELLS), 2, H.N_P), dtype=np.int64)
    F[0, 0, 0, 25] = 10
    F[1:, 0, 0, 25] = [4, 6]
    agg = {(9, "read_cols_down"): {"F": F, "n_orders": 100}}
    rows = {(r["layer"], r["period"]): r for r in H.crib_filter_power(agg)["rows"]}
    r26 = rows[("key_then_trans", 26)]
    assert r26["n_equality_constraints"] == 1 and r26["shared_classes"] == [[21, 73]]
    assert r26["k4_fraction"] == pytest.approx(0.10) and r26["null_mean_fraction"] == pytest.approx(0.05)
    assert r26["null_max_fraction"] == pytest.approx(0.06)
    assert rows[("key_then_trans", 1)]["n_equality_constraints"] == 23
    assert "n_equality_constraints" not in rows[("trans_then_key", 26)]


def test_gate_margin_and_english_reference():
    band = {"arith": "KA/KA/-", "period": 26, "family": "F", "k4_survivors_scored": 5, "k4_best_quadgram_mean": -5.6,
            "null_best_quadgram_mean": [-5.5, -5.7, None, -5.6], "k4_language_pass": 0, "null_language_pass": [0, 0, 0, 0]}
    m = H.gate_margin([band])[0]
    assert m["k4_best_rank_of_21"] == 3 and m["null_best_max"] == -5.5
    assert m["k4_below_floor_by"] == pytest.approx(0.2) and m["null_best_max_below_floor_by"] == pytest.approx(0.1)
    ref = H.english_gate_reference()
    assert [r["period"] for r in ref] == list(range(20, 27))
    assert all(r["language_pass"] and r["n_chars"] >= 20 for r in ref)


def test_prereg_extractors_and_evidence(tmp_path):
    src = open(H.__file__).read()
    text = H.prereg_text_from_script(src)
    assert text.startswith("E-SEETHROUGH-BEAUFORT-KA-COLUMNAR-01 (hypothesis H-A of")
    for must in ("STATISTIC AND VERDICT (PRE-REGISTERED)", "SCOPE [POLICY]", "PRIOR ART"):
        assert must in text
    for never in ("POST-RUN ERRATA", "E2r", "END OF POST-RUN", "\n\n\n"):
        assert never not in text
    d = tmp_path / H.PREREG_EVIDENCE_DIR
    d.mkdir()
    dict_src = H.prereg_dict_source(src)
    assert dict_src.startswith("PREREG: dict[str, Any] = {") and dict_src.endswith("\n}\n")
    (d / "same.py.txt").write_text('"""\nCipher: x\n\n' + text + '\n"""\n' + dict_src)
    (d / "edited.py.txt").write_text('"""\nCipher: x\n\n' + text.replace("strictly exceeds", "exceeds") + '\n"""\n'
                                     + dict_src.replace('"null_shuffles": 20', '"null_shuffles": 19'))
    ev = H.prereg_evidence(str(tmp_path), H.__file__)
    by = {os.path.basename(c["file"]): c for c in ev["pre_run_copies"]}
    assert by["same.py.txt"]["prereg_text_identical"] and by["same.py.txt"]["prereg_dict_source_identical"]
    assert by["same.py.txt"]["n_changed_lines"] == 0
    assert not by["edited.py.txt"]["prereg_text_identical"] and by["edited.py.txt"]["n_changed_lines"] == 2
    assert not by["edited.py.txt"]["prereg_dict_source_identical"]
    assert ev["n_checkpoints"] == 0 and ev["first_real_k4_run_log_first_line"] is None
