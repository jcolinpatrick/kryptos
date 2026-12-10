"""Tests for scripts/geometry/e_code_room_tableau_cylinder_01.py (Code Room tableau cylinder).

Covers: carved tableau vs repo transcriptions (and the repo-wide extra-T census),
the K1/K2 known-answer gate through the cylinder path (plus key-labelling and
family-level negative controls), the exact classifier on synthetic additive and
non-additive tables (closure-based generalized-Quagmire test, bijectivity guard,
IDENTITY label, substantive flag), overlap conflicts at Cc=26, the photo-observed
two_half layout (placement, cross-row conflicts, K1/K2 + split-lookup known
answers, cross-half see-through, vertical-read pigeonhole), mirror / floor /
see-through / rotation / helical algebra, the visible-label guard, the periodic
crib ceiling against a brute-force oracle, per-crib-position row sets, property
gating of --self-test and the full run, and null reproducibility under a fixed seed.

H-B (opt-in --hf-key-rows / hf_key_rows=True): flag OFF reproduces the pre-change
code (golden digest) and the committed artifact's key fields; flag ON makes the
header and footer selectable; planted solutions that need a header / footer key row
are recovered; the ceiling-delta identity; the H-B main path never overwrites the
committed artifact. Same-strip-position collision census, the letter-order tie-break
convention and the reversed-order sensitivity worker / summary (H-B reporting).
"""
from __future__ import annotations

import importlib.util
import itertools
import random
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/geometry/e_code_room_tableau_cylinder_01.py"
_SPEC = importlib.util.spec_from_file_location("e_code_room_tableau_cylinder_01", SCRIPT)
assert _SPEC is not None and _SPEC.loader is not None
cyl = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = cyl
_SPEC.loader.exec_module(cyl)

from kryptos.kernel.constants import CRIB_DICT, CT  # noqa: E402

AZ, KA = cyl.AZ, cyl.KA
A = {c: i for i, c in enumerate(AZ)}
K = {c: i for i, c in enumerate(KA)}
IDEAL = cyl.IDEALIZED
G26 = cyl.Geometry(cc=26)


def _rows(fn, keys):
    """Row maps (tuple of CT letter ints indexed by PT letter int) from fn(p_letter, key)."""
    return sorted({tuple(A[fn(AZ[p], k)] for p in range(26)) for k in keys})


# ── carved tableau ─────────────────────────────────────────────────────────
def test_tableau_matches_repo_transcriptions():
    built_l = cyl.tableau_as_strings(cyl.build_carved_tableau(cyl.TableauOptions()))
    built_lt = cyl.tableau_as_strings(
        cyl.build_carved_tableau(cyl.TableauOptions(include_extra_T=True)))
    assert built_l == cyl.load_repo_transcription("scripts/tableau/e_tableau_overlay.py",
                                                  "TABLEAU_ROWS_RAW")
    assert built_l == cyl.load_repo_transcription("scripts/tableau/e_tableau_comparison.py",
                                                  "KRYPTOS_RAW")
    assert built_lt == cyl.load_repo_transcription(
        "scripts/grille/e_grille_08_reconstruction.py", "TABLEAU_ROWS")


def test_extra_L_location_and_source_disagreement():
    r, c, ch = cyl.EXTRA_L_CELL
    tab = cyl.build_carved_tableau(cyl.TableauOptions())
    assert (r, c, ch) == (14, 31, "L")
    assert AZ[tab[r][0]] == "N"                      # row N per anomaly_registry B1
    # B1: H-I-L-L reads down the right side (last letters of rows L, M, N, O).
    s = cyl.tableau_as_strings(tab)
    assert "".join(s[i][-1] for i in (12, 13, 14, 15)) == "HILL"
    # The extra L is the natural KA continuation of row N; the extra T is not.
    assert KA[(13 + 30) % 26] == "L"
    assert KA[(21 + 30) % 26] != "T"
    rep = cyl.tableau_source_report()
    assert len(rep["extra_L_sources"]) == len(cyl.TABLEAU_TRANSCRIPTIONS)
    assert 0 < len(rep["extra_T_sources"]) < len(rep["extra_L_sources"])
    assert rep["disagreement"]["extra_T_row_V"] is True
    assert rep["carved_letter_count"] == {"L_only": 867, "L_and_T": 868}
    assert rep["anomaly_registry"]["states_867_including_extra_L"] is True
    for src in rep["sources"]:
        assert src["found"] and not src["missing_cells"] and not src["changed_cells"]
    # TF-4: repo-wide census, not just the 6 sampled sources
    census = rep["row_V_repo_census"]
    assert census["n_with_T"] > 0 and census["n_without_T"] > 0
    assert set(rep["extra_T_sources"]) <= set(census["with_T"])
    assert "scripts/tableau/e_tableau_overlay.py" in census["without_T"]
    assert rep["fidelity_label"].startswith("[INTERNAL RESULT]")


def test_extra_T_disagreement_flag_when_every_sampled_source_has_T(monkeypatch):
    """TF-4: the old flag (with_t < with_l) said 'no disagreement' if all samples had T."""
    t_only = tuple(src for src in cyl.TABLEAU_TRANSCRIPTIONS
                   if src[0] in cyl.tableau_source_report()["extra_T_sources"])
    monkeypatch.setattr(cyl, "TABLEAU_TRANSCRIPTIONS", t_only)
    monkeypatch.setattr(cyl, "repo_row_v_census", lambda *a, **k: {
        "n_with_T": len(t_only), "n_without_T": 0, "with_T": [], "without_T": []})
    rep = cyl.tableau_source_report()
    assert len(rep["extra_T_sources"]) == len(t_only) > 0
    assert rep["disagreement"]["extra_T_row_V"] is True     # registry's 867 excludes the T


# ── known-answer gate ──────────────────────────────────────────────────────
def test_known_answer_k1_k2_through_cylinder_path():
    gate = cyl.known_answer_gate()
    assert gate["passed"] is True
    assert gate["panels"]["k1"]["exact"] and gate["panels"]["k1"]["keyword"] == "PALIMPSEST"
    assert gate["panels"]["k2"]["exact"] and gate["panels"]["k2"]["keyword"] == "ABSCISSA"
    assert gate["panels"]["k2"]["ct_len"] == 369


def test_known_answer_panels_agree_with_kernel_quagmire():
    from kryptos.kernel.transforms.quagmire import quagmire_decrypt
    p = cyl.load_known_answer_panels()["k1"]
    assert quagmire_decrypt(p["ciphertext"], period_keyword="PALIMPSEST",
                            ct_alphabet_keyword="KRYPTOS", pt_alphabet_keyword="KRYPTOS",
                            indicator="K") == p["plaintext"]


def test_known_answer_gate_cc27_is_a_key_labelling_control():
    """Cc=27 fails the gate only through key LABELLING, not geometry: the family is the
    same 26-row Quagmire III, and with every keyword letter shifted +1 in KA (key_first
    reads col 28 = KA[k] at angle 1) K1 and K2 decrypt exactly."""
    assert not cyl.known_answer_gate(geo=cyl.Geometry(cc=27))["passed"]
    fam = cyl.build_family(cyl.Cylinder(cyl.build_carved_tableau(cyl.TableauOptions()),
                                        cyl.Geometry(cc=27)), cyl.GATE_SPEC)
    rows = cyl.split_bijective(fam)[0]
    assert len(rows) == 26
    assert cyl.classify_family(rows)["equivalent"] == \
        "Vigenere/Variant-Beaufort over KA (Quagmire III)"
    panels = cyl.load_known_answer_panels()
    for name in ("k1", "k2"):
        kw = "".join(KA[(K[ch] + 1) % 26] for ch in panels[name]["keyword"])
        assert cyl.cylinder_decrypt(panels[name]["ciphertext"], kw, fam, "first_body") == \
            panels[name]["plaintext"]
    # col0_outer: the label column is on top at angle 0 and hijacks the A lookup.
    assert not cyl.known_answer_gate(geo=cyl.Geometry(cc=26, wrap="col0_outer"))["passed"]


def test_known_answer_gate_family_level_negative_controls():
    """Controls where the FAMILY changes (not just key labels): the gate must fail."""
    # (a) one corrupted cell pair: swap the CT of PT E and T in key row H (key letter A).
    tab = [dict(r) for r in cyl.build_carved_tableau(cyl.TableauOptions())]
    ce, ct_ = K["E"] + 1, K["T"] + 1                      # PT columns found in row A
    tab[8][ce], tab[8][ct_] = tab[8][ct_], tab[8][ce]
    gate = cyl.known_answer_gate(tab=tuple(tab))
    assert not gate["passed"]
    assert gate["panels"]["k1"]["mismatches"] > 0 and gate["panels"]["k2"]["mismatches"] > 0
    rows = cyl.split_bijective(cyl.build_family(cyl.Cylinder(tuple(tab), cyl.GATE_GEOMETRY),
                                                cyl.GATE_SPEC))[0]
    res = cyl.classify_family(rows)
    assert res["class"] == "NON_ADDITIVE" and res["best_fit"]["n_breaking"] == 2
    # (b) two_half angle alignment: key rows N..Z read the OTHER half of their ring.
    assert not cyl.known_answer_gate(cyl.TWO_HALF_GATE_TABLEAU, cyl.TWO_HALF_GATE_GEOMETRY,
                                     cyl.GATE_SPEC)["passed"]


# ── classifier ─────────────────────────────────────────────────────────────
def test_classifier_additive_named_correctly():
    rng = random.Random(1)
    keys = rng.sample(range(26), 9)
    vig_az = _rows(lambda p, k: AZ[(A[p] + k) % 26], keys)
    vbeau_az = _rows(lambda p, k: AZ[(A[p] - k) % 26], keys)
    beau_ka = _rows(lambda p, k: KA[(k - K[p]) % 26], keys)
    quag2 = _rows(lambda p, k: KA[(A[p] + k) % 26], keys)
    quag3 = _rows(lambda p, k: KA[(K[p] + k) % 26], keys)
    rev = _rows(lambda p, k: KA[::-1][(A[p] + k) % 26], keys)  # reversed CT alphabet
    c = cyl.classify_family
    assert c(vig_az) == c(vig_az) and c(vig_az)["class"] == "ADDITIVE"
    assert c(vig_az)["equivalent"].startswith("Vigenere/Variant-Beaufort over AZ")
    assert c(vbeau_az)["equivalent"].startswith("Vigenere/Variant-Beaufort over AZ")
    assert c(beau_ka)["equivalent"].startswith("Beaufort over KA")
    assert c(quag2)["equivalent"] == "Vigenere/Variant-Beaufort PT-AZ -> CT-KA (Quagmire II)"
    assert c(quag3)["equivalent"] == "Vigenere/Variant-Beaufort over KA (Quagmire III)"
    assert c(rev)["class"] == "ADDITIVE" and c(rev)["sign"] == -1   # rev = sign flip


def test_classifier_non_additive_cases():
    rng = random.Random(2)
    c = cyl.classify_family
    # (a) random permutations: irregular
    rnd = []
    for _ in range(4):
        p = list(range(26))
        rng.shuffle(p)
        rnd.append(tuple(p))
    res = c(sorted(rnd))
    assert res["class"] == "NON_ADDITIVE" and res["subclass"] == "IRREGULAR"
    # (b) affine AZ->AZ with multiplier 5
    aff = _rows(lambda p, k: AZ[(5 * A[p] + k) % 26], range(0, 26, 3))
    res = c(aff)
    assert res["class"] == "NON_ADDITIVE" and res["subclass"] == "AFFINE_DECIMATED"
    assert res["affine"] == {"pa": "AZ", "ca": "AZ", "multiplier": 5}
    # (c) one transposition inside one Vigenere row: exactly 2 breaking cells
    vig = [list(r) for r in _rows(lambda p, k: AZ[(A[p] + k) % 26], range(6))]
    vig[2][4], vig[2][9] = vig[2][9], vig[2][4]
    res = c(sorted(tuple(r) for r in vig))
    bf = res["best_fit"]
    assert res["class"] == "NON_ADDITIVE"
    assert bf["n_breaking"] == 2 and bf["agreement"] == pytest.approx((156 - 2) / 156, abs=1e-5)
    assert {cell["pt"] for cell in bf["breaking_cells"]} == {"E", "J"}
    # (d) generalized Quagmire over random alphabets: exact group test says yes
    pa, ca = list(AZ), list(AZ)
    rng.shuffle(pa)
    rng.shuffle(ca)
    gen = _rows(lambda p, k: ca[(pa.index(p) + k) % 26], range(0, 26, 2))
    res = c(gen)
    assert res["class"] == "NON_ADDITIVE" and res["generalized_quagmire"] is True
    assert res["subclass"] == "GENERALIZED_QUAGMIRE"
    assert cyl.generalized_quagmire(sorted(rnd)) is False
    # (e) a single non-additive row is flagged, not silently "generalized"
    assert c([rnd[0]])["subclass"] == "SINGLE_ROW"


def _gq_rows(rng, offsets):
    pa, ca = list(AZ), list(AZ)
    rng.shuffle(pa)
    rng.shuffle(ca)
    return [tuple(A[ca[(pa.index(AZ[p]) + o) % 26]] for p in range(26)) for o in offsets]


def test_generalized_quagmire_order_13_plus_order_2():
    """Regression (M1/TF-2): R_k of orders 13 and 2 only (no order-26 element) still
    generate the cyclic group of a 26-cycle, whatever the row order."""
    rng = random.Random(2)
    for _ in range(60):
        rows = _gq_rows(rng, (0, 2, 13))                  # offset-0 row is rows[0]
        for perm in itertools.permutations(rows):
            assert cyl.generalized_quagmire(list(perm)) is True
        res = cyl.classify_family(sorted(rows))
        assert res["class"] == "NON_ADDITIVE" and res["subclass"] == "GENERALIZED_QUAGMIRE"
        assert res["generalized_quagmire"] is True
    # Offsets whose differences generate only the order-13 subgroup are also accepted.
    assert cyl.generalized_quagmire(_gq_rows(rng, (0, 4, 10)))


def test_generalized_quagmire_rejects_dihedral_group():
    """<x+2, -x> is dihedral of order 26 (divides 26, but not cyclic): not a Quagmire."""
    ident = tuple(range(26))
    shift2 = tuple((x + 2) % 26 for x in range(26))
    neg = tuple((-x) % 26 for x in range(26))
    for rows in itertools.permutations([ident, shift2, neg]):
        assert cyl.generalized_quagmire(list(rows)) is False
    res = cyl.classify_family(sorted([ident, shift2, neg]))
    assert res["class"] == "NON_ADDITIVE" and res["subclass"] == "ROW_MIXTURE"


def test_classifier_rejects_non_bijective_rows():
    """m1: a partial row (-1) must not be read as ca[-1] (= 'Z' for AZ)."""
    row = list(range(26))
    row[25] = -1
    with pytest.raises(ValueError):
        cyl.classify_family([tuple(row)])
    with pytest.raises(ValueError):
        cyl.classify_family([tuple([0] * 26)])


def test_identity_family_is_labelled_degenerate():
    """m5: the lone identity row is ADDITIVE but named IDENTITY, not 'plain AZ'."""
    res = cyl.classify_family([tuple(range(26))])
    assert res["class"] == "ADDITIVE" and res["degenerate_identity"] is True
    assert res["equivalent"] == cyl.IDENTITY_NAME
    # it arises physically at Cc=26, h=1 (every ring shows the same letter per angle)
    rows = cyl.family_for(cyl.TableauOptions(), cyl.Geometry(cc=26, h=1),
                          cyl.LookupSpec("H", "first_body", "OUTSIDE", "OUTSIDE", "angle"))
    assert rows == [tuple(range(26))]
    quag3 = _rows(lambda p, k: KA[(K[p] + k) % 26], range(26))
    assert cyl.classify_family(quag3)["degenerate_identity"] is False


def test_substantive_non_additive_flag():
    """m6: one broken ring is not 'substantive'; two broken rings, or a low best fit, are."""
    base = [list(r) for r in _rows(lambda p, k: KA[(K[p] + k) % 26], range(6))]
    one = [r[:] for r in base]
    one[1][3], one[1][8] = one[1][8], one[1][3]
    res = cyl.classify_family(sorted(tuple(r) for r in one))
    assert res["n_rows_non_additive"] == 1 and res["substantive"] is False
    two = [r[:] for r in one]
    two[4][0], two[4][5] = two[4][5], two[4][0]
    res = cyl.classify_family(sorted(tuple(r) for r in two))
    assert res["n_rows_non_additive"] == 2 and res["substantive"] is True
    mix = _rows(lambda p, k: KA[(K[p] + k) % 26], (1, 2)) + \
        _rows(lambda p, k: KA[(k - K[p]) % 26], (5,))
    res = cyl.classify_family(sorted(mix))
    assert res["subclass"] == "ROW_MIXTURE" and res["n_rows_non_additive"] == 0
    assert res["best_fit"]["agreement"] < cyl.SUBSTANTIVE_AGREEMENT and res["substantive"]


def test_reversed_alphabets_add_nothing_to_best_fit():
    rng = random.Random(3)
    for _ in range(5):
        rows = []
        for _ in range(3):
            p = list(range(26))
            rng.shuffle(p)
            rows.append(tuple(p))
        full = max(cyl.agreement(rows, pa, ca, s) for pa in cyl.ALPHABETS for ca in cyl.ALPHABETS
                   for s in (1, -1))
        canon = max(cyl.agreement(rows, pa, ca, s) for pa in cyl.CANONICAL_ALPHABETS
                    for ca in cyl.CANONICAL_ALPHABETS for s in (1, -1))
        assert full == canon


# ── overlap conflicts ──────────────────────────────────────────────────────
def test_overlap_conflicts_cc26():
    ideal = cyl.conflict_map(cyl.build_carved_tableau(IDEAL), 26)
    assert ideal["n_conflicts"] == 0
    assert ideal["n_consistent_overlaps"] == 26 * 4 + 2 * 4   # cols 27..30 over 1..4
    lab = cyl.conflict_map(cyl.build_carved_tableau(
        cyl.TableauOptions(include_extra_L=False)), 26)
    assert lab["n_conflicts"] == 26                            # every label vs col 26
    assert all(c["angle"] == 0 and c["cols"] == [0, 26] for c in lab["conflicts"])
    with_l = cyl.conflict_map(cyl.build_carved_tableau(
        cyl.TableauOptions(include_label_col=False)), 26)
    assert with_l["n_conflicts"] == 0                          # extra L is consistent at 26
    with_t = cyl.conflict_map(cyl.build_carved_tableau(
        cyl.TableauOptions(include_label_col=False, include_extra_T=True)), 26)
    assert with_t["conflicts"] == [{"ring": 22, "angle": 5, "rows": [22, 22], "cols": [5, 31],
                                    "letters": ["Z", "T"]}]


def test_conflicts_independent_of_pitch_and_seam():
    tab = cyl.build_carved_tableau(cyl.TableauOptions(include_extra_T=True))
    for cc in (22, 26, 27, 31):
        base = cyl.conflict_signature(cyl.conflict_map(tab, cc))
        for h, s in ((1, 0), (-2, 3), (5, 11)):
            assert cyl.conflict_signature(cyl.conflict_map(tab, cc, h=h, seam=s)) == base


# ── view algebra ───────────────────────────────────────────────────────────
def test_mirror_algebra_cc26():
    fam = lambda spec: cyl.family_for(IDEAL, G26, spec)  # noqa: E731
    out = fam(cyl.LookupSpec("H", "first_body", "OUTSIDE", "OUTSIDE", "angle"))
    ins = fam(cyl.LookupSpec("H", "first_body", "INSIDE", "INSIDE", "angle"))
    assert out == ins and len(out) == 26
    assert cyl.classify_family(out)["equivalent"] == \
        "Vigenere/Variant-Beaufort over KA (Quagmire III)"
    cross = fam(cyl.LookupSpec("H", "first_body", "OUTSIDE", "INSIDE", "index"))
    assert cyl.classify_family(cross)["equivalent"].startswith("Beaufort over KA")
    hdr = fam(cyl.LookupSpec("H", "header", "OUTSIDE", "INSIDE", "index"))
    assert cyl.classify_family(hdr)["equivalent"].startswith("Beaufort PT-AZ -> CT-KA")


def test_see_through_reciprocal_pairs_cc26():
    ident = tuple(range(26))
    for ax in (0, 3, 7):
        st = cyl.family_for(IDEAL, G26, cyl.LookupSpec("ST", "", "OUTSIDE", "INSIDE",
                                                       "reflect", axis2=ax))
        assert len(st) == 13                               # rings k and k+13 coincide
        for row in st:
            assert cyl.perm_compose(row, row) == ident     # involution
            assert len({(K[AZ[p]] + K[AZ[row[p]]]) % 26 for p in range(26)}) == 1
        assert cyl.classify_family(st)["equivalent"].startswith("Beaufort over KA")


def test_rotation_seam_and_key_offset():
    base = cyl.family_for(IDEAL, G26, cyl.LookupSpec("H", "header", "OUTSIDE", "OUTSIDE"))
    for s in range(1, 26):
        rot = cyl.family_for(IDEAL, G26, cyl.LookupSpec("H", "header", "OUTSIDE", "OUTSIDE",
                                                        rot=s))
        assert rot == base                                 # same set = key relabeling
    tab = cyl.build_carved_tableau(cyl.TableauOptions())
    spec = cyl.LookupSpec("H", "first_body", "OUTSIDE", "OUTSIDE")
    k = cyl.build_family(cyl.Cylinder(tab, cyl.Geometry(cc=26)), spec)
    r1 = cyl.build_family(cyl.Cylinder(tab, cyl.Geometry(cc=26, seam=9)), spec)
    assert k.rows == r1.rows and k.key_first == r1.key_first


def test_helical_read_equals_pitch_shift():
    for cc in (26, 28, 31):
        for h, kh in ((0, 1), (1, -2), (-1, 2)):
            a = cyl.family_for(cyl.TableauOptions(), cyl.Geometry(cc=cc, h=h),
                               cyl.LookupSpec("V", "label", "INSIDE", "INSIDE", "helical",
                                              k_hel=kh))
            b = cyl.family_for(cyl.TableauOptions(), cyl.Geometry(cc=cc, h=h - kh),
                               cyl.LookupSpec("V", "label", "INSIDE", "INSIDE", "helical"))
            assert a == b


def test_helical_read_gives_affine_multiplier_1_plus_k_minus_h():
    for h, kh, m in ((0, 2, 3), (0, 4, 5), (-2, 0, 3)):
        rows = cyl.family_for(IDEAL, cyl.Geometry(cc=26, h=h),
                              cyl.LookupSpec("V", "first_body", "OUTSIDE", "OUTSIDE", "helical",
                                             k_hel=kh))
        res = cyl.classify_family(rows)
        assert res["subclass"] == "AFFINE_DECIMATED"
        assert res["affine"] == {"pa": "KA", "ca": "KA", "multiplier": m}
    rows = cyl.family_for(IDEAL, G26, cyl.LookupSpec("V", "first_body", "OUTSIDE", "OUTSIDE",
                                                     "helical", k_hel=-2))
    assert cyl.classify_family(rows)["equivalent"].startswith("Beaufort over KA")  # m = -1


def test_extra_T_breaks_row_V_outside_at_26():
    fam = cyl.build_family(cyl.Cylinder(cyl.build_carved_tableau(
        cyl.TableauOptions(include_extra_T=True)), G26), cyl.GATE_SPEC)
    rows, reasons = cyl.split_bijective(fam)
    assert len(rows) == 25 and reasons == {"non_injective": 1}
    assert not cyl.is_bijective(fam.rows[21])            # ring 22 = row V
    assert cyl.classify_family(rows)["class"] == "ADDITIVE"


# ── K4 ceiling + null ──────────────────────────────────────────────────────
def _brute_ceiling(rows, ct_crib, p):
    best = 0
    for assign in itertools.product(range(len(rows)), repeat=p):
        n = sum(1 for i, pos in enumerate(cyl.CRIB_POSITIONS)
                if rows[assign[pos % p]][i] == ct_crib[i])
        best = max(best, n)
    return best


def test_periodic_ceiling_matches_brute_force():
    rng = random.Random(4)
    for _ in range(3):
        rows = [tuple(rng.randrange(26) for _ in range(24)) for _ in range(3)]
        ct_crib = [rows[rng.randrange(3)][i] if rng.random() < 0.6 else rng.randrange(26)
                   for i in range(24)]
        got = cyl.ceilings_python(rows, ct_crib)
        for p in (1, 2, 3, 4):
            assert got[p - 1] == _brute_ceiling(rows, ct_crib, p)
        assert max(got) <= 24


def test_ceiling_parity_example():
    pt = cyl.CRIB_PT
    ident = tuple(pt)
    shift = tuple((x + 1) % 26 for x in pt)
    ct = [pt[i] if pos % 2 == 0 else (pt[i] + 1) % 26
          for i, pos in enumerate(cyl.CRIB_POSITIONS)]
    got = cyl.ceilings_python([ident, shift], ct)
    n_odd = sum(1 for pos in cyl.CRIB_POSITIONS if pos % 2)
    assert got[0] == max(n_odd, 24 - n_odd) == 13
    assert got[1] == 24 and got[3] == 24


def test_crib_position_rows_are_auditable():
    """m4/TF-7: per crib position, the rows k with E_k(PT) == CT; consistent with p=1."""
    pt = cyl.CRIB_PT
    ident, shift = tuple(range(26)), tuple((x + 1) % 26 for x in range(26))  # full row maps
    ct = [pt[i] if pos % 2 == 0 else (pt[i] + 1) % 26
          for i, pos in enumerate(cyl.CRIB_POSITIONS)]
    sig = cyl.crib_signature([ident, shift])
    rep = cyl.crib_position_rows(sig, ct)
    rows = cyl.signature_rows(sig)
    assert rep["signature_rows_ct_at_cribs"] == ["".join(AZ[x] for x in r) for r in rows]
    for i, ent in enumerate(rep["per_crib_position"]):
        assert ent["pos"] == cyl.CRIB_POSITIONS[i] and ent["pt"] == AZ[pt[i]]
        assert ent["ct"] == AZ[ct[i]]
        assert [rows[k] for k in ent["rows"]] == [r for r in rows if r[i] == ct[i]]
        assert len(ent["rows"]) == 1
    rng = random.Random(9)
    for _ in range(5):
        rs = [bytes(rng.randrange(26) for _ in range(24)) for _ in range(4)]
        sig = b"".join(sorted(set(rs)))
        ctc = [rng.randrange(26) for _ in range(24)]
        per = cyl.crib_position_rows(sig, ctc)["per_crib_position"]
        n_rows = len(cyl.signature_rows(sig))
        p1 = max(sum(1 for e in per if k in e["rows"]) for k in range(n_rows))
        assert p1 == cyl.ceilings_python(cyl.signature_rows(sig), ctc)[0]
    real = cyl.crib_position_rows(sig)                     # default = real CT
    assert [e["ct"] for e in real["per_crib_position"]] == [CT[p] for p in cyl.CRIB_POSITIONS]


def test_engines_agree():
    pytest.importorskip("numpy")
    rng = random.Random(5)
    dmat = cyl.draw_crib_matrix(cyl.make_draws(30, 11))
    kern = cyl.NumpyCeiling(dmat)
    for m in (1, 4, 26):
        sig = b"".join(bytes(rng.randrange(26) for _ in range(24)) for _ in range(m))
        assert cyl.signature_matrix(sig, dmat, "python") == \
            cyl.signature_matrix(sig, dmat, "numpy", kern)


def test_null_reproducible_under_fixed_seed():
    d1, d2 = cyl.make_draws(20, 123), cyl.make_draws(20, 123)
    assert d1 == d2 and d1[0] == CT
    assert all(sorted(d) == sorted(CT) for d in d1)
    assert cyl.make_draws(20, 124)[1:] != d1[1:]
    fams = [cyl.family_for(cyl.TableauOptions(), cyl.Geometry(cc=26, h=0),
                           cyl.LookupSpec("V", "label", "INSIDE", "INSIDE", "helical")),
            cyl.family_for(IDEAL, G26, cyl.LookupSpec("V", "first_body", "OUTSIDE", "OUTSIDE",
                                                      "helical", k_hel=2))]
    sigs = [cyl.crib_signature(f) for f in fams]
    a = cyl.run_k4(sigs, 25, 99, "python", 1, 8, "none")
    b = cyl.run_k4(sigs, 25, 99, "python", 1, 8, "none")
    for key in ("summaries", "global"):
        assert a[key] == b[key]
    assert 0 < a["global"]["p_global_all_periods"] <= 1


def test_crib_signature_real_ct_positions():
    assert [CRIB_DICT[p] for p in cyl.CRIB_POSITIONS] == [AZ[x] for x in cyl.CRIB_PT]
    assert cyl.CRIB_POSITIONS[0] == 21 and cyl.CRIB_POSITIONS[-1] == 73


# ── two_half (photo) layout ────────────────────────────────────────────────
G62 = cyl.Geometry(cc=62, layout="two_half")


def _ring_str(c, ring, rule="high"):
    return "".join(AZ[x] if x >= 0 else "." for x in c.resolved(ring, rule))


def test_two_half_placement_matches_paper_model():
    """TF-1: 14 rings; ring 0 = row N (with its extra L) then the header, so the L sits in
    the header's blank corner; ring 13 = footer then row M."""
    tab = cyl.build_carved_tableau(cyl.TableauOptions())
    s = cyl.tableau_as_strings(tab)
    c = cyl.Cylinder(tab, G62)
    assert c.n_rings == 14 and cyl.n_rings(G62) == 14
    assert c.ring_of[14] == c.ring_of[0] == 0 and c.ring_of[27] == c.ring_of[13] == 13
    assert _ring_str(c, 0) == s[14] + s[0][1:]              # 32 + 30 = 62 cells, no gap
    assert _ring_str(c, 13) == s[27].replace(" ", ".") + s[13]
    assert _ring_str(c, 0)[31] == "L" and c.start(0) == 31
    assert cyl.conflict_map(tab, 62, layout="two_half")["n_conflicts"] == 0


def test_two_half_conflicts_cross_rows():
    """Overlaps on two_half can pair cells of DIFFERENT tableau rows."""
    tab_t = cyl.build_carved_tableau(cyl.TableauOptions(include_extra_T=True))
    cm = cyl.conflict_map(tab_t, 62, layout="two_half")
    assert cm["conflicts"] == [{"ring": 8, "angle": 31, "rows": [8, 22], "cols": [0, 31],
                                "letters": ["H", "T"]}]     # extra T lands on label H
    cm61 = cyl.conflict_map(cyl.build_carved_tableau(cyl.TableauOptions()), 61,
                            layout="two_half")
    assert cm61["n_conflicts"] > 0
    for cf in cm61["conflicts"]:                            # back seam: half 2 over half 1
        halves = {cyl.half_of(r, G62) for r in cf["rows"]}
        assert halves == {0, 1}


def test_two_half_known_answer():
    """TF-1: K1/K2 through the two_half path, and the split (header A-M / footer N-Z)
    lookup against a flat-tableau oracle."""
    rep = cyl.two_half_known_answer()
    assert rep["passed"] is True
    assert rep["k1_k2_gate"]["panels"]["k1"]["exact"]
    assert rep["k1_k2_gate"]["panels"]["k2"]["exact"]
    # with the label column visible the col-0 scan of row A finds the label 'A' first
    assert rep["k1_k2_same_procedure_with_label_column"]["passed"] is False
    split = rep["split_header_AM_footer_NZ"]
    assert split["no_extra_L_equals_flat_oracle"] is True and split["flat_oracle_n_rows"] == 26
    assert split["flat_oracle_class"] == "Vigenere/Variant-Beaufort PT-AZ -> CT-KA (Quagmire II)"
    # as carved, the L in the header corner removes keys A..M from the header lookup
    asc = rep["split_as_carved"]
    assert asc["rejected_key_rows"] == list(AZ[:13]) and asc["n_bijective_rows"] == 13


def test_two_half_see_through_crosses_halves():
    """ST at axis2=0 on two_half: row N..Z fronts see the header / A..M half behind."""
    tab = cyl.build_carved_tableau(IDEAL)
    fam = cyl.build_family(cyl.Cylinder(tab, G62),
                           cyl.LookupSpec("ST", "", "OUTSIDE", "INSIDE", "reflect", axis2=0))
    for i in range(13):                                     # front row 14+i, back row i
        k = 14 + i
        first = {}
        for col in range(1, 31):
            first.setdefault(tab[k][col], col)
        expect = tuple(tab[i].get(31 - first[p], -1) for p in range(26))
        assert fam.rows[k - 1] == expect
    assert fam.rows[13] == tuple(tab[0].get(31 - min(c for c in range(1, 31)
                                                     if tab[14][c] == p), -1)
                                 for p in range(26))        # row N sees the header


def test_two_half_vertical_reads_are_never_bijective():
    for spec_ref in ("label", "first_body"):
        for k in (-2, 0, 1):
            fam = cyl.build_family(cyl.Cylinder(cyl.build_carved_tableau(IDEAL), G62),
                                   cyl.LookupSpec("V", spec_ref, "OUTSIDE", "OUTSIDE",
                                                  "helical", k_hel=k))
            assert not cyl.split_bijective(fam)[0]


def test_spec_counts_per_layout():
    for cc in (26, 62):
        for lay in cyl.LAYOUTS:
            specs = cyl.enumerate_specs(cc, lay)
            assert len(specs) == cyl.n_specs(cc, lay) == len({s.key() for s in specs})
    assert cyl.n_specs(26) == 76 + 4 * 26 and cyl.n_specs(62, "two_half") == 88 + 5 * 62


# ── floor view + label-column guard ───────────────────────────────────────
def test_floor_view_algebra():
    """TF-3: FLOOR = light through all layers, angle order kept, ring order reversed."""
    fl = cyl.VIEWS["FLOOR"]
    assert (fl.direction, fl.layer, fl.ring_order) == (1, "all", -1)
    for opts, geo in ((cyl.TableauOptions(), cyl.Geometry(cc=31, h=1)),
                      (IDEAL, cyl.Geometry(cc=27, h=-1))):
        for k in (-2, 1, 2):                                # reversed rings == k -> -k
            a = cyl.family_for(opts, geo, cyl.LookupSpec("V", "first_body", "FLOOR", "FLOOR",
                                                         "helical", k_hel=k))
            b = cyl.family_for(opts, geo, cyl.LookupSpec("V", "first_body", "PROJECTION",
                                                         "PROJECTION", "helical", k_hel=-k))
            assert a == b
    def fam(opts, geo, v):
        return cyl.family_for(opts, geo, cyl.LookupSpec("H", "first_body", v, v, "index"))

    assert fam(IDEAL, G26, "FLOOR") == fam(IDEAL, G26, "OUTSIDE")   # no conflicts at 26
    as_carved = cyl.TableauOptions()
    assert fam(as_carved, G26, "FLOOR") == []               # label/col-26 conflict: hidden cell
    assert fam(as_carved, G26, "OUTSIDE")
    # direction matters once occlusion meets repeated letters (two_half, Cc=60, no label)
    g60 = cyl.Geometry(cc=60, layout="two_half")
    no_lab = cyl.TableauOptions(include_label_col=False)
    assert fam(no_lab, g60, "FLOOR") != fam(no_lab, g60, "PROJECTION")


def test_vertical_label_lookup_requires_visible_label():
    """TF-6: at Cc<=30, col0_inner OUTSIDE, the label column is under col Cc, so the
    'find PT down the label column' procedure is unavailable (all rows partial)."""
    tab = cyl.build_carved_tableau(cyl.TableauOptions())
    for h in (0, 2):
        c = cyl.Cylinder(tab, cyl.Geometry(cc=26, h=h))
        fam = cyl.build_family(c, cyl.LookupSpec("V", "label", "OUTSIDE", "OUTSIDE",
                                                 "helical", k_hel=-2))
        assert all(-1 in r for r in fam.rows)
        # from the inside the label is the innermost layer and IS visible
        fam_in = cyl.build_family(c, cyl.LookupSpec("V", "label", "INSIDE", "INSIDE",
                                                    "helical", k_hel=-2))
        assert cyl.split_bijective(fam_in)[0]


# ── attack contract + self-test ────────────────────────────────────────────
def test_attack_contract():
    out = cyl.attack(CT, cc_values=(30,), h_values=(0,), wraps=("col0_inner",),
                     max_period=2, top=5)
    assert out and all(isinstance(s, float) and len(pt) == 97 and isinstance(m, str)
                       for s, pt, m in out)
    assert [s for s, _, _ in out] == sorted((s for s, _, _ in out), reverse=True)


def test_self_test_passes():
    rep = cyl.self_test()
    assert rep["passed"] is True and rep["failed_properties"] == []
    props = rep["properties"]
    assert props["inside_equals_outside_same_view_angle"] is True
    assert props["see_through_involution"] and props["see_through_ka_sum_constant_per_row"]
    assert props["seam_rotation_invariant"] and props["relative_rotation_is_key_offset_cc26"]
    assert props["reflect_seam_equals_axis_shift"]
    assert props["helical_k_equals_pitch_shift"]
    assert props["conflicts_independent_of_pitch_and_seam"]
    assert props["two_half_cc62_as_carved_conflict_free"]
    assert props["two_half_extra_L_fills_header_corner"]
    assert props["two_half_vertical_reads_never_bijective"]
    assert set(cyl.REQUIRED_PROPERTIES) <= set(props)
    assert rep["two_half_known_answer"]["passed"] is True


def test_self_test_and_main_gate_on_property_failures(monkeypatch, tmp_path):
    """m3: a failing property check must fail --self-test and stop the full run."""
    real = cyl.property_checks()
    for bad in ("see_through_involution", "helical_k_equals_pitch_shift"):
        monkeypatch.setattr(cyl, "property_checks", lambda bad=bad: {**real, bad: False})
        rep = cyl.self_test()
        assert rep["passed"] is False and rep["failed_properties"] == [bad]
    out = tmp_path / "res.json"
    assert cyl.main(["--quick", "--null-shuffles", "3", "--workers", "1", "--out", str(out),
                     "--quiet"]) == 3
    assert not out.exists()
    assert cyl.main(["--self-test", "--quiet"]) == 1


# ── H-B: header / footer rings as selectable key rows (opt-in) ────────────
# Digest of build_family output (rows, ids, key_label, key_first) over GOLDEN_SLICE,
# computed with the PRE-CHANGE script (commit 4cae6cab) before the flag existed.
GOLDEN_SLICE = ((("two_half", 62), (0, 5), ("col0_inner", "col0_outer"), (-1,)),
                (("two_half", 31), (5,), ("col0_outer",), (0,)),
                (("row_per_ring", 27), (0,), ("col0_inner",), (0,)))
GOLDEN_DIGEST = ("8bde3cc8a93e518324d8598e96880d76ea94337c0c214c37069cdef020568452", 2019)
ARTIFACT = ROOT / "results" / "e_code_room_tableau_cylinder_01.json"


def _slice_digest(build):
    import hashlib
    h = hashlib.sha256()
    n = 0
    for (lay, cc), vis, wraps, hs in GOLDEN_SLICE:
        for vi in vis:
            tab = cyl.build_carved_tableau(cyl.SWEEP_VARIANTS[vi])
            for wrap in wraps:
                for hh in hs:
                    c = cyl.Cylinder(tab, cyl.Geometry(cc=cc, h=hh, wrap=wrap, layout=lay))
                    for sp in cyl.enumerate_specs(cc, lay):
                        f = build(c, sp)
                        h.update(repr((sp.key(), f.rows, f.ids, f.key_label,
                                       f.key_first)).encode())
                        n += 1
    return h.hexdigest(), n


def test_hf_flag_off_matches_pre_change_golden_digest():
    assert _slice_digest(cyl.build_family) == GOLDEN_DIGEST
    assert _slice_digest(lambda c, sp: cyl.build_family(c, sp, hf_key_rows=False)) == \
        GOLDEN_DIGEST
    assert cyl.selectable_key_rows() == cyl.BODY_ROWS


def _jsonable(x):
    import json
    return json.loads(json.dumps(x, default=cyl._json_default))


def _config_from_example(example):
    tag, lay, cc, h, wrap, key = example.split("|", 5)
    cc, h, wrap = int(cc[3:]), int(h[2:]), wrap[5:]
    opts = {o.tag(): o for o in cyl.SWEEP_VARIANTS}[tag]
    spec = {s.key(): s for s in cyl.enumerate_specs(cc, lay)}[key]
    return opts, cyl.Geometry(cc=cc, h=h, wrap=wrap, layout=lay), spec


def test_hf_flag_off_reproduces_committed_artifact_key_fields():
    """The committed (gitignored, local) artifact's key fields are reproduced with the
    flag OFF: gates, property checks, both view-algebra tables, and every top-50
    signature's lead family (digest, class, n_rows, real-CT ceilings)."""
    import json
    if not ARTIFACT.exists():
        pytest.skip("committed artifact absent (results/ is gitignored)")
    art = json.loads(ARTIFACT.read_text())
    assert art["property_checks"] == _jsonable(cyl.property_checks())
    assert art["known_answer_gate"] == _jsonable(cyl.known_answer_gate())
    assert art["known_answer_two_half"] == _jsonable(cyl.two_half_known_answer())
    assert art["view_algebra_cc26"] == _jsonable(cyl.view_algebra_table(26))
    assert art["view_algebra_two_half_cc62"] == _jsonable(
        cyl.view_algebra_table(62, "two_half"))
    real = cyl.draw_crib_matrix([CT])[0]
    tops = art["k4_test"]["top_signatures"]
    assert len(tops) == 50
    for s in tops:
        rec = s["families"][0]
        rows = cyl.family_for(*_config_from_example(rec["examples"][0]))
        assert cyl.family_digest(rows) == rec["id"] and len(rows) == rec["n_rows"]
        cls = cyl.classify_family(rows)
        assert (cls["class"], cls.get("subclass")) == (rec["class"]["class"],
                                                       rec["class"].get("subclass"))
        assert cyl.ceilings_python(cyl.signature_rows(cyl.crib_signature(rows)), real) == \
            s["obs"]


def test_hf_flag_on_makes_header_and_footer_selectable():
    tab = cyl.build_carved_tableau(cyl.TableauOptions())
    c = cyl.Cylinder(tab, G62)
    body = [f"row{k}" for k in cyl.BODY_ROWS]
    idx = cyl.LookupSpec("H", "first_body", "OUTSIDE", "OUTSIDE", "index")
    for spec in (idx, cyl.LookupSpec("ST", "", "OUTSIDE", "INSIDE", "reflect", axis2=7)):
        off = cyl.build_family(c, spec)
        on = cyl.build_family(c, spec, hf_key_rows=True)
        assert off.ids == body and on.ids == ["row0"] + body + ["row27"]
        assert on.rows[1:27] == off.rows                        # body rows untouched
        assert cyl.key_row_table(on, "first_body") == cyl.key_row_table(off, "first_body")
        assert on.key_label[0] == on.key_first[0] == on.key_label[27] == on.key_first[27] == -1
    # index-aligned H: the header ring reads CT from ITS OWN start -> a genuinely new row
    no_lab = cyl.Cylinder(cyl.build_carved_tableau(cyl.TWO_HALF_GATE_TABLEAU), G62)
    on = cyl.build_family(no_lab, idx, hf_key_rows=True)
    off_rows = cyl.split_bijective(cyl.build_family(no_lab, idx))[0]
    assert cyl.is_bijective(on.rows[0]) and on.rows[0] not in off_rows
    assert on.rows[0] == tuple(A[AZ[K[AZ[p]]]] for p in range(26))   # PT -> AZ[KA index]
    assert cyl.family_for(cyl.TWO_HALF_GATE_TABLEAU, G62, idx, hf_key_rows=True) == \
        sorted(set(off_rows) | {on.rows[0]})
    # angle / reflect with a NON-split reference read only the ring: header == row N
    # (ring 0), footer == row M (ring 13)
    for spec in (cyl.LookupSpec("H", "first_body", "INSIDE", "INSIDE", "angle"),
                 cyl.LookupSpec("H", "header", "OUTSIDE", "INSIDE", "reflect", axis2=11)):
        on = cyl.build_family(c, spec, hf_key_rows=True)
        assert on.rows[0] == on.rows[14] and on.rows[27] == on.rows[13]
    # ... except with the "split" reference: the header / footer key row then uses its own
    # half's alphabet ring as the PT ring. For ANGLE alignment at Cc = 62 (no overlaps) that
    # is the identity. For REFLECT it is NOT the identity and NOT the ring partner's row.
    ideal = cyl.Cylinder(cyl.build_carved_tableau(IDEAL), G62)
    on = cyl.build_family(ideal, cyl.LookupSpec("H", "split", "OUTSIDE", "OUTSIDE", "angle"),
                          hf_key_rows=True)
    assert on.rows[0] == on.rows[27] == tuple(range(26)) != on.rows[14]
    for ax in (0, 11, 37):
        on = cyl.build_family(ideal, cyl.LookupSpec("H", "split", "OUTSIDE", "INSIDE",
                                                    "reflect", axis2=ax), hf_key_rows=True)
        for i, j in ((0, 14), (27, 13)):
            assert on.rows[i] != tuple(range(26)) and on.rows[i] != on.rows[j]
    # V lookups key on angles: unaffected
    v = cyl.LookupSpec("V", "label", "INSIDE", "INSIDE", "helical", k_hel=1)
    assert cyl.build_family(c, v).rows == cyl.build_family(c, v, hf_key_rows=True).rows


def _plant(fam_on, seq_ids, pt):
    seq = [fam_on.rows[fam_on.ids.index(r)] for r in seq_ids]
    return "".join(AZ[seq[i % len(seq)][A[ch]]] for i, ch in enumerate(pt))


def test_hf_planted_footer_solution_recovered_only_with_flag_on():
    """Independent plant: ST see-through (IDEALIZED, Cc 62, axis 0), period 5, residue 2
    keyed by the FOOTER ring. Recovered with the flag ON, not reachable with it OFF."""
    filler = ("THECLERKOPENEDTHEVAUL" + "-" * 13 + "WHILETHEGUARDSWATCHEDTHEDOORT" + "-" * 11
              + "ANDTHELIGHTSWENTOUTSLOW")
    pt = "".join(CRIB_DICT.get(i, ch) for i, ch in enumerate(filler))
    assert len(pt) == len(CT) and "-" not in pt
    c = cyl.Cylinder(cyl.build_carved_tableau(IDEAL), G62)
    spec = cyl.LookupSpec("ST", "", "OUTSIDE", "INSIDE", "reflect", axis2=0)
    fam_on = cyl.build_family(c, spec, hf_key_rows=True)
    rows_off = cyl.split_bijective(cyl.build_family(c, spec))[0]
    footer = fam_on.rows[27]
    assert cyl.is_bijective(footer) and footer not in rows_off and footer != fam_on.rows[0]
    seq = ["row15", "row20", "row27", "row16", "row22"]
    ct = _plant(fam_on, seq, pt)
    ct_crib = [A[ct[p]] for p in cyl.CRIB_POSITIONS]
    rows_on, ids_on = cyl.rows_with_ids(fam_on)
    on_c = cyl.ceilings_python(cyl.signature_rows(cyl.crib_signature(rows_on)), ct_crib)
    off_c = cyl.ceilings_python(cyl.signature_rows(cyl.crib_signature(rows_off)), ct_crib)
    assert on_c[4] == 24 and off_c[4] < 24
    sol = cyl.periodic_solutions(rows_on, ids_on, ct, 5)
    best = sol["candidates"][0]
    assert sol["ceiling"] == 24 and best["plaintext"] == pt and best["language_pass"]
    assert best["row_sequence"][2] == ["row27"] and best["uses_header_or_footer"]
    assert all(set(r) & {s} for r, s in zip(best["row_sequence"], seq))
    off_ids = [[f"row{k}"] for k in range(1, 27)]
    assert cyl.periodic_solutions(rows_off, off_ids[:len(rows_off)], ct, 5)["candidates"] == []
    # the script's own planted HEADER case (index lookup, period 4) is recovered too
    rep = cyl.planted_header_solution()
    assert rep["recovered"] is True and rep["ceiling_on_at_p"] == 24
    assert rep["ceiling_off_at_p"] < 24 and set(rep["row_sequence"][0]) <= {"row0", "row27"}


def test_hf_ceiling_delta_is_bounded_by_added_row_matches():
    """Adding rows raises the period-p ceiling by exactly sum_r max(0, best_added_r -
    best_old_r), hence by at most the crib positions the added rows match."""
    rng = random.Random(21)
    for _ in range(40):
        old = [bytes(rng.randrange(26) for _ in range(24)) for _ in range(rng.randrange(1, 6))]
        add = [bytes(rng.randrange(26) for _ in range(24)) for _ in range(rng.randrange(1, 3))]
        ctc = [rng.randrange(26) for _ in range(24)]
        ctc = [add[0][i] if rng.random() < 0.3 else x for i, x in enumerate(ctc)]
        c_old, c_new = cyl.ceilings_python(old, ctc), cyl.ceilings_python(old + add, ctc)
        union = sum(1 for i in range(24) if any(r[i] == ctc[i] for r in add))
        for pi, p in enumerate(cyl.PERIODS):
            b_old, b_add = cyl._residue_best(old, ctc, p), cyl._residue_best(add, ctc, p)
            assert c_new[pi] - c_old[pi] == sum(max(0, a - o) for a, o in zip(b_add, b_old))
            assert 0 <= c_new[pi] - c_old[pi] <= union


def test_hf_language_gate_matches_typo_engine_rule():
    """The H-B language gate is the pre-registered typo-engine rule (-5.40, >= 20, runs >= 4)."""
    assert (cyl.HB_QUADGRAM_MIN, cyl.HB_MIN_CHARS, cyl.HB_MIN_RUN) == (-5.40, 20, 4)
    pt = cyl.planted_header_solution()["plaintext"]
    ok, _why, sc = cyl.language_gate(pt)
    assert ok and sc["n_chars"] == 97 - 24
    masked = "".join("?" if i % 5 == 0 else ch for i, ch in enumerate(pt))  # runs of 4 only
    assert cyl.quadgram_run_score(masked, cyl.CRIB_POSITIONS)["n_chars"] < sc["n_chars"]
    rng = random.Random(3)
    noise = "".join(CRIB_DICT.get(i, AZ[rng.randrange(26)]) for i in range(97))
    assert cyl.language_gate(noise)[0] is False


def test_hf_language_gate_compares_the_unrounded_mean(monkeypatch):
    """Typo-engine rule: the threshold applies to the EXACT mean. A true mean of -5.40004
    fails (it would pass if the mean were rounded to 4 decimals first); -5.39996 passes."""
    pt = "".join(CRIB_DICT.get(i, "Q") for i in range(97))     # 73 determined non-crib chars
    for floor, want in ((-5.40004, False), (-5.39996, True), (-5.40, True)):
        fake = type("FakeQuadgrams", (), {"log_probs": {}, "_floor": floor})()
        monkeypatch.setattr(cyl, "_QUADGRAMS", fake)
        ok, why, sc = cyl.language_gate(pt)
        assert ok is want, (floor, why)
        assert sc["n_chars"] == 73 and sc["mean"] == pytest.approx(floor, abs=1e-12)
    monkeypatch.setattr(cyl, "_QUADGRAMS",
                        type("FakeQuadgrams", (), {"log_probs": {}, "_floor": -5.40004})())
    sol_rows = [tuple(range(26))]                               # identity: CT == PT
    sol = cyl.periodic_solutions(sol_rows, [["row1"]], pt, 1)
    assert sol["ceiling"] == 24
    best = sol["candidates"][0]
    assert best["language_pass"] is False and best["quadgram_mean"] == -5.4   # rounded report


def test_hb_main_writes_separate_artifact_and_never_overwrites_committed(monkeypatch,
                                                                          tmp_path):
    """--hf-key-rows writes its own JSON (tiny universe, SHUFFLED CT so the unit test never
    evaluates real K4) and refuses to target the committed artifact path."""
    import json
    letters = list(CT)
    random.Random(5).shuffle(letters)
    monkeypatch.setattr(cyl, "CT", "".join(letters))
    monkeypatch.setattr(cyl, "HB_VARIANTS", cyl.SWEEP_VARIANTS[:1])
    monkeypatch.setattr(cyl, "HB_WRAP", ("col0_inner",))
    out = tmp_path / "hb.json"
    assert cyl.main(["--hf-key-rows", "--quick", "--null-shuffles", "3", "--workers", "1",
                     "--out", str(out), "--quiet"]) == 0
    res = json.loads(out.read_text())
    assert res["verdict"]["primary_cell_cc"] == 62
    assert res["verdict"]["primary"] in ("CLOSED", "SURVIVOR_P_LE_7",
                                         "NOT_CLOSED_UNDERDETERMINED")
    assert len(res["prereg_deviations"]) >= 2 and res["gates"]["hb_key_row_flag"]["passed"]
    cell = res["cells"]["62"]
    assert cell["engines_agree_on_real_ct"] is True
    assert cell["null"]["n_null"] == 3 and len(cell["max_ceiling_per_period_on"]) == 26
    ch = res["change_accounting"]["62"]["ceiling_delta"]
    assert ch["identity_delta_eq_sum_r_max0(best_added_r - best_off_r)"] is True
    assert ch["bound_delta_le_crib_positions_matched_by_added_rows"] is True
    # the cell-level bound is the per-pair UNION, which dominates every observed rise
    assert ch["max_added_rows_union_crib_matches_over_pairs"] >= max(ch["max_delta_per_period"])
    assert ch["max_added_rows_union_crib_matches_over_pairs"] >= \
        ch["max_added_rows_union_crib_matches_over_pairs_with_delta_gt0"]
    assert all(t["added_rows_union_crib_matches"] >= max(t["delta"]) for t in ch["top_changes"])
    assert res["gates"]["hb_key_row_flag"]["hf_split_angle_identity_split_reflect_not"] is True
    assert res["change_accounting"]["62"]["configs_changed_by_lookup"]["V"] == 0
    # post-run reporting blocks: same-u tie-break convention + sensitivity (this variant
    # has no extra T, so no collision and nothing may move)
    assert res["model_conventions"]["same_u_tiebreak"]["default"] == "letter_asc"
    assert res["model_conventions"]["same_u_tiebreak"]["collisions"] == []
    tb = res["tiebreak_sensitivity"]
    assert tb["default_rebuild_equals_main_sweep_all_cells"] is True
    assert tb["verdict_invariant_all_cells"] is True and tb["max_ceilings_invariant_all_cells"]
    assert tb["per_cc"]["62"]["on"]["n_configs_whose_family_changes"] == 0
    assert tb["per_cc"]["62"]["on"]["max_ceiling_per_period_letter_asc"] == \
        cell["max_ceiling_per_period_on"]
    assert set(res["off_output_scope"]) == {"full_run_artifact", "self_test"}
    assert len(res["post_run_reporting_additions"]) == 3
    before = ARTIFACT.stat().st_mtime_ns if ARTIFACT.exists() else None
    assert cyl.main(["--hf-key-rows", "--out", str(cyl.RESULTS_PATH), "--quiet"]) == 4
    assert (ARTIFACT.stat().st_mtime_ns if ARTIFACT.exists() else None) == before


def test_hb_campaign_path_flags_a_planted_header_survivor(monkeypatch):
    """End to end through hb_task -> merge_hb -> hb_cell with CT replaced by the planted
    header-keyed ciphertext: the cell must report SURVIVOR_P_LE_7 with the planted
    plaintext, a header/footer row in the sequence, and a passing language gate."""
    plant = cyl.planted_header_solution()
    monkeypatch.setattr(cyl, "CT", plant["ciphertext"])
    monkeypatch.setattr(cyl, "HB_VARIANTS", (cyl.TWO_HALF_GATE_TABLEAU,))
    merged = cyl.merge_hb([cyl.hb_task((0, 62, "col0_inner", (0,)))])
    real = cyl.draw_crib_matrix([plant["ciphertext"]])[0]
    cell = cyl.hb_cell(62, merged, 3, 1, "python", 1, 64, "none", real)
    assert cell["verdict"] == "SURVIVOR_P_LE_7" and cell["promoted_to_red_team"] is True
    hits = [c for s in cell["survivors"] for sol in s["solutions"] if sol["period"] == 4
            for c in sol["candidates"] if c["plaintext"] == plant["plaintext"]]
    assert hits and all(c["language_pass"] and c["uses_header_or_footer"] for c in hits)
    assert cell["max_ceiling_per_period_off"][3] < 24 <= cell["max_ceiling_per_period_on"][3]


# ── same-strip-position (flat-sheet) collision tie-break ─────────────────────
def test_same_u_collision_census_and_tiebreak_convention():
    """The only flat-sheet collision is two_half ring 8, u 31 (row H label 'H' vs row V
    extra 'T'); the default convention shows T on 'high', H on 'low', neither on
    'consistent'; the reversed order swaps high / low and nothing else."""
    cen = cyl.same_u_collisions(cyl.SWEEP_VARIANTS, "two_half")
    want_tags = sorted(o.tag() for o in cyl.SWEEP_VARIANTS
                       if o.include_label_col and o.include_extra_T)
    assert sorted(c["variant"] for c in cen) == want_tags and len(want_tags) == 2
    for c in cen:
        assert (c["ring"], c["u"]) == (8, 31)
        assert [(x["row"], x["col"], x["letter"]) for x in c["cells"]] == \
            [(8, 0, "H"), (22, 31, "T")]
    assert cyl.same_u_collisions(cyl.SWEEP_VARIANTS, "row_per_ring") == []
    assert cyl.SAME_U_ORDER_DEFAULT == cyl.SAME_U_ORDERS[0] == "letter_asc"
    with pytest.raises(ValueError):
        cyl.Cylinder(cyl.build_carved_tableau(IDEAL), G26, same_u_order="bogus")
    tab_t = cyl.build_carved_tableau(cyl.TableauOptions(include_extra_T=True))
    tab_l = cyl.build_carved_tableau(cyl.TableauOptions())
    T, H, V = A["T"], A["H"], A["V"]
    # (cc, h) -> (high, low) at ring 8, angle of u 31, for letter_asc and letter_desc.
    # At Cc 31 u 0 (row V's label 'V') wraps onto the same angle, underneath both.
    want = {(62, 0): ((T, H), (H, T)), (63, 1): ((T, H), (H, T)), (31, -2): ((T, V), (H, V))}
    for (cc, h), (w_asc, w_desc) in want.items():
        geo = cyl.Geometry(cc=cc, h=h, layout="two_half")
        a = (31 + h * 8) % cc
        dflt = cyl.Cylinder(tab_t, geo)
        asc = cyl.Cylinder(tab_t, geo, same_u_order="letter_asc")
        desc = cyl.Cylinder(tab_t, geo, same_u_order="letter_desc")
        assert dflt.layers == asc.layers
        assert (dflt.resolved(8, "high")[a], dflt.resolved(8, "low")[a]) == w_asc
        assert (desc.resolved(8, "high")[a], desc.resolved(8, "low")[a]) == w_desc
        assert dflt.resolved(8, "consistent")[a] == -1
        assert desc.resolved(8, "consistent") == dflt.resolved(8, "consistent")
        diff = {(r, ang) for r in range(dflt.n_rings) for rule in ("high", "low")
                for ang in range(cc) if dflt.resolved(r, rule)[ang] != desc.resolved(r, rule)[ang]}
        assert diff == {(8, a)}
        # no collision -> the order is irrelevant
        assert cyl.Cylinder(tab_l, geo).layers == \
            cyl.Cylinder(tab_l, geo, same_u_order="letter_desc").layers


def test_tiebreak_sensitivity_worker_and_summary(monkeypatch):
    """hb_tiebreak_task rebuilds the main sweep's families under the default order, moves
    families only in variants that have the collision, and hb_tiebreak_sensitivity reports
    both orders with the pre-registered verdict rule (SHUFFLED CT: no real-K4 evaluation)."""
    letters = list(CT)
    random.Random(11).shuffle(letters)
    fake = "".join(letters)
    monkeypatch.setattr(cyl, "CT", fake)
    real = cyl.draw_crib_matrix([fake])[0]
    t_idx = next(i for i, o in enumerate(cyl.HB_VARIANTS)
                 if o.include_label_col and o.include_extra_T)
    l_idx = next(i for i, o in enumerate(cyl.HB_VARIANTS) if not o.include_extra_T)
    tasks = [(t_idx, 62, "col0_inner", (0,)), (l_idx, 62, "col0_inner", (0,))]
    merged = cyl.merge_hb([cyl.hb_task(t) for t in tasks])
    parts = [cyl.hb_tiebreak_task(t) for t in tasks]
    no_coll = parts[1]["counts"]
    assert no_coll["on", "changed"] == no_coll["off", "changed"] == 0
    assert parts[0]["counts"]["on", "changed"] > 0            # the collision does act here
    rep = cyl.hb_tiebreak_sensitivity(merged, parts, (62,), real)
    assert rep["default_rebuild_equals_main_sweep_all_cells"] is True
    cell = rep["per_cc"][62]
    for side in ("off", "on"):
        c = cell[side]
        assert c["n_configs"] == 2 * cyl.n_specs(62, "two_half")
        assert c["n_configs_whose_family_changes"] == sum(c["changed_by_lookup"].values())
        assert c["verdict_rule_letter_asc"] == cyl.hb_verdict(c["max_ceiling_per_period_letter_asc"])
        assert c["max_ceilings_equal"] == (c["max_ceiling_per_period_letter_asc"]
                                           == c["max_ceiling_per_period_letter_desc"])
    on_sigs = {e["signature"] for e in merged["fams"]["on"].values()}
    want = [max(cyl.ceilings_python(cyl.signature_rows(s), real)[pi] for s in on_sigs)
            for pi in range(26)]
    assert cell["on"]["max_ceiling_per_period_letter_asc"] == want


def test_hb_verdict_rule():
    assert cyl.hb_verdict([23] * 26) == "CLOSED"
    assert cyl.hb_verdict([0] * 6 + [24] + [0] * 19) == "SURVIVOR_P_LE_7"
    assert cyl.hb_verdict([0] * 7 + [24] + [0] * 18) == "NOT_CLOSED_UNDERDETERMINED"
