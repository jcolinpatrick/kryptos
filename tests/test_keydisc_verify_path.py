import random
import pytest
import tests.keydisc_util  # noqa: F401
from keydisc import transpo as T
from keydisc.verify_path import indep_geometry, indep_read_cols, rebuild, verify_survivor
from keydisc.cipher import Layer, encrypt_model

def test_independent_path_equals_columnar_gather_all_geometries_ragged():
    rng = random.Random(11)
    eng = T.typo_engine()
    for L in (97, 96, 98, 336):
        for w in (2, 3, 7, 10, 13, 42, 96):
            if w >= L:
                continue
            for _ in range(3):
                seq = list(range(w)); rng.shuffle(seq)
                for g in T.F2_GEOMETRIES:
                    assert indep_geometry(seq, w, L, g) == tuple(eng.columnar_gather(seq, w, L, g)), (L, w, g)

def test_rebuild_matches_sweep_maps():
    L = 97
    for t in list(T.iter_f1s(L, (5, 42))) + list(T.iter_f1u_block(L, 9, (14,))):
        j, j1 = rebuild(t.family, t.params, L)
        assert j == t.j and j1 == t.j1

def test_verify_survivor_accepts_true_and_rejects_false():
    import tests.keydisc_util as U
    from kryptos.kernel.constants import CRIB_DICT
    rng = random.Random(3)
    L = 97
    pt = list("".join(rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ") for _ in range(L)))
    for q, c in CRIB_DICT.items():
        pt[q] = c
    pt = "".join(pt)
    t = next(iter(T.iter_f1u_block(L, 8, (13,))))
    layers = [Layer("SHADOW", "after", phase=1, indicator="M")]
    ct = encrypt_model(pt, t.j, t.j1, layers)
    assert verify_survivor(ct, CRIB_DICT, t.family, t.params, layers)["ok"]
    assert not verify_survivor(ct, CRIB_DICT, t.family, t.params, [Layer("SHADOWS", "after")])["ok"]


# --- [G3-gap] gate G3 / spec section 5 item 6: pin the independent path
# against the sweep engine's single-stage map at every width/order/direction,
# against K3 under the F1u route gate G3 already uses, and against the
# kernel's own columnar_perm scatter (controller ruling 2). ---

def test_indep_read_cols_matches_stage_map_every_width_order_direction():
    L = 97
    for w in range(2, 97):
        for order in T.ORDERS:
            seq = T.seq_for(order, w)
            for direction in T.DIRECTIONS:
                assert indep_read_cols(seq, w, L, direction == "up") == T.stage_map(w, order, direction, L), \
                    (w, order, direction)


def test_rebuild_f1u_route_reproduces_k3():
    import tests.keydisc_util as U
    pc = U.load_panel()
    L = 336
    j, j1 = rebuild("F1u", (42, "identity", "up", 14, "identity", "up"), L)
    assert j1 is not None
    ct = [""] * L
    for q in range(L):
        ct[j[q]] = pc._K3_PT[q]
    assert "".join(ct) == pc._K3_CT


def test_indep_read_cols_down_matches_kernel_columnar_perm_scatter():
    from kryptos.kernel.transforms.transposition import columnar_perm, invert_perm
    rng = random.Random(17)
    for L in (96, 97, 98):
        for w in (2, 5, 9, 14, 31):
            for _ in range(3):
                seq = list(range(w))
                rng.shuffle(seq)
                ranks = invert_perm(seq)
                perm = columnar_perm(w, ranks, L)
                j = [0] * L
                for i, x in enumerate(perm):
                    j[x] = i
                assert indep_read_cols(seq, w, L, False) == tuple(j), (L, w, seq)


# --- [T4-M2] rebuild() branches F0, F1k, F2A, F2D and the F2D word/order
# mismatch guard were never exercised. ---

def test_rebuild_f0():
    L = 97
    t = next(iter(T.iter_f0(L)))
    assert rebuild(t.family, t.params, L) == (t.j, t.j1)


def test_rebuild_f1k():
    L = 97
    t = next(iter(T.iter_f1k_block(L, 4, "up", 0, 5, "down")))
    assert rebuild(t.family, t.params, L) == (t.j, t.j1)


def test_rebuild_f2a():
    L = 97
    t = next(iter(T.iter_f2a_block(L, 4, "read_cols_down", (0, 1))))
    assert rebuild(t.family, t.params, L) == (t.j, t.j1)


def test_rebuild_f2d():
    L = 97
    word = "LODESTONEXY"
    w = len(word)
    orders = T.f2d_unique_orders([word], w)
    t = next(iter(T.iter_f2d_block(L, w, "read_cols_down", orders)))
    assert rebuild(t.family, t.params, L) == (t.j, t.j1)


def test_rebuild_f2d_word_order_mismatch_raises():
    word = "LODESTONEXY"
    w = len(word)
    seq = T.dict_order_seq(word, w)
    wrong_seq = tuple(reversed(seq))
    assert wrong_seq != tuple(seq)
    with pytest.raises(AssertionError):
        rebuild("F2D", (w, "read_cols_down", wrong_seq, word), 97)
