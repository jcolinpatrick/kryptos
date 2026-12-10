import itertools
import tests.keydisc_util as U
from keydisc import transpo as T

def test_k3_route_gate_g3():
    pc = U.load_panel()
    L = 336
    m1 = T.stage_map(42, "identity", "up", L)
    m2 = T.stage_map(14, "identity", "up", L)
    j = T.compose(m1, m2)
    ct = [""] * L
    for q in range(L):
        ct[j[q]] = pc._K3_PT[q]
    assert "".join(ct) == pc._K3_CT

def test_dict_order_inversion_matches_kernel_columnar_perm():
    from kryptos.kernel.transforms.transposition import columnar_perm, keyword_to_order
    for word in ("LODESTONEXY", "UNDERGROUND", "ABSCISSAQRSTU"):
        w = len(word)
        seq = T.dict_order_seq(word, w)
        eng = T.typo_engine()
        assert eng.columnar_gather(seq, w, 97, "fill_cols_down") == list(columnar_perm(w, keyword_to_order(word, w), 97))

def test_family_counts():
    L = 97
    f1s = list(T.iter_f1s(L, range(2, 97)))
    assert len(f1s) == 95 * 4 and len({t.j for t in f1s}) == 380
    blk = list(T.iter_f1u_block(L, 42, range(2, 97)))
    assert len(blk) == 4 * 95 * 4 and all(t.j1 is not None for t in blk)
    assert len(list(T.iter_f1k_block(L, 4, "up", 0, 5, "down"))) == 120
    n = sum(1 for pre in [(a, b) for a in range(6) for b in range(6) if a != b]
            for _ in T.iter_f2a_block(L, 6, "read_cols_down", pre))
    assert n == 720

def test_all_maps_are_permutations():
    L = 97
    for t in itertools.chain(T.iter_f0(L), T.iter_f1s(L, (2, 13, 50, 96)), T.iter_f1u_block(L, 7, (3, 42))):
        assert sorted(t.j) == list(range(L))
        if t.j1 is not None:
            assert sorted(t.j1) == list(range(L))

def test_crib_key_distinguishes_between_stage():
    from kryptos.kernel.constants import CRIB_DICT
    L, cps = 97, sorted(CRIB_DICT)
    a = next(iter(T.iter_f1u_block(L, 5, (7,))))
    assert T.crib_key(a, cps)[1] is not None
