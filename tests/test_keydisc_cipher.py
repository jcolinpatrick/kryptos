import tests.keydisc_util as U
from keydisc.cipher import Layer, encrypt_model, decrypt_model


def test_k1_k2_reproduce_direct_frame():
    pc = U.load_panel()
    for pt, ct, key in ((pc._K1_PT, pc._K1_CT, "PALIMPSEST"), (pc._K2_PT, pc._K2_CT, "ABSCISSA")):
        ident = list(range(len(pt)))
        assert encrypt_model(pt, ident, None, [Layer(key, "before")]) == ct
        assert decrypt_model(ct, ident, None, [Layer(key, "before")]) == pt


def test_matches_kernel_quagmire():
    from kryptos.kernel.transforms.quagmire import quagmire_encrypt
    pc = U.load_panel()
    ident = list(range(63))
    ours = encrypt_model(pc._K1_PT, ident, None, [Layer("PALIMPSEST", "before")])
    assert ours == quagmire_encrypt(pc._K1_PT, "PALIMPSEST", indicator="K",
                                    ct_alphabet_keyword="KRYPTOS", pt_alphabet_keyword="KRYPTOS")


def test_two_layer_round_trip_with_transposition_and_indicators():
    import random
    rng = random.Random(5)
    L = 97
    pt = "".join(rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ") for _ in range(L))
    j1 = list(range(L)); rng.shuffle(j1)
    j2 = list(range(L)); rng.shuffle(j2)
    j = [j2[x] for x in j1]
    layers = [Layer("SHADOW", "between", phase=2, indicator="Q"), Layer("CLOCK", "after", phase=4, indicator="Z")]
    ct = encrypt_model(pt, j, j1, layers)
    assert decrypt_model(ct, j, j1, layers) == pt
