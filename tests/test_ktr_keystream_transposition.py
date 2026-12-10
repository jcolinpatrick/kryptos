"""E-KTR-01: periodic key read through a transposition. Engine proof obligations and controls."""
from __future__ import annotations

import importlib.util
import itertools
import os
import random
import sys

import pytest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(_ROOT, "src"))
sys.path.insert(0, os.path.join(_ROOT, "scripts", "transposition"))  # forkserver workers import by name
_PATH = os.path.join(_ROOT, "scripts", "transposition", "e_ktr_01_keystream_transposition.py")
_spec = importlib.util.spec_from_file_location("e_ktr_01_keystream_transposition", _PATH)
K = importlib.util.module_from_spec(_spec)
sys.modules["e_ktr_01_keystream_transposition"] = K
_spec.loader.exec_module(K)  # type: ignore[union-attr]
E = K.E

from kryptos.kernel.constants import CRIB_DICT, CT  # noqa: E402
from kryptos.kernel.transforms.transposition import invert_perm  # noqa: E402


def _brute(carved, w, geo, arith, p, cribs):
    out = set()
    for seq in itertools.permutations(range(w)):
        g = E.columnar_gather(list(seq), w, len(carved), geo)
        if K.verify_config(carved, g, arith, p, cribs)[0]:
            out.add(tuple(seq))
    return out


def _engine(carved, w, geo, arith, p, cribs):
    res = K.columnar_search(carved, w, geo, arith, p, cribs=cribs, leaf_cap=None, saturation=None)
    assert res.status == "complete"
    orders = {tuple(o) for o, _g in K.leaf_gathers(res, w, geo, len(carved), 10**9)}
    assert len(orders) == res.no_typo_orders
    return orders


REDUCED = {q: CRIB_DICT[q] for q in (21, 24, 30, 64, 67, 72)}


@pytest.mark.parametrize("geo", ["read_cols_down", "read_cols_up", "fill_cols_down", "fill_cols_up"])
@pytest.mark.parametrize("w", [2, 3, 5, 7])
def test_engine_equals_brute_force(geo, w):
    """Survivor sets equal brute force over every order, on shuffles with a reduced crib set and on K4's cribs."""
    for variant, cribs, periods in (("shuf:0", REDUCED, (3, 5, 7)), ("shuf:1", REDUCED, (4, 6)),
                                    ("shuf:2", None, (12, 14, 20))):
        carved = E.ct_variant(variant)
        for arith in (K.ARITH_CELLS[0], K.ARITH_CELLS[7]):
            for p in periods:
                assert _engine(carved, w, geo, arith, p, cribs) == _brute(carved, w, geo, arith, p, cribs)


def test_engine_finds_a_planted_order_and_matches_brute_force():
    pt = K.planted_plaintext()
    rng = random.Random(5)
    for geo in K.GEOMETRIES:
        w, p = 7, 15
        order = rng.sample(range(w), w)
        arith = K.ARITH_CELLS[rng.randrange(8)]
        g = E.columnar_gather(order, w, 97, geo)
        carved = K.ktr_encrypt(pt, g, arith, [rng.randrange(26) for _ in range(p)])
        eng = _engine(carved, w, geo, arith, p, None)
        assert tuple(order) in eng
        assert eng == _brute(carved, w, geo, arith, p, None)


def test_class_formula_equals_the_operations_for_both_directions():
    """Encrypting with T, key, T^-1 equals the class formula with g = inverse of T's gather."""
    pt = K.planted_plaintext()
    rng = random.Random(9)
    for geo in K.GEOMETRIES:
        t = E.columnar_gather(rng.sample(range(8), 8), 8, 97, geo)
        key = [rng.randrange(26) for _ in range(16)]
        for arith in K.ARITH_CELLS:
            assert K.ktr_encrypt_operational(pt, t, arith, key) == K.ktr_encrypt(pt, invert_perm(t), arith, key)


def test_geometry_pairs_are_mutual_inverses_so_both_directions_are_searched():
    rng = random.Random(3)
    for w in (4, 9, 13):
        seq = rng.sample(range(w), w)
        for a, b in (("read_cols_down", "fill_cols_down"), ("read_cols_up", "fill_cols_up")):
            assert E.columnar_gather(seq, w, 97, a) == invert_perm(E.columnar_gather(seq, w, 97, b))


def test_route_families_are_closed_under_inversion():
    for fam in K.PREREG["route_families"]:
        perms = {g for _n, g in K.route_family(fam)}
        assert all(tuple(invert_perm(list(g))) in perms for g in perms)


def test_k3_family_contains_k3_itself():
    """At L = 336 the K3-style family holds the gather that turns K3's plaintext into its ciphertext."""
    from kryptosbot.self_test import _PANELS
    k3 = _PANELS["k3"]
    fam = K.k3_double_rotations(len(k3.ciphertext))
    hits = [n for n, g in fam if "".join(k3.known_plaintext[i] for i in g) == k3.ciphertext]
    assert hits


def test_distinct_bound_values_and_no_survivor_below_it():
    assert {K.arith_label(a): K.distinct_bound(CT, a) for a in K.ARITH_CELLS}[K.arith_label(("AZ", "AZ", 1))] == 14
    for arith in (("AZ", "AZ", 1), ("KA", "KA", -1)):
        b = K.distinct_bound(CT, arith)
        for p in (b - 2, b - 1):
            res = K.columnar_search(CT, 6, "read_cols_down", arith, p)
            assert res.status == "complete" and res.no_typo_orders == 0
            assert not K.route_survivors(CT, K.route_family("e_typo_routes"), arith, p)


def test_classify_rules():
    k = {"status": "complete", "survivors": 2}
    z = {"status": "complete", "survivors": 0}
    assert K.classify(k, [z] * 20, False) == "DISCRIMINATING"
    assert K.classify(k, [z] * 19 + [{"status": "complete", "survivors": 1}], False) == "UNDERDETERMINED"
    assert K.classify(k, [z] * 19, False) == "NULL_INCOMPLETE"
    assert K.classify(k, [z] * 19 + [{"status": "capped", "survivors": 0}], False) == "NULL_INCOMPLETE"
    assert K.classify({"status": "capped", "survivors": 0}, [z] * 20, False) == "CAPPED_INCONCLUSIVE"
    assert K.classify(k, [z] * 20, True) == "BELOW_BOUND"
    assert K.classify(z, [], False) == "ELIMINATED"
    assert K.classify({"status": "saturated", "survivors": 10**6}, [], False) == "SATURATED"


def test_execute_checkpoints_resumes_and_truncates_a_partial_line(tmp_path):
    tasks = [K.Task("bench:3", "columnar", "4", geo, 0, (5, 6)) for geo in K.GEOMETRIES]
    uh = K.universe_hash(tasks)
    out = str(tmp_path / "run")
    done = K.execute(tasks, out, uh, 2, 1, "none", {"test": True})
    assert set(done) == {t.tid for t in tasks}
    ck = os.path.join(out, "checkpoint.jsonl")
    with open(ck, "a") as fh:
        fh.write('{"tid": "partial')  # an interrupted write
    assert set(K.load_checkpoint(ck, uh)) == {t.tid for t in tasks}
    with open(ck) as fh:
        assert fh.read().endswith("\n")
    again = K.execute(tasks, out, uh, 2, 1, "none", {"test": True})
    assert again.keys() == done.keys()
    with pytest.raises(SystemExit):
        K.load_checkpoint(ck, "not-the-hash")
