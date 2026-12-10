import tests.keydisc_util  # noqa: F401  (path setup)
from keydisc import prereg as P

def test_ka_tables():
    assert P.KA == "KRYPTOSABCDEFGHIJLMNQUVWXZ" and P.KA_IDX["K"] == 0 and len(P.KA_IDX) == 26

def test_dictionary_matches_frozen_hashes_and_sizes():
    D, M = P.build_dictionary()
    assert len(D) == P.PREREG["dictionary_size"] == 1018674
    assert len(M) == P.PREREG["motivated_size"] == 847
    assert {"KRYPTOS", "PALIMPSEST", "ABSCISSA"} <= M <= D

def test_w_table_matches_dictionary():
    D, _ = P.build_dictionary()
    from collections import Counter
    assert dict(Counter(len(w) for w in D)) == P.W_TABLE

def test_component_file_hashes():
    import os
    assert P.file_sha256(os.path.join(P.ROOT, "wordlists", "english.txt")) == P.PREREG["english_sha256"]
    assert P.file_sha256(os.path.join(P.ROOT, "data", "english_quadgrams.json")) == P.PREREG["quadgram_sha256"]

def test_prereg_hash_is_stable():
    assert P.prereg_hash() == P.prereg_hash() and len(P.prereg_hash()) == 64


def test_dictionary_hash_mismatch_raises_prereg_mismatch(monkeypatch):
    """Deferred T1-F4: an input that no longer matches its frozen hash raises PreregMismatch."""
    import pytest
    monkeypatch.setitem(P.PREREG, "dictionary_sha256", "0" * 64)
    with pytest.raises(P.PreregMismatch, match="dictionary_sha256"):
        P.build_dictionary()


def test_frozen_prereg_hash_is_the_committed_one():
    """FR-5: the PREREG block still hashes to the value committed at the pre-registration (50f60caf)."""
    assert P.prereg_hash() == P.FROZEN_PREREG_HASH
