"""Tests for swing_k1_corpus."""
from pathlib import Path

import pytest


# The Tier A manifest lists sources under reference/, which is gitignored and
# local-only by the repository's transparency doctrine. Three of them are
# permanently unavailable even here, and ALL of them are absent in a fresh
# public checkout. These tests exercise loader mechanics, not corpus
# completeness, so they opt into a partial corpus explicitly. The strict
# default is covered separately by the policy tests at the bottom of this file.


def test_load_tier_a_returns_entries():
    from kryptosbot.swing_k1_corpus import load_tier_a
    corpus = load_tier_a(allow_partial=True)
    assert len(corpus.entries) >= 3  # at least K1, K2, K3 inline
    ids = {e.id for e in corpus.entries}
    assert "k1_plaintext" in ids
    assert "k2_plaintext" in ids
    assert "k3_plaintext" in ids


def test_inline_plaintext_hashes_resolved():
    from kryptosbot.swing_k1_corpus import load_tier_a
    corpus = load_tier_a(allow_partial=True)
    k1 = next(e for e in corpus.entries if e.id == "k1_plaintext")
    # Hash is computed at load, not the placeholder string.
    assert k1.sha256 != "COMPUTE_AT_LOAD_TIME"
    assert len(k1.sha256) == 64
    assert all(c in "0123456789abcdef" for c in k1.sha256)


def test_file_entry_hash_matches_disk():
    import hashlib
    from kryptosbot.swing_k1_corpus import load_tier_a
    REPO_ROOT = Path(__file__).resolve().parent.parent  # tests/.. = repo root
    corpus = load_tier_a(allow_partial=True)
    for entry in corpus.entries:
        if entry.kind == "file":
            with open(REPO_ROOT / entry.path, "rb") as f:
                expected = hashlib.sha256(f.read()).hexdigest()
            assert entry.sha256 == expected, f"hash mismatch for {entry.path}"


def test_corpus_hash_stable():
    from kryptosbot.swing_k1_corpus import load_tier_a
    a1 = load_tier_a(allow_partial=True)
    a2 = load_tier_a(allow_partial=True)
    assert a1.manifest_hash == a2.manifest_hash


def test_tier_b_empty_in_phase_a():
    from kryptosbot.swing_k1_corpus import load_tier_b
    corpus = load_tier_b(allow_partial=True)
    assert list(corpus.entries) == []


def test_uppercase_normalized_text():
    """All entries expose .text() as uppercase A..Z only, for slide-scan."""
    from kryptosbot.swing_k1_corpus import load_tier_a
    for entry in load_tier_a(allow_partial=True).entries:
        t = entry.text()
        assert isinstance(t, str)
        assert all(c.isalpha() and c == c.upper() for c in t)


# ── Availability policy ──────────────────────────────────────────────────────
# These texts are running-key SOURCES, so which of them load *is* the search
# space. A partial corpus must never be mistaken for the manifested one.


def test_strict_load_refuses_partial_corpus():
    """The default load refuses a corpus that is not the one the manifest describes."""
    from kryptosbot.swing_k1_corpus import CorpusUnavailable, load_tier_a
    try:
        corpus = load_tier_a()
    except CorpusUnavailable as exc:
        assert exc.unavailable, "exception must name the entries at fault"
        for entry in exc.unavailable:
            assert entry.reason in {"absent", "hash_mismatch"}
            assert entry.id and entry.path
        return
    # Fully intact corpus (all reference/ sources present and matching) is the
    # other legal outcome; then there is nothing to refuse.
    assert not corpus.missing
    assert not corpus.is_partial


def test_partial_load_reports_what_is_missing():
    from kryptosbot.swing_k1_corpus import load_tier_a
    corpus = load_tier_a(allow_partial=True)
    assert corpus.is_partial == bool(corpus.missing)
    for entry in corpus.missing:
        assert entry.id not in {e.id for e in corpus.entries}


def test_partial_corpus_has_distinct_identity():
    """A partial corpus must not share manifest_hash with the intact one."""
    from kryptosbot.swing_k1_corpus import load_tier_a
    corpus = load_tier_a(allow_partial=True)
    if not corpus.missing:
        pytest.skip("Tier A corpus is fully intact here; nothing to distinguish")
    import hashlib
    from kryptosbot.swing_k1_corpus import TIER_A_PATH
    raw_hash = hashlib.sha256(TIER_A_PATH.read_bytes()).hexdigest()
    assert corpus.manifest_hash != raw_hash, (
        "a partial corpus reusing the manifest hash would let a null result "
        "over a smaller search space be reported as a full-corpus result"
    )
