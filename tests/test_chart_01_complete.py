"""Independent finite-universe checks for the complete composite search.

No K4 ciphertext or plaintext is used. The exhaustive oracle enumerates every
route and source binding and filters only after complete decryption.
"""
from __future__ import annotations

import importlib.util
import itertools
import json
from pathlib import Path
import subprocess
import sys

import pytest


ROOT = Path(__file__).resolve().parents[1]
AZ = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
KA = "KRYPTOSABCDEFGHIJLMNQUVWXZ"
ALPHABETS = {"AZ": AZ, "KA": KA}
VARIANTS = ("vig", "beau", "variant_beau")
ORDERS = ("transpose_outer", "substitution_outer")


@pytest.fixture(scope="module")
def engine():
    spec = importlib.util.spec_from_file_location(
        "chart_complete_under_test",
        ROOT / "scripts/running_key/e_chart_01_complete.py",
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def literal_transpose(text, width, column_order):
    rows = [list(text[i:i + width]) for i in range(0, len(text), width)]
    output = []
    for column in column_order:
        for row in rows:
            if column < len(row):
                output.append(row[column])
    return "".join(output)


def literal_untranspose(text, width, column_order):
    rows = [[None] * min(width, len(text) - start)
            for start in range(0, len(text), width)]
    incoming = iter(text)
    for column in column_order:
        for row in rows:
            if column < len(row):
                row[column] = next(incoming)
    assert next(incoming, None) is None
    return "".join("".join(row) for row in rows)


def literal_substitute(text, key, alphabet, variant):
    output = []
    for plain, key_letter in zip(text, key, strict=True):
        p = alphabet.index(plain)
        k = alphabet.index(key_letter)
        if variant == "vig":
            value = p + k
        elif variant == "beau":
            value = k - p
        elif variant == "variant_beau":
            value = p - k
        else:
            raise AssertionError(variant)
        output.append(alphabet[value % len(alphabet)])
    return "".join(output)


def literal_unsubstitute(text, key, alphabet, variant):
    # Invert the literal one-character encryption table. This oracle does not
    # copy the production decryption or crib-constraint formulas.
    inverses = {
        letter: {literal_substitute(p, letter, alphabet, variant): p
                 for p in alphabet}
        for letter in set(key)
    }
    return "".join(inverses[k][c] for c, k in zip(text, key, strict=True))


def literal_encrypt(plaintext, key, alphabet, variant, order, width, columns):
    if order == "transpose_outer":
        return literal_transpose(
            literal_substitute(plaintext, key, alphabet, variant), width, columns)
    return literal_substitute(
        literal_transpose(plaintext, width, columns), key, alphabet, variant)


def literal_decrypt(ciphertext, key, alphabet, variant, order, width, columns):
    if order == "transpose_outer":
        return literal_unsubstitute(
            literal_untranspose(ciphertext, width, columns), key, alphabet, variant)
    return literal_untranspose(
        literal_unsubstitute(ciphertext, key, alphabet, variant), width, columns)


def source_windows(sources, n):
    for name, source in sources.items():
        if len(source) < n:
            for start in range(len(source)):
                yield name, start, "".join(source[(start + i) % len(source)]
                                           for i in range(n))
        else:
            for start in range(len(source) - n + 1):
                yield name, start, source[start:start + n]


def oracle(ciphertext, cribs, sources, width, alphabets=ALPHABETS,
           variants=VARIANTS, orders=ORDERS):
    expected = set()
    for source, offset, key in source_windows(sources, len(ciphertext)):
        for alphabet_name, alphabet in alphabets.items():
            for variant, order, columns in itertools.product(
                    variants, orders, itertools.permutations(range(width))):
                plaintext = literal_decrypt(
                    ciphertext, key, alphabet, variant, order, width, columns)
                if all(plaintext[i] == letter for i, letter in cribs.items()):
                    expected.add((plaintext, alphabet_name, variant, order,
                                  key, columns, source, offset))
    return expected


def expanded_candidates(result):
    return {
        (candidate["plaintext"], candidate["alphabet"], candidate["variant"],
         candidate["order"], candidate["key"], tuple(candidate["column_order"]),
         binding["source"], binding["offset"])
        for candidate in result["candidates"]
        for binding in candidate["bindings"]
    }


@pytest.mark.parametrize("variant,expected", [
    ("vig", "BY"), ("beau", "BA"), ("variant_beau", "ZA")])
def test_literal_sign_convention_is_pinned_by_hand(variant, expected):
    assert literal_substitute("AZ", "BZ", AZ, variant) == expected


@pytest.mark.parametrize("width", [3, 4])
@pytest.mark.parametrize("alphabet_name,variant,order",
                         itertools.product(ALPHABETS, VARIANTS, ORDERS))
def test_all_bindings_equal_unpruned_exhaustive_oracle(
        engine, width, alphabet_name, variant, order):
    plaintext = "THELAMPSHONEL"
    sources = {"short": "KITE", "cyclic_alias": "ITEK",
               "long": "RIVERSFLOWPASTQUIETHOMES"}
    key = "".join(sources["short"][(2 + i) % 4]
                  for i in range(len(plaintext)))
    columns = tuple(reversed(range(width)))
    ciphertext = literal_encrypt(
        plaintext, key, ALPHABETS[alphabet_name], variant, order, width, columns)
    cribs = {0: plaintext[0], 2: plaintext[2], 12: plaintext[12]}
    expected = oracle(ciphertext, cribs, sources, width)
    observed = engine.search(ciphertext, cribs, sources, width=width)
    assert expanded_candidates(observed) == expected
    planted = (plaintext, alphabet_name, variant, order, key, columns, "short", 2)
    assert planted in expected
    unique_streams = {entry[2] for entry in source_windows(sources, len(plaintext))}
    assert observed["stream_count"] == len(unique_streams)
    for candidate in observed["candidates"]:
        assert literal_encrypt(
            candidate["plaintext"], candidate["key"],
            ALPHABETS[candidate["alphabet"]], candidate["variant"],
            candidate["order"], width, candidate["column_order"]) == ciphertext


def test_long_source_final_window_and_exact_length_are_not_skipped(engine):
    plaintext = "WEWAITUNTILDAWN"
    source = "THENLIGHTTHELAMPS"
    offset = len(source) - len(plaintext)
    key = source[offset:]
    columns = (2, 0, 3, 1)
    ciphertext = literal_encrypt(
        plaintext, key, KA, "beau", "substitution_outer", 4, columns)
    sources = {"long": source, "exact": key}
    result = engine.search(ciphertext, dict(enumerate(plaintext)), sources, width=4)
    flattened = expanded_candidates(result)
    for name, start in (("long", offset), ("exact", 0)):
        assert (plaintext, "KA", "beau", "substitution_outer", key,
                columns, name, start) in flattened


def test_previous_direct_score_pruning_counterexample_is_recovered(engine):
    fixture = json.loads((ROOT / "tests/fixtures/chart01_pruning_counterexample.json").read_text())
    plaintext = fixture["plaintext"]
    source = fixture["source"]
    offset = fixture["true_offset"]
    key = source[offset:offset + len(plaintext)]
    columns = tuple(fixture["column_order"])
    assert literal_encrypt(plaintext, key, AZ, "vig", "transpose_outer", 8,
                           columns) == fixture["ciphertext"]
    cribs = {i: plaintext[i] for i in fixture["crib_positions_zero_based"]}
    # Replay the old per-source/variant rule independently, before asking the
    # actual complete solver to recover the omitted binding.
    scores = []
    for _, _, window in source_windows({"regression": source}, len(plaintext)):
        wrong_intermediate = literal_unsubstitute(fixture["ciphertext"], window, AZ, "vig")
        scores.append(sum(wrong_intermediate[i] == c for i, c in cribs.items()))
    assert scores.index(max(scores)) == 20
    assert scores[offset] == 1 < max(scores)
    result = engine.search(fixture["ciphertext"], cribs, {"regression": source},
                           width=8, alphabets={"AZ": AZ}, variants=("vig",),
                           orders=("transpose_outer",))
    assert (plaintext, "AZ", "vig", "transpose_outer", key, columns,
            "regression", offset) in expanded_candidates(result)


def test_timeout_is_inconclusive_not_empty_complete(engine, monkeypatch):
    ticks = iter([0.0, 2.0])
    monkeypatch.setattr(engine.time, "monotonic", lambda: next(ticks, 2.0))
    result = engine.search("ABCD", {0: "A"}, {"source": "KEY"}, width=2,
                           timeout_seconds=1.0)
    assert result["status"] == "INCONCLUSIVE"
    assert result["limit_reason"] == "timeout"
    assert result["counts"]["cells_completed"] < result["expected_cells"]


def test_candidate_limit_preserves_partial_candidates_and_status(engine):
    result = engine.search("A" * 9, {0: "A"}, {"source": "A"}, width=3,
                           max_candidates=1)
    assert result["status"] == "INCONCLUSIVE"
    assert result["limit_reason"] == "candidate_limit"
    assert len(result["candidates"]) == 1
    assert result["candidates"][0]["plaintext"] == "A" * 9


def test_exactly_filled_candidate_limit_can_still_be_complete(engine):
    result = engine.search("A", {0: "A"}, {"source": "A"}, width=1,
                           alphabets={"AZ": AZ}, variants=("vig",),
                           orders=("transpose_outer",), max_candidates=1)
    assert result["status"] == "COMPLETE"
    assert len(result["candidates"]) == 1


@pytest.mark.parametrize("changes", [
    {"ciphertext": ""}, {"ciphertext": "ABC!"}, {"ciphertext": "abcd"},
    {"sources": {}}, {"sources": {"bad": ""}},
    {"sources": {"bad": "AB C"}}, {"sources": {"bad": "abc"}},
    {"width": 0}, {"width": 5}, {"width": True}, {"width": 2.5},
    {"cribs": {}}, {"cribs": {-1: "A"}}, {"cribs": {4: "A"}},
    {"cribs": {True: "A"}}, {"cribs": {1.0: "A"}},
    {"cribs": {0: "AA"}}, {"cribs": {0: "a"}},
    {"cribs": {0: "?"}},
    {"alphabets": {}}, {"alphabets": {"bad": AZ[:-1]}},
    {"alphabets": {"bad": AZ[:-1] + "A"}},
    {"alphabets": {"bad": AZ[:-1] + "?"}},
    {"variants": ()}, {"variants": ("unknown",)},
    {"orders": ()}, {"orders": ("unknown",)},
    {"timeout_seconds": 0}, {"timeout_seconds": float("nan")},
    {"timeout_seconds": float("inf")}, {"max_candidates": 0},
])
def test_invalid_inputs_fail_closed(engine, changes):
    kwargs = dict(ciphertext="ABCD", cribs={0: "A"}, sources={"source": "KEY"},
                  width=2)
    kwargs.update(changes)
    with pytest.raises((TypeError, ValueError)):
        engine.search(**kwargs)


@pytest.mark.parametrize("payload", [
    '{"ciphertext":"ABCD","cribs":{"0":"A","0":"B"},"sources":{"sample":"KEY"},"width":2}',
    '{"ciphertext":"ABCD","cribs":{"0":"A"},"sources":{"sample":"KEY","sample":"PAD"},"width":2}',
])
def test_cli_rejects_duplicate_json_keys(tmp_path, payload):
    request, output = tmp_path / "request.json", tmp_path / "result.json"
    request.write_text(payload)
    done = subprocess.run(
        [sys.executable, str(ROOT / "scripts/running_key/e_chart_01_complete.py"),
         "--input", str(request), "--output", str(output)],
        text=True, capture_output=True, timeout=10)
    assert done.returncode != 0
    assert "duplicate JSON key" in done.stderr
    assert not output.exists()


@pytest.mark.parametrize("script", ["e_chart_01_complete.py", "e_chart_01_running_key.py"])
def test_cli_preserves_existing_output(tmp_path, script):
    request, output = tmp_path / "request.json", tmp_path / "result.json"
    request.write_text(json.dumps({"ciphertext": "ABCD", "cribs": {"0": "A"},
                                   "sources": {"sample": "KEY"}, "width": 2}))
    original = b"existing audit record\n"
    output.write_bytes(original)
    done = subprocess.run(
        [sys.executable, str(ROOT / "scripts/running_key" / script),
         "--input", str(request), "--output", str(output)],
        text=True, capture_output=True, timeout=10)
    assert done.returncode != 0
    assert "already exists" in done.stderr
    assert output.read_bytes() == original


def test_legacy_entry_point_dispatches_same_explicit_complete_search(tmp_path):
    request = tmp_path / "request.json"
    request.write_text(json.dumps({"ciphertext": "AAAA", "cribs": {"0": "A"},
                                   "sources": {"sample": "A"}, "width": 2,
                                   "alphabets": {"AZ": AZ}, "variants": ["vig"],
                                   "orders": ["transpose_outer"]}))
    results = []
    for script in ("e_chart_01_complete.py", "e_chart_01_running_key.py"):
        output = tmp_path / f"{script}.json"
        done = subprocess.run(
            [sys.executable, str(ROOT / "scripts/running_key" / script),
             "--input", str(request), "--output", str(output)],
            text=True, capture_output=True, timeout=10)
        assert done.returncode == 0, done.stderr
        result = json.loads(output.read_text())
        assert result["status"] == "COMPLETE"
        assert len(result["candidates"]) == 2
        result.pop("elapsed_seconds")
        results.append(result)
    assert results[0] == results[1]
