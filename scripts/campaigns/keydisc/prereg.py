"""Frozen E-KEYDISC-01 constants (spec section 12). Changing any value is a pre-registration deviation."""
from __future__ import annotations

import hashlib
import json
import os
import re
from typing import Iterable

ROOT = os.path.dirname(os.path.abspath(__file__))
while not os.path.exists(os.path.join(ROOT, "src")):
    ROOT = os.path.dirname(ROOT)

KA = "KRYPTOSABCDEFGHIJLMNQUVWXZ"
KA_IDX = {c: i for i, c in enumerate(KA)}
MOD = 26

LORE_WORDS = ("LODESTONE", "MERIDIAN", "LATITUDE", "LONGITUDE", "MAGNETIC", "COMPASS",
              "SHADOW", "LUCID", "NUANCE", "IQLUSION", "UNDERGROUND", "PALIMPSEST",
              "ABSCISSA", "GIRASOL", "INVISIBLE", "ILLUSION")
K123_KEYS = ("KRYPTOS", "PALIMPSEST", "ABSCISSA")

W_TABLE = {3: 7825, 4: 21446, 5: 41309, 6: 74209, 7: 106586, 8: 128736, 9: 135880,
           10: 127664, 11: 106971, 12: 83888, 13: 62310, 14: 44551, 15: 30469, 16: 19678,
           17: 12445, 18: 7450, 19: 4419, 20: 2545, 21: 168, 22: 74, 23: 31, 24: 12, 25: 8}

PREREG = {
    "campaign": "E-KEYDISC-01",
    "spec": "docs/campaigns/key_discovery_algebraic_design_2026_09_27.md",
    "L": 97,
    "n_cribs": 24,
    "one_layer_periods": list(range(3, 26)),
    "two_layer_periods": list(range(3, 16)),
    "f1_widths": [2, 96],
    "f1k_widths": [2, 7],
    "f2_all_order_widths": [2, 10],
    "f2_dict_order_widths": [11, 20],
    "f2d_chunk": 2000,
    "rotations": True,
    "null_shuffles": 20,
    "canary_fraction": 0.05,
    "canary_seed": 20260927,
    "key_identified_max_espur": 0.01,
    "consistency_config_flag": 1e-3,
    "poisson_quantile": 0.999,
    "e_total_not_chance": 1e-6,
    "examples_per_cell": 200,
    "language_floor": -5.40,
    "bench_seed": 1000003,
    "dictionary_sha256": "281af278ca1d71f3ce9500426b26c19d152a14852ad17649c540f0df26e6872e",
    "dictionary_size": 1018674,
    "motivated_sha256": "8504d88c01e0696011374070fb2e4d11acab0df7d75df1b62e497aaf3cfb7591",
    "motivated_size": 847,
    "english_sha256": "6e21129efbbfce674fa68e463d92765c3b4ddff5cd2d8bd015fbfc0b8784a30b",
    "thematic_v1_sha256": "9530a475b5497dfe68931a7be4d4f1a1865267050778327fe1dad8a998e6305a",
    "thematic_v2_sha256": "8a31fbd5a484a681f87d048fa6cbbcd3afb6b7d02aa85eaf5400db216ef03b9b",
    "g6_ledger": "results/e_seethrough_beaufort_ka_columnar_01/arith_control_ledger.csv",
    "g6_ledger_sha256": "258af3b1d2f57989c298a48008ee32c3867181d32d85a63cd7a7d1b5b886fbcc",
    "quadgram_sha256": "fcd82bc26db56042fa1f69899030d99431f33509892f166f37f11d0061ed5372",
    "k1_gate_positions": list(range(21, 34)) + list(range(40, 51)),
    "k2_gate_positions": list(range(21, 34)) + list(range(63, 74)),
}


# FR-5: the prereg_hash() of the PREREG block as committed in the pre-registration commit 50f60caf.
# A new constant, not a PREREG value: run_phase refuses a run whose PREREG no longer hashes to it.
FROZEN_PREREG_HASH = "2d84125e041fd192eb26bb8d67636b038a819f2b0d58f9420a6abcae22e06820"
QUADGRAM_PATH = os.path.join("data", "english_quadgrams.json")


class PreregMismatch(RuntimeError):
    """A frozen input does not match the pre-registration."""


_TOKEN = re.compile(r"^[A-Z]{3,25}$")


def file_sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_wordlist(path: str, strip_comments: bool) -> set[str]:
    out: set[str] = set()
    with open(path, encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            text = line.split("#", 1)[0] if strip_comments else line
            for tok in re.split(r"[\s,]+", text.strip().upper()):
                if _TOKEN.match(tok):
                    out.add(tok)
    return out


def _serialize(words: Iterable[str]) -> bytes:
    return "\n".join(sorted(set(words))).encode()


def build_dictionary(root: str = ROOT) -> tuple[frozenset[str], frozenset[str]]:
    """Assemble D and M by the spec section 12 rule and verify both hashes."""
    wl = os.path.join(root, "wordlists")
    english = parse_wordlist(os.path.join(wl, "english.txt"), strip_comments=False)
    v1 = parse_wordlist(os.path.join(wl, "thematic_keywords.txt"), strip_comments=True)
    v2 = parse_wordlist(os.path.join(wl, "thematic_keywords_v2.txt"), strip_comments=True)
    motivated = v1 | v2 | set(LORE_WORDS) | set(K123_KEYS)
    full = english | motivated
    for key, words in (("dictionary_sha256", full), ("motivated_sha256", motivated)):
        got = hashlib.sha256(_serialize(words)).hexdigest()
        if got != PREREG[key]:
            raise PreregMismatch(f"{key}: {got} != {PREREG[key]}")
    return frozenset(full), frozenset(motivated)


def prereg_hash() -> str:
    return hashlib.sha256(json.dumps(PREREG, sort_keys=True).encode()).hexdigest()


def verify_frozen_inputs(language_floor_applied: float, root: str = ROOT) -> list[str]:
    """Every frozen run-time input that does not match the pre-registration (FR-5, spec section 11).

    Checks the PREREG block against the committed hash, the quadgram table, the floor the language
    gate actually applies (`language_floor_applied`, read from the typo engine by the caller), and
    the G6 reference ledger. Returns readable mismatch strings; empty means every input matches."""
    bad: list[str] = []
    got = prereg_hash()
    if got != FROZEN_PREREG_HASH:
        bad.append(f"prereg_hash {got} != committed {FROZEN_PREREG_HASH}")
    qg_path = os.path.join(root, QUADGRAM_PATH)
    qg = file_sha256(qg_path) if os.path.exists(qg_path) else "missing"
    if qg != PREREG["quadgram_sha256"]:
        bad.append(f"quadgram table sha256 {qg} != {PREREG['quadgram_sha256']}")
    if language_floor_applied != PREREG["language_floor"]:
        bad.append(f"language gate applies floor {language_floor_applied} != "
                   f"PREREG language_floor {PREREG['language_floor']}")
    g6 = os.path.join(root, PREREG["g6_ledger"])
    g6_sha = file_sha256(g6) if os.path.exists(g6) else "missing"
    if g6_sha != PREREG["g6_ledger_sha256"]:
        bad.append(f"G6 ledger sha256 {g6_sha} != {PREREG['g6_ledger_sha256']}")
    return bad
