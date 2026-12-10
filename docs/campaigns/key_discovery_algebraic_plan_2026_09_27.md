# E-KEYDISC-01 Key Discovery Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build and run a pre-registered campaign that solves K4's Quagmire III keyword(s) algebraically from the 24 cribs across K3-style and keyed-columnar transpositions, and screens them against a frozen dictionary.

**Architecture:**
- A small package `scripts/campaigns/keydisc/` holds focused modules: frozen constants, the cipher model, transposition families, an independent verification path, an exact Z/26 solver, an indexed dictionary screen, labels and statistics, a sweep, and a parallel runner.
- A thin CLI script `scripts/campaigns/f_key_discovery_algebraic_v1.py` wires them together.
- Every gate (G1-G8) runs through the same `run_sweep` entry point used on K4.

**Tech stack:** Python 3.12 (repo venv), stdlib plus numpy 2.4.3 (bitset construction only), pytest (with pytest-xdist available), the kryptos kernel (`PYTHONPATH=src`), and the typo engine's `columnar_gather`.

**Spec:** `docs/campaigns/key_discovery_algebraic_design_2026_09_27.md` (v2, commit 2bcfe8e3). Executors read the spec and this plan together.

## Global Constraints

- Every python command runs from `/home/cpatrick/kryptos` with `PYTHONPATH=src`.
- Never hardcode CT, cribs or K1-K3 texts:
  - import `CT` and `CRIB_DICT` from `kryptos.kernel.constants`;
  - load K1-K3 from `kryptosbot/panel_cribs.py` (`_K1_CT`, `_K1_PT`, `_K2_CT`, `_K2_PT`, `_K3_CT`, `_K3_PT`) via importlib.
- The frozen `BEAN_*` sets are never used anywhere (transposed frames).
- KA = `KRYPTOSABCDEFGHIJLMNQUVWXZ`. Quagmire III: `c = p + KA(key letter) - KA(indicator) (mod 26)`. The indicator sum T is the only identifiable offset.
- L = 97. Cribs: CRIB_DICT, positions 21-33 and 63-73 (0-indexed).
- Periods: one layer 3..25. Two layers 3..15 each; same placement p1 <= p2 (equal and divisor pairs included); split placements take every (p1, p2).
- Placements: `before`, `between` (F1u/F1k only), `after`. Layer 1 is the earlier placement in the pipeline. For F0, `before` stands for the direct frame.
- Dictionary D: 1,018,674 words, sha256 `281af278ca1d71f3ce9500426b26c19d152a14852ad17649c540f0df26e6872e`. M (PRIMARY tier): 847 words, sha256 `8504d88c01e0696011374070fb2e4d11acab0df7d75df1b62e497aaf3cfb7591`.
- Language gate: `e_typo_matrix_transposition_01.language_gate`, floor -5.40; quadgram table sha256 `fcd82bc26db56042fa1f69899030d99431f33509892f166f37f11d0061ed5372`.
- Null: 20 shuffles (seeds 0-19, `random.Random(seed).shuffle(list(CT))`). A null survivor or any verification failure HALTS the phase.
- Org-policy CLI flags: `--workers`, `--batch-size`, `--affinity {auto,none,pin}`, `--benchmark`, `--profile`.
- Git work stays on branch `ctf-paradigm-local` and is committed per task; never push.
- No real-K4 contact before Task 13 commits the pre-registration.
- A long typo campaign (launcher PID 1018361) may still be running. Never touch it. Tests use at most 4 workers.

## Review Focus

1. **Weakly constrained two-layer systems with many components (C >= 5).** The screen must still return the exact tuple set, never a truncated one (no caps exist). Test in Task 6: `test_screen_two_many_components_equals_naive`.
2. **A layer whose cribs touch only one residue.** Every word matches. The survivor must be labelled `CONFIG_CONSISTENT_KEY_UNDERDETERMINED`, never `KEY_IDENTIFIED`, and nothing may crash. Test in Task 7: `test_single_residue_layer_is_underdetermined`.
3. **Periods with no words of that length in the active dictionary** (sub-dictionaries in gates; D has only 8 words of length 25). The screen returns an empty list, not a KeyError. Test in Task 6: `test_screen_missing_length_returns_empty`.
4. **Interrupted run with a torn last checkpoint line.** Resume must repair the tail and skip completed blocks, with identical final results. Test in Task 11: `test_resume_repairs_torn_checkpoint`.
5. **A null survivor or a verification failure mid-phase.** The phase must halt, still write its outputs, and stamp `HALTED_FOR_AUDIT`. Test in Task 11: `test_null_survivor_halts_phase`.

---

## File Structure

| File | Responsibility |
|---|---|
| `scripts/campaigns/keydisc/__init__.py` | package marker, version |
| `scripts/campaigns/keydisc/prereg.py` | frozen PREREG, KA tables, dictionary assembly and hash checks |
| `scripts/campaigns/keydisc/cipher.py` | `Layer`, additive model encrypt/decrypt for any transposition and placement |
| `scripts/campaigns/keydisc/transpo.py` | stage maps, families F0/F1s/F1u/F1k/F2A/F2D, crib dedupe key |
| `scripts/campaigns/keydisc/verify_path.py` | independent map rebuild (no `columnar_gather`), `verify_survivor` |
| `scripts/campaigns/keydisc/solver.py` | `build_equations`, `solve_one`, `solve_two` (exact Z/26 union-find) |
| `scripts/campaigns/keydisc/screen.py` | `DictIndex` (pair-difference bitsets), `screen_one`, `screen_two`, naive screens |
| `scripts/campaigns/keydisc/labels.py` | E_spur, tier, phase, key identification, consistency significance |
| `scripts/campaigns/keydisc/stats.py` | expected-false identity, Poisson bounds, null status, canary sample |
| `scripts/campaigns/keydisc/sweep.py` | `Universe`, `systems_for`, `cell_id`, `run_sweep` |
| `scripts/campaigns/keydisc/runner.py` | blocks per phase, pool execution, checkpoint/resume, merge, null phase, halts, outputs, G6 check |
| `scripts/campaigns/f_key_discovery_algebraic_v1.py` | CLI, header, `attack()`, self-test, plan, benchmark, profile |
| `tests/test_keydisc_*.py` | one test file per module plus gates |
| `tests/keydisc_util.py` | shared test helpers (sys.path setup, K1-K3 loader, small dictionaries) |

---

### Task 1: Package scaffold and frozen pre-registration constants

**Files:**
- Create: `scripts/campaigns/keydisc/__init__.py`, `scripts/campaigns/keydisc/prereg.py`, `tests/keydisc_util.py`
- Test: `tests/test_keydisc_prereg.py`

**Interfaces:**
- Produces: `ROOT: str`, `KA: str`, `KA_IDX: dict[str,int]`, `MOD = 26`, `PREREG: dict`, `W_TABLE: dict[int,int]`, `LORE_WORDS`, `K123_KEYS`, `class PreregMismatch(RuntimeError)`, `parse_wordlist(path, strip_comments) -> set[str]`, `build_dictionary(root=ROOT) -> tuple[frozenset[str], frozenset[str]]` (D, M), `file_sha256(path) -> str`, `prereg_hash() -> str`.
- Test helper: `tests/keydisc_util.py` provides `load_panel()` (the K1-K3 module), `small_words(lengths, per_len, must=()) -> list[str]`.

- [ ] **Step 1: Write the failing test**

```python
# tests/keydisc_util.py
import importlib.util, os, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for p in (os.path.join(ROOT, "src"), os.path.join(ROOT, "scripts", "campaigns")):
    if p not in sys.path:
        sys.path.insert(0, p)

def load_panel():
    name = "panel_cribs"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, "kryptosbot", "panel_cribs.py"))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod

def small_words(lengths, per_len, must=()):
    """Deterministic sub-dictionary: the first `per_len` words of each length in sorted D, plus `must`."""
    from keydisc.prereg import build_dictionary
    D, _ = build_dictionary()
    out = set(must)
    for p in lengths:
        out.update(sorted(w for w in D if len(w) == p)[:per_len])
    return sorted(out)
```

```python
# tests/test_keydisc_prereg.py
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
```

For `import tests.keydisc_util` to work, `tests/` must be importable. If `tests/__init__.py` does not exist, use `import keydisc_util` and add `sys.path.insert(0, os.path.dirname(__file__))` at the top of each test file instead. Check with `ls tests/__init__.py` and use the same form in every test file of this plan.

- [ ] **Step 2: Run to verify it fails**

Run: `PYTHONPATH=src pytest tests/test_keydisc_prereg.py -q`
Expected: FAIL with `ModuleNotFoundError: No module named 'keydisc'`.

- [ ] **Step 3: Implement**

```python
# scripts/campaigns/keydisc/__init__.py
"""E-KEYDISC-01: crib-algebraic key discovery (spec: docs/campaigns/key_discovery_algebraic_design_2026_09_27.md)."""
__version__ = "1.0.0"
```

```python
# scripts/campaigns/keydisc/prereg.py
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
```

- [ ] **Step 4: Run to verify it passes**

Run: `PYTHONPATH=src pytest tests/test_keydisc_prereg.py -q`
Expected: 5 passed.

- [ ] **Step 5: Commit**

```bash
git add scripts/campaigns/keydisc/__init__.py scripts/campaigns/keydisc/prereg.py tests/keydisc_util.py tests/test_keydisc_prereg.py
git commit -m "feat(keydisc): frozen pre-registration constants and dictionary assembly"
```

---

### Task 2: Additive cipher model (known-answer K1/K2)

**Files:**
- Create: `scripts/campaigns/keydisc/cipher.py`
- Test: `tests/test_keydisc_cipher.py`

**Interfaces:**
- Consumes: `KA`, `KA_IDX`, `MOD` (Task 1).
- Produces:
  - `PLACEMENTS = ("before","between","after")`;
  - `@dataclass(frozen=True) Layer(word: str, placement: str, phase: int = 0, indicator: str = "K")`;
  - `index_maps(L, j, j1) -> dict[str, Sequence[int]]`;
  - `total_shift(q, layers, maps) -> int`;
  - `encrypt_model(pt, j, j1, layers) -> str`;
  - `decrypt_model(ct, j, j1, layers) -> str`.
  A map j is a scatter map (plaintext position q goes to output position j[q]).

- [ ] **Step 1: Write the failing test**

```python
# tests/test_keydisc_cipher.py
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
```

- [ ] **Step 2: Run to verify it fails**

Run: `PYTHONPATH=src pytest tests/test_keydisc_cipher.py -q`
Expected: FAIL (`ModuleNotFoundError: keydisc.cipher`).

- [ ] **Step 3: Implement**

```python
# scripts/campaigns/keydisc/cipher.py
"""Additive Quagmire III (KA/KA) model for any transposition and placement (spec section 4).

For plaintext position q, layer i contributes KA(word[(x_i(q) + phase) % p]) - KA(indicator),
where x_i is the key index given by its placement:
- before: q;
- between: j1[q];
- after: j[q].
Output: out[j[q]] = KA[KA(pt[q]) + sum of the layers' contributions].
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping, Optional, Sequence

from keydisc.prereg import KA, KA_IDX, MOD

PLACEMENTS = ("before", "between", "after")


@dataclass(frozen=True)
class Layer:
    word: str
    placement: str
    phase: int = 0
    indicator: str = "K"


def index_maps(L: int, j: Sequence[int], j1: Optional[Sequence[int]]) -> dict[str, Sequence[int]]:
    maps: dict[str, Sequence[int]] = {"before": range(L), "after": j}
    if j1 is not None:
        maps["between"] = j1
    return maps


def total_shift(q: int, layers: Sequence[Layer], maps: Mapping[str, Sequence[int]]) -> int:
    s = 0
    for lay in layers:
        x = maps[lay.placement][q]
        s += KA_IDX[lay.word[(x + lay.phase) % len(lay.word)]] - KA_IDX[lay.indicator]
    return s % MOD


def encrypt_model(pt: str, j: Sequence[int], j1: Optional[Sequence[int]], layers: Sequence[Layer]) -> str:
    L = len(pt)
    maps = index_maps(L, j, j1)
    out = [""] * L
    for q in range(L):
        out[j[q]] = KA[(KA_IDX[pt[q]] + total_shift(q, layers, maps)) % MOD]
    return "".join(out)


def decrypt_model(ct: str, j: Sequence[int], j1: Optional[Sequence[int]], layers: Sequence[Layer]) -> str:
    L = len(ct)
    maps = index_maps(L, j, j1)
    return "".join(KA[(KA_IDX[ct[j[q]]] - total_shift(q, layers, maps)) % MOD] for q in range(L))
```

- [ ] **Step 4: Run to verify it passes**

Run: `PYTHONPATH=src pytest tests/test_keydisc_cipher.py -q`
Expected: 3 passed.

- [ ] **Step 5: Commit**

```bash
git add scripts/campaigns/keydisc/cipher.py tests/test_keydisc_cipher.py
git commit -m "feat(keydisc): additive Quagmire III model with K1/K2 known-answer tests"
```

---

### Task 3: Transposition families (K3 gate G3, order inversion G8a)

**Files:**
- Create: `scripts/campaigns/keydisc/transpo.py`
- Test: `tests/test_keydisc_transpo.py`

**Interfaces:**
- Consumes: `ROOT` (Task 1). Kernel: `invert_perm`, `keyword_to_order`, `columnar_perm`. Typo engine: `columnar_gather(seq, w, L, geometry)`.
- Produces:
  - `typo_engine()`;
  - `F2_GEOMETRIES`, `ORDERS = ("identity","reversed")`, `DIRECTIONS = ("down","up")`;
  - `@dataclass(frozen=True) Trans(family: str, params: tuple, j: tuple[int,...], j1: tuple[int,...] | None = None)`;
  - `seq_for(order, w) -> list[int]`, `stage_map(w, order, direction, L) -> tuple[int,...]`, `compose(j1, j2) -> tuple[int,...]`;
  - `dict_order_seq(word, w) -> list[int]`;
  - `iter_f0(L)`, `iter_f1s(L, widths)`, `iter_f1u_block(L, w1, widths2)`, `iter_f1k_block(L, w1, d1, o1_index, w2, d2)`, `iter_f2a_block(L, w, geometry, prefix)`, `f2d_unique_orders(words, w) -> list[tuple[tuple[int,...], str]]`, `iter_f2d_block(L, w, geometry, orders)`;
  - `crib_key(t, crib_positions) -> tuple`.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_keydisc_transpo.py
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
    L, cps = 97, sorted(range(21, 34)) + list(range(63, 74))
    a = next(iter(T.iter_f1u_block(L, 5, (7,))))
    assert T.crib_key(a, cps)[1] is not None
```

- [ ] **Step 2: Run to verify it fails**

Run: `PYTHONPATH=src pytest tests/test_keydisc_transpo.py -q`
Expected: FAIL (`ModuleNotFoundError: keydisc.transpo`).

- [ ] **Step 3: Implement**

```python
# scripts/campaigns/keydisc/transpo.py
"""Transposition families (spec section 4.2). Every map is a SCATTER map: plaintext position q goes to output j[q].

Stages use the typo engine's columnar_gather with read_cols geometries; gate G3 verifies the scatter reading on K3.
"""
from __future__ import annotations

import importlib.util
import itertools
import os
import sys
from dataclasses import dataclass
from functools import lru_cache
from typing import Iterable, Iterator, Optional, Sequence

from kryptos.kernel.transforms.transposition import invert_perm, keyword_to_order

from keydisc.prereg import ROOT

F2_GEOMETRIES = ("read_cols_down", "read_cols_up", "fill_cols_down", "fill_cols_up")
ORDERS = ("identity", "reversed")
DIRECTIONS = ("down", "up")


@lru_cache(maxsize=1)
def typo_engine():
    name = "e_typo_matrix_transposition_01"
    if name in sys.modules:
        return sys.modules[name]
    path = os.path.join(ROOT, "scripts", "transposition", name + ".py")
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


@dataclass(frozen=True)
class Trans:
    family: str
    params: tuple
    j: tuple
    j1: Optional[tuple] = None


def seq_for(order, w: int) -> list[int]:
    if order == "identity":
        return list(range(w))
    if order == "reversed":
        return list(range(w - 1, -1, -1))
    return list(order)


@lru_cache(maxsize=65536)
def stage_map(w: int, order, direction: str, L: int) -> tuple:
    geometry = "read_cols_up" if direction == "up" else "read_cols_down"
    return tuple(typo_engine().columnar_gather(seq_for(order, w), w, L, geometry))


def compose(j1: Sequence[int], j2: Sequence[int]) -> tuple:
    return tuple(j2[x] for x in j1)


def dict_order_seq(word: str, w: int) -> list[int]:
    ranks = keyword_to_order(word, w)
    if ranks is None:
        raise ValueError(f"word {word!r} shorter than width {w}")
    return list(invert_perm(list(ranks)))


def iter_f0(L: int) -> Iterator[Trans]:
    yield Trans("F0", (), tuple(range(L)))


def iter_f1s(L: int, widths: Iterable[int]) -> Iterator[Trans]:
    for w in widths:
        for order in ORDERS:
            for d in DIRECTIONS:
                yield Trans("F1s", (w, order, d), stage_map(w, order, d, L))


def iter_f1u_block(L: int, w1: int, widths2: Iterable[int]) -> Iterator[Trans]:
    widths2 = list(widths2)
    for o1 in ORDERS:
        for d1 in DIRECTIONS:
            m1 = stage_map(w1, o1, d1, L)
            for w2 in widths2:
                for o2 in ORDERS:
                    for d2 in DIRECTIONS:
                        yield Trans("F1u", (w1, o1, d1, w2, o2, d2), compose(m1, stage_map(w2, o2, d2, L)), m1)


def iter_f1k_block(L: int, w1: int, d1: str, o1_index: int, w2: int, d2: str) -> Iterator[Trans]:
    o1 = next(itertools.islice(itertools.permutations(range(w1)), o1_index, None))
    m1 = stage_map(w1, tuple(o1), d1, L)
    for o2 in itertools.permutations(range(w2)):
        yield Trans("F1k", (w1, tuple(o1), d1, w2, tuple(o2), d2), compose(m1, stage_map(w2, tuple(o2), d2, L)), m1)


def iter_f2a_block(L: int, w: int, geometry: str, prefix: tuple) -> Iterator[Trans]:
    gather = typo_engine().columnar_gather
    rest = [c for c in range(w) if c not in prefix]
    for tail in itertools.permutations(rest):
        seq = list(prefix) + list(tail)
        yield Trans("F2A", (w, geometry, tuple(seq)), tuple(gather(seq, w, L, geometry)))


def f2d_unique_orders(words: Iterable[str], w: int) -> list[tuple[tuple, str]]:
    seen: dict[tuple, str] = {}
    for word in sorted(words):
        seen.setdefault(tuple(dict_order_seq(word, w)), word)
    return sorted(seen.items())


def iter_f2d_block(L: int, w: int, geometry: str, orders: Sequence[tuple[tuple, str]]) -> Iterator[Trans]:
    gather = typo_engine().columnar_gather
    for seq, word in orders:
        yield Trans("F2D", (w, geometry, seq, word), tuple(gather(list(seq), w, L, geometry)))


def crib_key(t: Trans, crib_positions: Sequence[int]) -> tuple:
    return (tuple(t.j[q] for q in crib_positions),
            tuple(t.j1[q] for q in crib_positions) if t.j1 is not None else None)
```

- [ ] **Step 4: Run to verify it passes**

Run: `PYTHONPATH=src pytest tests/test_keydisc_transpo.py -q`
Expected: 5 passed.

- [ ] **Step 5: Commit**

```bash
git add scripts/campaigns/keydisc/transpo.py tests/test_keydisc_transpo.py
git commit -m "feat(keydisc): transposition families with K3 gate and order-inversion test"
```

---

### Task 4: Independent verification path (G8b) and survivor verification

**Files:**
- Create: `scripts/campaigns/keydisc/verify_path.py`
- Test: `tests/test_keydisc_verify_path.py`

**Interfaces:**
- Consumes: `Layer`, `decrypt_model` (Task 2); `seq_for`, `dict_order_seq`, `typo_engine` (Task 3, used only in tests and for the F2D word check).
- Produces: `indep_read_cols(seq, w, L, up) -> tuple`, `indep_geometry(seq, w, L, geometry) -> tuple`, `rebuild(family, params, L) -> tuple[tuple, tuple|None]`, `verify_survivor(ct, cribs, family, params, layers) -> dict` (keys `ok`, `plaintext`).

- [ ] **Step 1: Write the failing test**

```python
# tests/test_keydisc_verify_path.py
import random
import tests.keydisc_util  # noqa: F401
from keydisc import transpo as T
from keydisc.verify_path import indep_geometry, indep_read_cols, rebuild, verify_survivor
from keydisc.cipher import Layer, encrypt_model

def test_independent_path_equals_columnar_gather_all_geometries_ragged():
    rng = random.Random(11)
    eng = T.typo_engine()
    for L in (97, 96, 98, 336):
        for w in (2, 3, 7, 10, 13, 42, 96):
            if w > L:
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
```

- [ ] **Step 2: Run to verify it fails**

Run: `PYTHONPATH=src pytest tests/test_keydisc_verify_path.py -q`
Expected: FAIL (`ModuleNotFoundError: keydisc.verify_path`).

- [ ] **Step 3: Implement**

```python
# scripts/campaigns/keydisc/verify_path.py
"""Independent transposition rebuild for survivor verification (spec section 5, item 6; gate G8).

It does NOT call columnar_gather:
- columns are explicit lists;
- 'up' is an explicit reversal;
- the fill geometries are the inverse permutation of the read geometries.
"""
from __future__ import annotations

from typing import Mapping, Optional, Sequence

from keydisc.cipher import Layer, decrypt_model


def indep_read_cols(seq: Sequence[int], w: int, L: int, up: bool) -> tuple:
    cols = [list(range(c, L, w)) for c in range(w)]
    order: list[int] = []
    for c in seq:
        order.extend(reversed(cols[c]) if up else cols[c])
    j = [0] * L
    for i, q in enumerate(order):
        j[q] = i
    return tuple(j)


def indep_geometry(seq: Sequence[int], w: int, L: int, geometry: str) -> tuple:
    rj = indep_read_cols(seq, w, L, geometry.endswith("_up"))
    if geometry.startswith("read_cols"):
        return rj
    inv = [0] * L
    for q, x in enumerate(rj):
        inv[x] = q
    return tuple(inv)


def _seq(order, w: int) -> list[int]:
    if order == "identity":
        return list(range(w))
    if order == "reversed":
        return list(range(w - 1, -1, -1))
    return list(order)


def rebuild(family: str, params: tuple, L: int) -> tuple[tuple, Optional[tuple]]:
    if family == "F0":
        return tuple(range(L)), None
    if family == "F1s":
        w, order, d = params
        return indep_read_cols(_seq(order, w), w, L, d == "up"), None
    if family in ("F1u", "F1k"):
        w1, o1, d1, w2, o2, d2 = params
        m1 = indep_read_cols(_seq(o1, w1), w1, L, d1 == "up")
        m2 = indep_read_cols(_seq(o2, w2), w2, L, d2 == "up")
        return tuple(m2[x] for x in m1), m1
    if family == "F2A":
        w, geometry, seq = params
        return indep_geometry(seq, w, L, geometry), None
    if family == "F2D":
        w, geometry, seq, word = params
        from keydisc.transpo import dict_order_seq
        if tuple(dict_order_seq(word, w)) != tuple(seq):
            raise AssertionError(f"F2D order does not match its word {word}")
        return indep_geometry(seq, w, L, geometry), None
    raise ValueError(f"unknown family {family}")


def verify_survivor(ct: str, cribs: Mapping[int, str], family: str, params: tuple,
                    layers: Sequence[Layer]) -> dict:
    j, j1 = rebuild(family, params, len(ct))
    pt = decrypt_model(ct, j, j1, layers)
    return {"ok": all(pt[q] == c for q, c in cribs.items()), "plaintext": pt}
```

- [ ] **Step 4: Run to verify it passes**

Run: `PYTHONPATH=src pytest tests/test_keydisc_verify_path.py -q`
Expected: 3 passed.

- [ ] **Step 5: Commit**

```bash
git add scripts/campaigns/keydisc/verify_path.py tests/test_keydisc_verify_path.py
git commit -m "feat(keydisc): independent verification path (G8b)"
```

---

### Task 5: Exact Z/26 solver

**Files:**
- Create: `scripts/campaigns/keydisc/solver.py`
- Test: `tests/test_keydisc_solver.py`

**Interfaces:**
- Consumes: `KA_IDX`, `MOD` (Task 1); `index_maps` (Task 2); `Trans` (Task 3).
- Produces:
  - `System = tuple[tuple[str,int], ...]`;
  - `@dataclass Solved(consistent: bool, n_eq: int, rank: int, checks: int, values: dict[int,int], nodes_a: dict[int,tuple[int,int]], nodes_b: dict[int,tuple[int,int]], n_components: int)`;
  - `build_equations(ct, cribs, t, system) -> list[tuple]`;
  - `solve_one(eqs) -> Solved`, `solve_two(eqs) -> Solved`;
  - `solve(eqs, n_layers) -> Solved`.
- Semantics:
  - one layer: `values[r]` is the required `KA(word letter) - T` at residue r;
  - two layers: `nodes_a[r] = (component, accA)`, meaning layer-1 value = V_c + accA; `nodes_b[r] = (component, accB)`, meaning layer-2 letter = -(V_c + accB);
  - `rank` is structural (always computed, consistent or not); `checks = n_eq - rank`.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_keydisc_solver.py
import itertools, random
import tests.keydisc_util  # noqa: F401
from keydisc.solver import solve_one, solve_two

def brute_two(eqs, p1, p2):
    """Exhaustive: consistent iff some integer assignment satisfies alpha[r1]+beta[r2]=d (small p only)."""
    r1s = sorted({a for a, _, _ in eqs}); r2s = sorted({b for _, b, _ in eqs})
    for alpha in itertools.product(range(26), repeat=len(r1s)):
        am = dict(zip(r1s, alpha))
        need = {}
        ok = True
        for a, b, d in eqs:
            v = (d - am[a]) % 26
            if need.setdefault(b, v) != v:
                ok = False; break
        if ok:
            return True
    return False

def test_solve_two_matches_brute_force_small():
    rng = random.Random(7)
    for _ in range(300):
        p1, p2 = rng.choice([(2, 3), (3, 2), (2, 2), (3, 3)])
        n = rng.randint(1, 6)
        eqs = [(rng.randrange(p1), rng.randrange(p2), rng.randrange(26)) for _ in range(n)]
        assert solve_two(eqs).consistent == brute_two(eqs, p1, p2)

def test_solve_two_matches_bipartite_feasible():
    import importlib.util, os, sys
    import tests.keydisc_util as U
    path = os.path.join(U.ROOT, "scripts", "crib_analysis", "f_stacked_and_nonperiodic_ceiling.py")
    spec = importlib.util.spec_from_file_location("fstk", path); m = importlib.util.module_from_spec(spec)
    sys.modules["fstk"] = m; spec.loader.exec_module(m)
    rng = random.Random(8)
    for _ in range(400):
        eqs = [(rng.randrange(9), rng.randrange(5), rng.randrange(26)) for _ in range(24)]
        assert solve_two(eqs).consistent == m.bipartite_feasible(eqs)

def test_solution_values_satisfy_equations():
    rng = random.Random(9)
    a = [rng.randrange(26) for _ in range(9)]; b = [rng.randrange(26) for _ in range(5)]
    eqs = [(i % 9, (3 * i) % 5, (a[i % 9] + b[(3 * i) % 5]) % 26) for i in range(24)]
    s = solve_two(eqs)
    assert s.consistent and s.rank == len(s.nodes_a) + len(s.nodes_b) - s.n_components
    V = {c: rng.randrange(26) for c in range(s.n_components)}
    for r1, r2, d in eqs:
        c1, acc_a = s.nodes_a[r1]; c2, acc_b = s.nodes_b[r2]
        assert c1 == c2
        assert ((V[c1] + acc_a) + (-(V[c2] + acc_b))) % 26 == d % 26

def test_rank_is_structural_even_when_inconsistent():
    eqs = [(0, 0, 1), (0, 0, 2), (1, 1, 5)]
    s = solve_two(eqs)
    assert not s.consistent and s.rank == 4 - 2 and s.checks == 3 - 2

def test_solve_one():
    s = solve_one([(0, 4), (1, 7), (0, 4)])
    assert s.consistent and s.values == {0: 4, 1: 7} and s.rank == 2 and s.checks == 1
    assert not solve_one([(0, 4), (0, 5)]).consistent
```

- [ ] **Step 2: Run to verify it fails**

Run: `PYTHONPATH=src pytest tests/test_keydisc_solver.py -q`
Expected: FAIL (`ModuleNotFoundError: keydisc.solver`).

- [ ] **Step 3: Implement**

```python
# scripts/campaigns/keydisc/solver.py
"""Exact Z/26 crib systems (spec section 5, item 2).

Unknowns, with the global offset T absorbed into layer 1:
- alpha_r = KA(w1 letter at residue r) - T;
- beta_r  = KA(w2 letter at residue r).

Each crib gives alpha_{r1} = d (one layer) or alpha_{r1} + beta_{r2} = d (two layers).

For two layers, set gamma = -beta. Then alpha - gamma = d is a potential difference, solved by weighted union-find.
The solver always completes the unions, so the rank is structural even for an inconsistent system.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Mapping, Sequence

from keydisc.cipher import index_maps
from keydisc.prereg import KA_IDX, MOD

System = tuple  # tuple[tuple[str, int], ...]


@dataclass
class Solved:
    consistent: bool
    n_eq: int
    rank: int
    checks: int
    values: dict = field(default_factory=dict)
    nodes_a: dict = field(default_factory=dict)
    nodes_b: dict = field(default_factory=dict)
    n_components: int = 0


def build_equations(ct: str, cribs: Mapping[int, str], t, system: System) -> list[tuple]:
    L = len(ct)
    maps = index_maps(L, t.j, t.j1)
    eqs = []
    for q in sorted(cribs):
        d = (KA_IDX[ct[t.j[q]]] - KA_IDX[cribs[q]]) % MOD
        if len(system) == 1:
            (pl, p), = system
            eqs.append((maps[pl][q] % p, d))
        else:
            (pl1, p1), (pl2, p2) = system
            eqs.append((maps[pl1][q] % p1, maps[pl2][q] % p2, d))
    return eqs


def solve_one(eqs: Sequence[tuple[int, int]]) -> Solved:
    values: dict[int, int] = {}
    consistent = True
    for r, d in eqs:
        v = values.setdefault(r, d)
        if v != d:
            consistent = False
    rank = len(values)
    return Solved(consistent, len(eqs), rank, len(eqs) - rank, values=values if consistent else {})


def solve_two(eqs: Sequence[tuple[int, int, int]]) -> Solved:
    parent: dict = {}
    pot: dict = {}

    def find(x):
        if x not in parent:
            parent[x] = x
            pot[x] = 0
            return x, 0
        path = []
        while parent[x] != x:
            path.append(x)
            x = parent[x]
        root, acc = x, 0
        for node in reversed(path):
            acc = (acc + pot[node]) % MOD
            parent[node] = root
            pot[node] = acc
        return root, (pot[path[0]] if path else 0)

    consistent = True
    for a, b, d in eqs:
        ra, pa = find(("A", a))
        rb, pb = find(("B", b))
        if ra == rb:
            if (pa - pb - d) % MOD:
                consistent = False
        else:
            parent[ra] = rb
            pot[ra] = (d - pa + pb) % MOD

    comp_ids: dict = {}
    nodes_a: dict = {}
    nodes_b: dict = {}
    for node in list(parent):
        root, acc = find(node)
        cid = comp_ids.setdefault(root, len(comp_ids))
        (nodes_a if node[0] == "A" else nodes_b)[node[1]] = (cid, acc)
    rank = len(parent) - len(comp_ids)
    if not consistent:
        nodes_a, nodes_b = {}, {}
    return Solved(consistent, len(eqs), rank, len(eqs) - rank,
                  nodes_a=nodes_a, nodes_b=nodes_b, n_components=len(comp_ids))


def solve(eqs: Sequence[tuple], n_layers: int) -> Solved:
    return solve_one(eqs) if n_layers == 1 else solve_two(eqs)
```

In `test_solution_values_satisfy_equations` the check is: layer-1 value is `V_c + accA`, layer-2 letter is `-(V_c + accB)`, and their sum must equal d. This matches `pot[ra] = d - pa + pb`, since `value(A) - value(B-node) = d` with the B-node holding gamma = -beta.

- [ ] **Step 4: Run to verify it passes**

Run: `PYTHONPATH=src pytest tests/test_keydisc_solver.py -q`
Expected: 5 passed.

- [ ] **Step 5: Commit**

```bash
git add scripts/campaigns/keydisc/solver.py tests/test_keydisc_solver.py
git commit -m "feat(keydisc): exact Z/26 union-find solver for one and two layers"
```

---

### Task 6: Dictionary index and exact screens (fast and naive)

**Files:**
- Create: `scripts/campaigns/keydisc/screen.py`
- Test: `tests/test_keydisc_screen.py`

**Interfaces:**
- Consumes: `KA_IDX` (Task 1); `Solved`, `solve_one`, `solve_two` (Task 5).
- Produces:
  - `DictIndex(words, lengths=None)` with `.words[p]`, `.vals[p]` (numpy int8 array), `.all_bits[p]`, `.pair(p, i, j, delta) -> int`, `.build_all()`, `.size(p) -> int`;
  - `iter_bits(x) -> Iterator[int]`;
  - `screen_one(index, p, values, rotations) -> list[(word, rho, T)]`;
  - `screen_two(index, p1, p2, solved, rotations, symmetric=False) -> list[(w1, rho1, w2, rho2, T)]`;
  - `naive_one(words_by_len, p, eqs, rotations)`, `naive_two(words_by_len, p1, p2, eqs, rotations, symmetric=False)`, both with the same tuple shapes.
- Semantics:
  - one layer: `KA(w[(r+rho)%p]) = values[r] + T` for all r;
  - two layers: `KA(w1[(r1+rho1)%p1]) + KA(w2[(r2+rho2)%p2]) = d + T` for all equations.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_keydisc_screen.py
import random
import tests.keydisc_util as U
from keydisc.prereg import KA, KA_IDX
from keydisc.screen import DictIndex, naive_one, naive_two, screen_one, screen_two
from keydisc.solver import solve_one, solve_two

WORDS = U.small_words((3, 4, 5, 6, 7), 60, must=("CLOCK", "SHADOW", "BERLIN", "NORTH", "EAST"))
IDX = DictIndex(WORDS)
BYLEN = {p: IDX.words[p] for p in IDX.words}

def _planted_one(rng, word, rho, T, residues):
    p = len(word)
    return [(r, (KA_IDX[word[(r + rho) % p]] - T) % 26) for r in residues]

def test_screen_one_recovers_plant_and_equals_naive():
    rng = random.Random(1)
    for _ in range(40):
        word = rng.choice(WORDS); p = len(word)
        rho, T = rng.randrange(p), rng.randrange(26)
        res = [rng.randrange(p) for _ in range(rng.randint(1, 8))]
        eqs = _planted_one(rng, word, rho, T, res)
        s = solve_one(eqs)
        fast = sorted(screen_one(IDX, p, s.values, True))
        assert (word, rho, T) in fast
        assert fast == sorted(naive_one(BYLEN, p, eqs, True))

def _planted_two(rng, w1, rho1, w2, rho2, T, n, x1, x2):
    p1, p2 = len(w1), len(w2)
    eqs = []
    for q in range(n):
        r1, r2 = x1(q) % p1, x2(q) % p2
        eqs.append((r1, r2, (KA_IDX[w1[(r1 + rho1) % p1]] + KA_IDX[w2[(r2 + rho2) % p2]] - T) % 26))
    return eqs

def test_screen_two_equals_naive_with_T_and_rotations():
    rng = random.Random(2)
    for _ in range(25):
        w1, w2 = rng.choice(WORDS), rng.choice(WORDS)
        rho1, rho2, T = rng.randrange(len(w1)), rng.randrange(len(w2)), rng.randrange(1, 26)
        perm = list(range(40)); rng.shuffle(perm)
        eqs = _planted_two(rng, w1, rho1, w2, rho2, T, rng.randint(3, 9), lambda q: q, lambda q: perm[q])
        s = solve_two(eqs)
        fast = sorted(screen_two(IDX, len(w1), len(w2), s, True))
        assert (w1, rho1, w2, rho2, T) in fast
        assert fast == sorted(naive_two(BYLEN, len(w1), len(w2), eqs, True))

def test_screen_two_many_components_equals_naive():
    rng = random.Random(3)
    w1, w2 = "SHADOW", "CLOCK"
    # residue pairs chosen so the bipartite graph splits into >= 5 components
    pairs = [(0, 0), (1, 1), (2, 2), (3, 3), (4, 4), (5, 0)]
    eqs = [(r1, r2, (KA_IDX[w1[r1]] + KA_IDX[w2[r2]] - 7) % 26) for r1, r2 in pairs]
    s = solve_two(eqs)
    assert s.n_components >= 5
    fast = sorted(screen_two(IDX, 6, 5, s, True))
    assert (w1, 0, w2, 0, 7) in fast and fast == sorted(naive_two(BYLEN, 6, 5, eqs, True))

def test_screen_missing_length_returns_empty():
    s = solve_one([(0, 3), (1, 4)])
    assert screen_one(IDX, 21, s.values, True) == []
    s2 = solve_two([(0, 0, 1), (1, 1, 2)])
    assert screen_two(IDX, 21, 5, s2, True) == []

def test_symmetric_equal_periods_counted_once():
    eqs = [(r, r, (KA_IDX["NORTH"[r]] + KA_IDX["CLOCK"[r]]) % 26) for r in range(5)]
    s = solve_two(eqs)
    out = screen_two(IDX, 5, 5, s, False, symmetric=True)
    hits = [t for t in out if {t[0], t[2]} == {"NORTH", "CLOCK"}]
    assert len(hits) == 1
```

- [ ] **Step 2: Run to verify it fails**

Run: `PYTHONPATH=src pytest tests/test_keydisc_screen.py -q`
Expected: FAIL (`ModuleNotFoundError: keydisc.screen`).

- [ ] **Step 3: Implement**

```python
# scripts/campaigns/keydisc/screen.py
"""Exact dictionary screen (spec section 5, items 3-4).

The freedom is one coupled shift per union-find component plus one global offset T.

Layer 1 in component c satisfies KA(w1[pos_r]) - accA_r = sigma1_c; layer 2 satisfies KA(w2[pos_r]) + accB_r = sigma2_c.
A word tuple fits iff sigma1_c + sigma2_c = T for every component c.
Candidate sets per layer come from AND-ing pair-difference bitsets (Python ints built from numpy masks),
followed by a hash join on the normalized sigma vector.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Iterable, Iterator, Mapping, Optional, Sequence

import numpy as np

from keydisc.prereg import KA_IDX


class DictIndex:
    def __init__(self, words: Iterable[str], lengths: Optional[Iterable[int]] = None):
        wanted = set(lengths) if lengths is not None else None
        by_len: dict[int, list[str]] = defaultdict(list)
        for w in sorted(set(words)):
            if wanted is None or len(w) in wanted:
                by_len[len(w)].append(w)
        self.words: dict[int, list[str]] = dict(by_len)
        self.vals: dict[int, np.ndarray] = {
            p: np.array([[KA_IDX[c] for c in w] for w in ws], dtype=np.int8) for p, ws in self.words.items()}
        self.all_bits: dict[int, int] = {p: (1 << len(ws)) - 1 for p, ws in self.words.items()}
        self._pairs: dict[int, dict[tuple[int, int, int], int]] = {}

    def size(self, p: int) -> int:
        return len(self.words.get(p, ()))

    def _build(self, p: int) -> dict:
        v = self.vals[p].astype(np.int16)
        table: dict[tuple[int, int, int], int] = {}
        for i in range(p):
            for j in range(i + 1, p):
                diff = (v[:, j] - v[:, i]) % 26
                for delta in range(26):
                    table[(i, j, delta)] = int.from_bytes(
                        np.packbits(diff == delta, bitorder="little").tobytes(), "little")
        self._pairs[p] = table
        return table

    def build_all(self) -> None:
        for p in self.words:
            if p not in self._pairs:
                self._build(p)

    def pair(self, p: int, i: int, j: int, delta: int) -> int:
        """Bitset of length-p words with KA(w[j]) - KA(w[i]) == delta (mod 26)."""
        if i == j:
            return self.all_bits[p] if delta % 26 == 0 else 0
        if i > j:
            i, j, delta = j, i, -delta
        table = self._pairs.get(p) or self._build(p)
        return table[(i, j, delta % 26)]


def iter_bits(x: int) -> Iterator[int]:
    while x:
        low = x & -x
        yield low.bit_length() - 1
        x ^= low


def screen_one(index: DictIndex, p: int, values: Mapping[int, int], rotations: bool) -> list[tuple]:
    if index.size(p) == 0 or not values:
        return []
    items = sorted(values.items())
    r0, v0 = items[0]
    out = []
    for rho in (range(p) if rotations else (0,)):
        pos0 = (r0 + rho) % p
        cand = index.all_bits[p]
        for r, v in items[1:]:
            cand &= index.pair(p, pos0, (r + rho) % p, v - v0)
            if not cand:
                break
        for k in iter_bits(cand):
            out.append((index.words[p][k], rho, (int(index.vals[p][k, pos0]) - v0) % 26))
    return out


def _layer_candidates(index: DictIndex, p: int, members: Mapping[int, list], sign: int, rotations: bool) -> list:
    """members: component -> [(residue, acc)]; letter = sigma_c + sign * acc. Returns (k, rho, sigma tuple)."""
    comps = sorted(members)
    out = []
    for rho in (range(p) if rotations else (0,)):
        cand = index.all_bits[p]
        refs = []
        for c in comps:
            mem = members[c]
            r0, a0 = mem[0]
            pos0 = (r0 + rho) % p
            refs.append((pos0, a0))
            for r, a in mem[1:]:
                cand &= index.pair(p, pos0, (r + rho) % p, sign * (a - a0))
                if not cand:
                    break
            if not cand:
                break
        for k in iter_bits(cand):
            row = index.vals[p][k]
            out.append((k, rho, tuple((int(row[pos]) - sign * a) % 26 for pos, a in refs)))
    return out


def screen_two(index: DictIndex, p1: int, p2: int, solved, rotations: bool, symmetric: bool = False) -> list[tuple]:
    if index.size(p1) == 0 or index.size(p2) == 0 or not solved.nodes_a:
        return []
    mem1: dict[int, list] = defaultdict(list)
    mem2: dict[int, list] = defaultdict(list)
    for r, (c, acc) in sorted(solved.nodes_a.items()):
        mem1[c].append((r, acc))
    for r, (c, acc) in sorted(solved.nodes_b.items()):
        mem2[c].append((r, acc))
    cand1 = _layer_candidates(index, p1, mem1, +1, rotations)
    if not cand1:
        return []
    cand2 = _layer_candidates(index, p2, mem2, -1, rotations)
    if not cand2:
        return []
    table: dict[tuple, list] = defaultdict(list)
    for k2, rho2, s2 in cand2:
        table[tuple((-(x - s2[0])) % 26 for x in s2)].append((k2, rho2, s2[0]))
    out = []
    for k1, rho1, s1 in cand1:
        for k2, rho2, s20 in table.get(tuple((x - s1[0]) % 26 for x in s1), ()):
            t = (index.words[p1][k1], rho1, index.words[p2][k2], rho2, (s1[0] + s20) % 26)
            if symmetric and (t[2], t[3]) < (t[0], t[1]):
                continue
            out.append(t)
    return out


def naive_one(words_by_len: Mapping[int, Sequence[str]], p: int, eqs: Sequence[tuple], rotations: bool) -> list:
    out = []
    for w in words_by_len.get(p, ()):
        for rho in (range(p) if rotations else (0,)):
            for T in range(26):
                if all((KA_IDX[w[(r + rho) % p]] - T - d) % 26 == 0 for r, d in eqs):
                    out.append((w, rho, T))
    return out


def naive_two(words_by_len: Mapping[int, Sequence[str]], p1: int, p2: int, eqs: Sequence[tuple],
              rotations: bool, symmetric: bool = False) -> list:
    out = []
    for w1 in words_by_len.get(p1, ()):
        for rho1 in (range(p1) if rotations else (0,)):
            for w2 in words_by_len.get(p2, ()):
                for rho2 in (range(p2) if rotations else (0,)):
                    T = None
                    for r1, r2, d in eqs:
                        t = (KA_IDX[w1[(r1 + rho1) % p1]] + KA_IDX[w2[(r2 + rho2) % p2]] - d) % 26
                        if T is None:
                            T = t
                        elif t != T:
                            T = -1
                            break
                    if T is not None and T >= 0:
                        if symmetric and (w2, rho2) < (w1, rho1):
                            continue
                        out.append((w1, rho1, w2, rho2, T))
    return out
```

Symmetric de-duplication keeps a tuple only when `(w1, rho1) <= (w2, rho2)`. The fast and naive screens use the same rule, so their outputs stay comparable.

- [ ] **Step 4: Run to verify it passes**

Run: `PYTHONPATH=src pytest tests/test_keydisc_screen.py -q`
Expected: 5 passed.

- [ ] **Step 5: Commit**

```bash
git add scripts/campaigns/keydisc/screen.py tests/test_keydisc_screen.py
git commit -m "feat(keydisc): exact indexed dictionary screen with naive reference"
```

---

### Task 7: Labels and statistics

**Files:**
- Create: `scripts/campaigns/keydisc/labels.py`, `scripts/campaigns/keydisc/stats.py`
- Test: `tests/test_keydisc_labels_stats.py`

**Interfaces:**
- Consumes: `PREREG` (Task 1); `Solved` (Task 5).
- Produces:
  - labels:
    - `espur_one(W, rot, r) -> float`, `espur_two_joint(W1, rot1, W2, rot2, n1, n2, C) -> float`, `espur_layer(W, rot, comp_counts) -> float`;
    - `identification(system, solved, sizes: Mapping[int,int], rotations: bool) -> dict` (keys `espur`, `key_identified`, `espur_layers`, `layers_identified`);
    - `tier(words, motivated) -> str`, `phase_label(rhos) -> str`, `consistency_significant(n_cell, checks, flag) -> bool`;
  - stats:
    - `expected_false_per_system(periods, w_table, rotations, n_eq) -> float`;
    - `poisson_cdf(k, mu)`, `poisson_upper(mu, q) -> int`, `poisson_interval(mu, alpha) -> tuple[int,int]`;
    - `null_status(runs, required) -> str`;
    - `canary_cells(cell_ids, seed, fraction) -> list[str]`.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_keydisc_labels_stats.py
import math
import tests.keydisc_util  # noqa: F401
from keydisc import labels as Lb, stats as St
from keydisc.solver import solve_one, solve_two

def test_espur_formulas():
    assert math.isclose(Lb.espur_one(1000, 10, 3), 1000 * 10 * 26.0 ** -2)
    assert math.isclose(Lb.espur_two_joint(100, 5, 200, 6, 5, 6, 2), 100 * 5 * 200 * 6 * 26.0 ** -(5 + 6 - 2 - 1))
    assert math.isclose(Lb.espur_layer(100, 5, [3, 1, 2]), 100 * 5 * 26.0 ** -3)

def test_single_residue_layer_is_underdetermined():
    s = solve_one([(0, 4)] * 24)
    ident = Lb.identification(((("before", 10),)), s, {10: 127664}, True)
    assert not ident["key_identified"] and ident["espur"] > 1

def test_k1_like_system_is_identified():
    s = solve_one([(r % 10, r) for r in range(24)])
    ident = Lb.identification(((("before", 10),)), s, {10: 127664}, True)
    assert ident["key_identified"]

def test_two_layer_identification_fields():
    eqs = [(i % 9, (2 * i) % 5, (i * 7) % 26) for i in range(24)]
    s = solve_two(eqs)
    ident = Lb.identification((("before", 9), ("after", 5)), s, {9: 135880, 5: 41309}, True)
    assert set(ident) >= {"espur", "key_identified", "espur_layers", "layers_identified"}

def test_tier_phase_and_consistency_flag():
    assert Lb.tier(("PALIMPSEST",), {"PALIMPSEST"}) == "PRIMARY"
    assert Lb.tier(("PALIMPSEST", "ZYZZYVA"), {"PALIMPSEST"}) == "EXPLORATORY"
    assert Lb.phase_label((0, 0)) == "PHASE0" and Lb.phase_label((0, 3)) == "ROTATED"
    assert Lb.consistency_significant(1000, 5, 1e-3) is (1000 * 26.0 ** -5 <= 1e-3)

def test_expected_false_identity():
    e = St.expected_false_per_system((10,), {10: 127664}, True, 24)
    assert math.isclose(e, 127664 * 10 * 26.0 ** -23)

def test_poisson_bounds():
    assert St.poisson_upper(0.0, 0.999) == 0
    up = St.poisson_upper(10.0, 0.999)
    assert St.poisson_cdf(up, 10.0) >= 0.999 > St.poisson_cdf(up - 1, 10.0)
    lo, hi = St.poisson_interval(50.0, 0.001)
    assert lo < 50 < hi

def test_null_status_and_canary():
    clean = [{"n_survivors": 0, "n_verify_fail": 0, "complete": True}] * 20
    assert St.null_status(clean, 20) == "NULL_CLEAN"
    assert St.null_status(clean[:5], 20) == "NULL_NOT_RUN"
    assert St.null_status(None, 20) == "NULL_NOT_RUN"
    bad = clean[:19] + [{"n_survivors": 1, "n_verify_fail": 0, "complete": True}]
    assert St.null_status(bad, 20) == "NULL_SURVIVOR"
    ids = [f"c{i}" for i in range(100)]
    assert St.canary_cells(ids, 20260927, 0.05) == St.canary_cells(list(reversed(ids)), 20260927, 0.05)
    assert len(St.canary_cells(ids, 20260927, 0.05)) == 5
```

- [ ] **Step 2: Run to verify it fails**

Run: `PYTHONPATH=src pytest tests/test_keydisc_labels_stats.py -q`
Expected: FAIL (`ModuleNotFoundError`).

- [ ] **Step 3: Implement**

```python
# scripts/campaigns/keydisc/labels.py
"""Per-survivor labels (spec section 6.2) and the consistency-significance flag (spec section 6.3)."""
from __future__ import annotations

from collections import Counter
from typing import Iterable, Mapping, Sequence

from keydisc.prereg import PREREG


def espur_one(W: int, rot: int, r: int) -> float:
    return W * rot * 26.0 ** -(r - 1)


def espur_two_joint(W1: int, rot1: int, W2: int, rot2: int, n1: int, n2: int, C: int) -> float:
    return W1 * rot1 * W2 * rot2 * 26.0 ** -(n1 + n2 - C - 1)


def espur_layer(W: int, rot: int, comp_counts: Iterable[int]) -> float:
    return W * rot * 26.0 ** -sum(max(a - 1, 0) for a in comp_counts)


def identification(system: Sequence[tuple[str, int]], solved, sizes: Mapping[int, int], rotations: bool) -> dict:
    cap = PREREG["key_identified_max_espur"]
    if len(system) == 1:
        (_, p), = system
        e = espur_one(sizes.get(p, 0), p if rotations else 1, len(solved.values))
        return {"espur": e, "key_identified": e <= cap, "espur_layers": [e], "layers_identified": [e <= cap]}
    (_, p1), (_, p2) = system
    rot1, rot2 = (p1, p2) if rotations else (1, 1)
    n1, n2, C = len(solved.nodes_a), len(solved.nodes_b), solved.n_components
    joint = espur_two_joint(sizes.get(p1, 0), rot1, sizes.get(p2, 0), rot2, n1, n2, C)
    c1 = Counter(c for c, _ in solved.nodes_a.values())
    c2 = Counter(c for c, _ in solved.nodes_b.values())
    e1 = espur_layer(sizes.get(p1, 0), rot1, c1.values())
    e2 = espur_layer(sizes.get(p2, 0), rot2, c2.values())
    return {"espur": joint, "key_identified": joint <= cap, "espur_layers": [e1, e2],
            "layers_identified": [e1 <= cap, e2 <= cap]}


def tier(words: Sequence[str], motivated) -> str:
    return "PRIMARY" if all(w in motivated for w in words) else "EXPLORATORY"


def phase_label(rhos: Sequence[int]) -> str:
    return "PHASE0" if all(r == 0 for r in rhos) else "ROTATED"


def consistency_significant(n_cell: int, checks: int, flag: float) -> bool:
    return n_cell * 26.0 ** -checks <= flag
```

```python
# scripts/campaigns/keydisc/stats.py
"""Statistics (spec section 7): the expected-false identity, Poisson bounds, null status, and the canary sample."""
from __future__ import annotations

import math
import random
from typing import Iterable, Mapping, Optional, Sequence


def expected_false_per_system(periods: Sequence[int], w_table: Mapping[int, int], rotations: bool, n_eq: int) -> float:
    e = 26.0 ** -(n_eq - 1)
    for p in periods:
        e *= w_table.get(p, 0) * (p if rotations else 1)
    return e


def _logpmf(k: int, mu: float) -> float:
    return k * math.log(mu) - mu - math.lgamma(k + 1)


def poisson_cdf(k: int, mu: float) -> float:
    if k < 0:
        return 0.0
    if mu <= 0:
        return 1.0
    return min(1.0, sum(math.exp(_logpmf(i, mu)) for i in range(k + 1)))


def poisson_upper(mu: float, q: float) -> int:
    """Smallest k with P(X <= k) >= q."""
    if mu <= 0:
        return 0
    k, acc = 0, 0.0
    while True:
        acc += math.exp(_logpmf(k, mu))
        if acc >= q:
            return k
        k += 1


def poisson_interval(mu: float, alpha: float) -> tuple[int, int]:
    """Two-sided (alpha) Poisson acceptance interval [lo, hi] for an observed count."""
    lo = 0
    if mu > 0:
        acc = 0.0
        k = 0
        while True:
            acc += math.exp(_logpmf(k, mu))
            if acc > alpha / 2:
                lo = k
                break
            k += 1
    return lo, poisson_upper(mu, 1 - alpha / 2)


def null_status(runs: Optional[Sequence[Mapping]], required: int) -> str:
    if not runs:
        return "NULL_NOT_RUN"
    if any(r["n_survivors"] > 0 or r["n_verify_fail"] > 0 for r in runs):
        return "NULL_SURVIVOR"
    if len(runs) < required or not all(r["complete"] for r in runs):
        return "NULL_NOT_RUN"
    return "NULL_CLEAN"


def canary_cells(cell_ids: Iterable[str], seed: int, fraction: float) -> list[str]:
    ids = sorted(set(cell_ids))
    return sorted(random.Random(seed).sample(ids, math.ceil(fraction * len(ids)))) if ids else []
```

- [ ] **Step 4: Run to verify it passes**

Run: `PYTHONPATH=src pytest tests/test_keydisc_labels_stats.py -q`
Expected: 8 passed.

- [ ] **Step 5: Commit**

```bash
git add scripts/campaigns/keydisc/labels.py scripts/campaigns/keydisc/stats.py tests/test_keydisc_labels_stats.py
git commit -m "feat(keydisc): survivor labels and campaign statistics"
```

---

### Task 8: Sweep entry point (`run_sweep`) with gates G1 and G2

**Files:**
- Create: `scripts/campaigns/keydisc/sweep.py`
- Test: `tests/test_keydisc_sweep.py`

**Interfaces:**
- Consumes: Tasks 2-7; `language_gate` from `typo_engine()`.
- Produces:
  - `@dataclass(frozen=True) Universe(one_layer_periods: tuple, two_layer_periods: tuple, rotations: bool = True)`;
  - `placements_for(family) -> tuple[str,...]`, `systems_for(family, universe) -> list[System]`;
  - `cell_id(t, system) -> str`, `cell_periods(system) -> tuple[int,...]`, `new_cell(system) -> dict`;
  - `make_layers(system, words, rhos, T) -> list[Layer]`;
  - `run_sweep(ct, cribs, universe, index, motivated, trans_iter, *, cell_sizes=None, examples_cap=200, verify_survivors=True, flag=1e-3) -> dict` with keys `cells` (cell_id to dict), `survivors` (list[dict]) and `flagged` (list[dict]).
  - Cell dict fields: `periods`, `n_raw`, `n_systems`, `n_consistent`, `n_consistent_raw`, `exp_consistent`, `exp_cons_sig`, `n_survivors`, `n_tuples`, `n_cons_significant`, `n_verify_fail`, `examples`.

Cell granularity follows the spec in every family except F1s/F1u, where widths are aggregated (widths are recorded in every survivor or flag). This is **Amendment A1**, recorded by Task 12 in the spec before any K4 contact. Per-width cells for F1u would be about 3e7 ledger rows.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_keydisc_sweep.py
import tests.keydisc_util as U
from keydisc.prereg import PREREG, build_dictionary
from keydisc.screen import DictIndex
from keydisc import transpo as T
from keydisc.sweep import Universe, cell_id, run_sweep, systems_for

def _gate_index(lengths):
    D, M = build_dictionary()
    return DictIndex(D, lengths=lengths), M

def test_systems_for_counts():
    u = Universe(tuple(range(3, 26)), tuple(range(3, 16)))
    assert len(systems_for("F0", u)) == 23 + 91
    assert len(systems_for("F1s", u)) == 46 + 182 + 169
    assert len(systems_for("F1u", u)) == 69 + 273 + 507

def test_gate_g1_k1_palimpsest():
    pc = U.load_panel()
    cribs = {q: pc._K1_PT[q] for q in PREREG["k1_gate_positions"]}
    idx, M = _gate_index((10,))
    res = run_sweep(pc._K1_CT, cribs, Universe((10,), ()), idx, M, T.iter_f0(63))
    hits = [s for s in res["survivors"] if s["words"] == ["PALIMPSEST"]]
    assert hits and hits[0]["phase"] == "PHASE0" and hits[0]["key_identified"] and hits[0]["verified"]
    assert hits[0]["T"] == 0 and hits[0]["tier"] == "PRIMARY"

def test_gate_g2_k2_abscissa():
    pc = U.load_panel()
    cribs = {q: pc._K2_PT[q] for q in PREREG["k2_gate_positions"]}
    idx, M = _gate_index((8,))
    res = run_sweep(pc._K2_CT, cribs, Universe((8,), ()), idx, M, T.iter_f0(369))
    hits = [s for s in res["survivors"] if s["words"] == ["ABSCISSA"]]
    assert hits and hits[0]["phase"] == "PHASE0" and hits[0]["key_identified"] and hits[0]["verified"]

def test_dedupe_attribution_counts_raw_members():
    from kryptos.kernel.constants import CT, CRIB_DICT
    idx = DictIndex(U.small_words((5,), 50))
    trans = list(T.iter_f1s(97, range(2, 97)))
    res = run_sweep(CT, CRIB_DICT, Universe((5,), ()), idx, set(), iter(trans), verify_survivors=False)
    total_raw = sum(c["n_raw"] for cid, c in res["cells"].items() if cid.endswith("before:5"))
    assert total_raw == len(trans)
```

- [ ] **Step 2: Run to verify it fails**

Run: `PYTHONPATH=src pytest tests/test_keydisc_sweep.py -q`
Expected: FAIL (`ModuleNotFoundError: keydisc.sweep`).

- [ ] **Step 3: Implement**

```python
# scripts/campaigns/keydisc/sweep.py
"""run_sweep: the single entry point for K4, the null and every gate (spec section 5, item 1)."""
from __future__ import annotations

import itertools
from collections import Counter
from dataclasses import dataclass
from typing import Iterable, Mapping, Optional

from keydisc.cipher import Layer
from keydisc.labels import consistency_significant, identification, phase_label, tier
from keydisc.prereg import KA
from keydisc.screen import DictIndex, screen_one, screen_two
from keydisc.solver import build_equations, solve
from keydisc.transpo import crib_key, typo_engine
from keydisc.verify_path import verify_survivor


@dataclass(frozen=True)
class Universe:
    one_layer_periods: tuple
    two_layer_periods: tuple
    rotations: bool = True


_PLACEMENTS = {"F0": ("before",), "F1s": ("before", "after"), "F2A": ("before", "after"),
               "F2D": ("before", "after"), "F1u": ("before", "between", "after"),
               "F1k": ("before", "between", "after")}


def placements_for(family: str) -> tuple:
    return _PLACEMENTS[family]


def systems_for(family: str, universe: Universe) -> list[tuple]:
    pls = placements_for(family)
    out: list[tuple] = [((pl, p),) for pl in pls for p in universe.one_layer_periods]
    tp = list(universe.two_layer_periods)
    for pl in pls:
        for i, p1 in enumerate(tp):
            for p2 in tp[i:]:
                out.append(((pl, p1), (pl, p2)))
    for a, b in itertools.combinations(pls, 2):
        for p1 in tp:
            for p2 in tp:
                out.append(((a, p1), (b, p2)))
    return out


def cell_id(t, system) -> str:
    f = t.family
    if f == "F0":
        base = "F0"
    elif f == "F1s":
        _, o, d = t.params
        base = f"F1s|{o},{d}"
    elif f == "F1u":
        _, o1, d1, _, o2, d2 = t.params
        base = f"F1u|{o1},{d1}|{o2},{d2}"
    elif f == "F1k":
        w1, _, d1, w2, _, d2 = t.params
        base = f"F1k|w={w1},{w2}|{d1},{d2}"
    else:
        base = f"{f}|w={t.params[0]}|{t.params[1]}"
    return base + "|" + "+".join(f"{pl}:{p}" for pl, p in system)


def cell_periods(system) -> tuple:
    return tuple(p for _, p in system)


def new_cell(system) -> dict:
    return {"periods": list(cell_periods(system)), "n_raw": 0, "n_systems": 0, "n_consistent": 0,
            "n_consistent_raw": 0, "exp_consistent": 0.0, "exp_cons_sig": 0.0, "n_survivors": 0,
            "n_tuples": 0, "n_cons_significant": 0, "n_verify_fail": 0, "examples": []}


def make_layers(system, words, rhos, T) -> list[Layer]:
    layers = []
    for i, ((pl, _), w, rho) in enumerate(zip(system, words, rhos)):
        layers.append(Layer(w, pl, phase=rho, indicator=KA[T % 26] if i == 0 else "K"))
    return layers


def _jsonable(params) -> list:
    return [list(x) if isinstance(x, tuple) else x for x in params]


def run_sweep(ct: str, cribs: Mapping[int, str], universe: Universe, index: DictIndex, motivated,
              trans_iter: Iterable, *, cell_sizes: Optional[Mapping[str, int]] = None, examples_cap: int = 200,
              verify_survivors: bool = True, flag: float = 1e-3) -> dict:
    cps = sorted(cribs)
    groups: dict[tuple, list] = {}
    for t in trans_iter:
        groups.setdefault(crib_key(t, cps), []).append(t)
    sizes = {p: index.size(p) for p in index.words}
    lang = typo_engine().language_gate
    cells: dict[str, dict] = {}
    survivors: list[dict] = []
    flagged: list[dict] = []
    for members in groups.values():
        rep = members[0]
        for system in systems_for(rep.family, universe):
            eqs = build_equations(ct, cribs, rep, system)
            solved = solve(eqs, len(system))
            member_cells = Counter(cell_id(m, system) for m in members)
            for cid, cnt in member_cells.items():
                cell = cells.get(cid) or cells.setdefault(cid, new_cell(system))
                cell["n_raw"] += cnt
                cell["n_systems"] += 1
                pc = 26.0 ** -solved.checks
                cell["exp_consistent"] += pc
                n_cell = (cell_sizes or {}).get(cid, cnt)
                if consistency_significant(n_cell, solved.checks, flag):
                    cell["exp_cons_sig"] += pc
                if solved.consistent:
                    cell["n_consistent"] += 1
                    cell["n_consistent_raw"] += cnt
            if not solved.consistent:
                continue
            for m in members:
                cid = cell_id(m, system)
                n_cell = (cell_sizes or {}).get(cid, member_cells[cid])
                if consistency_significant(n_cell, solved.checks, flag):
                    cells[cid]["n_cons_significant"] += 1
                    flagged.append({"cell": cid, "family": m.family, "params": _jsonable(m.params),
                                    "system": [list(s) for s in system], "checks": solved.checks,
                                    "rank": solved.rank})
            if len(system) == 1:
                (_, p), = system
                tuples = [((w,), (rho,), T) for w, rho, T in screen_one(index, p, solved.values, universe.rotations)]
            else:
                (pl1, p1), (pl2, p2) = system
                tuples = [((w1, w2), (r1, r2), T) for w1, r1, w2, r2, T in
                          screen_two(index, p1, p2, solved, universe.rotations, symmetric=(pl1 == pl2 and p1 == p2))]
            if not tuples:
                continue
            ident = identification(system, solved, sizes, universe.rotations)
            for m in members:
                cid = cell_id(m, system)
                cell = cells[cid]
                cell["n_survivors"] += 1
                cell["n_tuples"] += len(tuples)
                for words, rhos, T in tuples:
                    rec = {"cell": cid, "family": m.family, "params": _jsonable(m.params),
                           "system": [list(s) for s in system], "words": list(words), "rotations": list(rhos),
                           "T": T, "rank": solved.rank, "checks": solved.checks,
                           "components": solved.n_components, "tier": tier(words, motivated),
                           "phase": phase_label(rhos), **ident}
                    if verify_survivors:
                        v = verify_survivor(ct, cribs, m.family, m.params, make_layers(system, words, rhos, T))
                        rec["verified"] = v["ok"]
                        rec["plaintext"] = v["plaintext"]
                        ok, reason, sc = lang(v["plaintext"], cps)
                        rec["language_pass"] = ok
                        rec["language_mean"] = sc.get("mean")
                        if not v["ok"]:
                            cell["n_verify_fail"] += 1
                    survivors.append(rec)
                    if len(cell["examples"]) < examples_cap:
                        cell["examples"].append({k: rec[k] for k in ("words", "rotations", "T", "params", "key_identified")})
    return {"cells": cells, "survivors": survivors, "flagged": flagged}
```

- [ ] **Step 4: Run to verify it passes**

Run: `PYTHONPATH=src pytest tests/test_keydisc_sweep.py -q`
Expected: 5 passed. G1 and G2 build bitsets only for lengths 10 and 8.

- [ ] **Step 5: Commit**

```bash
git add scripts/campaigns/keydisc/sweep.py tests/test_keydisc_sweep.py
git commit -m "feat(keydisc): run_sweep entry point with K1/K2 gates G1 and G2"
```

---

### Task 9: Planted-control suite (gate G4)

**Files:**
- Test: `tests/test_keydisc_gate_g4.py`

**Interfaces:**
- Consumes: `run_sweep`, `Universe` (Task 8); the family iterators (Task 3); `encrypt_model`, `Layer` (Task 2); `DictIndex` (Task 6).

- [ ] **Step 1: Write the planted suite**

The suite covers every family, every placement kind, periods 3 and 4, C >= 2, wildcard residues, non-K indicators with T != 0, a rotated key, and an F1 route whose cribs touch fewer than 5 residues.

```python
# tests/test_keydisc_gate_g4.py
import random
import pytest
import tests.keydisc_util as U
from kryptos.kernel.constants import CRIB_DICT
from keydisc import transpo as T
from keydisc.cipher import Layer, encrypt_model
from keydisc.screen import DictIndex
from keydisc.sweep import Universe, run_sweep

WORDS = U.small_words((3, 4, 5, 6, 7, 8, 9, 10), 80,
                      must=("CAT", "LUCID", "SHADOW", "COMPASS", "LODESTONE", "MERIDIAN", "NUANCE", "EAST"))
IDX = DictIndex(WORDS)

def _pt(seed):
    rng = random.Random(seed)
    pt = [rng.choice("ETAOINSHRDLUCMFWYPGB") for _ in range(97)]
    for q, c in CRIB_DICT.items():
        pt[q] = c
    return "".join(pt)

def _trans(family):
    if family == "F0":
        return next(T.iter_f0(97))
    if family == "F1s":
        return next(t for t in T.iter_f1s(97, (14,)) if t.params == (14, "identity", "up"))
    if family == "F1u":
        return next(t for t in T.iter_f1u_block(97, 42, (14,)) if t.params == (42, "identity", "up", 14, "identity", "up"))
    if family == "F1k":
        return list(T.iter_f1k_block(97, 4, "up", 5, 5, "down"))[37]
    if family == "F2A":
        return next(t for t in T.iter_f2a_block(97, 6, "fill_cols_up", (2, 0)) if t.params[2] == (2, 0, 5, 1, 4, 3))
    if family == "F2D":
        orders = T.f2d_unique_orders(["LODESTONEXY"], 11)
        return next(T.iter_f2d_block(97, 11, "read_cols_down", orders))

PLANTS = [
    ("F0", [Layer("LUCID", "before", 0, "K")]),
    ("F0", [Layer("CAT", "before", 1, "Q"), Layer("SHADOW", "before", 2, "Z")]),
    ("F1s", [Layer("COMPASS", "after", 3, "M")]),
    ("F1s", [Layer("EAST", "before", 0, "K"), Layer("NUANCE", "after", 5, "B")]),
    ("F1u", [Layer("MERIDIAN", "between", 0, "K")]),
    ("F1u", [Layer("SHADOW", "before", 1, "R"), Layer("LODESTONE", "after", 0, "Y")]),
    ("F1k", [Layer("CAT", "between", 0, "D"), Layer("COMPASS", "after", 2, "K")]),
    ("F2A", [Layer("LUCID", "before", 4, "S"), Layer("SHADOW", "before", 0, "K")]),
    ("F2D", [Layer("NUANCE", "after", 0, "K")]),
]

@pytest.mark.parametrize("family,layers", PLANTS, ids=[f"{f}-{i}" for i, (f, _) in enumerate(PLANTS)])
def test_planted_recovered(family, layers):
    t = _trans(family)
    ct = encrypt_model(_pt(len(layers) * 13 + 5), t.j, t.j1, layers)
    periods = tuple(len(l.word) for l in layers)
    u = Universe(tuple(sorted(set(periods))) if len(layers) == 1 else (),
                 tuple(sorted(set(periods))) if len(layers) == 2 else ())
    res = run_sweep(ct, CRIB_DICT, u, IDX, set(), iter([t]))
    want_words = [l.word for l in layers]
    want_rot = [l.phase for l in layers]
    from keydisc.prereg import KA_IDX
    want_T = sum(KA_IDX[l.indicator] for l in layers) % 26
    hits = [s for s in res["survivors"] if s["words"] == want_words and s["rotations"] == want_rot
            and s["T"] == want_T and [pl for pl, _ in s["system"]] == [l.placement for l in layers]]
    assert hits, f"plant not recovered: {family} {layers}"
    assert all(h["verified"] for h in hits)

def test_suite_contains_multicomponent_plant():
    # F0 with periods (3, 6): q%6 determines q%3, so the residue graph splits into exactly 3 components
    from keydisc.solver import build_equations, solve_two
    t = _trans("F0")
    layers = [Layer("CAT", "before", 1, "Q"), Layer("SHADOW", "before", 2, "Z")]
    ct = encrypt_model(_pt(31), t.j, t.j1, layers)
    s = solve_two(build_equations(ct, CRIB_DICT, t, (("before", 3), ("before", 6))))
    assert s.consistent and s.n_components == 3

def test_wildcard_plant_recovered():
    # F1s (14, identity, up), 'after', period 7: crib positions map to residues missing {0, 3, 6}
    t = _trans("F1s")
    assert sorted(set(range(7)) - {t.j[q] % 7 for q in CRIB_DICT}) == [0, 3, 6]
    layers = [Layer("COMPASS", "after", 2, "V")]
    ct = encrypt_model(_pt(91), t.j, t.j1, layers)
    res = run_sweep(ct, CRIB_DICT, Universe((7,), ()), IDX, set(), iter([t]))
    hits = [h for h in res["survivors"] if h["words"] == ["COMPASS"] and h["rotations"] == [2]]
    assert hits and all(h["verified"] for h in hits)

def test_route_with_few_touched_residues_is_recovered():
    t = _trans("F1s")
    layers = [Layer("CAT", "after", 0, "K")]
    ct = encrypt_model(_pt(77), t.j, t.j1, layers)
    res = run_sweep(ct, CRIB_DICT, Universe((3,), ()), IDX, set(), iter([t]))
    assert any(s["words"] == ["CAT"] for s in res["survivors"])
```

Both structural properties were computed while writing this plan (2026-09-27): F0 (3, 6) gives exactly 3 components, and F1s (14, identity, up) 'after' p = 7 leaves residues {0, 3, 6} untouched. The tests assert both facts, so a regression in the geometry or the solver fails loudly. Wildcard residues are handled by the screen as unconstrained letters.

- [ ] **Step 2: Run the suite**

Run: `PYTHONPATH=src pytest tests/test_keydisc_gate_g4.py -q`
Expected: every plant passes. A failing plant is a real engine bug. Fix the engine (Tasks 3-8), never the plant.

- [ ] **Step 3: Commit**

```bash
git add tests/test_keydisc_gate_g4.py
git commit -m "test(keydisc): gate G4 planted-control suite across families and placements"
```

---

### Task 10: Screen correctness and the false-survivor identity (gate G5)

**Files:**
- Test: `tests/test_keydisc_gate_g5.py`

**Interfaces:**
- Consumes: `DictIndex`, `screen_one`, `screen_two`, `naive_one`, `naive_two` (Task 6); `solve_one`, `solve_two` (Task 5); `poisson_interval` (Task 7).

- [ ] **Step 1: Write the gate**

The test uses random ciphertexts with k reduced cribs. It checks fast == naive per trial, then checks the summed observed count against the identity inside the Poisson 99.9% interval.

```python
# tests/test_keydisc_gate_g5.py
import random
import tests.keydisc_util as U
from keydisc.screen import DictIndex, naive_one, naive_two, screen_one, screen_two
from keydisc.solver import solve_one, solve_two
from keydisc.stats import poisson_interval

WORDS = U.small_words((4, 5, 6), 40)
IDX = DictIndex(WORDS)
BYLEN = {p: IDX.words[p] for p in IDX.words}

def test_one_layer_identity_and_equality():
    rng = random.Random(20260927)
    p, k, trials = 6, 4, 400
    W = IDX.size(p)
    expected_per = W * p * 26.0 ** -(k - 1)
    observed = 0
    for _ in range(trials):
        eqs = [(rng.randrange(p), rng.randrange(26)) for _ in range(k)]
        s = solve_one(eqs)
        fast = sorted(screen_one(IDX, p, s.values, True)) if s.consistent else []
        assert fast == sorted(naive_one(BYLEN, p, eqs, True))
        observed += len(fast)
    lo, hi = poisson_interval(expected_per * trials, 0.001)
    assert lo <= observed <= hi, (observed, expected_per * trials)

def test_two_layer_identity_and_equality_multicomponent():
    rng = random.Random(20260928)
    p1, p2, k, trials = 4, 5, 5, 120
    W1, W2 = IDX.size(p1), IDX.size(p2)
    expected_per = W1 * p1 * W2 * p2 * 26.0 ** -(k - 1)
    observed, comps_seen = 0, set()
    for _ in range(trials):
        eqs = [(rng.randrange(p1), rng.randrange(p2), rng.randrange(26)) for _ in range(k)]
        s = solve_two(eqs)
        comps_seen.add(s.n_components)
        fast = sorted(screen_two(IDX, p1, p2, s, True)) if s.consistent else []
        assert fast == sorted(naive_two(BYLEN, p1, p2, eqs, True))
        observed += len(fast)
    lo, hi = poisson_interval(expected_per * trials, 0.001)
    assert lo <= observed <= hi, (observed, expected_per * trials)
    assert max(comps_seen) >= 4
```

The identity is exact for uniform random ciphertexts only when every residue is equally likely to be touched. The sampling above picks residues uniformly, so it matches. If the two-layer trial count makes the naive screen slower than about 60 s, lower `trials` but keep the expectation (`expected_per * trials`) at 10 or more, so the Poisson test keeps its power.

- [ ] **Step 2: Run the gate**

Run: `PYTHONPATH=src pytest tests/test_keydisc_gate_g5.py -q`
Expected: 2 passed. A band violation is a halt condition: report it and do not tune the numbers to pass.

- [ ] **Step 3: Commit**

```bash
git add tests/test_keydisc_gate_g5.py
git commit -m "test(keydisc): gate G5 screen equality and false-survivor identity"
```

---

### Task 11: Runner (blocks, parallel execution, checkpoint/resume, null phase, halts, outputs, G6 check)

**Files:**
- Create: `scripts/campaigns/keydisc/runner.py`
- Test: `tests/test_keydisc_runner.py`

**Interfaces:**
- Consumes: everything above.
- Produces:
  - `@dataclass(frozen=True) Block(family: str, key: tuple)` with `.id: str`;
  - `PHASE_FAMILIES = {1: ("F0","F1s","F1u"), 2: ("F2A",), 3: ("F2D",), 4: ("F1k",)}`;
  - `blocks_for_phase(phase, dict_words) -> list[Block]`, `iter_block(block, dict_words) -> Iterator[Trans]`;
  - `cell_sizes_for(blocks, universe, dict_words) -> dict[str,int]`;
  - `variant_ct(variant) -> str` (`"k4"`, `"shuf:N"`, `"bench:N"`);
  - `merge_cells(dst, src, examples_cap, block_id) -> None`;
  - `class HaltForAudit(RuntimeError)`;
  - `run_phase(phase, out_dir, *, workers, batch_size=1, affinity="none", resume=False, deviation=False, variants_null=True, block_limit=None, index=None, dict_words=None) -> dict` (the results.json content);
  - `repair_checkpoint_tail(path) -> int`;
  - `g6_check(cells) -> dict` (ok flag, mismatches);
  - `cell_null_status(blocks, runs, seen, required) -> str`;
  - `run_phase` also accepts `blocks_override` (a block list replacing the phase's blocks; marks the run exploratory) and `bench_variant` (e.g. `"bench:1000003"`; skips the null).
- Output files in `out_dir`: `checkpoint.jsonl`, `results.json`, `coverage_ledger.csv`, `summary.md`.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_keydisc_runner.py
import json, os
import pytest
import tests.keydisc_util as U
from keydisc import runner as R
from keydisc.screen import DictIndex

SMALL = U.small_words((3, 4, 5), 30)

def _small_phase(tmp, **kw):
    idx = DictIndex(SMALL)
    dw = {p: idx.words[p] for p in idx.words}
    return R.run_phase(1, str(tmp), workers=2, block_limit=3, index=idx, dict_words=dw,
                       universe_override=((3, 4), (3,)), **kw)

def test_phase_writes_outputs_and_is_deterministic(tmp_path):
    a = _small_phase(tmp_path / "a")
    b = _small_phase(tmp_path / "b")
    for d in ("a", "b"):
        for f in ("results.json", "coverage_ledger.csv", "summary.md", "checkpoint.jsonl"):
            assert os.path.exists(tmp_path / d / f)
    strip = lambda r: {k: v for k, v in r.items() if k not in ("run_utc", "wall_s", "out_dir")}
    assert strip(a) == strip(b)

def test_resume_repairs_torn_checkpoint(tmp_path):
    full = _small_phase(tmp_path / "full")
    part = tmp_path / "part"
    _small_phase(part)
    ck = part / "checkpoint.jsonl"
    lines = ck.read_text().splitlines(keepends=True)
    ck.write_text("".join(lines[:-2]) + lines[-2][: len(lines[-2]) // 2])
    assert R.repair_checkpoint_tail(str(ck)) > 0
    resumed = _small_phase(part, resume=True)
    strip = lambda r: {k: v for k, v in r.items() if k not in ("run_utc", "wall_s", "out_dir")}
    assert strip(resumed) == strip(full)

def test_null_survivor_halts_phase(tmp_path, monkeypatch):
    real = R._run_block_local
    def fake(args):
        out = real(args)
        if args[1].startswith("shuf:"):
            out["n_survivors"] = 1
        return out
    monkeypatch.setattr(R, "_run_block_local", fake)
    res = _small_phase(tmp_path / "h")
    assert res["status"] == "HALTED_FOR_AUDIT"
    assert os.path.exists(tmp_path / "h" / "results.json")

def test_incomplete_null_is_not_clean():
    runs = [{"n_survivors": 0, "n_verify_fail": 0, "complete": True}] * 40
    seen = {"b1": {f"shuf:{i}" for i in range(20)}, "b2": {f"shuf:{i}" for i in range(19)}}
    assert R.cell_null_status(["b1"], runs, seen, 20) == "NULL_CLEAN"
    assert R.cell_null_status(["b1", "b2"], runs, seen, 20) == "NULL_NOT_RUN"

def test_blocks_override_marks_exploratory(tmp_path):
    idx = DictIndex(SMALL)
    dw = {p: idx.words[p] for p in idx.words}
    res = R.run_phase(1, str(tmp_path / "o"), workers=1, index=idx, dict_words=dw, variants_null=False,
                      blocks_override=[R.Block("F0", ())], universe_override=((3,), ()))
    assert res["exploratory"] is True and res["n_blocks"] == 1

def test_blocks_for_phase_counts():
    dw = {11: ["LODESTONEXY", "ABCDEFGHIJK"]}
    assert len(R.blocks_for_phase(1, dw)) == 2 + 95
    assert len(R.blocks_for_phase(2, dw)) == 4 * (1 + 1 + sum(w * (w - 1) for w in range(4, 11)))
    assert len(R.blocks_for_phase(4, dw)) == sum(__import__("math").factorial(w1) for w1 in range(2, 8)) * 2 * 6 * 2
```

In the test, `universe_override=((3, 4), (3,))` restricts the periods for speed. Since that is a deviation from the frozen universe, `run_phase` must stamp the result EXPLORATORY whenever `universe_override` is given (see the implementation). Because the test uses `workers=2`, `_run_block_local` must be the function executed in workers and must be patchable at module level. The implementation below routes both serial and pooled execution through `R._run_block_local` looked up at call time. For the monkeypatch to reach pool workers, the executor must use the fork start method and submit after patching, which the implementation does.

- [ ] **Step 2: Run to verify it fails**

Run: `PYTHONPATH=src pytest tests/test_keydisc_runner.py -q`
Expected: FAIL (`ModuleNotFoundError: keydisc.runner`).

- [ ] **Step 3: Implement**

```python
# scripts/campaigns/keydisc/runner.py
"""Phase execution: blocks, fork pool, checkpoint/resume, null phase, halts and outputs (spec sections 7, 9, 11)."""
from __future__ import annotations

import csv
import hashlib
import itertools
import json
import math
import multiprocessing as mp
import os
import random
import signal
import time
from concurrent.futures import ProcessPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Iterator, Mapping, Optional

from kryptos.kernel.constants import CRIB_DICT, CT

from keydisc import transpo as T
from keydisc.prereg import PREREG, build_dictionary, file_sha256, prereg_hash, ROOT, W_TABLE
from keydisc.screen import DictIndex
from keydisc.stats import canary_cells, expected_false_per_system, null_status, poisson_upper
from keydisc.sweep import Universe, cell_id, run_sweep, systems_for

PHASE_FAMILIES = {1: ("F0", "F1s", "F1u"), 2: ("F2A",), 3: ("F2D",), 4: ("F1k",)}
FULL_NULL_FAMILIES = ("F0", "F1s", "F1u")
L = PREREG["L"]
F1W = range(PREREG["f1_widths"][0], PREREG["f1_widths"][1] + 1)
F1KW = range(PREREG["f1k_widths"][0], PREREG["f1k_widths"][1] + 1)


class HaltForAudit(RuntimeError):
    pass


@dataclass(frozen=True)
class Block:
    family: str
    key: tuple

    @property
    def id(self) -> str:
        return self.family + "|" + ",".join(map(str, self.key))


def blocks_for_phase(phase: int, dict_words: Mapping[int, list]) -> list[Block]:
    out: list[Block] = []
    fams = PHASE_FAMILIES[phase]
    if "F0" in fams:
        out.append(Block("F0", ()))
    if "F1s" in fams:
        out.append(Block("F1s", ()))
    if "F1u" in fams:
        out += [Block("F1u", (w1,)) for w1 in F1W]
    if "F2A" in fams:
        for w in range(PREREG["f2_all_order_widths"][0], PREREG["f2_all_order_widths"][1] + 1):
            for g in T.F2_GEOMETRIES:
                prefixes = [()] if w <= 3 else [(a, b) for a in range(w) for b in range(w) if a != b]
                out += [Block("F2A", (w, g) + pre) for pre in prefixes]
    if "F2D" in fams:
        for w in range(PREREG["f2_dict_order_widths"][0], PREREG["f2_dict_order_widths"][1] + 1):
            n = len(T.f2d_unique_orders(dict_words.get(w, []), w)) if dict_words.get(w) else 0
            chunks = max(1, math.ceil(n / PREREG["f2d_chunk"])) if n else 0
            for g in T.F2_GEOMETRIES:
                out += [Block("F2D", (w, g, c)) for c in range(chunks)]
    if "F1k" in fams:
        for w1 in F1KW:
            for d1 in T.DIRECTIONS:
                for o1 in range(math.factorial(w1)):
                    for w2 in F1KW:
                        for d2 in T.DIRECTIONS:
                            out.append(Block("F1k", (w1, d1, o1, w2, d2)))
    return out


def iter_block(block: Block, dict_words: Mapping[int, list]) -> Iterator:
    f, k = block.family, block.key
    if f == "F0":
        return T.iter_f0(L)
    if f == "F1s":
        return T.iter_f1s(L, F1W)
    if f == "F1u":
        return T.iter_f1u_block(L, k[0], F1W)
    if f == "F2A":
        return T.iter_f2a_block(L, k[0], k[1], tuple(k[2:]))
    if f == "F2D":
        w, g, c = k
        orders = T.f2d_unique_orders(dict_words.get(w, []), w)
        return T.iter_f2d_block(L, w, g, orders[c * PREREG["f2d_chunk"]:(c + 1) * PREREG["f2d_chunk"]])
    if f == "F1k":
        return T.iter_f1k_block(L, *k)
    raise ValueError(f)


def variant_ct(variant: str) -> str:
    if variant == "k4":
        return CT
    kind, seed = variant.split(":")
    letters = list(CT)
    random.Random(int(seed)).shuffle(letters)
    out = "".join(letters)
    if kind == "bench" and out == CT:
        raise HaltForAudit("bench shuffle equals the real CT")
    return out


_STATE: dict = {}


def _init_worker(cpu_queue) -> None:
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    for var in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS", "NUMEXPR_NUM_THREADS"):
        os.environ[var] = "1"
    if cpu_queue is not None:
        try:
            os.sched_setaffinity(0, {cpu_queue.get_nowait()})
        except Exception as exc:  # noqa: BLE001 - affinity is optional; log and continue unpinned
            print(f"affinity not applied: {exc!r}", flush=True)


def _run_block_local(args) -> dict:
    block, variant = args
    st = _STATE
    t0 = time.perf_counter()
    res = run_sweep(variant_ct(variant), CRIB_DICT, st["universe"], st["index"], st["motivated"],
                    iter_block(block, st["dict_words"]), cell_sizes=st["cell_sizes"],
                    examples_cap=PREREG["examples_per_cell"], verify_survivors=True, flag=PREREG["consistency_config_flag"])
    return {"block": block.id, "variant": variant, "cells": res["cells"], "survivors": res["survivors"],
            "flagged": res["flagged"], "n_survivors": len(res["survivors"]),
            "n_verify_fail": sum(1 for s in res["survivors"] if not s.get("verified", True)),
            "elapsed": time.perf_counter() - t0}


def _dispatch(args) -> dict:
    import keydisc.runner as me  # late lookup so tests can monkeypatch _run_block_local
    return me._run_block_local(args)


def _dispatch_batch(batch) -> list[dict]:
    return [_dispatch(t) for t in batch]


def repair_checkpoint_tail(path: str) -> int:
    if not os.path.exists(path):
        return 0
    with open(path, "rb") as fh:
        data = fh.read()
    if not data or data.endswith(b"\n"):
        return 0
    cut = data.rfind(b"\n") + 1
    with open(path, "wb") as fh:
        fh.write(data[:cut])
    return len(data) - cut


def _load_checkpoint(path: str) -> dict:
    done = {}
    if os.path.exists(path):
        with open(path) as fh:
            for line in fh:
                line = line.strip()
                if line:
                    rec = json.loads(line)
                    done[(rec["block"], rec["variant"])] = rec
    return done


def merge_cells(dst: dict, src: Mapping, examples_cap: int, block_id: str) -> None:
    for cid, c in src.items():
        d = dst.get(cid)
        if d is None:
            d = dst[cid] = {k: (list(v) if isinstance(v, list) else v) for k, v in c.items()}
            d["examples"] = list(c["examples"][:examples_cap])
            d["blocks"] = [block_id]
            continue
        for k, v in c.items():
            if k in ("periods",):
                continue
            if k == "examples":
                d["examples"].extend(v[: max(0, examples_cap - len(d["examples"]))])
            else:
                d[k] += v
        d["blocks"].append(block_id)


def cell_sizes_for(blocks, universe: Universe, dict_words) -> dict[str, int]:
    sizes: dict[str, int] = {}
    for b in blocks:
        if b.family in ("F1k", "F2A"):
            continue
        for t in iter_block(b, dict_words):
            for system in systems_for(t.family, universe):
                cid = cell_id(t, system)
                sizes[cid] = sizes.get(cid, 0) + 1
    return sizes


def _execute(tasks, workers: int, batch_size: int, affinity: str, ck_path: str, done: dict, on_result) -> None:
    pending = [t for t in tasks if (t[0].id, t[1]) not in done]
    batches = [pending[i:i + max(1, batch_size)] for i in range(0, len(pending), max(1, batch_size))]
    if workers <= 1:
        for batch in batches:
            for rec in _dispatch_batch(batch):
                _append(ck_path, rec)
                on_result(rec)
        return
    ctx = mp.get_context("fork")
    cpu_q = None
    if affinity == "pin":
        topo = T.typo_engine().detect_topology()
        cpu_q = ctx.Queue()
        for c in T.typo_engine().pin_plan(workers, topo):
            cpu_q.put(c)
    prev = signal.signal(signal.SIGTERM, lambda *a: (_ for _ in ()).throw(KeyboardInterrupt()))
    ex = ProcessPoolExecutor(max_workers=workers, mp_context=ctx, initializer=_init_worker, initargs=(cpu_q,))
    try:
        futs = [ex.submit(_dispatch_batch, batch) for batch in batches]
        for fut in as_completed(futs):
            for rec in fut.result():
                _append(ck_path, rec)
                on_result(rec)
    except BaseException:
        ex.shutdown(wait=False, cancel_futures=True)
        raise
    finally:
        ex.shutdown(wait=True)
        signal.signal(signal.SIGTERM, prev)


def _append(path: str, rec: dict) -> None:
    with open(path, "a") as fh:
        fh.write(json.dumps(rec, sort_keys=True) + "\n")


def cell_null_status(blocks, runs, seen: Mapping[str, set], required: int) -> str:
    """NULL_CLEAN needs all `required` shuffles recorded for EVERY block covering the cell (spec section 7.1)."""
    complete = all(len(seen.get(b, ())) >= required for b in blocks)
    if runs is not None and not complete:
        runs = [dict(r, complete=False) for r in runs]
    return null_status(runs, required)


def g6_check(cells: Mapping[str, dict]) -> dict:
    path = os.path.join(ROOT, PREREG["g6_ledger"])
    if file_sha256(path) != PREREG["g6_ledger_sha256"]:
        return {"ok": False, "error": "G6 ledger hash mismatch"}
    layer_to_pl = {"key_then_trans": "before", "trans_then_key": "after"}
    want: dict[str, int] = {}
    with open(path) as fh:
        for row in csv.DictReader(fh):
            if row["arith"] != "KA/KA/+" or not 3 <= int(row["period"]) <= 25:
                continue
            cid = f"F2A|w={int(row['width'])}|{row['geometry']}|{layer_to_pl[row['layer']]}:{int(row['period'])}"
            want[cid] = int(row["k4"])
    mism = [(cid, v, cells.get(cid, {}).get("n_consistent_raw")) for cid, v in want.items()
            if cells.get(cid, {}).get("n_consistent_raw") != v]
    return {"ok": not mism, "n_compared": len(want), "mismatches": mism[:50]}


def run_phase(phase: int, out_dir: str, *, workers: int, batch_size: int = 1, affinity: str = "none",
              resume: bool = False, deviation: bool = False, variants_null: bool = True,
              block_limit: Optional[int] = None, index: Optional[DictIndex] = None,
              dict_words: Optional[Mapping[int, list]] = None, universe_override=None,
              bench_variant: Optional[str] = None, blocks_override: Optional[list] = None) -> dict:
    t0 = time.time()
    os.makedirs(out_dir, exist_ok=True)
    exploratory = (deviation or universe_override is not None or block_limit is not None
                   or blocks_override is not None)
    if universe_override is not None:
        universe = Universe(tuple(universe_override[0]), tuple(universe_override[1]), PREREG["rotations"])
    else:
        universe = Universe(tuple(PREREG["one_layer_periods"]), tuple(PREREG["two_layer_periods"]), PREREG["rotations"])
    D, M = build_dictionary()
    if index is None:
        index = DictIndex(D)
        index.build_all()
    if dict_words is None:
        dict_words = {p: index.words[p] for p in index.words}
    blocks = list(blocks_override) if blocks_override is not None else blocks_for_phase(phase, dict_words)
    if block_limit is not None:
        blocks = blocks[:block_limit]
    _STATE.update(universe=universe, index=index, motivated=M, dict_words=dict_words,
                  cell_sizes=cell_sizes_for(blocks, universe, dict_words))
    uhash = hashlib.sha256((prereg_hash() + f"|phase={phase}|" + "|".join(b.id for b in blocks)
                            + f"|{universe}").encode()).hexdigest()
    ck_path = os.path.join(out_dir, "checkpoint.jsonl")
    if resume:
        repair_checkpoint_tail(ck_path)
        done = _load_checkpoint(ck_path)
    else:
        if os.path.exists(ck_path):
            os.remove(ck_path)
        done = {}
    cells: dict = {}
    null_cells: dict = {}
    survivors: list = []
    flagged: list = []
    status = "COMPLETE"
    main_variant = bench_variant or "k4"

    def on_main(rec):
        merge_cells(cells, rec["cells"], PREREG["examples_per_cell"], rec["block"])
        survivors.extend(rec["survivors"])
        flagged.extend(rec["flagged"])
        if rec["n_verify_fail"]:
            raise HaltForAudit(f"verification failure in {rec['block']}")

    null_runs: dict = {}
    null_seen: dict = {}

    def on_null(rec):
        null_seen.setdefault(rec["block"], set()).add(rec["variant"])
        for cid, c in rec["cells"].items():
            null_runs.setdefault(cid, []).append({"n_survivors": c["n_survivors"],
                                                  "n_verify_fail": c["n_verify_fail"], "complete": True})
        if rec["n_survivors"] or rec["n_verify_fail"]:
            raise HaltForAudit(f"null survivor in {rec['block']} variant {rec['variant']}")

    try:
        for rec in done.values():
            (on_main if rec["variant"] == main_variant else on_null)(rec)
        _execute([(b, main_variant) for b in blocks], workers, batch_size, affinity, ck_path, done, on_main)
        if variants_null and main_variant == "k4":
            survivor_blocks = {b for c in cells.values() if c["n_survivors"] for b in c["blocks"]}
            excess_blocks = {b for c in cells.values()
                             if c["n_consistent"] > poisson_upper(c["exp_consistent"], PREREG["poisson_quantile"])
                             for b in c["blocks"]}
            heavy = [cid for cid in cells if not cid.startswith(FULL_NULL_FAMILIES)]
            canary = set(canary_cells(heavy, PREREG["canary_seed"], PREREG["canary_fraction"]))
            canary_blocks = {b for cid in canary for b in cells[cid]["blocks"]}
            null_blocks = [b for b in blocks if b.family in FULL_NULL_FAMILIES
                           or b.id in survivor_blocks | excess_blocks | canary_blocks]
            tasks = [(b, f"shuf:{s}") for s in range(PREREG["null_shuffles"]) for b in null_blocks]
            _execute(tasks, workers, batch_size, affinity, ck_path, done, on_null)
    except HaltForAudit as exc:
        status = "HALTED_FOR_AUDIT"
        halt_reason = str(exc)
    except KeyboardInterrupt:
        status = "INTERRUPTED"
    for cid, c in cells.items():
        c["null_status"] = cell_null_status(c["blocks"], null_runs.get(cid), null_seen, PREREG["null_shuffles"])
        c["consistency_excess"] = c["n_consistent"] > poisson_upper(c["exp_consistent"], PREREG["poisson_quantile"])
        c["e_false"] = c["n_systems"] * expected_false_per_system(c["periods"], W_TABLE, universe.rotations, PREREG["n_cribs"])
    result = {
        "campaign": PREREG["campaign"], "phase": phase, "status": status, "exploratory": exploratory,
        "prereg_hash": prereg_hash(), "universe_hash": uhash, "universe": str(universe),
        "variant": main_variant, "n_blocks": len(blocks), "n_cells": len(cells),
        "e_total": sum(c["e_false"] for c in cells.values()),
        "e_cons_total": sum(c["exp_cons_sig"] for c in cells.values()),
        "e_total_not_chance_threshold": PREREG["e_total_not_chance"],
        "survivors": sorted(survivors, key=lambda s: (s["cell"], s["words"], s["rotations"], s["T"])),
        "flagged": sorted(flagged, key=lambda f: (f["cell"], json.dumps(f["params"]))),
        "null_status_counts": {s: sum(1 for c in cells.values() if c["null_status"] == s)
                               for s in ("NULL_CLEAN", "NULL_SURVIVOR", "NULL_NOT_RUN")},
        "consistency_excess_cells": sorted(cid for cid, c in cells.items() if c["consistency_excess"]),
        "g6": g6_check(cells) if phase == 2 and not exploratory else None,
        "run_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "wall_s": time.time() - t0,
        "out_dir": out_dir,
    }
    if status == "HALTED_FOR_AUDIT":
        result["halt_reason"] = halt_reason
    if result["g6"] is not None and not result["g6"]["ok"]:
        result["status"] = "HALTED_FOR_AUDIT"
        result["halt_reason"] = "G6 cross-check failed"
    promoted = [s for s in result["survivors"] if s.get("verified") and s.get("language_pass")
                and cells[s["cell"]]["null_status"] == "NULL_CLEAN" and not exploratory]
    result["promoted_to_red_team"] = promoted
    result["survivor_not_chance_under_random_ct"] = result["e_total"] <= PREREG["e_total_not_chance"]
    _write_outputs(out_dir, result, cells)
    return result


def _write_outputs(out_dir: str, result: dict, cells: Mapping[str, dict]) -> None:
    with open(os.path.join(out_dir, "results.json"), "w") as fh:
        json.dump(result, fh, indent=1, sort_keys=True, default=str)
    fields = ["cell", "periods", "n_raw", "n_systems", "n_consistent", "n_consistent_raw", "exp_consistent",
              "exp_cons_sig", "n_survivors", "n_tuples", "n_cons_significant", "n_verify_fail", "null_status",
              "consistency_excess", "e_false"]
    with open(os.path.join(out_dir, "coverage_ledger.csv"), "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(fields)
        for cid in sorted(cells):
            c = cells[cid]
            w.writerow([cid] + [c.get(f) if f != "periods" else "/".join(map(str, c["periods"])) for f in fields[1:]])
    lines = [f"# {result['campaign']} phase {result['phase']} ({result['status']})", "",
             f"[INTERNAL RESULT] universe_hash `{result['universe_hash']}`; prereg `{result['prereg_hash']}`;"
             f" exploratory={result['exploratory']}.", "",
             f"- cells: {result['n_cells']}; survivors: {len(result['survivors'])};"
             f" promoted to red-team: {len(result['promoted_to_red_team'])}",
             f"- E_total (false dictionary survivors expected under a random CT): {result['e_total']:.3e}",
             f"- E_cons_total: {result['e_cons_total']:.3e}; consistency-excess cells: {len(result['consistency_excess_cells'])}",
             f"- null status counts: {result['null_status_counts']}",
             f"- G6: {result['g6']}"]
    with open(os.path.join(out_dir, "summary.md"), "w") as fh:
        fh.write("\n".join(lines) + "\n")
```

The resume test compares a resumed run with a fresh run. Both must see the same completed-block set, so `on_main` and `on_null` replay checkpoint records in file order before executing the rest, as above. The `strip` helper removes only timing and path fields.

Fixture support: `run_phase` accepts `index`/`dict_words` for tests. When `index` is given, `build_dictionary()` still runs to supply M, and the test's small index sets the sizes.

- [ ] **Step 4: Run to verify it passes**

Run: `PYTHONPATH=src pytest tests/test_keydisc_runner.py -q`
Expected: 6 passed.

- [ ] **Step 5: Commit**

```bash
git add scripts/campaigns/keydisc/runner.py tests/test_keydisc_runner.py
git commit -m "feat(keydisc): phase runner with checkpoint/resume, null phase, halts and G6 check"
```

---

### Task 12: CLI script, registration, spec amendment A1 and registration debt

**Files:**
- Create: `scripts/campaigns/f_key_discovery_algebraic_v1.py`
- Modify: `exhaustion_log.json` (add `f_key_discovery_algebraic_v1`, plus the debt entries below)
- Modify: `docs/campaigns/key_discovery_algebraic_design_2026_09_27.md` (append amendment A1)
- Modify: `scripts/_infra/attainable_crib_ceiling.py` (docstring rescope only)
- Test: `tests/test_keydisc_cli.py`

**Interfaces:**
- Consumes: `run_phase`, `blocks_for_phase`, `PHASE_FAMILIES` (Task 11); the gates via `run_sweep`.
- Produces: `main(argv) -> int`; `attack(ciphertext, **params) -> list[tuple[float,str,str]]`; `self_test() -> bool`.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_keydisc_cli.py
import importlib.util, os, sys
import tests.keydisc_util as U

def _cli():
    path = os.path.join(U.ROOT, "scripts", "campaigns", "f_key_discovery_algebraic_v1.py")
    spec = importlib.util.spec_from_file_location("kd_cli", path)
    m = importlib.util.module_from_spec(spec); sys.modules["kd_cli"] = m; spec.loader.exec_module(m)
    return m

def test_header_parseable():
    text = open(os.path.join(U.ROOT, "scripts", "campaigns", "f_key_discovery_algebraic_v1.py")).read()
    assert text.split('"""')[1].strip().startswith("Cipher:")

def test_self_test_passes():
    assert _cli().self_test() is True

def test_plan_runs(capsys):
    assert _cli().main(["--phase", "1", "--plan"]) == 0
    assert "blocks" in capsys.readouterr().out

def test_attack_contract():
    from kryptos.kernel.constants import CT
    out = _cli().attack(CT, periods=(5,))
    assert isinstance(out, list) and all(len(x) == 3 for x in out)
```

- [ ] **Step 2: Run to verify it fails**

Run: `PYTHONPATH=src pytest tests/test_keydisc_cli.py -q`
Expected: FAIL (file not found).

- [ ] **Step 3: Implement the CLI**

```python
#!/usr/bin/env python3
"""
Cipher: Quagmire III (KA/KA) keyword layers x K3-style / keyed-columnar transpositions; keys solved from cribs, dictionary-screened
Family: campaigns
Status: active
Keyspace: F0; F1s 380 maps; F1u 144,400; F1k 139,806,976; F2A 4,037,912 per geometry (w2-10); F2D dictionary orders w11-20; periods 3-25, pairs 3-15
Last run: never
Best score: n/a
"""
# E-KEYDISC-01. Spec + pre-registration: docs/campaigns/key_discovery_algebraic_design_2026_09_27.md
# Plan: docs/campaigns/key_discovery_algebraic_plan_2026_09_27.md
from __future__ import annotations

import argparse
import cProfile
import json
import os
import pstats
import random
import sys
import time

_ROOT = os.path.dirname(os.path.abspath(__file__))
while not os.path.exists(os.path.join(_ROOT, "src")):
    _ROOT = os.path.dirname(_ROOT)
for _p in (os.path.join(_ROOT, "src"), os.path.join(_ROOT, "scripts", "campaigns")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from kryptos.kernel.constants import CRIB_DICT  # noqa: E402

from keydisc import runner as R  # noqa: E402
from keydisc import transpo as T  # noqa: E402
from keydisc.prereg import PREREG, build_dictionary, prereg_hash  # noqa: E402
from keydisc.screen import DictIndex  # noqa: E402
from keydisc.sweep import Universe, run_sweep  # noqa: E402


def _panel():
    import importlib.util
    spec = importlib.util.spec_from_file_location("panel_cribs", os.path.join(_ROOT, "kryptosbot", "panel_cribs.py"))
    m = importlib.util.module_from_spec(spec)
    sys.modules["panel_cribs"] = m
    spec.loader.exec_module(m)
    return m


def self_test() -> bool:
    """G1, G2, G3 and G8 known-answer checks through the production code paths. Runs before every run or benchmark."""
    pc = _panel()
    D, M = build_dictionary()
    ok = True
    for ct, pt, pos, p, key in ((pc._K1_CT, pc._K1_PT, PREREG["k1_gate_positions"], 10, "PALIMPSEST"),
                                (pc._K2_CT, pc._K2_PT, PREREG["k2_gate_positions"], 8, "ABSCISSA")):
        idx = DictIndex(D, lengths=(p,))
        res = run_sweep(ct, {q: pt[q] for q in pos}, Universe((p,), ()), idx, M, T.iter_f0(len(ct)))
        hit = [s for s in res["survivors"] if s["words"] == [key] and s["phase"] == "PHASE0"
               and s["key_identified"] and s["verified"]]
        print(f"  [{'PASS' if hit else 'FAIL'}] {key} recovered through run_sweep")
        ok &= bool(hit)
    L = 336
    j = T.compose(T.stage_map(42, "identity", "up", L), T.stage_map(14, "identity", "up", L))
    ct = [""] * L
    for q in range(L):
        ct[j[q]] = pc._K3_PT[q]
    g3 = "".join(ct) == pc._K3_CT
    print(f"  [{'PASS' if g3 else 'FAIL'}] K3 route")
    from keydisc.verify_path import indep_geometry
    g8 = all(indep_geometry(list(range(w))[::-1], w, 97, g) == tuple(T.typo_engine().columnar_gather(list(range(w))[::-1], w, 97, g))
             for w in (2, 7, 14, 42, 96) for g in T.F2_GEOMETRIES)
    print(f"  [{'PASS' if g8 else 'FAIL'}] independent path == columnar_gather")
    return bool(ok and g3 and g8)


def attack(ciphertext: str, **params) -> list[tuple[float, str, str]]:
    """Standard contract: F0 one-layer screen (cheap). Score = -log10(E_spur)."""
    import math
    D, M = build_dictionary()
    periods = tuple(params.get("periods", PREREG["one_layer_periods"]))
    idx = DictIndex(D, lengths=periods)
    res = run_sweep(ciphertext, CRIB_DICT, Universe(periods, ()), idx, M, T.iter_f0(len(ciphertext)))
    out = [(-math.log10(max(s["espur"], 1e-300)), s.get("plaintext", ""), f"F0 {s['system']} {s['words']} T={s['T']}")
           for s in res["survivors"]]
    return sorted(out, key=lambda x: -x[0])


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="E-KEYDISC-01 crib-algebraic key discovery")
    ap.add_argument("--phase", type=int, choices=(1, 2, 3, 4))
    ap.add_argument("--workers", type=int, default=max(1, len(os.sched_getaffinity(0)) - 2))
    ap.add_argument("--batch-size", type=int, default=1)
    ap.add_argument("--affinity", choices=("auto", "none", "pin"), default="auto")
    ap.add_argument("--benchmark", action="store_true", help="time a block sample on a SHUFFLED CT (never K4)")
    ap.add_argument("--bench-blocks", type=int, default=40)
    ap.add_argument("--profile", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--plan", action="store_true")
    ap.add_argument("--resume", action="store_true")
    ap.add_argument("--out-dir")
    ap.add_argument("--allow-prereg-deviation", action="store_true")
    ap.add_argument("-q", "--quiet", action="store_true")
    a = ap.parse_args(argv)
    affinity = "none" if a.affinity == "auto" else a.affinity
    if a.self_test:
        return 0 if self_test() else 1
    if a.phase is None:
        ap.error("--phase is required")
    D, M = build_dictionary()
    words = {}
    for w in D:
        words.setdefault(len(w), []).append(w)
    blocks = R.blocks_for_phase(a.phase, words)
    if a.plan:
        print(json.dumps({"phase": a.phase, "families": R.PHASE_FAMILIES[a.phase], "blocks": len(blocks),
                          "prereg_hash": prereg_hash()}, indent=1))
        return 0
    if not self_test():
        print("self-test FAILED; refusing to run", file=sys.stderr)
        return 2
    if a.benchmark or a.profile:
        sample = random.Random(PREREG["bench_seed"]).sample(blocks, min(a.bench_blocks, len(blocks)))
        out = a.out_dir or os.path.join(_ROOT, "results", "e_keydisc_01", "benchmarks", f"phase{a.phase}_{int(time.time())}")
        if a.profile:
            prof = cProfile.Profile()
            prof.enable()
        t0 = time.time()
        res = R.run_phase(a.phase, out, workers=1 if a.profile else a.workers, batch_size=a.batch_size,
                          affinity=affinity, variants_null=False, block_limit=None,
                          bench_variant=f"bench:{PREREG['bench_seed']}", blocks_override=sample)
        wall = time.time() - t0
        if a.profile:
            prof.disable()
            pstats.Stats(prof).sort_stats("cumulative").print_stats(25)
        per_block = wall * max(1, a.workers) / len(sample)
        print(json.dumps({"sample_blocks": len(sample), "wall_s": wall, "cpu_s_per_block_est": per_block,
                          "projected_k4_cpu_h": per_block * len(blocks) / 3600,
                          "projected_k4_wall_h_at_workers": per_block * len(blocks) / 3600 / max(1, a.workers),
                          "e_total_sample": res["e_total"]}, indent=1))
        return 0
    out = a.out_dir or os.path.join(_ROOT, "results", "e_keydisc_01", f"phase{a.phase}_{time.strftime('%Y%m%dT%H%M%S')}")
    res = R.run_phase(a.phase, out, workers=a.workers, batch_size=a.batch_size, affinity=affinity,
                      resume=a.resume, deviation=a.allow_prereg_deviation)
    print(json.dumps({k: res[k] for k in ("status", "n_cells", "e_total", "null_status_counts")}, indent=1))
    print(f"promoted to red-team: {len(res['promoted_to_red_team'])}; outputs: {out}")
    return 0 if res["status"] == "COMPLETE" else 3


if __name__ == "__main__":
    sys.exit(main())
```

`run_phase` already accepts `blocks_override` and `bench_variant` (Task 11). The benchmark passes a seeded block sample and the bench shuffle, so it never touches real K4 and is always stamped exploratory.

- [ ] **Step 4: Append amendment A1 to the spec**

At the end of `docs/campaigns/key_discovery_algebraic_design_2026_09_27.md`, add:

```markdown
## 15. Amendments

- **A1 (2026-09-27, before any K4 contact).** Cell granularity for F1s and F1u aggregates over widths. The cell is (family, order/direction variant tuple, placement combination, period tuple), and widths are recorded in every survivor and flag. Reason: per-width F1u cells would give about 3e7 ledger rows. All other families keep the section 6.1 granularity. E_total and counts are unaffected; the only effect is on per-cell Poisson flags and canary units.
- **A2 (2026-09-27, before any K4 contact).** Deduplication (section 4.2) is exact within each block and not across blocks. E_total therefore counts, conservatively, any cross-block duplicate systems.
```

- [ ] **Step 5: Register and clear the registration debt**

Run this script. It adds entries only for ids that are absent, and prints what it did:

```bash
PYTHONPATH=src python3 - <<'EOF'
import json
p = "exhaustion_log.json"; s = open(p).read(); d = json.loads(s)
add = {
 "f_key_discovery_algebraic_v1": {"description": "E-KEYDISC-01: crib-algebraic key discovery; Quagmire III (KA/KA) keyword layers x K3-style and keyed-columnar transpositions; keys solved and dictionary-screened.", "family": "campaigns", "status": "active", "has_attack": True, "has_header": True, "keyspace": "see spec docs/campaigns/key_discovery_algebraic_design_2026_09_27.md", "last_run": "never", "notes": "Pre-registered 2026-09-27."},
 "f_quagmire_iii_outer_columnar_inner_2026_06_17": {"description": "Q3-outer over columnar-inner on K4 (June 2026): 3 tableaux x 366 thematic period words x 360 keyword orders; lcm arm KRYPTOS+PALIMPSEST 22x22.", "family": "campaigns", "status": "exhausted", "has_attack": True, "has_header": True, "keyspace": "131,760 per tableau + 174,240 lcm arm", "last_run": "2026-06-17", "best_score": "7/24", "notes": "Registered 2026-09-27 (registration debt). Excluded same-tableau stacks on a wrong argument; its null was skipped. Superseded in scope by E-KEYDISC-01."},
 "e_crib_70_quagmire3_exact_sweep": {"description": "Direct-frame free-alphabet Quagmire III exact sweep.", "family": "crib_analysis", "status": "exhausted", "has_attack": True, "has_header": True, "keyspace": "all 26! alphabets via exact linear algebra, periods 1-30", "last_run": "recorded in results/quagmire3_exact_sweep.json", "best_score": "contradicted p1-22,24,25 (L0)", "notes": "Registered 2026-09-27 (registration debt)."},
 "f_stacked_and_nonperiodic_ceiling": {"description": "Exact bipartite feasibility for stacked additive keys (AZ/AZ, KA/AZ, KA/PALIMPSEST), 127 sampled permutations at L=97.", "family": "crib_analysis", "status": "active", "has_attack": True, "has_header": True, "keyspace": "127 perms x pairs 2-14", "last_run": "2026-08-25", "notes": "Registered 2026-09-27 (registration debt). Partial coverage; lacked KA/KA."},
}
for k, v in add.items():
    if k in d: print("exists, left unchanged:", k)
    else: d[k] = v; print("added:", k)
open(p, "w").write(json.dumps(d, indent=2, sort_keys=True, ensure_ascii=True) + ("\n" if s.endswith("\n") else ""))
EOF
```

Then update the typo engine entry: set `"last_run"` to `"2026-09-27 (full pre-registered run in progress or complete; see results/e_typo_matrix_transposition_01/)"`. Before editing, confirm which ids actually exist with `grep -n` against the script files, so a debt entry uses the script's real id. If a script's id differs, use the real id.

- [ ] **Step 6: Rescope the attainable_crib_ceiling docstring**

In `scripts/_infra/attainable_crib_ceiling.py`, change the paragraph beginning "The STACKED case escapes this" to:

```
The STACKED case: the lcm-class bound computed here (--stacked) is LOOSE. For same-alphabet additive
stacks, the exact bipartite test (scripts/crib_analysis/f_stacked_and_nonperiodic_ceiling.py, and the
E-KEYDISC-01 solver) shows survivors only at the null rate, and only where the pair's exact rank reaches
24 (p1 + p2 >= 25). "A ceiling of 24 is common" holds only for pairs whose exact rank is below 24 under
this loose bound; do not use it as a gate for stacked campaigns.
```

- [ ] **Step 7: Run tests and reconcile**

Run: `PYTHONPATH=src pytest tests/test_keydisc_cli.py -q && PYTHONPATH=src python3 run_attack.py --reconcile 2>&1 | grep -c "f_key_discovery_algebraic_v1"`
Expected: 4 passed; the reconcile grep prints `0` (no mismatch for the new entry).

- [ ] **Step 8: Commit**

```bash
git add scripts/campaigns/f_key_discovery_algebraic_v1.py tests/test_keydisc_cli.py exhaustion_log.json docs/campaigns/key_discovery_algebraic_design_2026_09_27.md scripts/_infra/attainable_crib_ceiling.py
git commit -m "feat(keydisc): CLI, registration, amendments A1-A2, registration debt"
```

---

### Task 13: Full test pass and the pre-registration commit (the gate before any K4 contact)

**Files:**
- Modify: none, unless a failure forces a fix.

- [ ] **Step 1: Run the whole keydisc suite and the neighbouring suites**

Run: `PYTHONPATH=src pytest tests/test_keydisc_*.py tests/test_typo_matrix_transposition.py -q -n 4`
Expected: all pass.

- [ ] **Step 2: Run the self-test and the plan printout**

Run: `PYTHONPATH=src python3 -u scripts/campaigns/f_key_discovery_algebraic_v1.py --self-test && for p in 1 2 3 4; do PYTHONPATH=src python3 scripts/campaigns/f_key_discovery_algebraic_v1.py --phase $p --plan; done`
Expected: all PASS, and 4 JSON plans. Record the block counts.

- [ ] **Step 3: Commit the pre-registration marker**

```bash
git commit --allow-empty -m "prereg: E-KEYDISC-01 frozen (spec v2 + amendments A1-A2 + PREREG block); no K4 contact before this commit"
```

- [ ] **Step 4: Rebuild the null caches (repo doctrine after commits)**

Run: `PYTHONPATH=src python3 -u scripts/_infra/calibrate_null_baselines.py && PYTHONPATH=src python3 -u scripts/_infra/calibrate_null_baselines_r2_4.py`
Expected: both "Done". Leave `null_baselines/manifest.json` as it is.

---

### Task 14: Phase 1 (F0 + F1s + F1u): benchmark, then run on K4 with the full null

- [ ] **Step 0: Put the outputs on a volume with room (final-review FR-1)**

`/` had 7.8 GB free on 2026-09-28 and also serves the running typo campaign and cron, so the phase outputs go on `/data`. A symlink keeps the spec's `results/e_keydisc_01/<run_id>/` path valid:

```bash
mkdir -p /data/kryptos/results/e_keydisc_01 && [ ! -e results/e_keydisc_01 ] && ln -s /data/kryptos/results/e_keydisc_01 results/e_keydisc_01
```

`run_phase` projects the checkpoint size before any work and refuses (`InsufficientDisk`) when the volume lacks room plus a 1 GiB reserve. The measured projections are about 21 MB for phase 1 and about 2.4 GB for phase 4 (upper estimate 5.2 GB). A second run into an existing `--out-dir` is refused unless it passes `--resume` or `--restart`.

- [ ] **Step 1: Benchmark on a shuffled CT**

Run: `PYTHONPATH=src python3 -u scripts/campaigns/f_key_discovery_algebraic_v1.py --phase 1 --benchmark --workers 12`
Expected: JSON with `projected_k4_cpu_h`, `projected_k4_wall_h_at_workers`, `null.null_multiplier` (21 for phase 1, whose null is full) and `projected_k4_wall_h_with_null`. It also gives projected solves and screen calls, the rank-24 cells, `e_total_phase_upper_bound`, the checkpoint bytes and the environment. Report them.

- [ ] **Step 2: Run phase 1**

Run: `PYTHONPATH=src python3 -u scripts/campaigns/f_key_discovery_algebraic_v1.py --phase 1 --workers 26 --out-dir /data/kryptos/results/e_keydisc_01/phase1`
Expected: `status: COMPLETE`, E_total printed, `null_status_counts` with no `NULL_SURVIVOR`. On `HALTED_FOR_AUDIT`, stop and report `halt_reason`. Resume after a crash with `--resume`.

- [ ] **Step 3: Report**

Report these from `/data/kryptos/results/e_keydisc_01/phase1/` (= `results/e_keydisc_01/phase1/`):
- survivors, split PRIMARY/EXPLORATORY and KEY_IDENTIFIED;
- promoted-to-red-team entries, and any `pending_audit` entries (candidates held back because the run is not COMPLETE or its G6 cross-check failed);
- flagged consistency-significant configurations and consistency-excess cells;
- E_total, E_cons_total.

Any promoted entry goes to red-team review before anything else.

---

### Task 15: Worker benchmark, then phase 2 (F2A widths 2-10) with the G6 cross-check

- [ ] **Step 1: Worker benchmark (org policy)**

Run: `for cfg in "14 pin" "20 none" "28 none"; do set -- $cfg; PYTHONPATH=src python3 -u scripts/campaigns/f_key_discovery_algebraic_v1.py --phase 2 --benchmark --workers $1 --affinity $2 --bench-blocks 60; done`
Expected: 3 JSON outputs. Choose the fastest stable configuration, and record it with the machine load at the time.

- [ ] **Step 2: Run phase 2**

Run: `PYTHONPATH=src python3 -u scripts/campaigns/f_key_discovery_algebraic_v1.py --phase 2 --workers <chosen> --affinity <chosen> --out-dir /data/kryptos/results/e_keydisc_01/phase2`
Expected: `status: COMPLETE` and `g6.ok == true` (exact equality with the H-A ledger, including before p = 25 and after p >= 23). A G6 failure halts: report its mismatches.

- [ ] **Step 3: Report**

Same report fields as Task 14, Step 3.

---

### Task 16: Phase 3 (F2D dictionary orders, widths 11-20)

- [ ] **Step 1: Benchmark**

Run: `PYTHONPATH=src python3 -u scripts/campaigns/f_key_discovery_algebraic_v1.py --phase 3 --benchmark --workers <chosen>`

- [ ] **Step 2: Run**

Run: `PYTHONPATH=src python3 -u scripts/campaigns/f_key_discovery_algebraic_v1.py --phase 3 --workers <chosen> --affinity <chosen> --out-dir /data/kryptos/results/e_keydisc_01/phase3`

Expected: `status: COMPLETE` and `g6.ok == true`. In phase 3, `g6` checks that the F2D one-layer counts at widths 11-13, p 3-13 do not exceed the typo engine's exact Mode B zero. A failure halts.

- [ ] **Step 3: Report** as in Task 14, Step 3.

---

### Task 17: Phase 4 (F1k), under the 30-day rule

- [ ] **Step 1: Benchmark**

Run: `PYTHONPATH=src python3 -u scripts/campaigns/f_key_discovery_algebraic_v1.py --phase 4 --benchmark --workers <chosen> --bench-blocks 120`
Expected: projected wall time. If `projected_k4_wall_h_with_null` exceeds 720 h (30 days), STOP and report the numbers to Colin (spec section 9). Otherwise continue.

That figure is `projected_k4_wall_h_at_workers` x `null.null_multiplier`. The multiplier is 1 + 20 x (enumeration overhead + (1 - overhead) x selected fraction). For phase 4 it is about 2.0 or more: 20 shuffles over the 5% canary cells plus any flagged cells. (This corrects the earlier "x 1.05", which omitted the 20 shuffles.)

- [ ] **Step 2: Run detached, so it survives the session**

```bash
setsid nohup bash -c 'cd /home/cpatrick/kryptos && PYTHONPATH=src /home/cpatrick/kryptos/venv/bin/python3 -u scripts/campaigns/f_key_discovery_algebraic_v1.py --phase 4 --workers <chosen> --affinity <chosen> --out-dir /data/kryptos/results/e_keydisc_01/phase4 --resume >> /data/kryptos/results/e_keydisc_01/phase4.log 2>&1' >/dev/null 2>&1 < /dev/null &
```

A `--resume` refuses a checkpoint written by other code (code_hash, FR-4). Commit any fix before the run starts, not during it.

- [ ] **Step 3: Report on completion** as in Task 14, Step 3, then update `exhaustion_log.json` `last_run` and `best_score` for `f_key_discovery_algebraic_v1`, commit, and rebuild both null caches.

---

## Self-review notes (for the executor)

- Settle the `tests/` import form once in Task 1 (`import tests.keydisc_util` if `tests/__init__.py` exists; otherwise a `sys.path` insert plus `import keydisc_util`) and use it in every test file.
- Structural facts this plan relies on were computed while writing it (2026-09-27), and each is asserted by a test:
  - K1/K2 reproduce with `c = p + KA(key) - KA(K)`, both via our formula and via the kernel's `quagmire_encrypt(..., pt_alphabet_keyword="KRYPTOS")`;
  - the K3 route composes exactly through `columnar_gather`;
  - `invert_perm(keyword_to_order(...))` equals the kernel's `columnar_perm` for fill_cols_down;
  - F0 (3, 6) has 3 components;
  - F1s (14, identity, up) at p = 7 leaves residues {0, 3, 6} untouched.
