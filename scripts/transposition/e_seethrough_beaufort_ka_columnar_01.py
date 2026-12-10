#!/usr/bin/env python3
"""
Cipher: periodic Beaufort over KA (free key or Code Room see-through offset sets) composed with keyed columnar transposition (4 geometries, both layer orders)
Family: transposition/columnar
Status: active
Keyspace: widths 2-10 x all w! column orders (4,037,912 per geometry) x 4 geometries x 2 layer orders x periods 1-26 x key families F / ST (28 derived offset sets); secondary control: 7 other additive cells under F
Last run: 2026-09-27 (pre-registered real-K4 run, universe a599ebd9df1a9877, 12 workers; pass 1 674 s; re-runs with --resume for post-run additions: 16:08 (A1, 263 s) and 17:23 (A2, 1778 s))
Best score: CLEAN_NULL. F: 0 K4 survivors at p 1-21; ST: 0 at every p 1-26 (K4 and all 20 nulls); one SIGNAL band (p=24 F, 8854 vs null max 7842; chance bound 7/21 non-degenerate bands), 0/8854 pass the language gate (best -6.01 < -5.40); post-hoc gates (not verdict inputs): A1 primary non-SIGNAL F p 20-26 K4 0/750898, nulls 0/14028119; A2 7 secondary cells K4 0/5089647, nulls 0/97973016 (closest null -5.402)

E-SEETHROUGH-BEAUFORT-KA-COLUMNAR-01, hypothesis H-A of
docs/campaigns/code_room_tableau_cylinder_2026_09_27.md section 6.
PRE-REGISTERED before the first real-K4 run; the full text is kept verbatim in
the comment block below this docstring (moved there so scripts/lib/header.py,
which reads only the first 3000 characters, can parse this header).
Model: periodic Beaufort over KA (KA_idx(X) == key - KA_idx(P)) and the typo
engine's columnar_gather, layer orders key_then_trans / trans_then_key.
Universe: L=97, widths 2-10 x all w! orders x 4 geometries x 2 layer orders x
periods 1-26; families F (free key per residue class) and ST (all agreed key
values in one offset set derived from the Code Room script's see-through
families: row_per_ring, Cc=26, h -2..2, both wraps, every axis).
Survivor rule: exact 24/24 per-class crib agreement (ST: plus the set rule).
Null: the same pipeline on 20 shuffles random.Random(seed).shuffle(list(CT)),
seeds 0-19. Verdict: a (period, family) band is SIGNAL iff its K4 count
(summed over widths, geometries, layers) exceeds the null max; K4 survivors
in SIGNAL bands must pass the typo engine's language_gate (mean quadgram
>= -5.40 over >= 20 determined non-crib chars) to be PROMOTED (red-team, not
solved); any p <= 13 survivor or typo-engine cross-check mismatch is
ENGINE_INCONSISTENCY; otherwise CLEAN_NULL within scope.
"""
# ══════════════════════════════════════════════════════════════════════════════
# FULL PRE-REGISTRATION TEXT (verbatim as written before the first real-K4 run;
# it was the module docstring until the header was compacted for header.py)
# ══════════════════════════════════════════════════════════════════════════════
# E-SEETHROUGH-BEAUFORT-KA-COLUMNAR-01 (hypothesis H-A of
# docs/campaigns/code_room_tableau_cylinder_2026_09_27.md, section 6):
# "K4 = see-through Beaufort over KA after a columnar transposition".
#
# ==============================================================================
# PRE-REGISTRATION (written before the first real-K4 run; frozen in PREREG below)
# ==============================================================================
#
# MODEL [HYPOTHESIS]
#     key_then_trans:  PT --periodic Beaufort over KA (key indexed by PT position q,
#                      class q mod p)--> X --keyed columnar--> CT
#     trans_then_key:  PT --keyed columnar--> Y --periodic Beaufort over KA (key
#                      indexed by CT position i, class i mod p)--> CT
#     Beaufort over KA: KA_idx(X) == key - KA_idx(P) (mod 26). This is arithmetic
#     cell (ca, pa, sign) = (KA, KA, -1) of the typo engine's ARITH_CELLS, so the
#     key value a crib demands is t = KA_idx(X) + KA_idx(P) (mod 26).
#     Transposition: decryption gather g from the VALIDATED typo engine's
#     columnar_gather(seq, w, L, geometry) (imported, not reimplemented):
#     X[q] = CT[g[q]] (kernel gather convention output[i] = input[perm[i]]).
#     Geometries: read_cols_down / read_cols_up / fill_cols_down / fill_cols_up.
#     read_cols_down == invert_perm(columnar_perm) is the classical columnar.
#
# UNIVERSE [POLICY]
#     L = 97 (kernel CT), widths 2..10, EXHAUSTIVE over all w! column orders
#     (itertools.permutations order), 4 geometries, 2 layer orders, periods 1..26.
#     That is 4,037,912 orders per geometry and 16,151,648 transpositions; times
#     2 layers x 26 periods = 839,885,696 (transposition, layer, period)
#     configurations per key family. Cribs: kernel CRIB_DICT (24 letters,
#     0-indexed 21-33 and 63-73). Bean sets are NOT used anywhere (they are
#     frame-bound).
#
# KEY FAMILIES
#     F   FREE: any key value per residue class.
#     ST  SEE-THROUGH: every crib-constrained residue class's agreed key value lies
#         in ONE allowed offset set S (the same S for all classes). The allowed
#         sets are DERIVED AT RUNTIME from the Code Room script's own families
#         (scripts/geometry/e_code_room_tableau_cylinder_01.py): layout
#         row_per_ring, Cc = 26, IDEALIZED tableau, both wraps, pitch h in -2..2,
#         every axis2 in 0..25, LookupSpec("ST", "", "OUTSIDE", "INSIDE",
#         "reflect", axis2). Each bijective row must be exactly Beaufort over KA
#         (KA_idx(P) + KA_idx(row[P]) constant = the row offset; asserted). The
#         offset set of a family is the set of its row offsets; the allowed sets
#         are the distinct offset sets. Expected (asserted and test-checked):
#         h != 1 gives the 13 values of one parity (the axis parity); h = 1 gives
#         one value (degenerate); offset(ring) = 2(1-h)*ring + axis2 + c with c
#         even. So ST = {EVEN, ODD, CONST_0..CONST_25}. Each singleton lies inside
#         a parity class, so ST(any set) == "all constrained key values share one
#         parity". The same derivation is re-checked on all 8 carved-tableau
#         variants at Cc = 26 (every Beaufort-over-KA row set must be a subset of
#         an allowed set). A wider survey (both layouts, Cc 20..70, h -2..2, both
#         wraps, 8 variants, every axis; Beaufort-over-KA rows only) is RECORDED,
#         not tested: if its maximal offset set is all 26 values, "any see-through
#         family anywhere in the sweep" reduces to F.
#     A residue class with no crib is unconstrained under both families.
#     Secondary control (descriptive only, NOT a verdict input): the other 7
#     additive cells of ARITH_CELLS under F.
#
# SURVIVOR RULE
#     A (width, order, geometry, layer, period) survives family F iff every crib
#     pair in the same residue class demands the same key value (24/24 exact crib
#     consistency). It survives ST iff it survives F and its agreed values all lie
#     in one allowed set. Every K4 survivor that is recorded is re-verified from
#     scratch with the typo engine's verify_survivor (fresh gather, per-crib key
#     derivation, crib re-decryption).
#
# NULL
#     The identical pipeline on 20 letter-preserving shuffles of the kernel CT:
#     random.Random(seed).shuffle(list(CT)), seeds 0..19 (typo engine
#     ct_variant("shuf:<seed>"), the same draws as that engine's null).
#
# STATISTIC AND VERDICT (PRE-REGISTERED)
#     Band = (period, family). Band count = survivors (distinct column orders)
#     summed over widths 2-10, 4 geometries and 2 layer orders. Per band: the K4
#     count against the null mean and null max over the 20 draws. Counts are also
#     reported per (width, geometry, layer, period, family).
#     * A band is SIGNAL only if the K4 count strictly exceeds the null max.
#       With 52 bands, about 52/21 ~ 2.5 SIGNAL bands are expected by chance
#       alone, so SIGNAL is a gate into scoring, never a finding by itself.
#     * Any K4 survivor at p <= 13 (any arithmetic cell), or any SIGNAL band at
#       p <= 13, is an ENGINE_INCONSISTENCY. The typo engine's Mode B found zero
#       no-typo survivors there for K4 and for all 20 null draws; this is
#       cross-checked cell by cell against its coverage ledgers (all 8 cells,
#       widths <= 10).
#     * Every K4 survivor in a SIGNAL band is decrypted on its determined
#       positions and scored with the typo engine's language_gate (the repo
#       scorer that engine uses): maximal runs of >= 4 determined non-crib
#       letters, >= 20 such characters, mean quadgram log10 >= -5.40
#       (data/english_quadgrams.json via kernel NgramScorer). A pass is
#       PROMOTED = hand to red-team, never "solved". Descriptive calibration:
#       the same gate on the null draws' survivors in the same band.
#     * Otherwise the verdict is CLEAN_NULL within scope.
#     A run whose universe differs from PREREG is EXPLORATORY (no verdict).
#
# ------------------------------------------------------------------------------
# POST-RUN ERRATA AND ADDITIONS (2026-09-27, after independent verification of
# the first real-K4 run). NOT part of the pre-registration: the text above is
# kept verbatim, and no rule, threshold, universe or PREREG entry was changed
# (the universe hash is unchanged).
#   E1 [DERIVED FACT] The "52/21 ~ 2.5 chance SIGNAL bands" figure above is
#      wrong. If K4 is exchangeable with the 20 nulls, P(K4 count > null max)
#      <= 1/21 per band, but a band where K4 and all 20 nulls are 0 can never
#      be SIGNAL. Only non-degenerate bands count: 7 in the run (F, p 20-26),
#      so at most 7/21 ~ 0.33 chance SIGNAL bands are expected, and
#      P(>= 1) ~ 0.29 if the bands were independent (they are correlated).
#      results.json["chance_calibration"] computes this from each run, also
#      for the secondary cells.
#   E2 [POLICY] (round 1; its example is corrected by E2r) The survey note
#      "any see-through family anywhere reduces to F" holds only for the
#      existential reading (key values lie in the offset set of SOME surveyed
#      family; one family has all 26 offsets). A specific surveyed family with
#      a proper-subset offset set (e.g. two_half Cc = 62) is a narrower
#      hypothesis that was NOT tested as ST. Its survivors are a subset of the
#      F survivors in the same band.
#   A1 SUPPLEMENTARY (post hoc, descriptive, NOT a verdict input): the same
#      language_gate on every F survivor, for K4 and all 20 nulls, in every
#      non-SIGNAL F band with a nonzero K4 or null count. The pre-registered
#      rule gates SIGNAL bands only, so without A1 the CLEAN_NULL at those
#      periods rests on counts alone. Because every ST survivor (for any
#      offset set, including the E2 families) is also an F survivor, A1 also
#      bounds what any ST reading could promote. A K4 pass in A1 would be
#      reported as a SUPPLEMENTARY_FLAG for red-team; it does not change the
#      pre-registered verdict.
#   Round 2 (after a second independent verification):
#   E2r [DERIVED FACT] E2 was too cautious and its example was wrong.
#      two_half Cc = 62, h = 0, col0_inner (IDEALIZED tableau) has offset
#      sets INSIDE ODD at axis2 0 and 31 and no Beaufort rows at axis2 1, so
#      its survivors are a subset of the tested ST survivors. In general a
#      surveyed family whose offsets all share one parity is covered by the
#      tested EVEN / ODD sets, a family with no Beaufort rows imposes no key
#      constraint, and only MIXED-PARITY families are narrower hypotheses not
#      tested as ST (bounded by F plus the language gate).
#      results.json st_extended_survey.families_by_parity_class counts each
#      kind; st_extended_survey.e2_example_check recomputes the example.
#      Of the 367,200 surveyed families, 230,781 have no Beaufort rows,
#      47,953 lie within EVEN, 58,693 within ODD and 29,773 are mixed parity
#      (1,412 of the 2,462 distinct sets, with 2 to 25 values; 24 families
#      have all 26 offsets).
#   E3 [POLICY] Pre-registration timing. The script is untracked, so no
#      commit proves when the text above was written. File evidence only: a
#      scratchpad copy of this script with mtime 2026-09-27 15:11:18 -0400
#      (the first real-K4 run started 15:21:14, run_2026_09_27.log) carries
#      the pre-registration text line for line, the same PREREG dict source
#      and the same universe hash (a599ebd9df1a9877). It is preserved with its
#      mtime under results/<id>/prereg_evidence/ and re-checked on every run
#      (results.json prereg_evidence). mtimes can be altered, so this is
#      evidence, not proof. That copy predates one bug fix (duplicate offsets
#      in the survey and variant-check masks, caught by the self-test before
#      the run); eval_task, the survival kernel, band_table, typo_crosscheck
#      and verdict_of are source-identical to it.
#   E4 [DERIVED FACT + INTERNAL RESULT] Filter power at large periods. With
#      key_then_trans at p = 26 the cribs share one residue class (positions
#      21 and 73), so the 24/24 filter is one key equality and keeps about
#      1/26 of all transpositions (K4 4.28%, null mean 3.94%). There the count
#      statistic has little power and CLEAN_NULL rests on the language gate.
#      Against English-like plaintext the gate has power: the synthetic
#      English filler on the same determined positions scores -4.52 over 61
#      characters, 0.88 above the floor. Against chance its margin is thin:
#      at p = 26 the best null draws reach -5.534 in the primary cell and
#      -5.402 in KA/KA/+ (A2), against the -5.40 floor, so a K4 pass at p = 26
#      would have been weak evidence. K4's best there is -5.638 in the primary
#      cell (rank 12 of 21) and -5.513 in AZ/AZ/- (rank 3 of 21). The fixed
#      floor does not scale with the number of survivors, so the same gate on
#      a larger universe (for example wider widths at p >= 24) should be
#      expected to pass chance survivors [HYPOTHESIS; test: gate the nulls of
#      any such extension]. results.json crib_filter_power, gate_margin and
#      english_gate_reference hold the numbers. No threshold was changed.
#   A2 SUPPLEMENTARY (post hoc, descriptive, NOT a verdict input): the same
#      language_gate on every survivor of every non-degenerate band of the 7
#      SECONDARY additive cells, for K4 and all 20 nulls, including the bands
#      where K4 exceeds the null max. A K4 pass would be a SUPPLEMENTARY_FLAG
#      for red-team; it does not change the pre-registered verdict.
# END OF POST-RUN ERRATA AND ADDITIONS
#
# SCOPE [POLICY]
#     Covered here: widths 2-10, p 1-26 (p 1-13 re-derives the typo engine's
#     zero; it is a cross-check, not a new finding).
#     Widths 11-13 at p <= 13: covered by the typo engine's completed Mode B
#     stage runs (results/e_typo_matrix_transposition_01/modeB_stage1_w2-13_p1-7_*
#     and modeB_stage2a_w2-13_p8-13_*). Widths 14-30 at p <= 13: covered by the
#     typo engine's full pre-registered run, STILL IN PROGRESS at this writing.
#     Widths 11-30 at p 14-26: NOT covered by anything.
#     Not covered: non-columnar transpositions, non-periodic keys, typo
#     tolerance, lengths other than 97, other see-through geometries beyond the
#     recorded survey.
#
# PRIOR ART (checked before writing) [INTERNAL RESULT pointers]
#     scripts/campaigns/f_columnar_periodic_rederived_v1.py (2026-08-24): AZ only,
#     one geometry, widths 4-9, periods 1-26. scripts/transposition/
#     e_typo_matrix_transposition_01.py Mode B: 8 cells incl. KA/KA/-, 4
#     geometries, both layers, widths 2-13, periods 1-13 only: zero no-typo
#     survivors. scripts/geometry/e_code_room_tableau_cylinder_01.py: direct
#     frame only. e_aaa_beaufort_trans_01: 192 keyword configurations. New here:
#     periods 14-26 of Beaufort over KA over exhaustive columnar, and the ST
#     constraint at every period.
#
# Repro:
#     PYTHONPATH=src pytest tests/test_seethrough_beaufort_ka_columnar.py -q
#     PYTHONPATH=src python3 -u scripts/transposition/e_seethrough_beaufort_ka_columnar_01.py --self-test
#     PYTHONPATH=src python3 -u scripts/transposition/e_seethrough_beaufort_ka_columnar_01.py --benchmark --workers 4
#     PYTHONPATH=src python3 -u scripts/transposition/e_seethrough_beaufort_ka_columnar_01.py --workers 12 --affinity none
# PARALLELISM (org policy): the hot path is (a) the imported pure-Python
# columnar_gather (~10 us per order; text-independent, so computed once per
# order) and (b) numpy elementwise work over (orders x 276 crib pairs) per CT
# text and arithmetic cell. Both are CPU-bound and numpy elementwise ops are
# single-threaded, so the outer layer is a ProcessPoolExecutor over compact
# (width, geometry, order-prefix) descriptors, with native thread pools forced
# to 1.
from __future__ import annotations

import os

for _var in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS", "NUMEXPR_NUM_THREADS"):
    os.environ.setdefault(_var, "1")

import argparse  # noqa: E402
import cProfile  # noqa: E402
import csv  # noqa: E402
import hashlib  # noqa: E402
import importlib.util  # noqa: E402
import io  # noqa: E402
import itertools  # noqa: E402
import json  # noqa: E402
import logging  # noqa: E402
import math  # noqa: E402
import operator  # noqa: E402
import pstats  # noqa: E402
import signal  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402
from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, wait  # noqa: E402
from dataclasses import dataclass  # noqa: E402
from types import ModuleType  # noqa: E402
from typing import Any, Optional, Sequence  # noqa: E402

import numpy as np  # noqa: E402

_ROOT = os.path.dirname(os.path.abspath(__file__))
while not os.path.exists(os.path.join(_ROOT, "src")):
    _PARENT = os.path.dirname(_ROOT)
    if _PARENT == _ROOT:
        raise RuntimeError("could not locate the repo root (a directory containing src/)")
    _ROOT = _PARENT
if os.path.join(_ROOT, "src") not in sys.path:
    sys.path.insert(0, os.path.join(_ROOT, "src"))

from kryptos.kernel.alphabet import KA  # noqa: E402
from kryptos.kernel.constants import CRIB_DICT, CT  # noqa: E402

LOG = logging.getLogger("e_seethrough_beaufort_ka_columnar_01")
SCRIPT_ID = "e_seethrough_beaufort_ka_columnar_01"
DEFAULT_OUT_DIR = os.path.join(_ROOT, "results", SCRIPT_ID)


def _load_module(name: str, relpath: str) -> ModuleType:
    """Import a repo script by path (scripts/ is not a package); cached in sys.modules."""
    mod = sys.modules.get(name)
    if mod is not None:
        return mod
    spec = importlib.util.spec_from_file_location(name, os.path.join(_ROOT, relpath))
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {relpath}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


TYPO_PATH = "scripts/transposition/e_typo_matrix_transposition_01.py"
CODE_ROOM_PATH = "scripts/geometry/e_code_room_tableau_cylinder_01.py"
TYPO = _load_module("e_typo_matrix_transposition_01", TYPO_PATH)

columnar_gather = TYPO.columnar_gather
GEOMETRIES: tuple[str, ...] = tuple(TYPO.GEOMETRIES)
LAYER_ORDERS: tuple[str, ...] = tuple(TYPO.LAYER_ORDERS)
ARITH_CELLS: tuple[tuple[str, str, int], ...] = tuple(TYPO.ARITH_CELLS)
PRIMARY_ARITH: tuple[str, str, int] = ("KA", "KA", -1)
assert PRIMARY_ARITH in ARITH_CELLS
assert TYPO.ALPHABETS["KA"] == KA.sequence
# Primary cell first; the other 7 cells are the secondary control.
CELLS: tuple[tuple[str, str, int], ...] = (PRIMARY_ARITH,) + tuple(c for c in ARITH_CELLS if c != PRIMARY_ARITH)


def code_room() -> ModuleType:
    return _load_module("e_code_room_tableau_cylinder_01", CODE_ROOM_PATH)


# ════════════════════════════════════════════════════════════════════════════
# PREREG (frozen before the first real-K4 run; a different universe = EXPLORATORY)
# ════════════════════════════════════════════════════════════════════════════
PREREG: dict[str, Any] = {
    "campaign_id": "E-SEETHROUGH-BEAUFORT-KA-COLUMNAR-01",
    "hypothesis": "H-A: K4 = see-through Beaufort over KA after a columnar transposition",
    "length": 97,
    "widths": (2, 10),
    "geometries": GEOMETRIES,
    "layer_orders": LAYER_ORDERS,
    "periods": (1, 26),
    "primary_arith": "KA/KA/-",
    "key_families": ("F", "ST"),
    "st_derivation": ("Code Room script ST families, row_per_ring, Cc=26, IDEALIZED tableau, "
                      "wraps col0_inner/col0_outer, h -2..2, axis2 0..25; allowed sets = distinct "
                      "Beaufort-over-KA row-offset sets"),
    "null_shuffles": 20,
    "null_seeds": "0..19 via typo engine ct_variant('shuf:<seed>') = random.Random(seed).shuffle(list(CT))",
    "band": "(period, family); count of distinct column orders summed over widths, geometries, layer orders",
    "signal_rule": "K4 band count > max over the 20 null draws (strict)",
    "bug_rule": "any K4 survivor at p <= 13 (any cell), any SIGNAL band at p <= 13, or a typo-engine "
                "cross-check mismatch",
    "language_gate": "typo engine language_gate: runs >= 4, >= 20 determined non-crib chars, "
                     "mean quadgram log10 >= -5.40",
    "promotion_meaning": "PROMOTED = hand to red-team; never 'solved'",
    "secondary_control": "the other 7 ARITH_CELLS under F, descriptive only",
}
WIDTHS: tuple[int, ...] = tuple(range(PREREG["widths"][0], PREREG["widths"][1] + 1))
PERIODS: tuple[int, ...] = tuple(range(PREREG["periods"][0], PREREG["periods"][1] + 1))
N_NULL: int = PREREG["null_shuffles"]
DISCRIMINATING_MAX_P = 13          # the typo engine's prior-zero band (bug rule)
L = len(CT)
assert L == PREREG["length"]
MOD = 26
N_P = len(PERIODS)
ALL_P_BITS = (1 << N_P) - 1
FULL_SET = (1 << MOD) - 1
FAMILIES: tuple[str, ...] = ("F", "ST")
DEFAULT_BATCH = 40320              # max column orders per task (8!)
DEFAULT_BLOCK = 4096               # orders per numpy block inside a task
EXAMPLE_CAP = 25
RECORD_CAP = 5000                  # per task; counts are always exact

# ── Crib geometry (derived from kernel constants, never hardcoded) ─────────
CRIB_Q: tuple[int, ...] = tuple(sorted(CRIB_DICT))
CRIB_LETTERS: tuple[str, ...] = tuple(CRIB_DICT[q] for q in CRIB_Q)
N_CRIB = len(CRIB_Q)
PAIR_A, PAIR_B = (a.astype(np.intp) for a in np.triu_indices(N_CRIB, 1))
_J = np.arange(N_CRIB)
_crib_items = operator.itemgetter(*CRIB_Q)


def period_bits_for_diff(d: int) -> int:
    """Bit (p - 1) set iff period p divides d (two positions share a residue class mod p)."""
    return sum(1 << i for i, p in enumerate(PERIODS) if d % p == 0)


DIV_MASK = np.array([period_bits_for_diff(d) for d in range(L)], dtype=np.uint32)
_Q_ARR = np.array(CRIB_Q, dtype=np.int64)
DIVK = DIV_MASK[np.abs(_Q_ARR[PAIR_B] - _Q_ARR[PAIR_A])]  # key_then_trans: classes by PT position


def cell_label(arith: tuple[str, str, int]) -> str:
    return TYPO.arith_label(arith)


def text_variants(main: str = "k4") -> list[str]:
    """Variant ids: index 0 is the main text (the real K4 CT unless smoke-testing), then the 20 null shuffles."""
    return [main] + [f"shuf:{s}" for s in range(N_NULL)]


def resolve_text(variant: str) -> str:
    """A variant id -> ciphertext. 'text:<letters>' passes a literal text (tests, attack())."""
    if variant.startswith("text:"):
        text = variant[5:]
        if len(text) != L:
            raise ValueError(f"literal text has length {len(text)}, expected {L}")
        return text
    return TYPO.ct_variant(variant)


# ════════════════════════════════════════════════════════════════════════════
# ST offset sets, derived from the Code Room script's own see-through families
# ════════════════════════════════════════════════════════════════════════════
EVEN_MASK = sum(1 << v for v in range(0, MOD, 2))
ODD_MASK = sum(1 << v for v in range(1, MOD, 2))


def offsets_mask(offs: Sequence[Optional[int]]) -> int:
    """26-bit mask of the DISTINCT offsets (None entries ignored; duplicates counted once)."""
    m = 0
    for o in offs:
        if o is not None:
            m |= 1 << o
    return m


def mask_values(mask: int) -> list[int]:
    return [v for v in range(MOD) if mask >> v & 1]


def beaufort_ka_offset(row: Sequence[int]) -> Optional[int]:
    """Row (AZ letter ints P -> C) as Beaufort over KA: KA(P) + KA(C) constant -> that offset, else None."""
    cr = code_room()
    offs = {(cr.KA_IDX[cr.AZ[p]] + cr.KA_IDX[cr.AZ[row[p]]]) % MOD for p in range(MOD)}
    return offs.pop() if len(offs) == 1 else None


def set_label(mask: int) -> str:
    if mask == EVEN_MASK:
        return "EVEN"
    if mask == ODD_MASK:
        return "ODD"
    vals = mask_values(mask)
    if len(vals) == 1:
        return f"CONST_{vals[0]}"
    return "SET_" + "-".join(map(str, vals))


def st_cylinder(opts: Any, cc: int, h: int, wrap: str, layout: str) -> Any:
    cr = code_room()
    return cr.Cylinder(cr.build_carved_tableau(opts), cr.Geometry(cc=cc, h=h, wrap=wrap, layout=layout))


def _st_family_offsets(cyl: Any, axis: int) -> tuple[list[int], list[Optional[int]], int]:
    """(ring per bijective row, Beaufort-KA offset per bijective row or None, n rejected rows)."""
    cr = code_room()
    fam = cr.build_family(cyl, cr.LookupSpec("ST", "", "OUTSIDE", "INSIDE", "reflect", axis2=axis))
    rings, offs, rejected = [], [], 0
    for k, row in zip(cr.BODY_ROWS, fam.rows):
        if not cr.is_bijective(row):
            rejected += 1
            continue
        rings.append(cyl.ring_of[k])
        offs.append(beaufort_ka_offset(row))
    return rings, offs, rejected


def derive_st_offset_sets() -> dict[str, Any]:
    """The allowed ST offset sets, derived from the Code Room script (see PREREG).

    Asserts that every bijective row of the primary families is exactly
    Beaufort over KA and that offset(ring) = 2(1-h)*ring + axis2 + c with one
    even constant c (the campaign doc's formula), and returns the distinct sets
    with their provenance.
    """
    cr = code_room()
    cc = 26
    h_values = (-2, -1, 0, 1, 2)
    per_family: list[dict[str, Any]] = []
    c_values: set[int] = set()
    for h in h_values:
        for wrap in cr.SWEEP_WRAP:
            cyl = st_cylinder(cr.IDEALIZED, cc, h, wrap, "row_per_ring")
            for axis in range(cc):
                rings, offs, rej = _st_family_offsets(cyl, axis)
                if not offs or any(o is None for o in offs):
                    raise AssertionError(f"ST family h={h} {wrap} axis={axis}: a row is not Beaufort over KA")
                for ring, o in zip(rings, offs):
                    c_values.add((o - 2 * (1 - h) * ring - axis) % MOD)
                mask = offsets_mask(offs)
                per_family.append({"h": h, "wrap": wrap, "axis2": axis, "n_bijective_rows": len(offs),
                                   "n_distinct_rows": len(set(offs)), "rejected_rows": rej,
                                   "mask": mask, "label": set_label(mask)})
    if len(c_values) != 1 or next(iter(c_values)) % 2:
        raise AssertionError(f"offset formula constant is not a single even value: {sorted(c_values)}")
    masks = sorted({f["mask"] for f in per_family}, key=lambda m: (-bin(m).count("1"), m))
    provenance = {set_label(m): sorted({(f["h"], f["wrap"], f["axis2"]) for f in per_family if f["mask"] == m})
                  for m in masks}
    by_h = {h: sorted({f["label"] for f in per_family if f["h"] == h}) for h in h_values}
    distinct_rows_by_h = {h: sorted({f["n_distinct_rows"] for f in per_family if f["h"] == h}) for h in h_values}
    parity_ok = all((f["mask"] in (EVEN_MASK, ODD_MASK)) and
                    ((f["mask"] == EVEN_MASK) == (f["axis2"] % 2 == 0))
                    for f in per_family if f["h"] != 1)
    h1_single = all(bin(f["mask"]).count("1") == 1 for f in per_family if f["h"] == 1)
    # Re-check on all 8 carved-tableau variants at Cc = 26 (row_per_ring): every
    # Beaufort-over-KA row set must be a subset of one allowed set.
    variant_check: list[dict[str, Any]] = []
    for opts in cr.SWEEP_VARIANTS:
        n_sub, n_fam, n_nonbeau = 0, 0, 0
        for h in h_values:
            for wrap in cr.SWEEP_WRAP:
                cyl = st_cylinder(opts, cc, h, wrap, "row_per_ring")
                for axis in range(cc):
                    _r, offs, _rej = _st_family_offsets(cyl, axis)
                    n_nonbeau += sum(o is None for o in offs)
                    m = offsets_mask(offs)
                    if not m:
                        continue
                    n_fam += 1
                    n_sub += any(m & ~s == 0 for s in masks)
        variant_check.append({"tableau": opts.tag(), "families_with_beaufort_rows": n_fam,
                              "subset_of_an_allowed_set": n_sub, "non_beaufort_bijective_rows": n_nonbeau})
    return {
        "source": CODE_ROOM_PATH,
        "procedure": ("Cylinder(build_carved_tableau(IDEALIZED), Geometry(cc=26, h, wrap, layout='row_per_ring')); "
                      "build_family(LookupSpec('ST','','OUTSIDE','INSIDE','reflect',axis2)); bijective rows only; "
                      "row offset = KA_idx(P) + KA_idx(row[P]) mod 26 (asserted constant per row); the key value "
                      "t = KA_idx(X) + KA_idx(P) of Beaufort over KA equals that offset"),
        "grid": {"cc": cc, "layout": "row_per_ring", "tableau": "IDEALIZED", "h": list(h_values),
                 "wraps": list(cr.SWEEP_WRAP), "axis2": [0, cc - 1]},
        "n_families": len(per_family),
        "offset_formula": "offset = 2(1-h)*ring + axis2 + c (mod 26)",
        "offset_formula_c": sorted(c_values),
        "masks": masks,
        "labels": [set_label(m) for m in masks],
        "sets": {set_label(m): mask_values(m) for m in masks},
        "provenance": {k: [list(x) for x in v] for k, v in provenance.items()},
        "labels_by_h": {str(h): v for h, v in by_h.items()},
        "distinct_rows_by_h": {str(h): v for h, v in distinct_rows_by_h.items()},
        "parity_equals_axis_parity_for_h_ne_1": parity_ok,
        "h1_degenerate_single_offset": h1_single,
        "carved_variant_check_cc26": variant_check,
    }


PARITY_CLASSES: tuple[str, ...] = ("empty", "within_even", "within_odd", "mixed_parity")


def parity_class(mask: int) -> str:
    """Where an offset set sits relative to the tested ST sets (post-hoc erratum E2, round 2).

    within_even / within_odd: every value has one parity, so the set is a
    subset of the tested EVEN or ODD set and its survivors are a subset of the
    tested ST survivors. mixed_parity: not inside any tested set; its survivors
    are bounded only by F (and the language gate). empty: no Beaufort-over-KA
    row, so the family defines no key constraint at all.
    """
    if mask == 0:
        return "empty"
    if mask & ~EVEN_MASK == 0:
        return "within_even"
    if mask & ~ODD_MASK == 0:
        return "within_odd"
    return "mixed_parity"


def _st_survey_task(args: tuple[str, int]) -> dict[str, Any]:
    layout, cc = args
    cr = code_room()
    found: dict[int, list[Any]] = {}
    fam_by_class = {c: 0 for c in PARITY_CLASSES}
    n_fam = n_nonbeau = n_full = 0
    for opts in cr.SWEEP_VARIANTS:
        for wrap in cr.SWEEP_WRAP:
            for h in cr.SWEEP_H:
                cyl = st_cylinder(opts, cc, h, wrap, layout)
                for axis in range(cc):
                    _r, offs, _rej = _st_family_offsets(cyl, axis)
                    n_fam += 1
                    n_nonbeau += sum(o is None for o in offs)
                    m = offsets_mask(offs)
                    fam_by_class[parity_class(m)] += 1
                    n_full += m == FULL_SET
                    if m and m not in found:
                        found[m] = [layout, cc, h, wrap, opts.tag(), axis]
    return {"layout": layout, "cc": cc, "found": found, "n_families": n_fam, "n_nonbeau_rows": n_nonbeau,
            "families_by_parity_class": fam_by_class, "n_full_families": n_full}


E2_EXAMPLE = ("two_half", 62, 0, "col0_inner")   # the family erratum E2 cited in round 1 (IDEALIZED tableau)


def e2_example_check(axes: Sequence[int] = (0, 1, 31)) -> list[dict[str, Any]]:
    """Offset sets and parity classes of the E2 example family at a few axes (verifier finding, round 2)."""
    cr = code_room()
    layout, cc, h, wrap = E2_EXAMPLE
    cyl = st_cylinder(cr.IDEALIZED, cc, h, wrap, layout)
    out = []
    for axis in axes:
        _r, offs, _rej = _st_family_offsets(cyl, axis)
        m = offsets_mask(offs)
        out.append({"layout": layout, "cc": cc, "h": h, "wrap": wrap, "tableau": cr.IDEALIZED.tag(), "axis2": axis,
                    "n_beaufort_rows": sum(o is not None for o in offs),
                    "n_non_beaufort_rows": sum(o is None for o in offs),
                    "values": mask_values(m), "parity_class": parity_class(m)})
    return out


def st_extended_survey(executor: Optional[ProcessPoolExecutor]) -> dict[str, Any]:
    """RECORD ONLY: Beaufort-over-KA offset sets of every ST family in the Code Room sweep."""
    cr = code_room()
    tasks = [(lay, cc) for lay in cr.SWEEP_LAYOUTS for cc in cr.SWEEP_CC]
    results = list(executor.map(_st_survey_task, tasks)) if executor else [_st_survey_task(t) for t in tasks]
    found: dict[int, list[Any]] = {}
    fam_by_class = {c: 0 for c in PARITY_CLASSES}
    n_fam = n_nonbeau = n_full = 0
    for r in results:
        n_fam += r["n_families"]
        n_nonbeau += r["n_nonbeau_rows"]
        n_full += r["n_full_families"]
        for c, n in r["families_by_parity_class"].items():
            fam_by_class[c] += n
        for m, prov in r["found"].items():
            found.setdefault(m, prov)
    maximal = [m for m in found if not any(m != o and m & ~o == 0 for o in found)]
    sets_by_class = {c: 0 for c in PARITY_CLASSES if c != "empty"}
    for m in found:
        sets_by_class[parity_class(m)] += 1
    mixed = sorted((m for m in found if parity_class(m) == "mixed_parity"),
                   key=lambda m: (bin(m).count("1"), m))
    return {
        "grid": "both layouts x Cc 20..70 x h -2..2 x 2 wraps x 8 tableau variants x every axis2",
        "n_families": n_fam, "n_non_beaufort_bijective_rows_dropped": n_nonbeau,
        "n_distinct_offset_sets": len(found),
        "maximal_sets": [{"size": bin(m).count("1"), "values": mask_values(m), "first_found_at": found[m]}
                         for m in sorted(maximal, key=lambda m: -bin(m).count("1"))],
        "maximal_is_all_26": maximal == [FULL_SET],
        "n_families_with_all_26_offsets": n_full,
        "families_by_parity_class": fam_by_class,
        "distinct_sets_by_parity_class": sets_by_class,
        "smallest_mixed_parity_set": ({"values": mask_values(mixed[0]), "first_found_at": found[mixed[0]]}
                                      if mixed else None),
        "largest_proper_mixed_parity_set": next(({"values": mask_values(m), "first_found_at": found[m]}
                                                 for m in reversed(mixed) if m != FULL_SET), None),
        "reading": ("EXISTENTIAL reading: one surveyed family has all 26 offsets, so 'the key values lie in the "
                    "offset set of SOME family anywhere in the Code Room sweep' imposes no constraint beyond F. "
                    "SPECIFIC families (erratum E2, revised in round 2): a family whose Beaufort-over-KA offsets "
                    "all share one parity (within_even / within_odd) is a subset of the tested EVEN or ODD set, "
                    "so its survivors are a subset of the tested ST survivors (bands, family ST). Example: the "
                    "family erratum E2 first cited (see e2_example_check). A family with an EMPTY set defines no "
                    "key constraint. Only mixed_parity families are narrower hypotheses NOT tested as ST: their "
                    "survivors are a subset of the F survivors in the same band, so they are zero wherever F is "
                    "zero, and they can promote only an F survivor that passes the language gate (see "
                    "language_scoring and supplementary_language_gate). Offset sets use a family's "
                    "Beaufort-over-KA rows only; its non-Beaufort rows (n_non_beaufort_bijective_rows_dropped) "
                    "would be a different cipher and are out of scope."),
        "e2_example_check": e2_example_check(),
        "per_family_sets_tested_as_st": False,
        "n_proper_subset_sets": sum(1 for m in found if m != FULL_SET),
    }


# ════════════════════════════════════════════════════════════════════════════
# Tasks (deterministic chunking by column-order prefix)
# ════════════════════════════════════════════════════════════════════════════
@dataclass(frozen=True)
class Task:
    width: int
    geometry: str
    prefix: tuple[int, ...]

    @property
    def task_id(self) -> str:
        return f"w{self.width}_{self.geometry}_p{''.join(map(str, self.prefix)) or 'all'}"

    @property
    def n_orders(self) -> int:
        return math.factorial(self.width - len(self.prefix))


def prefix_len(w: int, batch_size: int) -> int:
    """Smallest prefix length k with (w - k)! <= batch_size."""
    for k in range(w + 1):
        if math.factorial(w - k) <= batch_size:
            return k
    return w


def build_tasks(widths: Sequence[int], geometries: Sequence[str], batch_size: int) -> list[Task]:
    """Largest widths first (load balance); within a width, prefixes in lexicographic order."""
    tasks = []
    for w in sorted(widths, reverse=True):
        k = prefix_len(w, batch_size)
        for geometry in geometries:
            for pre in itertools.permutations(range(w), k):
                tasks.append(Task(w, geometry, tuple(pre)))
    return tasks


def task_orders(task: Task) -> list[tuple[int, ...]]:
    rest = [c for c in range(task.width) if c not in task.prefix]
    return [task.prefix + p for p in itertools.permutations(rest)]


def crib_gather_matrix(orders: Sequence[Sequence[int]], w: int, geometry: str) -> np.ndarray:
    """(n_orders, 24): g[q] for q in CRIB_Q, i.e. the CT index each crib's intermediate letter comes from."""
    flat = itertools.chain.from_iterable(_crib_items(columnar_gather(o, w, L, geometry)) for o in orders)
    return np.fromiter(flat, dtype=np.int16, count=len(orders) * N_CRIB).reshape(len(orders), N_CRIB)


def pair_divisor_masks(G: np.ndarray) -> np.ndarray:
    """(n, 276) uint32: bit p-1 iff p divides |g[q_b] - g[q_a]| (trans_then_key: classes by CT position)."""
    return DIV_MASK[np.abs(G[:, PAIR_B].astype(np.int32) - G[:, PAIR_A].astype(np.int32))]


# ════════════════════════════════════════════════════════════════════════════
# Vectorized survival kernel
# ════════════════════════════════════════════════════════════════════════════
def crib_key_table(text: str, arith: tuple[str, str, int]) -> np.ndarray:
    """(24, L) uint8: key value crib j demands if its intermediate letter is text[i] (typo engine required_key)."""
    return np.array([[TYPO.required_key(text[i], CRIB_LETTERS[j], arith) for i in range(L)]
                     for j in range(N_CRIB)], dtype=np.uint8)


def good_period_masks(tt: np.ndarray, g_block: np.ndarray, divt_block: np.ndarray
                      ) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Key values V (n, 24) and per-order 26-bit masks of SURVIVING periods for both layer orders.

    A period p fails iff some crib pair shares a residue class mod p and demands
    different key values. key_then_trans classes use PT positions (constant pair
    masks DIVK); trans_then_key classes use CT positions g[q] (divt_block).
    """
    v = tt[_J, g_block]
    disagree = v[:, PAIR_A] != v[:, PAIR_B]
    zero = np.uint32(0)
    bad_k = np.bitwise_or.reduce(np.where(disagree, DIVK, zero), axis=1)
    bad_t = np.bitwise_or.reduce(np.where(disagree, divt_block, zero), axis=1)
    return v, (~bad_k) & np.uint32(ALL_P_BITS), (~bad_t) & np.uint32(ALL_P_BITS)


def period_bits(good: np.ndarray) -> np.ndarray:
    """(n,) uint32 period masks -> (n, 26) uint8 survival bits (column p-1)."""
    b = np.unpackbits(np.ascontiguousarray(good, dtype="<u4").view(np.uint8).reshape(-1, 4),
                      axis=1, bitorder="little")
    return b[:, :N_P]


def value_masks(v: np.ndarray) -> np.ndarray:
    """(n, 24) key values -> (n,) uint32 mask of the distinct values used."""
    return np.bitwise_or.reduce(np.left_shift(np.uint32(1), v.astype(np.uint32)), axis=1)


# ════════════════════════════════════════════════════════════════════════════
# Worker state
# ════════════════════════════════════════════════════════════════════════════
_W: dict[str, Any] = {}


def _worker_state(variants: Sequence[str], st_masks: Sequence[int]) -> dict[str, Any]:
    """Per-process cache: texts and (24 x L) crib key tables for every text and cell."""
    key = (tuple(variants), tuple(st_masks))
    if _W.get("key") != key:
        texts = [resolve_text(v) for v in variants]
        _W.clear()
        _W.update({"key": key, "texts": texts,
                   "tables": [[crib_key_table(t, c) for c in CELLS] for t in texts],
                   "st_not": np.array([(~m) & FULL_SET for m in st_masks], dtype=np.uint32)})
    return _W


def _worker_init(plan: Optional[list[int]], counter: Any, parent_pid: int) -> None:
    for var in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS", "NUMEXPR_NUM_THREADS"):
        os.environ[var] = "1"
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    signal.signal(signal.SIGTERM, signal.SIG_DFL)
    TYPO._die_with_parent(parent_pid)
    if plan and counter is not None and hasattr(os, "sched_setaffinity"):
        with counter.get_lock():
            me = counter.value
            counter.value += 1
        cpu = plan[me % len(plan)]
        try:
            os.sched_setaffinity(0, {cpu})
        except OSError as exc:
            LOG.warning("worker %d: could not pin to CPU %d: %s", me, cpu, exc)


# ════════════════════════════════════════════════════════════════════════════
# Pass 1: survivor counts
# ════════════════════════════════════════════════════════════════════════════
def eval_task(task: Task, variants: Sequence[str], st_masks: Sequence[int], block: int = DEFAULT_BLOCK
              ) -> dict[str, Any]:
    """Survivor counts for one (width, geometry, order-prefix) chunk over all texts and cells.

    Returns F counts (n_text, n_cell, 2 layers, 26 periods); for the primary
    cell, ST counts per allowed set (n_text, 2, 26, n_sets) and the ST union
    (n_text, 2, 26). Also fully described records for the MAIN text (index 0):
    every ST survivor, and every survivor at p <= 13 in any cell (expected none).
    """
    t0 = time.perf_counter()
    st = _worker_state(variants, st_masks)
    orders = task_orders(task)
    G = crib_gather_matrix(orders, task.width, task.geometry)
    divt_all = pair_divisor_masks(G)
    n_text, n_cell, n_set = len(variants), len(CELLS), len(st_masks)
    F = np.zeros((n_text, n_cell, 2, N_P), dtype=np.int64)
    ST = np.zeros((n_text, 2, N_P, n_set), dtype=np.int64)
    STU = np.zeros((n_text, 2, N_P), dtype=np.int64)
    main_st: list[dict[str, Any]] = []
    main_low: list[dict[str, Any]] = []
    n_main_st = n_main_low = 0
    low_bits = np.uint32((1 << DISCRIMINATING_MAX_P) - 1)
    for b0 in range(0, len(orders), block):
        gb = G[b0:b0 + block]
        db = divt_all[b0:b0 + block]
        for ti in range(n_text):
            for ci in range(n_cell):
                v, gk, gt = good_period_masks(st["tables"][ti][ci], gb, db)
                for li, good in enumerate((gk, gt)):
                    if good.any():
                        F[ti, ci, li] += period_bits(good).sum(axis=0, dtype=np.int64)
                    if ti == 0:
                        for i in np.nonzero(good & low_bits)[0]:
                            for pi in range(DISCRIMINATING_MAX_P):
                                if int(good[i]) >> pi & 1:
                                    n_main_low += 1
                                    if len(main_low) < RECORD_CAP:
                                        main_low.append({"order": list(orders[b0 + int(i)]),
                                                         "arith": cell_label(CELLS[ci]),
                                                         "layer": LAYER_ORDERS[li], "period": PERIODS[pi]})
                if ci != 0:
                    continue
                any_good = (gk | gt) != 0
                if not any_good.any():
                    continue
                ok = (value_masks(v)[:, None] & st["st_not"][None, :]) == 0      # (n, n_set)
                cand = np.nonzero(ok.any(axis=1) & any_good)[0]
                if not cand.size:
                    continue
                okc = ok[cand].astype(np.int64)
                union = okc.any(axis=1).astype(np.int64)
                for li, good in enumerate((gk, gt)):
                    bits = period_bits(good[cand]).astype(np.int64)            # (nc, 26)
                    ST[ti, li] += bits.T @ okc
                    STU[ti, li] += bits.T @ union
                    if ti == 0:
                        for r, i in enumerate(cand):
                            for pi in np.nonzero(bits[r])[0]:
                                n_main_st += 1
                                if len(main_st) < RECORD_CAP:
                                    main_st.append({"order": list(orders[b0 + int(i)]), "layer": LAYER_ORDERS[li],
                                                    "period": PERIODS[int(pi)],
                                                    "sets": [set_label(int(s)) for s, o in zip(st_masks, okc[r])
                                                             if o]})
    return {"task_id": task.task_id, "width": task.width, "geometry": task.geometry,
            "prefix": list(task.prefix), "n_orders": len(orders), "F": F, "ST": ST, "STU": STU,
            "main_st": main_st, "main_low": main_low, "n_main_st": n_main_st, "n_main_low": n_main_low,
            "elapsed": time.perf_counter() - t0}


# ════════════════════════════════════════════════════════════════════════════
# Independent re-verification, planting, naive oracle
# ════════════════════════════════════════════════════════════════════════════
def verify_record(text: str, width: int, geometry: str, order: Sequence[int], layer: str, period: int,
                  arith: tuple[str, str, int] = PRIMARY_ARITH) -> dict[str, Any]:
    """Fresh gather + typo engine verify_survivor (raises AssertionError if the cribs do not fit)."""
    g = columnar_gather(order, width, L, geometry)
    out = TYPO.verify_survivor(text, g, ("N",), "B", arith=arith, layer=layer, period=period)
    return {"plaintext": out["plaintext"], "key": out["key"]}


def plant_ciphertext(pt: str, order: Sequence[int], width: int, geometry: str, layer: str,
                     key: Sequence[int], arith: tuple[str, str, int] = PRIMARY_ARITH) -> str:
    """ENCRYPT pt under the model (for planted-recovery tests).

    key_then_trans: X[q] = ca[s*pa_idx(pt[q]) + key[q % p]], CT[g[q]] = X[q].
    trans_then_key: Y[g[q]] = pt[q], CT[i] = ca[s*pa_idx(Y[i]) + key[i % p]].
    For PRIMARY_ARITH this is KA_idx(CT letter) = key - KA_idx(P) (Beaufort over KA).
    """
    ca, pa, s = arith
    ca_al, pa_al = TYPO.ALPHABETS[ca], TYPO.ALPHABETS[pa]
    p = len(key)
    g = columnar_gather(order, width, len(pt), geometry)
    out = [""] * len(pt)
    if layer == "key_then_trans":
        for q, ch in enumerate(pt):
            out[g[q]] = ca_al[(s * pa_al.index(ch) + key[q % p]) % MOD]
    elif layer == "trans_then_key":
        y = [""] * len(pt)
        for q, ch in enumerate(pt):
            y[g[q]] = ch
        for i, ch in enumerate(y):
            out[i] = ca_al[(s * pa_al.index(ch) + key[i % p]) % MOD]
    else:
        raise ValueError(f"unknown layer {layer!r}")
    return "".join(out)


def naive_counts(text: str, width: int, geometry: str, st_masks: Sequence[int],
                 arith: tuple[str, str, int] = PRIMARY_ARITH) -> dict[tuple[str, int, str], int]:
    """Plain-Python brute force: (layer, period, family) -> survivor count over all w! orders (nonzero only).

    Independent of the numpy kernel: per-class dict agreement on keys computed
    from alphabet indices here, not from required_key or the bit masks.
    """
    ca, pa, s = arith
    ca_i = {c: i for i, c in enumerate(TYPO.ALPHABETS[ca])}
    pa_i = {c: i for i, c in enumerate(TYPO.ALPHABETS[pa])}
    out: dict[tuple[str, int, str], int] = {}
    for order in itertools.permutations(range(width)):
        g = columnar_gather(order, width, L, geometry)
        t = [(ca_i[text[g[q]]] - s * pa_i[CRIB_DICT[q]]) % MOD for q in CRIB_Q]
        for layer in LAYER_ORDERS:
            for p in PERIODS:
                key: dict[int, int] = {}
                ok = True
                for q, tq in zip(CRIB_Q, t):
                    k = q % p if layer == "key_then_trans" else g[q] % p
                    if key.setdefault(k, tq) != tq:
                        ok = False
                        break
                if not ok:
                    continue
                out[(layer, p, "F")] = out.get((layer, p, "F"), 0) + 1
                vals = set(key.values())
                if any(all(m >> v & 1 for v in vals) for m in st_masks):
                    out[(layer, p, "ST")] = out.get((layer, p, "ST"), 0) + 1
    return out


def engine_run(text: str, width: int, geometry: str, st_masks: Sequence[int], cell_index: int = 0,
               batch_size: int = DEFAULT_BATCH) -> tuple[dict[tuple[str, int, str], int], list[dict[str, Any]],
                                                         list[dict[str, Any]]]:
    """Vectorized engine on ONE text: counts keyed like naive_counts, plus the main-text records."""
    counts: dict[tuple[str, int, str], int] = {}
    low: list[dict[str, Any]] = []
    stl: list[dict[str, Any]] = []
    for task in build_tasks([width], [geometry], batch_size):
        r = eval_task(task, [f"text:{text}"], st_masks)
        fam_arrays = [("F", r["F"][0, cell_index])] + ([("ST", r["STU"][0])] if cell_index == 0 else [])
        for fam, arr in fam_arrays:
            for li, layer in enumerate(LAYER_ORDERS):
                for pi, p in enumerate(PERIODS):
                    n = int(arr[li, pi])
                    if n:
                        counts[(layer, p, fam)] = counts.get((layer, p, fam), 0) + n
        low.extend(r["main_low"])
        stl.extend(r["main_st"])
    return counts, low, stl


# ════════════════════════════════════════════════════════════════════════════
# Pass 2: language gate on SIGNAL-band survivors (conditional)
# ════════════════════════════════════════════════════════════════════════════
Band = tuple  # (period, family) for the primary cell, or (cell_index, period, family) for any cell


def norm_band(band: Sequence[Any]) -> tuple[int, int, str]:
    """(p, fam) -> (0, p, fam) (primary cell); (ci, p, fam) passes through. ST exists for the primary cell only."""
    ci, p, fam = (0, band[0], band[1]) if len(band) == 2 else (int(band[0]), int(band[1]), band[2])
    if fam == "ST" and ci != 0:
        raise ValueError("the ST family is defined for the primary cell only")
    return ci, int(p), fam


def band_key(band: Sequence[Any]) -> str:
    """'p|fam' for the primary cell (unchanged from the first run), 'cell|p|fam' for a secondary cell."""
    ci, p, fam = norm_band(band)
    return f"{p}|{fam}" if ci == 0 else f"{cell_label(CELLS[ci])}|{p}|{fam}"


def score_task(task: Task, variants: Sequence[str], st_masks: Sequence[int],
               bands: Sequence[Band], block: int = DEFAULT_BLOCK) -> dict[str, Any]:
    """Language-gate every survivor of the given bands, for all texts.

    A band is (period, family) for the primary cell (Beaufort over KA) or
    (cell_index, period, family) for any additive cell (post-hoc addition A2).
    """
    st = _worker_state(variants, st_masks)
    orders = task_orders(task)
    G = crib_gather_matrix(orders, task.width, task.geometry)
    divt_all = pair_divisor_masks(G)
    nb = [norm_band(b) for b in bands]
    cells_needed = sorted({ci for ci, _p, _f in nb})
    # n / pass / best (max mean quadgram among survivors with >= PROMOTION_MIN_CHARS scored chars) per
    # "variant|band_key"; examples (main text only) per band_key, trimmed to the top EXAMPLE_CAP.
    out: dict[str, Any] = {"n": {}, "pass": {}, "best": {}, "examples": {}}
    for b0 in range(0, len(orders), block):
        gb, db = G[b0:b0 + block], divt_all[b0:b0 + block]
        for ti, variant in enumerate(variants):
            for ci in cells_needed:
                v, gk, gt = good_period_masks(st["tables"][ti][ci], gb, db)
                st_ok = ((value_masks(v)[:, None] & st["st_not"][None, :]) == 0).any(axis=1) if ci == 0 else None
                for (bci, p, fam) in nb:
                    if bci != ci:
                        continue
                    bit = np.uint32(1 << PERIODS.index(p))
                    bk = band_key((ci, p, fam))
                    for li, good in enumerate((gk, gt)):
                        sel = (good & bit) != 0
                        if fam == "ST":
                            sel &= st_ok
                        for i in np.nonzero(sel)[0]:
                            order = orders[b0 + int(i)]
                            rec = verify_record(st["texts"][ti], task.width, task.geometry, order, LAYER_ORDERS[li],
                                                p, arith=CELLS[ci])
                            ok, why, sc = TYPO.language_gate(rec["plaintext"], list(CRIB_Q))
                            k = f"{variant}|{bk}"
                            out["n"][k] = out["n"].get(k, 0) + 1
                            out["pass"][k] = out["pass"].get(k, 0) + int(ok)
                            if sc["mean"] is not None and sc["n_chars"] >= TYPO.PROMOTION_MIN_CHARS:
                                out["best"][k] = max(out["best"].get(k, -99.0), float(sc["mean"]))
                            if ti == 0:
                                out["examples"].setdefault(bk, []).append({
                                    "width": task.width, "geometry": task.geometry, "order": list(order),
                                    "arith": cell_label(CELLS[ci]), "layer": LAYER_ORDERS[li], "period": p,
                                    "family": fam, "plaintext": rec["plaintext"], "key": rec["key"],
                                    "language_pass": ok, "quadgram_mean": sc["mean"], "n_chars": sc["n_chars"],
                                    "why": why})
                    if ti == 0 and len(out["examples"].get(bk, ())) > 4 * EXAMPLE_CAP:
                        out["examples"][bk] = _top_examples(out["examples"][bk])
    out["examples"] = {bk: _top_examples(ex) for bk, ex in out["examples"].items()}
    return out


def _top_examples(ex: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Gate passes first, then by mean quadgram; survivors with too few scored chars rank last."""
    def key(e: dict[str, Any]) -> tuple[bool, bool, float]:
        scored = e["quadgram_mean"] is not None and e["n_chars"] >= TYPO.PROMOTION_MIN_CHARS
        return (not e["language_pass"], not scored, -(e["quadgram_mean"] if scored else -99.0))
    return sorted(ex, key=key)[:EXAMPLE_CAP]


# ════════════════════════════════════════════════════════════════════════════
# Parallel execution with checkpoint / resume / Ctrl-C
# ════════════════════════════════════════════════════════════════════════════
def usable_cpus() -> list[int]:
    return TYPO.usable_cpus()


def make_executor(workers: int, affinity: str) -> tuple[ProcessPoolExecutor, Optional[list[int]]]:
    import multiprocessing as mp
    plan = None
    if affinity == "pin":
        plan = TYPO.pin_plan(workers, TYPO.detect_topology())
        LOG.info("affinity pin: worker slot -> guest CPU %s", plan)
    counter = mp.Value("i", 0)
    ex = ProcessPoolExecutor(max_workers=workers, initializer=_worker_init,
                             initargs=(plan, counter, os.getpid()))
    return ex, plan


def _terminate(ex: ProcessPoolExecutor) -> None:
    procs = list(getattr(ex, "_processes", {}).values())
    ex.shutdown(wait=False, cancel_futures=True)
    for p in procs:
        if p.is_alive():
            p.terminate()


def _ckpt_path(ckpt_dir: str, task: Task) -> str:
    return os.path.join(ckpt_dir, task.task_id + ".npz")


_META_KEYS = ("task_id", "width", "geometry", "prefix", "n_orders", "main_st", "main_low", "n_main_st",
              "n_main_low", "elapsed")


def save_checkpoint(ckpt_dir: str, task: Task, res: dict[str, Any], uhash: str) -> None:
    path = _ckpt_path(ckpt_dir, task)
    tmp = path[:-4] + ".tmp.npz"
    np.savez_compressed(tmp, F=res["F"], ST=res["ST"], STU=res["STU"],
                        meta=np.array(json.dumps({k: res[k] for k in _META_KEYS})), uhash=np.array(uhash))
    os.replace(tmp, path)


def load_checkpoint(ckpt_dir: str, task: Task, uhash: str) -> Optional[dict[str, Any]]:
    path = _ckpt_path(ckpt_dir, task)
    if not os.path.exists(path):
        return None
    try:
        with np.load(path) as z:
            if str(z["uhash"]) != uhash:
                return None
            res = json.loads(str(z["meta"]))
            res.update({"F": z["F"], "ST": z["ST"], "STU": z["STU"], "from_checkpoint": True})
            return res
    except (OSError, ValueError, KeyError) as exc:
        LOG.warning("unreadable checkpoint %s (%s); recomputing", path, exc)
        return None


def run_pass1(tasks: Sequence[Task], variants: Sequence[str], st_masks: Sequence[int],
              ex: Optional[ProcessPoolExecutor], ckpt_dir: Optional[str], uhash: str, block: int
              ) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    todo: list[Task] = []
    for t in tasks:
        got = load_checkpoint(ckpt_dir, t, uhash) if ckpt_dir else None
        if got is not None:
            results.append(got)
        else:
            todo.append(t)
    if results:
        LOG.info("resumed %d / %d tasks from checkpoint", len(results), len(tasks))
    total = sum(t.n_orders for t in todo)
    done, t0, last = 0, time.perf_counter(), 0.0

    def absorb(t: Task, r: dict[str, Any]) -> None:
        nonlocal done, last
        results.append(r)
        if ckpt_dir:
            save_checkpoint(ckpt_dir, t, r, uhash)
        done += r["n_orders"]
        now = time.perf_counter() - t0
        if now - last > 30 or done == total:
            last = now
            rate = done / max(now, 1e-9)
            LOG.info("pass 1: %d/%d (order, geometry) pairs, %.0f/s, ETA %.0fs",
                     done, total, rate, (total - done) / max(rate, 1e-9))

    if ex is None:
        for t in todo:
            absorb(t, eval_task(t, variants, st_masks, block))
        return results
    futs = {ex.submit(eval_task, t, variants, st_masks, block): t for t in todo}
    pending = set(futs)
    while pending:
        finished, pending = wait(pending, return_when=FIRST_COMPLETED)
        for f in finished:
            absorb(futs[f], f.result())
    return results


def _pass1_row(band: Sequence[Any], band_rows: Sequence[dict[str, Any]],
               arith_rows: Optional[Sequence[dict[str, Any]]]) -> dict[str, Any]:
    """The pass-1 band row a pass-2 band is checked against (primary: band_table; secondary: arith_band_table)."""
    ci, p, fam = norm_band(band)
    if ci == 0:
        return next(b for b in band_rows if b["period"] == p and b["family"] == fam)
    if arith_rows is None:
        raise ValueError("secondary-cell bands need the arith_band_table rows")
    lab = cell_label(CELLS[ci])
    return next(b for b in arith_rows if b["arith"] == lab and b["period"] == p)


def run_pass2(tasks: Sequence[Task], variants: Sequence[str], st_masks: Sequence[int],
              bands: Sequence[Band], band_rows: Sequence[dict[str, Any]],
              ex: Optional[ProcessPoolExecutor], block: int,
              arith_rows: Optional[Sequence[dict[str, Any]]] = None) -> dict[str, Any]:
    if ex is None:
        parts = [score_task(t, variants, st_masks, bands, block) for t in tasks]
    else:
        parts = [f.result() for f in [ex.submit(score_task, t, variants, st_masks, bands, block) for t in tasks]]
    n_tot: dict[str, int] = {}
    p_tot: dict[str, int] = {}
    best: dict[str, float] = {}
    by_band: dict[str, list[dict[str, Any]]] = {}
    for part in parts:
        for k, v in part["n"].items():
            n_tot[k] = n_tot.get(k, 0) + v
        for k, v in part["pass"].items():
            p_tot[k] = p_tot.get(k, 0) + v
        for k, v in part["best"].items():
            best[k] = max(best.get(k, -99.0), v)
        for bk, lst in part["examples"].items():
            by_band.setdefault(bk, []).extend(lst)
    by_band = {bk: _top_examples(lst) for bk, lst in by_band.items()}
    per_band = []
    main = variants[0]
    for band in bands:
        ci, p, fam = norm_band(band)
        bk = band_key(band)
        k4n, k4p = n_tot.get(f"{main}|{bk}", 0), p_tot.get(f"{main}|{bk}", 0)
        row = _pass1_row(band, band_rows, arith_rows)
        null_n = [n_tot.get(f"{v}|{bk}", 0) for v in variants[1:]]
        top = by_band.get(bk, [])
        per_band.append({"arith": cell_label(CELLS[ci]), "period": p, "family": fam, "band_key": bk,
                         "k4_survivors_scored": k4n, "k4_pass1_count": row["k4"],
                         "consistent_with_pass1": k4n == row["k4"],
                         "nulls_consistent_with_pass1": null_n == list(row["null"]),
                         "k4_language_pass": k4p,
                         "k4_best_quadgram_mean": best.get(f"{main}|{bk}"),
                         "k4_best_example": ({k: top[0][k] for k in ("width", "geometry", "order", "layer",
                                                                     "quadgram_mean", "n_chars", "why")}
                                             if top else None),
                         "null_survivors_scored": null_n,
                         "null_language_pass": [p_tot.get(f"{v}|{bk}", 0) for v in variants[1:]],
                         "null_best_quadgram_mean": [best.get(f"{v}|{bk}") for v in variants[1:]]})
    return {"bands": per_band, "k4_top_examples": _top_examples([e for lst in by_band.values() for e in lst]),
            "k4_examples_by_band": by_band}


def split_scoring(scoring: dict[str, Any], bands: Sequence[Band]) -> dict[str, Any]:
    """The part of a run_pass2 result that belongs to the given bands."""
    keep = {band_key(b) for b in bands}
    ex = [e for bk, lst in scoring["k4_examples_by_band"].items() if bk in keep for e in lst]
    return {"bands": [b for b in scoring["bands"] if b["band_key"] in keep],
            "k4_top_examples": _top_examples(ex)}


def supplementary_bands(band_rows: Sequence[dict[str, Any]]) -> list[tuple[int, str]]:
    """POST-HOC addition A1: every non-SIGNAL band with a nonzero K4 or null count (not a verdict input)."""
    return [(b["period"], b["family"]) for b in band_rows
            if not b["signal"] and (b["k4"] > 0 or b["null_max"] > 0)]


def supplementary_arith_bands(arith_rows: Sequence[dict[str, Any]]) -> list[tuple[int, int, str]]:
    """POST-HOC addition A2: every non-degenerate band of the 7 SECONDARY cells under F (not a verdict input).

    The pre-registration makes these cells descriptive and never gates them;
    A2 gates K4 and all 20 nulls in each band with a nonzero K4 or null count,
    including the bands where K4 exceeds the null max.
    """
    ci_of = {cell_label(c): i for i, c in enumerate(CELLS)}
    return [(ci_of[r["arith"]], r["period"], "F") for r in arith_rows
            if ci_of[r["arith"]] != 0 and (r["k4"] > 0 or r["null_max"] > 0)]


def _summarize_gate(split: dict[str, Any]) -> dict[str, Any]:
    """Totals of a split_scoring result (survivors scored, passes, consistency with pass 1)."""
    bands = split["bands"]
    return {"k4_survivors_scored": sum(b["k4_survivors_scored"] for b in bands),
            "k4_language_pass": sum(b["k4_language_pass"] for b in bands),
            "null_survivors_scored": sum(sum(b["null_survivors_scored"]) for b in bands),
            "null_language_pass": sum(sum(b["null_language_pass"]) for b in bands),
            "all_counts_consistent_with_pass1": all(b["consistent_with_pass1"] and b["nulls_consistent_with_pass1"]
                                                    for b in bands)}


def _binom_sf(k: int, n: int, p: float) -> float:
    """P(X >= k) for X ~ Binomial(n, p)."""
    return float(sum(math.comb(n, i) * p ** i * (1 - p) ** (n - i) for i in range(k, n + 1)))


def chance_calibration(band_rows: Sequence[dict[str, Any]], arith_rows: Sequence[dict[str, Any]],
                       n_null: int = N_NULL) -> dict[str, Any]:
    """POST-HOC erratum E1 [DERIVED FACT]: how many SIGNAL bands chance alone can produce.

    If K4 is exchangeable with the n_null draws, P(K4 count > max null count)
    <= 1/(n_null + 1) per band (strict >; ties only lower it). A band where K4
    and every null are 0 can never be SIGNAL, so only non-degenerate bands
    count. The independence tail probabilities are indicative only: bands of
    one cell at different periods, and different cells, are correlated.
    """
    q = 1.0 / (n_null + 1)

    def summary(rows: Sequence[dict[str, Any]], label: Any) -> dict[str, Any]:
        nd = [r for r in rows if r["k4"] > 0 or r["null_max"] > 0]
        obs = [r for r in rows if r["k4"] > r["null_max"]]
        return {"n_bands": len(rows), "n_nondegenerate": len(nd),
                "nondegenerate": [label(r) for r in nd],
                "expected_exceedances_upper_bound": round(len(nd) * q, 4),
                "p_at_least_one_if_independent": round(1 - (1 - q) ** len(nd), 4),
                "observed_exceedances": [label(r) for r in obs],
                "p_at_least_observed_if_independent": round(_binom_sf(len(obs), len(nd), q), 4)}

    prim = cell_label(PRIMARY_ARITH)
    return {
        "rule": f"per band P(K4 > null max) <= 1/{n_null + 1} under exchangeability; degenerate (all-zero) "
                "bands excluded; bands are correlated, so the independence tails are indicative only",
        "primary_bands": summary(band_rows, lambda r: [r["period"], r["family"]]),
        "secondary_cells_7": summary([r for r in arith_rows if r["arith"] != prim],
                                     lambda r: [r["arith"], r["period"]]),
        "all_cells_8_under_F": summary(arith_rows, lambda r: [r["arith"], r["period"]]),
    }


def crib_filter_power(agg: dict[tuple[int, str], dict[str, Any]]) -> dict[str, Any]:
    """POST-HOC erratum E4: how strongly the 24/24 crib filter constrains each (layer, period), primary cell.

    key_then_trans [DERIVED FACT]: classes are crib positions mod p, so the
    filter imposes 24 - (number of classes the cribs cover) key equalities,
    and a random text keeps about 26^-(that many) of the transpositions.
    trans_then_key: classes are g[q] mod p, so only the empirical fractions
    are reported. Fractions are survivors / (orders x geometries) [INTERNAL RESULT].
    """
    n_trans = sum(a["n_orders"] for a in agg.values())
    tot = sum(a["F"][:, 0] for a in agg.values())                               # (n_text, 2, 26)
    rows = []
    for pi, p in enumerate(PERIODS):
        classes: dict[int, list[int]] = {}
        for q in CRIB_Q:
            classes.setdefault(q % p, []).append(q)
        n_eq = N_CRIB - len(classes)
        for li, layer in enumerate(LAYER_ORDERS):
            null = tot[1:, li, pi]
            row: dict[str, Any] = {"period": p, "layer": layer,
                                   "k4_fraction": float(tot[0, li, pi]) / n_trans,
                                   "null_mean_fraction": float(null.mean()) / n_trans,
                                   "null_max_fraction": float(null.max()) / n_trans}
            if layer == "key_then_trans":
                row.update({"n_equality_constraints": n_eq,
                            "shared_classes": [v for v in classes.values() if len(v) > 1],
                            "chance_fraction_if_key_values_uniform": 26.0 ** -n_eq})
            rows.append(row)
    return {"transpositions": n_trans, "rows": rows,
            "reading": ("where the crib filter keeps a large fraction of transpositions (key_then_trans p=26: one "
                        "equality, about 1/26 kept), the count statistic has little power and a CLEAN_NULL there "
                        "rests on the language gate; see gate_margin for how close K4 and the nulls come to the "
                        "-5.40 floor")}


def english_gate_reference(periods: Sequence[int] = tuple(range(20, 27))) -> list[dict[str, Any]]:
    """POST-HOC erratum E4 [INTERNAL RESULT, synthetic]: the gate on English plaintext restricted to the positions
    a key_then_trans survivor determines at period p (classes covered by cribs); TYPO.synth_plaintext filler."""
    pt = TYPO.synth_plaintext(L)
    out = []
    for p in periods:
        covered = {q % p for q in CRIB_Q}
        masked = "".join(ch if i % p in covered else "." for i, ch in enumerate(pt))
        ok, why, sc = TYPO.language_gate(masked, list(CRIB_Q))
        out.append({"period": p, "layer": "key_then_trans", "n_chars": sc["n_chars"],
                    "quadgram_mean": sc["mean"], "language_pass": ok})
    return out


def gate_margin(gated_bands: Sequence[dict[str, Any]], floor: float = -5.40) -> list[dict[str, Any]]:
    """POST-HOC erratum E4: per gated band, K4's best mean quadgram vs the floor and vs the 20 null bests.

    Descriptive only; the pre-registered floor is not changed. k4_best_rank_of_21 = 1 + the number of null
    draws whose best is >= K4's best (1 = K4 scores highest).
    """
    rows = []
    for b in gated_bands:
        k4b = b["k4_best_quadgram_mean"]
        nb = [x for x in b["null_best_quadgram_mean"] if x is not None]
        rows.append({"arith": b["arith"], "period": b["period"], "family": b["family"],
                     "k4_survivors": b["k4_survivors_scored"], "k4_best": k4b,
                     "k4_below_floor_by": None if k4b is None else round(floor - k4b, 4),
                     "null_best_max": max(nb) if nb else None,
                     "null_best_max_below_floor_by": round(floor - max(nb), 4) if nb else None,
                     "k4_best_rank_of_21": None if k4b is None else 1 + sum(1 for x in nb if x >= k4b),
                     "k4_language_pass": b["k4_language_pass"], "null_language_pass": sum(b["null_language_pass"])})
    return rows


PREREG_EVIDENCE_DIR = "prereg_evidence"
_ERRATA_BEGIN = "# POST-RUN ERRATA AND ADDITIONS"
_ERRATA_END = "# END OF POST-RUN ERRATA AND ADDITIONS"


def prereg_text_from_script(src: str) -> str:
    """The verbatim pre-registration text of THIS script's comment block (errata block excluded, '# ' stripped)."""
    s = src.index("# E-SEETHROUGH-BEAUFORT-KA-COLUMNAR-01 (hypothesis H-A of")
    e = src.index("# PARALLELISM (org policy)")
    block = src[s:e]
    a = block.index(_ERRATA_BEGIN)
    if block[:a].endswith("-\n"):                    # also drop the dashed rule line above the errata header
        a = block.rindex("\n", 0, a - 1) + 1
    b = block.index("\n", block.index(_ERRATA_END)) + 1
    if block.startswith("#\n", b):                   # and the blank comment line that closes the errata block
        b += 2
    block = block[:a] + block[b:]
    lines = [ln[2:] if ln.startswith("# ") else ln.lstrip("#") for ln in block.rstrip("\n").split("\n")]
    return "\n".join(lines).rstrip("\n")


def prereg_text_from_docstring(src: str) -> str:
    """The pre-registration text of a PRE-RUN copy, where it was the module docstring."""
    lines = src.split('"""')[1].split("\n")
    i = next(k for k, ln in enumerate(lines) if ln.startswith("E-SEETHROUGH-BEAUFORT-KA-COLUMNAR-01"))
    return "\n".join(lines[i:]).rstrip("\n")


def prereg_dict_source(src: str) -> str:
    s = src.index("PREREG: dict[str, Any] = {")
    return src[s:src.index("\n}\n", s) + 3]


def prereg_evidence(out_dir: str, script_path: str) -> dict[str, Any]:
    """POST-HOC erratum E3: file evidence on WHEN the pre-registration was written (not git or cryptographic proof).

    Compares every preserved pre-run copy (<out_dir>/prereg_evidence/*.py.txt, mtime kept) with this script:
    the pre-registration text line by line and the PREREG dict source. Also reports the first real-K4 run log's
    start and the checkpoint mtimes (each checkpoint stores the universe hash, a hash over PREREG).
    """
    import difflib
    import glob
    with open(script_path) as fh:
        cur = fh.read()
    cur_text, cur_dict = prereg_text_from_script(cur), prereg_dict_source(cur)
    copies = []
    for path in sorted(glob.glob(os.path.join(out_dir, PREREG_EVIDENCE_DIR, "*.py.txt"))):
        with open(path, "rb") as fh:
            raw = fh.read()
        old = raw.decode()
        old_text = prereg_text_from_docstring(old)
        diff = [ln for ln in difflib.unified_diff(old_text.split("\n"), cur_text.split("\n"), lineterm="", n=0)
                if ln[:1] in "+-" and not ln.startswith(("+++", "---"))]
        copies.append({"file": os.path.relpath(path, _ROOT), "sha256": hashlib.sha256(raw).hexdigest(),
                       "mtime": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(os.path.getmtime(path))),
                       "prereg_text_identical": old_text == cur_text, "n_changed_lines": len(diff),
                       "prereg_dict_source_identical": prereg_dict_source(old) == cur_dict})
    log = os.path.join(out_dir, "run_2026_09_27.log")
    first_log_line = None
    if os.path.exists(log):
        with open(log) as fh:
            first_log_line = fh.readline().strip()
    ck = sorted(os.path.getmtime(p) for p in glob.glob(os.path.join(out_dir, "checkpoint", "*.npz")))
    fmt = lambda t: time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(t))  # noqa: E731
    return {"status": ("file evidence only (mtimes and content comparison), NOT git or cryptographic proof: the "
                       "script is untracked, so no commit predates the run"),
            "pre_run_copies": copies, "first_real_k4_run_log_first_line": first_log_line,
            "checkpoint_mtime_range": [fmt(ck[0]), fmt(ck[-1])] if ck else None, "n_checkpoints": len(ck),
            "prereg_text_sha256": hashlib.sha256(cur_text.encode()).hexdigest()}


# ════════════════════════════════════════════════════════════════════════════
# Aggregation, bands, cross-check
# ════════════════════════════════════════════════════════════════════════════
def aggregate(results: Sequence[dict[str, Any]]) -> dict[tuple[int, str], dict[str, Any]]:
    agg: dict[tuple[int, str], dict[str, Any]] = {}
    for r in results:
        a = agg.setdefault((r["width"], r["geometry"]), {"F": 0, "ST": 0, "STU": 0, "n_orders": 0})
        a["F"] = a["F"] + r["F"]
        a["ST"] = a["ST"] + r["ST"]
        a["STU"] = a["STU"] + r["STU"]
        a["n_orders"] += r["n_orders"]
    return agg


def family_counts(a: dict[str, Any], family: str) -> np.ndarray:
    """(n_text, 2, 26) primary-cell counts of one key family."""
    return a["F"][:, 0] if family == "F" else a["STU"]


def band_table(agg: dict[tuple[int, str], dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for fam in FAMILIES:
        tot = sum(family_counts(a, fam).sum(axis=1) for a in agg.values())      # (n_text, 26)
        for pi, p in enumerate(PERIODS):
            k4, null = int(tot[0, pi]), [int(x) for x in tot[1:, pi]]
            rows.append({"period": p, "family": fam, "k4": k4, "null": null,
                         "null_mean": round(float(np.mean(null)), 3), "null_max": max(null),
                         "signal": k4 > max(null)})
    return rows


def arith_band_table(agg: dict[tuple[int, str], dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for ci, cell in enumerate(CELLS):
        tot = sum(a["F"][:, ci].sum(axis=1) for a in agg.values())
        for pi, p in enumerate(PERIODS):
            k4, null = int(tot[0, pi]), [int(x) for x in tot[1:, pi]]
            rows.append({"arith": cell_label(cell), "period": p, "k4": k4,
                         "null_mean": round(float(np.mean(null)), 3), "null_max": max(null),
                         "exceeds_null_max": k4 > max(null), "null": null})
    return rows


def st_set_totals(agg: dict[tuple[int, str], dict[str, Any]], labels: Sequence[str]) -> dict[str, Any]:
    tot = sum(a["ST"].sum(axis=1) for a in agg.values())                       # (n_text, 26, n_set)
    out = {}
    for si, lab in enumerate(labels):
        k4 = [int(x) for x in tot[0, :, si]]
        nmax = [int(x) for x in tot[1:, :, si].max(axis=0)]
        if any(k4) or any(nmax):
            out[lab] = {"k4_by_period": k4, "null_max_by_period": nmax}
    return out


def ledger_rows(agg: dict[tuple[int, str], dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for (w, geo), a in sorted(agg.items()):
        for fam in FAMILIES:
            c = family_counts(a, fam)
            for li, layer in enumerate(LAYER_ORDERS):
                for pi, p in enumerate(PERIODS):
                    null = c[1:, li, pi]
                    rows.append({"width": w, "geometry": geo, "layer": layer, "period": p, "family": fam,
                                 "arith": PREREG["primary_arith"], "orders": a["n_orders"],
                                 "k4": int(c[0, li, pi]), "null_mean": round(float(null.mean()), 3),
                                 "null_max": int(null.max()), "null_counts": ";".join(map(str, null.tolist()))})
    return rows


def arith_ledger_rows(agg: dict[tuple[int, str], dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for (w, geo), a in sorted(agg.items()):
        for ci, cell in enumerate(CELLS):
            for li, layer in enumerate(LAYER_ORDERS):
                for pi, p in enumerate(PERIODS):
                    null = a["F"][1:, ci, li, pi]
                    rows.append({"arith": cell_label(cell), "width": w, "geometry": geo, "layer": layer,
                                 "period": p, "k4": int(a["F"][0, ci, li, pi]),
                                 "null_mean": round(float(null.mean()), 3), "null_max": int(null.max())})
    return rows


TYPO_LEDGERS = (
    "results/e_typo_matrix_transposition_01/modeB_stage1_w2-13_p1-7_2026_09_27/coverage_ledger.csv",
    "results/e_typo_matrix_transposition_01/modeB_stage2a_w2-13_p8-13_2026_09_27/coverage_ledger.csv",
)


def load_typo_reference(paths: Sequence[str] = TYPO_LEDGERS
                        ) -> tuple[dict[tuple[int, str, str, str, int], tuple[int, int]], list[str]]:
    """(width, geometry, arith, layer, period) -> (k4_no_typo_orders, no_typo_null_max), typo class S cells."""
    ref: dict[tuple[int, str, str, str, int], tuple[int, int]] = {}
    missing = []
    for rel in paths:
        path = rel if os.path.isabs(rel) else os.path.join(_ROOT, rel)
        if not os.path.exists(path):
            missing.append(rel)
            continue
        with open(path, newline="") as fh:
            for r in csv.DictReader(fh):
                parts = r["cell"].split("|")
                if parts[0] != "columnar" or parts[3] != "B" or parts[-1] != "S":
                    continue
                ref[(int(parts[1][2:]), parts[2], parts[4], parts[5], int(parts[6][2:]))] = (
                    int(r["k4_no_typo_orders"]), int(float(r["no_typo_null_max"] or 0)))
    return ref, missing


def typo_crosscheck(agg: dict[tuple[int, str], dict[str, Any]]) -> dict[str, Any]:
    """Compare p <= 13 counts with the typo engine's no-typo counts, cell by cell."""
    ref, missing = load_typo_reference()
    compared = mismatches = 0
    bad: list[dict[str, Any]] = []
    for (w, geo), a in agg.items():
        for ci, cell in enumerate(CELLS):
            for li, layer in enumerate(LAYER_ORDERS):
                for pi, p in enumerate(PERIODS):
                    key = (w, geo, cell_label(cell), layer, p)
                    if key not in ref:
                        continue
                    mine = (int(a["F"][0, ci, li, pi]), int(a["F"][1:, ci, li, pi].max()))
                    compared += 1
                    if mine != ref[key]:
                        mismatches += 1
                        if len(bad) < 20:
                            bad.append({"cell": list(key), "mine_k4_nullmax": mine, "typo_k4_nullmax": ref[key]})
    expected = sum(1 for (w, _g, _c, _l, p) in ref if w in {k[0] for k in agg} and p <= DISCRIMINATING_MAX_P)
    return {"ledgers": list(TYPO_LEDGERS), "missing": missing, "cells_compared": compared,
            "reference_cells_in_width_range": expected, "mismatches": mismatches, "examples": bad,
            "rule": "per (width<=10, geometry, arith, layer, p<=13): (K4 count, null max) must equal the typo "
                    "engine's (k4_no_typo_orders, no_typo_null_max) for typo class S"}


# ════════════════════════════════════════════════════════════════════════════
# Universe hash, environment, outputs
# ════════════════════════════════════════════════════════════════════════════
TYPO_FULL_RUN_LOG = "results/e_typo_matrix_transposition_01/full_prereg_2026_09_27.log"


def typo_full_run_progress(path: str = TYPO_FULL_RUN_LOG) -> Optional[str]:
    """Last 'progress:' line of the typo engine's full pre-registered run log (read only), or None."""
    full = path if os.path.isabs(path) else os.path.join(_ROOT, path)
    if not os.path.exists(full):
        return None
    last = None
    with open(full, errors="replace") as fh:
        for line in fh:
            if "progress:" in line or "exit rc=" in line:
                last = line.strip()
    return last


def universe_hash(widths: Sequence[int], geometries: Sequence[str], variants: Sequence[str],
                  st_masks: Sequence[int], batch_size: int) -> str:
    h = hashlib.sha256()
    h.update(json.dumps({"prereg": {k: list(v) if isinstance(v, tuple) else v for k, v in PREREG.items()},
                         "widths": list(widths), "geometries": list(geometries), "variants": list(variants),
                         "cells": [cell_label(c) for c in CELLS], "st_masks": list(st_masks),
                         "batch_size": batch_size, "ct_sha": hashlib.sha256(CT.encode()).hexdigest(),
                         "cribs": sorted(CRIB_DICT.items())}, sort_keys=True).encode())
    return h.hexdigest()


def env_report(workers: int, affinity: str, plan: Optional[list[int]]) -> dict[str, Any]:
    rep = TYPO.env_report(workers, affinity, "self-test gate + typo-engine cross-check (see results)")
    rep["libraries"] = f"numpy {np.__version__}; typo engine and Code Room script imported by path"
    rep["native_threads"] = {v: os.environ.get(v) for v in
                             ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS", "NUMEXPR_NUM_THREADS")}
    rep["pin_plan"] = plan
    return rep


def _json_default(o: Any) -> Any:
    if isinstance(o, np.integer):
        return int(o)
    if isinstance(o, np.floating):
        return float(o)
    if isinstance(o, np.ndarray):
        return o.tolist()
    if isinstance(o, (set, frozenset, tuple)):
        return list(o)
    raise TypeError(f"not JSON serializable: {type(o)}")


def write_csv(path: str, rows: Sequence[dict[str, Any]]) -> None:
    if not rows:
        return
    with open(path, "w", newline="") as fh:
        wr = csv.DictWriter(fh, fieldnames=list(rows[0]))
        wr.writeheader()
        wr.writerows(rows)


# ════════════════════════════════════════════════════════════════════════════
# Self-test (fast gate; the pytest file is the full proof)
# ════════════════════════════════════════════════════════════════════════════
SELF_TEST_CASES: tuple[tuple[int, str, str, tuple[int, ...]], ...] = (
    (6, "read_cols_up", "key_then_trans", (0, 4, 10, 22, 6)),                # all even: ST (EVEN)
    (5, "fill_cols_up", "trans_then_key", (3, 8, 11, 25, 1, 9, 15)),         # mixed parity: F only
)


def self_test(verbose: bool = True) -> bool:
    ok_all = True

    def check(name: str, cond: bool) -> None:
        nonlocal ok_all
        ok_all &= bool(cond)
        if verbose:
            print(f"  [{'PASS' if cond else 'FAIL'}] {name}")

    d = derive_st_offset_sets()
    check("ST sets = EVEN, ODD + 26 singletons",
          sorted(d["labels"]) == sorted(["EVEN", "ODD"] + [f"CONST_{v}" for v in range(MOD)]))
    check("ST parity = axis parity (h != 1); h = 1 single offset",
          d["parity_equals_axis_parity_for_h_ne_1"] and d["h1_degenerate_single_offset"])
    check("carved variants at Cc 26: every Beaufort row set inside an allowed set",
          all(v["families_with_beaufort_rows"] == v["subset_of_an_allowed_set"]
              for v in d["carved_variant_check_cc26"]))
    check("DIV_MASK: bit p-1 iff p | d",
          all(bool(int(DIV_MASK[dd]) >> (p - 1) & 1) == (dd % p == 0) for dd in range(L) for p in PERIODS))
    masks = d["masks"]
    pt = TYPO.synth_plaintext(L)
    for w, geo, layer, key in SELF_TEST_CASES:
        order = tuple(reversed(range(w)))
        p = len(key)
        ct = plant_ciphertext(pt, order, w, geo, layer, key)
        naive = naive_counts(ct, w, geo, masks)
        eng, low, stl = engine_run(ct, w, geo, masks)
        check(f"engine == naive brute force (w={w} {geo}, planted {layer} p={p})", naive == eng and bool(naive))
        rec = verify_record(ct, w, geo, order, layer, p)
        check(f"planted key recovered (w={w} {geo} {layer} p={p})", [rec["key"][k] for k in range(p)] == list(key))
        check("planted plaintext recovered on determined positions",
              all(c == "." or c == pt[i] for i, c in enumerate(rec["plaintext"])))
        hit_f = any(r["order"] == list(order) and r["layer"] == layer and r["period"] == p
                    and r["arith"] == cell_label(PRIMARY_ARITH) for r in low)
        hit_st = any(r["order"] == list(order) and r["layer"] == layer and r["period"] == p for r in stl)
        single_parity = len({x % 2 for x in key}) == 1
        check(f"planted order is an F survivor at p={p}", hit_f)
        check(f"planted order is an ST survivor iff its key has one parity ({single_parity})", hit_st == single_parity)
    return ok_all


# ════════════════════════════════════════════════════════════════════════════
# Standard attack contract
# ════════════════════════════════════════════════════════════════════════════
def attack(ciphertext: str, **params: Any) -> list[tuple[float, str, str]]:
    """Serial run on one 97-letter ciphertext; returns ST survivors as (24.0, plaintext, method).

    params: widths (default 2..7), geometries (default all 4). Survivors are
    re-verified; the score is the crib count (always 24), not a language score.
    """
    if len(ciphertext) != L:
        raise ValueError(f"ciphertext length {len(ciphertext)} != {L}")
    widths = params.get("widths", range(2, 8))
    geometries = params.get("geometries", GEOMETRIES)
    masks = derive_st_offset_sets()["masks"]
    out: list[tuple[float, str, str]] = []
    for w in widths:
        for geo in geometries:
            _c, _low, stl = engine_run(ciphertext, w, geo, masks)
            for rec in stl:
                v = verify_record(ciphertext, w, geo, rec["order"], rec["layer"], rec["period"])
                out.append((24.0, v["plaintext"], f"w={w} {geo} {rec['layer']} p={rec['period']} "
                                                  f"order={rec['order']} sets={rec['sets']}"))
    return out


# ════════════════════════════════════════════════════════════════════════════
# Benchmark / profile (shuffled CTs only; never the real K4 CT)
# ════════════════════════════════════════════════════════════════════════════
def run_benchmark(workers: int, affinity: str, block: int, batch_size: int, n_tasks: int) -> dict[str, Any]:
    masks = derive_st_offset_sets()["masks"]
    variants = [f"bench:{1000 + i}" for i in range(N_NULL + 1)]
    tasks = build_tasks([10], GEOMETRIES[:1], batch_size)[:n_tasks]
    t0 = time.perf_counter()
    if workers <= 1:
        res = [eval_task(t, variants, masks, block) for t in tasks]
        plan = None
    else:
        ex, plan = make_executor(workers, affinity)
        try:
            res = [f.result() for f in [ex.submit(eval_task, t, variants, masks, block) for t in tasks]]
        finally:
            ex.shutdown()
    wall = time.perf_counter() - t0
    n_orders = sum(r["n_orders"] for r in res)
    return {"workers": workers, "affinity": affinity, "block": block, "tasks": len(tasks), "orders": n_orders,
            "texts": len(variants), "cells": len(CELLS), "wall_s": round(wall, 2),
            "orders_per_s": round(n_orders / wall, 1),
            "order_text_cell_evals_per_s": round(n_orders * len(variants) * len(CELLS) / wall, 1),
            "task_cpu_s_mean": round(sum(r["elapsed"] for r in res) / len(res), 3),
            "load_average": os.getloadavg(), "env": env_report(workers, affinity, plan)}


# ════════════════════════════════════════════════════════════════════════════
# Main
# ════════════════════════════════════════════════════════════════════════════
def _parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--workers", type=int, default=None,
                    help="worker processes (default: usable CPUs - 2 via sched_getaffinity; benchmarked parameter)")
    ap.add_argument("--batch-size", type=int, default=DEFAULT_BATCH, help="max column orders per task")
    ap.add_argument("--block", type=int, default=DEFAULT_BLOCK, help="orders per numpy block")
    ap.add_argument("--affinity", choices=("auto", "none", "pin"), default="auto",
                    help="auto resolves to none (no benchmark shows pinning helps; the machine is shared)")
    ap.add_argument("--widths", default=f"{WIDTHS[0]}-{WIDTHS[-1]}")
    ap.add_argument("--out-dir", default=DEFAULT_OUT_DIR)
    ap.add_argument("--main-variant", default="k4",
                    help="main text id (default the real K4 CT); anything else is an EXPLORATORY smoke run")
    ap.add_argument("--resume", action="store_true", help="reuse matching per-task checkpoints")
    ap.add_argument("--no-st-survey", action="store_true", help="skip the recorded extended ST survey")
    ap.add_argument("--no-supplementary-gate", action="store_true",
                    help="skip the POST-HOC supplementary language gate on non-SIGNAL bands (not a verdict input)")
    ap.add_argument("--no-secondary-gate", action="store_true",
                    help="skip the POST-HOC language gate A2 on the 7 secondary cells' bands (not a verdict input)")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--benchmark", action="store_true", help="throughput on shuffled CTs (width-10 tasks)")
    ap.add_argument("--bench-tasks", type=int, default=4)
    ap.add_argument("--profile", action="store_true", help="cProfile one width-10 task (shuffled CTs)")
    ap.add_argument("--quiet", action="store_true")
    ap.add_argument("--verbose", action="store_true")
    return ap.parse_args(argv)


def verdict_of(deviation: dict[str, Any], k4_low_n: int, low_signal: list[Any], cross: dict[str, Any],
               scoring: Optional[dict[str, Any]], promoted: list[Any]) -> str:
    inconsistent = (k4_low_n > 0 or bool(low_signal) or cross["mismatches"] > 0 or bool(cross["missing"])
                    or (scoring is not None and not all(b["consistent_with_pass1"] for b in scoring["bands"])))
    if deviation:
        return "EXPLORATORY_NO_VERDICT"
    if inconsistent:
        return "ENGINE_INCONSISTENCY"
    if promoted:
        return "PROMOTED_FOR_RED_TEAM"
    return "CLEAN_NULL"


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _parse_args(argv)
    logging.basicConfig(level=logging.WARNING if args.quiet else (logging.DEBUG if args.verbose else logging.INFO),
                        format="%(asctime)s %(levelname)s %(message)s")
    workers = args.workers or max(1, len(usable_cpus()) - 2)
    affinity = "none" if args.affinity == "auto" else args.affinity
    if args.self_test:
        ok = self_test()
        print("SELF-TEST", "PASS" if ok else "FAIL")
        return 0 if ok else 1
    if args.benchmark:
        print(json.dumps(run_benchmark(workers, affinity, args.block, args.batch_size, args.bench_tasks),
                         indent=1, default=_json_default))
        return 0
    if args.profile:
        masks = derive_st_offset_sets()["masks"]
        variants = [f"bench:{1000 + i}" for i in range(N_NULL + 1)]
        task = build_tasks([10], GEOMETRIES[:1], args.batch_size)[0]
        prof = cProfile.Profile()
        prof.runcall(eval_task, task, variants, masks, args.block)
        s = io.StringIO()
        pstats.Stats(prof, stream=s).sort_stats("cumulative").print_stats(15)
        print(s.getvalue())
        return 0

    widths = TYPO.parse_int_spec(args.widths)
    deviation: dict[str, Any] = {}
    if tuple(widths) != WIDTHS:
        deviation["widths"] = {"prereg": list(WIDTHS), "run": widths}
    if args.main_variant != "k4":
        deviation["main_variant"] = {"prereg": "k4", "run": args.main_variant}
    t_start = time.perf_counter()
    started = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    LOG.info("self-test gate ...")
    if not self_test(verbose=False):
        LOG.error("self-test FAILED; refusing to run")
        return 2
    st_info = derive_st_offset_sets()
    masks, labels = st_info["masks"], st_info["labels"]
    variants = text_variants(args.main_variant)
    main_text = resolve_text(variants[0])
    tasks = build_tasks(widths, GEOMETRIES, args.batch_size)
    uhash = universe_hash(widths, GEOMETRIES, variants, masks, args.batch_size)
    os.makedirs(args.out_dir, exist_ok=True)
    ckpt_dir = os.path.join(args.out_dir, "checkpoint")
    os.makedirs(ckpt_dir, exist_ok=True)
    if not args.resume:
        for t in tasks:
            if os.path.exists(_ckpt_path(ckpt_dir, t)):
                os.remove(_ckpt_path(ckpt_dir, t))
    LOG.info("universe %s: %d tasks, %d orders per geometry, %d texts, %d cells, workers=%d affinity=%s",
             uhash[:12], len(tasks), sum(math.factorial(w) for w in widths), len(variants), len(CELLS),
             workers, affinity)
    ex, plan = make_executor(workers, affinity) if workers > 1 else (None, None)
    try:
        survey = None
        if not args.no_st_survey:
            LOG.info("extended ST survey (record only) ...")
            survey = st_extended_survey(ex)
        results = run_pass1(tasks, variants, masks, ex, ckpt_dir, uhash, args.block)
        agg = aggregate(results)
        bands = band_table(agg)
        signal_bands = [(b["period"], b["family"]) for b in bands if b["signal"]]
        k4_low = [r for res in results for r in res["main_low"]]
        k4_low_n = sum(res["n_main_low"] for res in results)
        k4_st = []
        for res in results:
            for r in res["main_st"]:
                v = verify_record(main_text, res["width"], res["geometry"], r["order"], r["layer"], r["period"])
                k4_st.append({"width": res["width"], "geometry": res["geometry"], **r, **v})
        k4_st_n = sum(res["n_main_st"] for res in results)
        cross = typo_crosscheck(agg)
        arith_bands = arith_band_table(agg)
        scoring = supplementary = secondary = None
        supp_bands = [] if args.no_supplementary_gate else supplementary_bands(bands)
        sec_bands = [] if args.no_secondary_gate else supplementary_arith_bands(arith_bands)
        if signal_bands or supp_bands or sec_bands:
            # One pass over the orders serves every group; per-band numbers are independent of grouping.
            LOG.info("pass 2: language gate on SIGNAL bands %s (pre-registered) + non-SIGNAL bands %s (POST-HOC "
                     "A1) + %d secondary-cell bands (POST-HOC A2); A1/A2 are not verdict inputs",
                     signal_bands, supp_bands, len(sec_bands))
            t2 = time.perf_counter()
            allb = run_pass2(tasks, variants, masks, list(signal_bands) + supp_bands + sec_bands, bands, ex,
                             args.block, arith_rows=arith_bands)
            LOG.info("pass 2 done in %.0f s", time.perf_counter() - t2)
            scoring = split_scoring(allb, signal_bands) if signal_bands else None
            supplementary = split_scoring(allb, supp_bands) if supp_bands else None
            secondary = split_scoring(allb, sec_bands) if sec_bands else None
    except KeyboardInterrupt:
        LOG.warning("interrupted; completed tasks are checkpointed (rerun with --resume)")
        if ex:
            _terminate(ex)
        return 130
    finally:
        if ex:
            ex.shutdown(wait=True, cancel_futures=True)

    low_signal = [b for b in bands if b["signal"] and b["period"] <= DISCRIMINATING_MAX_P]
    promoted = [e for e in (scoring or {}).get("k4_top_examples", []) if e["language_pass"]]
    verdict = verdict_of(deviation, k4_low_n, low_signal, cross, scoring, promoted)
    n_orders = sum(math.factorial(w) for w in widths)
    supp_report = sec_report = None
    if supplementary is not None:
        flags = [e for e in supplementary["k4_top_examples"] if e["language_pass"]]
        supp_report = {
            "status": ("POST-HOC SUPPLEMENTARY (addition A1, not pre-registered): descriptive only, NOT a verdict "
                       "input. A K4 pass here is a SUPPLEMENTARY_FLAG for red-team and does not change the "
                       "pre-registered verdict."),
            "bands_gated": [[b["period"], b["family"]] for b in supplementary["bands"]],
            "k4_survivors_scored": sum(b["k4_survivors_scored"] for b in supplementary["bands"]),
            "k4_language_pass": sum(b["k4_language_pass"] for b in supplementary["bands"]),
            "null_survivors_scored": sum(sum(b["null_survivors_scored"]) for b in supplementary["bands"]),
            "null_language_pass": sum(sum(b["null_language_pass"]) for b in supplementary["bands"]),
            "all_counts_consistent_with_pass1": all(b["consistent_with_pass1"] and b["nulls_consistent_with_pass1"]
                                                    for b in supplementary["bands"]),
            "supplementary_flags": flags,
            "st_implication": ("every ST survivor for ANY offset set (the 28 tested sets and every surveyed "
                               "family's set) is also an F survivor in the same band, so K4 language passes here "
                               "plus in language_scoring bound what any ST reading could promote"),
            **supplementary,
        }
        if not supp_report["all_counts_consistent_with_pass1"]:
            LOG.error("supplementary pass 2 counts disagree with pass 1: engine inconsistency, investigate")
    if secondary is not None:
        sec_report = {
            "status": ("POST-HOC SUPPLEMENTARY (addition A2, round 2, not pre-registered): the 7 secondary cells "
                       "are descriptive under the pre-registration; this gate is descriptive only and NOT a verdict "
                       "input. A K4 pass here is a SUPPLEMENTARY_FLAG for red-team and does not change the "
                       "pre-registered verdict."),
            "bands_gated": [[b["arith"], b["period"], b["family"]] for b in secondary["bands"]],
            "bands_where_k4_exceeds_null_max": [[r["arith"], r["period"]] for r in arith_bands
                                                if r["arith"] != cell_label(PRIMARY_ARITH) and r["exceeds_null_max"]],
            **_summarize_gate(secondary),
            "supplementary_flags": [e for e in secondary["k4_top_examples"] if e["language_pass"]],
            **secondary,
        }
        if not sec_report["all_counts_consistent_with_pass1"]:
            LOG.error("secondary-cell pass 2 counts disagree with pass 1: engine inconsistency, investigate")
    gated = [b for part in (scoring, supplementary, secondary) if part for b in part["bands"]]
    n_resumed = sum(1 for r in results if r.get("from_checkpoint"))
    report = {
        "script": f"scripts/transposition/{SCRIPT_ID}.py",
        "started": started, "wall_s": round(time.perf_counter() - t_start, 1),
        "universe_hash": uhash, "prereg": PREREG, "prereg_deviation": deviation,
        "universe": {"widths": widths, "geometries": list(GEOMETRIES), "layers": list(LAYER_ORDERS),
                     "periods": [PERIODS[0], PERIODS[-1]], "length": L, "orders_per_geometry": n_orders,
                     "transpositions": len(GEOMETRIES) * n_orders,
                     "configs_per_family": len(GEOMETRIES) * n_orders * 2 * N_P, "texts": variants,
                     "cells": [cell_label(c) for c in CELLS]},
        "st_derivation": st_info, "st_extended_survey": survey,
        "verdict": verdict,
        "verdict_inputs": {"signal_bands": signal_bands, "signal_bands_p_le_13": low_signal,
                           "n_k4_survivors_p_le_13_any_cell": k4_low_n,
                           "k4_survivors_p_le_13_any_cell": k4_low[:50], "promoted": promoted},
        "bands": bands,
        "n_k4_st_survivors": k4_st_n,
        "k4_st_survivors": k4_st,
        "st_set_totals": st_set_totals(agg, labels),
        "secondary_arith_bands": arith_bands,
        "typo_engine_crosscheck": cross,
        "language_scoring": scoring,
        "chance_calibration": chance_calibration(bands, arith_bands),
        "supplementary_language_gate": supp_report,
        "supplementary_secondary_cells_language_gate": sec_report,
        "crib_filter_power": crib_filter_power(agg),
        "gate_margin": gate_margin(gated),
        "english_gate_reference": english_gate_reference(),
        "prereg_evidence": prereg_evidence(args.out_dir, os.path.abspath(__file__)),
        "post_hoc_additions": {
            "note": ("added 2026-09-27 after independent verification of the first real-K4 run; the PREREG dict, "
                     "universe, survivor rule, thresholds and verdict rule are unchanged (same universe hash), so "
                     "this is not a deviation"),
            "E1_chance_calibration": "corrects the prereg prose '52/21 ~ 2.5 chance SIGNAL bands'",
            "E2_survey_reading": "st_extended_survey.reading restricted to the existential reading",
            "A1_supplementary_language_gate": "language gate on non-SIGNAL bands with nonzero counts",
            "pass2_fields": ("per-band best quadgram (K4 and each null, over survivors with >= 20 scored chars), "
                             "null-count consistency with pass 1; examples ranked scored-first"),
            "round_2": {
                "note": ("added 2026-09-27 after a second independent verification; PREREG, universe, survivor "
                         "rule, thresholds and verdict rule unchanged (same universe hash), so not a deviation"),
                "E2r_survey_parity_classes": ("st_extended_survey: families and distinct sets classified as "
                                              "empty / within_even / within_odd / mixed_parity; e2_example_check"),
                "E3_prereg_evidence": "prereg_evidence: pre-run copy vs this script, log start, checkpoint mtimes",
                "E4_filter_power_and_gate_margin": "crib_filter_power, gate_margin, english_gate_reference",
                "A2_secondary_cells_language_gate": ("supplementary_secondary_cells_language_gate: every "
                                                     "non-degenerate band of the 7 secondary cells, K4 and nulls"),
                "pass2_fields": "per-band 'arith' and 'band_key'; examples carry 'arith'; arith rows carry 'null'",
            },
        },
        "run_history": {
            "pass1_tasks_resumed_from_checkpoint": n_resumed, "pass1_tasks_total": len(tasks),
            "first_real_k4_run_log": "run_2026_09_27.log (pass 1 computed 2026-09-27 15:21-15:31)",
            "round_1_fix_log": "run_2026_09_27_fix1.log (--resume; A1 + E1 added)",
            "round_2_fix_log": "run_2026_09_27_fix2.log (--resume; A2 + E2r/E3/E4 added)",
        },
        "scope": {
            "covered_here": "widths 2-10 (exhaustive), 4 geometries, both layer orders, periods 1-26",
            "widths_11_13_p_le_13": "typo engine Mode B stage runs (complete): " + ", ".join(TYPO_LEDGERS),
            "widths_14_30_p_le_13": ("typo engine full pre-registered run "
                                     "results/e_typo_matrix_transposition_01/full_prereg_2026_09_27 "
                                     "(IN PROGRESS at this run)"),
            "typo_full_run_progress_at_this_run": typo_full_run_progress(),
            "widths_11_30_p_14_26": "NOT covered",
            "not_covered": ["non-columnar transpositions", "non-periodic keys", "typo tolerance",
                            "lengths other than 97", "see-through geometries beyond the recorded survey"],
        },
        "env": env_report(workers, affinity, plan),
    }
    with open(os.path.join(args.out_dir, "results.json"), "w") as fh:
        json.dump(report, fh, indent=1, default=_json_default)
    write_csv(os.path.join(args.out_dir, "coverage_ledger.csv"), ledger_rows(agg))
    write_csv(os.path.join(args.out_dir, "arith_control_ledger.csv"), arith_ledger_rows(agg))
    print(f"verdict: {verdict}")
    print(f"signal bands: {signal_bands}")
    print(f"K4 ST survivors: {k4_st_n}; K4 survivors p<=13 (any cell): {k4_low_n}")
    print(f"typo crosscheck: {cross['cells_compared']} cells, {cross['mismatches']} mismatches, "
          f"missing ledgers {cross['missing']}")
    if sec_report is not None:
        print(f"SUPPLEMENTARY A2 (post hoc, not a verdict input): {len(sec_report['bands_gated'])} secondary-cell "
              f"bands; K4 {sec_report['k4_language_pass']}/{sec_report['k4_survivors_scored']} pass, nulls "
              f"{sec_report['null_language_pass']}/{sec_report['null_survivors_scored']} pass; consistent with "
              f"pass 1: {sec_report['all_counts_consistent_with_pass1']}")
    if supp_report is not None:
        print(f"SUPPLEMENTARY (post hoc, not a verdict input): bands {supp_report['bands_gated']}; K4 "
              f"{supp_report['k4_language_pass']}/{supp_report['k4_survivors_scored']} pass, nulls "
              f"{supp_report['null_language_pass']}/{supp_report['null_survivors_scored']} pass; consistent with "
              f"pass 1: {supp_report['all_counts_consistent_with_pass1']}")
    print(f"wrote {args.out_dir}/results.json, coverage_ledger.csv, arith_control_ledger.csv")
    return 0


if __name__ == "__main__":
    sys.exit(main())
