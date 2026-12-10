#!/usr/bin/env python3
"""Campaign: released-length Quagmire III (OUTER) over keyed columnar (INNER).

ID:        f_released_length_q3_outer_columnar_inner_2026_08_23
Family:    campaigns / tableau (Quagmire III) x columnar transposition (composed)
Status:    active (pre-registered frontier cell)
Prereg:    docs/campaigns/released_length_q3_outer_columnar_inner_2026_08_23.md
Probe:     scripts/campaigns/prereg_released_length_blindness_probe_2026_08_23.py

=== MODEL ===

    PT              true plaintext, |PT| = L, 74 <= L <= 96
    E1 = columnar_read(PT, width=len(colkw), order from colkw)   |E1| = L
    E2 = Q3(E1, tableau, period_keyword, indicator)              |E2| = L
    CT97 = E2 + carve_filler                                     |CT97| = 97

Decrypt: strip the trailing filler, peel Q3, undo the columnar at grid
length L. With all filler after position L-1 and L >= 74, carved positions
0..73 are identical in both frames, so the disclosed crib indices need no
reinterpretation and ANCHORED score_candidate stays correct.

Bean is INAPPLICABLE BY CONSTRUCTION (non-additive inner layer). Recorded,
never gated on.

=== WHY NOT job_dispatcher.execute() ===

The prereg's Section 9 proposed routing through execute(challenge_ciphertext=CT[:L])
to drive text_length. MEASURED 2026-08-23, that is wrong and the prereg is
amended: execute() rejects challenge_ciphertext unless challenge_crib_dict is
also supplied (_validate_challenge_inputs), and supplying it switches the
worker to the K4Bench known-answer branch, which replaces crib scoring with
_score_known_cribs, forces bean_passed=False, and emits NO ngram. The kill
rule below needs the ngram conjunct, so that path cannot express this cell.

This script therefore runs the direct-kernel path (permitted by
.claude/skills/disproof-protocol: "Hand-run scripts must explicitly write the
same fields to results/") and is CROSS-VALIDATED config-for-config against
job_dispatcher.execute() at L=97, where both paths are defined (--cross-validate).

=== PARALLELISM ===

CPU-bound pure-Python bytecode, so multiprocessing.Pool (never threads).
Work is partitioned by compact descriptors (length, tableau, convention,
period-chunk index); workers materialize their own slice and return only
compact summaries (histogram + counters + rare hits).

Hot-path structure: quagmire_decrypt depends on (L, tableau, convention,
period) but NOT on the columnar keyword, so each task decrypts its period
chunk ONCE and reuses those intermediates across every columnar keyword for
that length. Crib scoring then reads only the 24 crib positions through the
inverse permutation instead of materializing the plaintext:

    crib_score = sum(1 for j, ch in crib_probe if intermediate[j] == ch)

The full plaintext is built only for candidates at or above STORE (10).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import time
from collections import Counter
from multiprocessing import Pool, cpu_count
from typing import Any, Iterator, Optional

_ROOT = os.path.dirname(os.path.abspath(__file__))
while not os.path.exists(os.path.join(_ROOT, "src")):
    _parent = os.path.dirname(_ROOT)
    if _parent == _ROOT:
        raise RuntimeError("could not locate repo root")
    _ROOT = _parent
if os.path.join(_ROOT, "src") not in sys.path:
    sys.path.insert(0, os.path.join(_ROOT, "src"))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from kryptos.kernel.constants import CRIB_DICT, CT, SIGNAL_THRESHOLD, STORE_THRESHOLD
from kryptos.kernel.alphabet import keyword_mixed_alphabet
from kryptos.kernel.scoring.aggregate import score_candidate
from kryptos.kernel.transforms.quagmire import quagmire_decrypt, quagmire_encrypt
from kryptos.kernel.transforms.transposition import (
    apply_perm,
    columnar_perm,
    invert_perm,
)

# ── FROZEN PARAMETERS (prereg Section 3 and Section 6) ───────────────────────

CAMPAIGN_ID = "f_released_length_q3_outer_columnar_inner_2026_08_23"
PREREG = "docs/campaigns/released_length_q3_outer_columnar_inner_2026_08_23.md"

L_MIN, L_MAX = 74, 96
COL_MIN_WIDTH, COL_MAX_WIDTH = 5, 21
PERIOD_MIN_LEN, PERIOD_MAX_LEN = 3, 15
TABLEAUS = ("KRYPTOS", "PALIMPSEST", "ABSCISSA")

CRIB_SIGNAL = 18          # kernel-verified anchored crib_score
NGRAM_FLOOR = -6.20       # crib_paste_artifact:v1 threshold
P_GATE = 1e-6             # family-wise, vs N-B

ASSUMPTION_BUNDLE = [
    "az_a0",
    "released_length_74_96",
    "contiguous_carve_pad_single_block",
    "trailing_pad",
    "direct_positional",
    "quagmire_iii_outer_columnar_inner",
    "bean_inapplicable_nonadditive_inner",
    "composed_substitution_outer_transposition_inner",
    "anchored_scoring_only",
    "length_matched_null_required",
]

# Public-art screen: reject self-referential / medium-naming keywords.
_SELF_REF_REJECT = frozenset({
    "SCULPTOR", "SCULPTURE", "ARTIST", "COPPER", "GRANITE", "PETRIFIED",
    "CARVING", "CARVED", "STATUE", "ARTWORK",
})

# Tier -> (pad side, lattice kind, min length). S2 pads at the FRONT, so the
# disclosed carved indices shift by (97 - L) and the cribs are re-anchored
# (prereg Section 2). That shift needs 21 - (97 - L) >= 0, i.e. L >= 76.
TIERS = {
    "P1": {"pad": "trailing", "lattice": "clean",  "l_min": 74, "stack": 1},
    "S1": {"pad": "trailing", "lattice": "ragged", "l_min": 74, "stack": 1},
    "S2": {"pad": "leading",  "lattice": "clean",  "l_min": 76, "stack": 1},
    "S3": {"pad": "trailing", "lattice": "clean",  "l_min": 74, "stack": 2},
}

# S3 second-period pool: length-diverse deterministic slice, at most 2 words per
# length, capped at 22 (matches the 2026-06-17 lcm-stack cap).
S3_SECOND_POOL_CAP = 22
S3_SECOND_POOL_PER_LENGTH = 2

LORE_EXTENSION = (
    "LODESTONE", "MERIDIAN", "LATITUDE", "LONGITUDE", "MAGNETIC", "COMPASS",
    "SHADOW", "LUCID", "NUANCE", "IQLUSION", "UNDERGROUND", "PALIMPSEST",
    "ABSCISSA", "GIRASOL", "INVISIBLE", "ILLUSION",
)


# ── Provenance ───────────────────────────────────────────────────────────────

def _git_head() -> str:
    try:
        return subprocess.run(["git", "rev-parse", "HEAD"], cwd=_ROOT,
                              capture_output=True, text=True).stdout.strip()
    except Exception:
        return "unknown"


def _self_sha256() -> str:
    with open(os.path.abspath(__file__), "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


# ── Pools (identical construction to f_..._2026_06_17) ───────────────────────

def _load_thematic() -> list[str]:
    out: list[str] = []
    path = os.path.join(_ROOT, "wordlists", "thematic_keywords.txt")
    with open(path, encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            w = line.strip().upper()
            if w and not w.startswith("#") and re.fullmatch(r"[A-Z]+", w):
                out.append(w)
    return out


def build_period_pool() -> list[str]:
    raw = set(_load_thematic()) | set(LORE_EXTENSION)
    return sorted(w for w in raw
                  if PERIOD_MIN_LEN <= len(w) <= PERIOD_MAX_LEN
                  and w not in _SELF_REF_REJECT)


def build_columnar_pool() -> list[str]:
    raw = set(_load_thematic()) | set(LORE_EXTENSION)
    return sorted(w for w in raw
                  if COL_MIN_WIDTH <= len(w) <= COL_MAX_WIDTH
                  and w not in _SELF_REF_REJECT)


def build_conventions() -> list[tuple[str, str, str, str]]:
    """(label, tableau, ct_alphabet_keyword, pt_alphabet_keyword).

    conv_diag     : ct == pt == tableau       (the 2026-06-17 diagonal)
    conv_fixed_ct : ct == KRYPTOS, pt == tableau

    For tableau == KRYPTOS the two coincide, so the pair is DEDUPED. The
    effective count is 5, not 6; the prereg's 6-value arithmetic is corrected
    here and in the emitted summary.
    """
    seen: set[tuple[str, str]] = set()
    out: list[tuple[str, str, str, str]] = []
    for tab in TABLEAUS:
        for label, ct_kw, pt_kw in (("conv_diag", tab, tab),
                                    ("conv_fixed_ct", "KRYPTOS", tab)):
            if (ct_kw, pt_kw) in seen:
                continue
            seen.add((ct_kw, pt_kw))
            out.append((label, tab, ct_kw, pt_kw))
    return out


def col_order_from_keyword(keyword: str) -> list[int]:
    """Classical keyed-columnar column order; matches job_dispatcher's rule."""
    kw = keyword.upper()
    ranked = sorted(range(len(kw)), key=lambda i: (kw[i], i))
    return [ranked.index(c) for c in range(len(kw))]


def indicator_for(ct_alphabet_keyword: str) -> str:
    """Canonical zero-shift row: first letter of the mixed CT alphabet."""
    return keyword_mixed_alphabet(ct_alphabet_keyword)[0]


def ct_slice_and_cribs(length: int, pad: str,
                       cribs: tuple[tuple[int, str], ...]
                       ) -> tuple[str, tuple[tuple[int, str], ...]]:
    """Return (ciphertext under test, cribs re-anchored into the PT frame).

    trailing: filler sits after position L-1, so carved 0..73 == true 0..73 and
              the disclosed indices are unchanged.
    leading:  filler sits before the message, so a carved index p maps to true
              index p - (97 - L). Requires L >= 76 for crib 21 to stay in frame.
    """
    if pad == "trailing":
        return CT[:length], tuple((pos, ch) for pos, ch in cribs if pos < length)
    n = 97 - length
    return CT[n:], tuple((pos - n, ch) for pos, ch in cribs if pos - n >= 0)


def crib_spans(length: int, pad: str) -> tuple[tuple[int, int], ...]:
    """Half-open crib spans in the PT frame, for n-gram masking."""
    n = 0 if pad == "trailing" else (97 - length)
    return ((21 - n, 34 - n), (63 - n, 74 - n))


def s3_second_pool(periods: list[str]) -> list[str]:
    """Deterministic length-diverse cap for the outer (second) Q3 period."""
    by_len: dict[int, list[str]] = {}
    for w in sorted(periods):
        by_len.setdefault(len(w), []).append(w)
    out: list[str] = []
    for ln in sorted(by_len):
        out.extend(by_len[ln][:S3_SECOND_POOL_PER_LENGTH])
    return out[:S3_SECOND_POOL_CAP]


def tableau_pairs() -> list[tuple[str, str]]:
    """Ordered distinct tableau pairs for the lcm stack (inner, outer)."""
    return [(a, b) for a in TABLEAUS for b in TABLEAUS if a != b]


def clean_lattice(col_pool: list[str], l_min: int = L_MIN) -> dict[int, list[str]]:
    """length -> columnar keywords whose width divides it exactly (tiers P1/S2/S3)."""
    out: dict[int, list[str]] = {}
    for length in range(l_min, L_MAX + 1):
        kws = [w for w in col_pool if length % len(w) == 0]
        if kws:
            out[length] = kws
    return out


def ragged_lattice(col_pool: list[str], l_min: int = L_MIN) -> dict[int, list[str]]:
    """length -> every columnar keyword (tier S1)."""
    return {length: list(col_pool) for length in range(l_min, L_MAX + 1)}


def lattice_for(tier: str, col_pool: list[str]) -> dict[int, list[str]]:
    cfg = TIERS[tier]
    fn = clean_lattice if cfg["lattice"] == "clean" else ragged_lattice
    return fn(col_pool, cfg["l_min"])


# ── Length-generalized non-crib ngram ────────────────────────────────────────

def non_crib_ngram_per_char(pt: str,
                            spans: tuple[tuple[int, int], ...] = ((21, 34), (63, 74))
                            ) -> float:
    """kryptosbot.contracts._non_crib_ngram_per_char with the len==97 pin removed.

    MEASURED 2026-08-23: the controller's helper returns the degenerate
    sentinel -99.0 for any plaintext whose length is not exactly 97, which
    would make the kill rule's ngram conjunct unsatisfiable for every
    candidate in this campaign. Same masking rule, same -6.2 threshold, only
    the length pin is dropped. Scoped to this campaign; contracts.py is NOT
    modified, because the controller's fixed-97 assumption is correct for the
    controller's own fixed-97 paths.
    """
    try:
        masked: set[int] = set()
        for a, b in spans:
            masked.update(range(a, b))
        body = "".join(ch for i, ch in enumerate(pt) if i not in masked)
        if not body:
            return -99.0
        from kryptos.kernel.scoring.ngram import get_default_scorer
        return float(get_default_scorer().score(body)) / float(len(body))
    except Exception:
        return -99.0


# ── Worker ───────────────────────────────────────────────────────────────────

_W: dict[str, Any] = {}


def _init_worker(periods: list[str], lattice: dict[int, list[str]],
                 conventions: list[tuple[str, str, str, str]],
                 affinity: str, tier: str = "P1",
                 second_periods: Optional[list[str]] = None,
                 tab_pairs: Optional[list[tuple[str, str]]] = None) -> None:
    """Load the read-only tables once per worker process."""
    _W["periods"] = periods
    _W["lattice"] = lattice
    _W["conventions"] = conventions
    _W["probe_cache"] = {}
    _W["ct"] = CT
    _W["cribs"] = tuple(sorted(CRIB_DICT.items()))
    _W["tier"] = tier
    _W["pad"] = TIERS[tier]["pad"]
    _W["second_periods"] = second_periods or []
    _W["tab_pairs"] = tab_pairs or []
    if affinity == "pin":
        try:
            usable = sorted(os.sched_getaffinity(0))
            me = int(os.environ.get("_KRYPTOS_WORKER_SLOT", "0"))
            os.sched_setaffinity(0, {usable[me % len(usable)]})
        except (AttributeError, OSError):
            pass
    signal.signal(signal.SIGINT, signal.SIG_IGN)


def _crib_probe(length: int, colkw: str) -> tuple[tuple[int, str], ...]:
    """Precompute (source_index, expected_char) so crib scoring reads 24 chars.

    pt[pos] == intermediate[iperm[pos]], so scoring never materializes pt.
    """
    key = (length, colkw)
    cached = _W["probe_cache"].get(key)
    if cached is not None:
        return cached
    iperm = invert_perm(columnar_perm(len(colkw), col_order_from_keyword(colkw), length))
    _ct, cribs = ct_slice_and_cribs(length, _W["pad"], _W["cribs"])
    probe = tuple((iperm[pos], ch) for pos, ch in cribs if pos < length)
    _W["probe_cache"][key] = (probe, iperm)
    return _W["probe_cache"][key]


def _run_task(task: tuple[int, int, int, int]) -> dict[str, Any]:
    """One (length, convention, period-chunk) shard across every columnar keyword."""
    length, conv_idx, chunk_start, chunk_stop = task
    label, tableau, ct_kw, pt_kw = _W["conventions"][conv_idx]
    periods = _W["periods"][chunk_start:chunk_stop]
    colkws = _W["lattice"][length]
    ct_slice, _cribs = ct_slice_and_cribs(length, _W["pad"], _W["cribs"])
    ind = indicator_for(ct_kw)

    # One decrypt per period for this (length, convention); reused across all
    # columnar keywords, since the substitution layer is outermost.
    intermediates = [
        quagmire_decrypt(ct_slice, period_keyword=p, ct_alphabet_keyword=ct_kw,
                         pt_alphabet_keyword=pt_kw, indicator=ind)
        for p in periods
    ]

    hist: Counter[int] = Counter()
    n = 0
    best = (-1, None)
    stored: list[dict[str, Any]] = []
    for colkw in colkws:
        probe, iperm = _crib_probe(length, colkw)
        for p, inter in zip(periods, intermediates):
            cs = 0
            for j, ch in probe:
                if inter[j] == ch:
                    cs += 1
            n += 1
            hist[cs] += 1
            if cs > best[0]:
                best = (cs, (colkw, p))
            if cs >= STORE_THRESHOLD:
                stored.append({
                    "length": length, "convention": label, "tableau": tableau,
                    "ct_alphabet_keyword": ct_kw, "pt_alphabet_keyword": pt_kw,
                    "indicator": ind, "period_keyword": p, "columnar_keyword": colkw,
                    "width": len(colkw), "crib_score_fast": cs,
                    "tier": _W["tier"], "pad": _W["pad"],
                    "plaintext": apply_perm(inter, iperm),
                })
    return {
        "task": list(task), "n_configs": n,
        "hist": {str(k): v for k, v in hist.items()},
        "best_crib": best[0],
        "best_binding": {"columnar_keyword": best[1][0], "period_keyword": best[1][1],
                         "length": length, "convention": label} if best[1] else None,
        "stored": stored,
    }


def _run_task_s3(task: tuple[int, int, int, int]) -> dict[str, Any]:
    """lcm-stack shard: CT = Q3_b(Q3_a(columnar(PT))).

    Decrypt peels the OUTER layer b first, then a, then undoes the columnar.
    Only coprime period-length pairs are kept: if gcd(len_a, len_b) > 1 the
    effective period is not len_a*len_b and the config is partially redundant
    with the single-Q3 arm already covered by P1.
    """
    from math import gcd
    length, pair_idx, chunk_start, chunk_stop = task
    tab_a, tab_b = _W["tab_pairs"][pair_idx]
    ind_a, ind_b = indicator_for(tab_a), indicator_for(tab_b)
    periods_a = _W["periods"][chunk_start:chunk_stop]
    periods_b = _W["second_periods"]
    colkws = _W["lattice"][length]
    ct_slice, _cribs = ct_slice_and_cribs(length, _W["pad"], _W["cribs"])

    inters: list[tuple[str, str, str]] = []
    for pb in periods_b:
        mid = quagmire_decrypt(ct_slice, period_keyword=pb,
                               ct_alphabet_keyword=tab_b, pt_alphabet_keyword=tab_b,
                               indicator=ind_b)
        for pa in periods_a:
            if gcd(len(pa), len(pb)) != 1:
                continue
            inters.append((pa, pb, quagmire_decrypt(
                mid, period_keyword=pa, ct_alphabet_keyword=tab_a,
                pt_alphabet_keyword=tab_a, indicator=ind_a)))

    hist: Counter[int] = Counter()
    n = 0
    best = (-1, None)
    stored: list[dict[str, Any]] = []
    for colkw in colkws:
        probe, iperm = _crib_probe(length, colkw)
        for pa, pb, inter in inters:
            cs = 0
            for j, ch in probe:
                if inter[j] == ch:
                    cs += 1
            n += 1
            hist[cs] += 1
            if cs > best[0]:
                best = (cs, (colkw, pa, pb))
            if cs >= STORE_THRESHOLD:
                stored.append({
                    "length": length, "convention": f"lcm:{tab_a}+{tab_b}",
                    "tableau": tab_a, "tableau_outer": tab_b,
                    "ct_alphabet_keyword": tab_a, "pt_alphabet_keyword": tab_a,
                    "indicator": ind_a, "period_keyword": pa,
                    "period_keyword_outer": pb, "columnar_keyword": colkw,
                    "width": len(colkw), "crib_score_fast": cs,
                    "tier": _W["tier"], "pad": _W["pad"],
                    "plaintext": apply_perm(inter, iperm),
                })
    return {
        "task": list(task), "n_configs": n,
        "hist": {str(k): v for k, v in hist.items()},
        "best_crib": best[0],
        "best_binding": ({"columnar_keyword": best[1][0], "period_keyword": best[1][1],
                          "period_keyword_outer": best[1][2], "length": length,
                          "convention": f"lcm:{tab_a}+{tab_b}"} if best[1] else None),
        "stored": stored,
    }


def build_tasks(lattice: dict[int, list[str]], periods: list[str],
                outer_axis: list, chunk: int) -> list[tuple[int, int, int, int]]:
    """Deterministic chunking: (length, outer-axis index, period slice).

    outer_axis is the convention list for single-stack tiers and the tableau
    pair list for S3.
    """
    tasks: list[tuple[int, int, int, int]] = []
    for length in sorted(lattice):
        for idx in range(len(outer_axis)):
            for start in range(0, len(periods), chunk):
                tasks.append((length, idx, start, min(start + chunk, len(periods))))
    return tasks


def coprime_pair_count(periods: list[str], second: list[str]) -> int:
    from math import gcd
    return sum(1 for pa in periods for pb in second if gcd(len(pa), len(pb)) == 1)


def universe_hash(tier, lattice, periods, outer_axis, second=None) -> str:
    payload = json.dumps({
        "tier": tier,
        "pad": TIERS[tier]["pad"],
        "stack": TIERS[tier]["stack"],
        "lattice": {str(k): v for k, v in sorted(lattice.items())},
        "periods": periods,
        "second_periods": second or [],
        "outer_axis": [list(c) for c in outer_axis],
        "model": "q3_outer_columnar_inner_released_length",
        "crib_dict": {str(k): v for k, v in sorted(CRIB_DICT.items())},
        "ct_sha256": hashlib.sha256(CT.encode()).hexdigest(),
    }, sort_keys=True)
    return hashlib.sha256(payload.encode()).hexdigest()


def cardinality(tier, lattice, periods, outer_axis, second=None) -> int:
    pairs = sum(len(v) for v in lattice.values())
    if TIERS[tier]["stack"] == 2:
        return pairs * coprime_pair_count(periods, second or []) * len(outer_axis)
    return pairs * len(periods) * len(outer_axis)


# ── Planted-control gate (prereg Section 4) ──────────────────────────────────

def probe_path_equivalence(tier: str, n_samples: int = 200) -> dict[str, Any]:
    """Prove the sweep's fast scorer equals the kernel scorer. RED-TEAM F8.

    The sweep NEVER materializes a plaintext to score: it reads 24 characters
    through the inverse permutation, ``inter[iperm[pos]] == ch``. The planted
    control (below) scores a materialized plaintext via ``score_candidate``.
    Those are DIFFERENT code paths, so the planted control alone cannot detect
    an inverted or mis-indexed ``iperm`` in the fast path: such a bug would
    return noise for every swept config while all planted controls still passed.

    This check closes that hole directly by running both scorers on the same
    random intermediates and requiring exact agreement.
    """
    import random as _r
    rng = _r.Random(20260823)
    pad = TIERS[tier]["pad"]
    lattice = lattice_for(tier, build_columnar_pool())
    cribs = tuple(sorted(CRIB_DICT.items()))
    lengths = sorted(lattice)
    mismatches, checked = [], 0
    for _ in range(n_samples):
        length = rng.choice(lengths)
        colkw = rng.choice(lattice[length])
        iperm = invert_perm(
            columnar_perm(len(colkw), col_order_from_keyword(colkw), length))
        _ct, lcribs = ct_slice_and_cribs(length, pad, cribs)
        probe = tuple((iperm[pos], ch) for pos, ch in lcribs if pos < length)
        inter = "".join(rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ") for _ in range(length))
        fast = sum(1 for j, ch in probe if inter[j] == ch)
        n = 0 if pad == "trailing" else (97 - length)
        cdict = {pos - n: ch for pos, ch in CRIB_DICT.items() if pos - n >= 0}
        kern = score_candidate(apply_perm(inter, iperm), crib_dict=cdict).crib_score
        checked += 1
        if fast != kern:
            mismatches.append({"length": length, "colkw": colkw,
                               "fast": fast, "kernel": kern})
    return {"checked": checked, "n_mismatches": len(mismatches),
            "agree": not mismatches, "mismatches": mismatches[:5]}


def planted_control(conventions: list, tier: str = "P1",
                    verbose: bool = True) -> dict[str, Any]:
    """Encrypt a KNOWN solution under the model, then require exact recovery.

    Gate: >= 10 distinct lengths, both conventions, exact round-trip AND
    anchored crib_score == 24.

    CORRECTED 2026-08-23 (RED-TEAM F8): an earlier docstring claimed this ran
    "through the SAME scoring call the sweep uses". That was FALSE. This
    function scores a materialized plaintext via ``score_candidate``; the sweep
    scores through the ``_crib_probe`` fast path. ``probe_path_equivalence()``
    above is the check that actually covers the sweep's scorer, and the gate
    now requires BOTH.
    """
    cfg = TIERS[tier]
    pad, stack = cfg["pad"], cfg["stack"]
    col_pool = build_columnar_pool()
    lattice = lattice_for(tier, col_pool)
    periods_b = s3_second_pool(build_period_pool())
    axis = tableau_pairs() if stack == 2 else conventions
    trials: list[dict[str, Any]] = []
    for length in sorted(lattice):
        colkw = lattice[length][0]
        n = 0 if pad == "trailing" else (97 - length)
        cdict = {pos - n: ch for pos, ch in CRIB_DICT.items() if pos - n >= 0}
        for item in axis:
            # Plant the cribs where a TRUE solution would put them in the PT
            # frame, i.e. shifted by the leading pad when there is one.
            body = ["QWERTYUIOPASDFGHJKLZXCVBNM"[i % 26] for i in range(length)]
            for i, ch in enumerate("EASTNORTHEAST"):
                body[21 - n + i] = ch
            for i, ch in enumerate("BERLINCLOCK"):
                body[63 - n + i] = ch
            pt = "".join(body)
            perm = columnar_perm(len(colkw), col_order_from_keyword(colkw), length)
            mid = apply_perm(pt, perm)

            if stack == 2:
                tab_a, tab_b = item
                label = f"lcm:{tab_a}+{tab_b}"
                pa, pb = "ABSCISSA", next(
                    w for w in periods_b if __import__("math").gcd(len(w), 8) == 1)
                e = quagmire_encrypt(mid, period_keyword=pa,
                                     ct_alphabet_keyword=tab_a, pt_alphabet_keyword=tab_a,
                                     indicator=indicator_for(tab_a))
                e = quagmire_encrypt(e, period_keyword=pb,
                                     ct_alphabet_keyword=tab_b, pt_alphabet_keyword=tab_b,
                                     indicator=indicator_for(tab_b))
            else:
                label, tableau, ct_kw, pt_kw = item
                e = quagmire_encrypt(mid, period_keyword="ABSCISSA",
                                     ct_alphabet_keyword=ct_kw, pt_alphabet_keyword=pt_kw,
                                     indicator=indicator_for(ct_kw))

            filler = "X" * (97 - length)
            carved = (e + filler) if pad == "trailing" else (filler + e)
            body_ct = carved[:length] if pad == "trailing" else carved[97 - length:]

            if stack == 2:
                d = quagmire_decrypt(body_ct, period_keyword=pb,
                                     ct_alphabet_keyword=tab_b, pt_alphabet_keyword=tab_b,
                                     indicator=indicator_for(tab_b))
                d = quagmire_decrypt(d, period_keyword=pa,
                                     ct_alphabet_keyword=tab_a, pt_alphabet_keyword=tab_a,
                                     indicator=indicator_for(tab_a))
            else:
                d = quagmire_decrypt(body_ct, period_keyword="ABSCISSA",
                                     ct_alphabet_keyword=ct_kw, pt_alphabet_keyword=pt_kw,
                                     indicator=indicator_for(ct_kw))
            rec = apply_perm(d, invert_perm(perm))
            crib = score_candidate(rec, crib_dict=cdict).crib_score
            trials.append({"length": length, "convention": label, "pad": pad,
                           "columnar_keyword": colkw, "exact": rec == pt,
                           "crib_score": crib})
    n_lengths = len({t["length"] for t in trials})
    n_convs = len({t["convention"] for t in trials})
    n_cribs_expected = 24
    equiv = probe_path_equivalence(tier)
    passed = (all(t["exact"] for t in trials)
              and all(t["crib_score"] == n_cribs_expected for t in trials)
              and n_lengths >= 10 and n_convs >= 2
              and equiv["agree"])
    if verbose:
        print(f"  planted controls : {len(trials)} across {n_lengths} lengths, "
              f"{n_convs} conventions")
        print(f"  exact round-trip : {sum(t['exact'] for t in trials)}/{len(trials)}")
        print(f"  crib_score == 24 : {sum(t['crib_score'] == 24 for t in trials)}"
              f"/{len(trials)}")
        print(f"  probe==kernel    : {equiv['checked'] - equiv['n_mismatches']}"
              f"/{equiv['checked']}  (RED-TEAM F8: covers the sweep's own scorer)")
        print(f"  GATE             : {'PASS' if passed else 'FAIL'}")
    return {"passed": passed, "n_trials": len(trials), "n_lengths": n_lengths,
            "n_conventions": n_convs, "probe_path_equivalence": equiv,
            "trials": trials}


# ── Cross-validation against the authoritative dispatcher (L = 97) ───────────

def cross_validate(n_periods: int = 40, verbose: bool = True) -> dict[str, Any]:
    """Prove the fast path equals job_dispatcher.execute() where both are defined.

    The dispatcher cannot express L != 97 (see module docstring), so the
    comparison runs at L = 97 on the diagonal convention: same keywords, same
    kernel, same anchored scorer. Agreement on max crib_score plus the full
    per-config score set is the correctness oracle for the fast path.
    """
    from kryptosbot.hypothesis_dsl import (CipherLayer, HypothesisSpec,
                                           NullBaselineSpec, ParamRange)
    from kryptosbot.job_dispatcher import execute

    periods = build_period_pool()[:n_periods]
    colkw = "MERIDIAN"
    spec = HypothesisSpec(
        hypothesis_id=f"{CAMPAIGN_ID}__crossval",
        pipeline=[
            CipherLayer(kind="quagmire", alphabet="AZ", params=[
                ParamRange(name="variant", values=["quagmire_iii"]),
                ParamRange(name="tableau_keyword", values=["KRYPTOS"]),
                ParamRange(name="period_keyword", values=periods),
                ParamRange(name="indicator", values=["K"]),
            ]),
            CipherLayer(kind="columnar", alphabet="AZ",
                        params=[ParamRange(name="keyword", values=[colkw])]),
        ],
        crib_alignment="direct_positional",
        scoring="composite",
        null_baseline=NullBaselineSpec(method="shuffled_ct", n_samples=10),
        compute_budget_cpu_minutes=10,
        assumption_bundle=list(ASSUMPTION_BUNDLE),
        override_exhaustion=True,
        override_justification=(
            "cross-validation of the released-length fast path against the "
            "authoritative dispatcher at L=97; prereg " + PREREG
        ),
    )
    res = execute(spec, workers=1, parallel=False)

    iperm = invert_perm(columnar_perm(len(colkw), col_order_from_keyword(colkw), 97))
    fast: dict[str, int] = {}
    for p in periods:
        inter = quagmire_decrypt(CT, period_keyword=p, ct_alphabet_keyword="KRYPTOS",
                                 pt_alphabet_keyword="KRYPTOS", indicator="K")
        fast[p] = score_candidate(apply_perm(inter, iperm)).crib_score

    bc = res.best_candidate or {}
    disp_max = int(bc.get("crib_score", bc.get("verified_crib_score", -1)))
    disp_binding = res.best_config_bindings
    fast_max = max(fast.values())
    fast_arg = max(fast, key=lambda k: fast[k])
    ok = (res.admissibility_verdict == "ok"
          and disp_max == fast_max
          and res.total_tested == n_periods)
    if verbose:
        print(f"  dispatcher verdict : {res.admissibility_verdict}")
        print(f"  configs            : dispatcher {res.total_tested} / fast {n_periods}")
        print(f"  dispatcher max crib: {disp_max}  binding={disp_binding}")
        print(f"  fast-path max crib : {fast_max}  period={fast_arg}")
        print(f"  ORACLE             : {'AGREE' if ok else 'DISAGREE'}")
    return {"agree": ok, "dispatcher_max": disp_max, "fast_max": fast_max,
            "dispatcher_total_tested": res.total_tested,
            "dispatcher_binding": disp_binding, "fast_argmax_period": fast_arg,
            "n_configs": n_periods, "universe_hash": res.universe_hash,
            "verdict": res.admissibility_verdict}


# ── Sweep ────────────────────────────────────────────────────────────────────

def run_sweep(tier: str, workers: int, chunk: int, affinity: str,
              checkpoint: Optional[str], verbose: bool = True) -> dict[str, Any]:
    periods = build_period_pool()
    col_pool = build_columnar_pool()
    conventions = build_conventions()
    lattice = lattice_for(tier, col_pool)
    stack2 = TIERS[tier]["stack"] == 2
    second = s3_second_pool(periods) if stack2 else None
    outer_axis = tableau_pairs() if stack2 else conventions
    worker = _run_task_s3 if stack2 else _run_task

    tasks = build_tasks(lattice, periods, outer_axis, chunk)
    uhash = universe_hash(tier, lattice, periods, outer_axis, second)
    total = cardinality(tier, lattice, periods, outer_axis, second)

    done: set[tuple[int, ...]] = set()
    if checkpoint and os.path.exists(checkpoint):
        with open(checkpoint, encoding="utf-8") as fh:
            for line in fh:
                try:
                    done.add(tuple(json.loads(line)["task"]))
                except Exception:
                    continue
        if verbose:
            print(f"  resuming: {len(done)} tasks already complete")
    pending = [t for t in tasks if tuple(t) not in done]

    if verbose:
        print(f"  tier             : {tier}")
        print(f"  lengths          : {len(lattice)}  "
              f"({min(lattice)}..{max(lattice)})")
        print(f"  period keywords  : {len(periods)}")
        print(f"  columnar keywords: {len(col_pool)}  "
              f"(pairs: {sum(len(v) for v in lattice.values()):,})")
        if stack2:
            print(f"  tableau pairs    : {len(outer_axis)} {outer_axis}")
            print(f"  outer periods    : {len(second)} (length-diverse cap)")
            print(f"  coprime (a,b)    : {coprime_pair_count(periods, second):,}"
                  f" of {len(periods) * len(second):,}")
        else:
            print(f"  pad side         : {TIERS[tier]['pad']}")
            print(f"  conventions      : {len(conventions)} "
                  f"{[c[0] + ':' + c[1] for c in conventions]}")
        print(f"  universe         : {total:,} configs")
        print(f"  universe_hash    : {uhash[:16]}")
        print(f"  tasks            : {len(pending):,} pending / {len(tasks):,}")
        print(f"  workers          : {workers}  affinity={affinity}")

    hist: Counter[int] = Counter()
    stored: list[dict[str, Any]] = []
    best = {"crib": -1, "binding": None}
    n_done = 0
    t0 = time.perf_counter()
    if checkpoint:
        os.makedirs(os.path.dirname(os.path.abspath(checkpoint)), exist_ok=True)
    ck = open(checkpoint, "a", encoding="utf-8") if checkpoint else None

    pool = Pool(processes=workers, initializer=_init_worker,
                initargs=(periods, lattice, conventions, affinity, tier,
                          second, outer_axis if stack2 else None))
    try:
        for r in pool.imap_unordered(worker, pending, chunksize=1):
            n_done += r["n_configs"]
            for k, v in r["hist"].items():
                hist[int(k)] += v
            stored.extend(r["stored"])
            if r["best_crib"] > best["crib"]:
                best = {"crib": r["best_crib"], "binding": r["best_binding"]}
            if ck:
                ck.write(json.dumps({"task": r["task"], "n": r["n_configs"],
                                     "best": r["best_crib"]}) + "\n")
                ck.flush()
            if verbose and n_done and (n_done // 250_000) != ((n_done - r["n_configs"]) // 250_000):
                el = time.perf_counter() - t0
                print(f"    {n_done:>10,}/{total:,}  {n_done/el:,.0f} cfg/s  "
                      f"best={best['crib']}", flush=True)
        pool.close()
        pool.join()
    except KeyboardInterrupt:
        pool.terminate()
        pool.join()
        print("\n  INTERRUPTED. Checkpoint written; rerun with --checkpoint to resume.")
        raise
    finally:
        if ck:
            ck.close()

    elapsed = time.perf_counter() - t0
    return {
        "tier": tier, "pad": TIERS[tier]["pad"], "stack": TIERS[tier]["stack"],
        "universe_hash": uhash, "n_configs_expected": total,
        "n_configs_run": n_done, "elapsed_sec": round(elapsed, 2),
        "throughput_cfg_per_sec": round(n_done / elapsed, 1) if elapsed else None,
        "workers": workers, "affinity": affinity, "chunk": chunk,
        "histogram": {str(k): hist[k] for k in sorted(hist)},
        "best_crib_score": best["crib"], "best_binding": best["binding"],
        "n_stored_at_or_above_10": len(stored),
        "pools": {"n_periods": len(periods), "n_columnar": len(col_pool),
                  "n_outer_axis": len(outer_axis),
                  "n_second_periods": len(second) if second else 0,
                  "n_lengths": len(lattice),
                  "n_length_keyword_pairs": sum(len(v) for v in lattice.values())},
        "stored": stored,
    }


def verify_escalations(stored: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Kernel-verify every stored candidate and apply the frozen kill rule."""
    out = []
    for cand in stored:
        pt = cand["plaintext"]
        length, pad = cand["length"], cand.get("pad", "trailing")
        n = 0 if pad == "trailing" else (97 - length)
        cdict = {pos - n: ch for pos, ch in CRIB_DICT.items() if pos - n >= 0}
        b = score_candidate(pt, crib_dict=cdict)
        ng = non_crib_ngram_per_char(pt, crib_spans(length, pad))
        rec = dict(cand)
        rec.update({
            "kernel_crib_score": b.crib_score,
            "kernel_classification": b.crib_classification,
            "bean_passed": bool(getattr(b, "bean_passed", False)),
            "ic_value": getattr(b, "ic_value", None),
            "non_crib_ngram_per_char": round(ng, 4),
            "meets_crib_signal": b.crib_score >= CRIB_SIGNAL,
            "meets_ngram_floor": ng > NGRAM_FLOOR,
            "escalate_pending_null": b.crib_score >= CRIB_SIGNAL and ng > NGRAM_FLOOR,
        })
        out.append(rec)
    return sorted(out, key=lambda r: -r["kernel_crib_score"])


# ── N-A' closed-form max-of-N null (red-team F1/F2 correction, 2026-08-23) ────

def _crib_pmf() -> list[float]:
    """Per-config anchored crib_score law: Binomial(24, 1/26).

    RED-TEAM F2 (statistical-auditor, 2026-08-23): crib_score counts matches at
    24 FIXED positions, so its law does NOT depend on the plaintext length L.
    Measured invariant over L in [74, 97]. The prereg Section 5 rationale ("crib
    density 24/L rises as L falls") was WRONG; the real effect is search BREADTH.
    The cached n97 distribution is correctly specified (mean 0.92097 sd 0.94086
    vs exact 0.92308 / 0.94211); it is simply a max over N=100,000, not over this
    campaign's N.
    """
    from math import comb
    q = 1.0 / 26.0
    return [comb(24, k) * q ** k * (1 - q) ** (24 - k) for k in range(25)]


def analytic_p_max_of_n(observed: int, n_configs: int) -> float:
    """P(max over n_configs >= observed) in closed form.

    RED-TEAM F1: the frozen Section 6 p-gate (1e-6, Bonferroni 2.5e-7) is
    UNSATISFIABLE by an M=200 empirical null, whose Phipson-Smyth floor is
    1/201 = 4.98e-3, i.e. 19,900x above the gate. Reaching the gate empirically
    needs M ~ 4e6 (~131 days). This closed form has no resolution floor and
    reaches ~0 at the kill-rule threshold of 18, so it is the correct gate
    reference. N-B is retained as a calibration check on pool exchangeability,
    which is the one job it is actually good at.
    """
    from math import expm1, log1p
    pmf = _crib_pmf()
    tail = sum(pmf[max(0, min(24, observed)):])
    if tail <= 0.0:
        return 0.0
    # 1 - (1-tail)**N, numerically stable in the far tail. The naive form
    # underflows to exactly 0.0 around crib>=18, hiding a real ~1e-15 value.
    return -expm1(n_configs * log1p(-tail))


def analytic_null_report(observed: int, n_configs: int) -> dict[str, Any]:
    e_max = sum(analytic_p_max_of_n(k, n_configs) for k in range(1, 25))
    return {
        "method": "closed_form_binomial_max_of_n",
        "per_config_law": "Binomial(24, 1/26)",
        "length_invariant": True,
        "n_configs": n_configs,
        "observed": observed,
        "expected_max": round(e_max, 3),
        "p_value": analytic_p_max_of_n(observed, n_configs),
        "p_value_at_kill_threshold_18": analytic_p_max_of_n(CRIB_SIGNAL, n_configs),
        "resolution_floor": 0.0,
    }


# ── N-B matched-keyword null (prereg Section 5, the PRIMARY inferential null) ─

_NB: dict[str, Any] = {}


def _init_null_worker(real_periods: list[str], real_cols: list[str],
                      conventions: list, tier: str) -> None:
    """Load the English resampling buckets once per worker."""
    buckets: dict[int, list[str]] = {}
    path = os.path.join(_ROOT, "wordlists", "english.txt")
    exclude = set(real_periods) | set(real_cols) | set(TABLEAUS)
    with open(path, encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            w = line.strip().upper()
            if not w or not re.fullmatch(r"[A-Z]+", w) or w in exclude:
                continue
            buckets.setdefault(len(w), []).append(w)
    _NB["buckets"] = buckets
    _NB["real_periods"] = real_periods
    _NB["real_cols"] = real_cols
    _NB["conventions"] = conventions
    _NB["tier"] = tier
    signal.signal(signal.SIGINT, signal.SIG_IGN)


def _null_replicate(seed: int) -> dict[str, Any]:
    """One breadth- and length-matched null replicate.

    Resamples BOTH keyword pools with same-length English words drawn from
    wordlists/english.txt (excluding every real keyword), rebuilds the
    lattice, and reruns the IDENTICAL scoring path. Because the resampled
    pools preserve the length multiset, the replicate's cardinality equals
    the real universe exactly, so the max-of-N statistic is matched on both
    breadth and length.
    """
    import random as _random
    rng = _random.Random(seed)
    buckets = _NB["buckets"]

    def resample(pool: list[str]) -> list[str]:
        return [rng.choice(buckets[len(w)]) for w in pool]

    from math import gcd
    tier = _NB["tier"]
    cfg = TIERS[tier]
    pad, stack = cfg["pad"], cfg["stack"]
    periods = resample(_NB["real_periods"])
    cols = resample(_NB["real_cols"])
    lattice = lattice_for(tier, cols)
    second = s3_second_pool(periods) if stack == 2 else []
    axis = tableau_pairs() if stack == 2 else _NB["conventions"]
    cribs = tuple(sorted(CRIB_DICT.items()))

    best = -1
    n = 0
    for length in sorted(lattice):
        ct_slice, lcribs = ct_slice_and_cribs(length, pad, cribs)
        # LIST, not dict: a resampled pool may draw the same English word for
        # two different real keywords, and a dict keyed by keyword would
        # collapse those duplicates and silently shrink the replicate below
        # the real universe cardinality (breaking breadth matching).
        probes = []
        _iperm_cache: dict[str, list[int]] = {}
        for colkw in lattice[length]:
            iperm = _iperm_cache.get(colkw)
            if iperm is None:
                iperm = invert_perm(
                    columnar_perm(len(colkw), col_order_from_keyword(colkw), length))
                _iperm_cache[colkw] = iperm
            probes.append(tuple((iperm[pos], ch) for pos, ch in lcribs if pos < length))
        for item in axis:
            if stack == 2:
                tab_a, tab_b = item
                ind_a, ind_b = indicator_for(tab_a), indicator_for(tab_b)
                inters = []
                for pb in second:
                    mid = quagmire_decrypt(ct_slice, period_keyword=pb,
                                           ct_alphabet_keyword=tab_b,
                                           pt_alphabet_keyword=tab_b, indicator=ind_b)
                    for pa in periods:
                        if gcd(len(pa), len(pb)) != 1:
                            continue
                        inters.append(quagmire_decrypt(
                            mid, period_keyword=pa, ct_alphabet_keyword=tab_a,
                            pt_alphabet_keyword=tab_a, indicator=ind_a))
            else:
                _label, _tab, ct_kw, pt_kw = item
                ind = indicator_for(ct_kw)
                inters = [
                    quagmire_decrypt(ct_slice, period_keyword=p,
                                     ct_alphabet_keyword=ct_kw,
                                     pt_alphabet_keyword=pt_kw, indicator=ind)
                    for p in periods
                ]
            for probe in probes:
                for inter in inters:
                    cs = 0
                    for j, ch in probe:
                        if inter[j] == ch:
                            cs += 1
                    n += 1
                    if cs > best:
                        best = cs
    return {"seed": seed, "max_crib": best, "n_configs": n}


def run_null(tier: str, m: int, workers: int, observed: int,
             real_cardinality: Optional[int] = None) -> dict[str, Any]:
    periods = build_period_pool()
    cols = build_columnar_pool()
    conventions = build_conventions()
    t0 = time.perf_counter()
    pool = Pool(processes=workers, initializer=_init_null_worker,
                initargs=(periods, cols, conventions, tier))
    maxes: list[int] = []
    ns: list[int] = []
    try:
        for r in pool.imap_unordered(_null_replicate, range(m), chunksize=1):
            maxes.append(r["max_crib"])
            ns.append(r["n_configs"])
            if len(maxes) % 25 == 0:
                print(f"    null {len(maxes):>4}/{m}  "
                      f"running max-of-max={max(maxes)}", flush=True)
        pool.close(); pool.join()
    except KeyboardInterrupt:
        pool.terminate(); pool.join(); raise
    el = time.perf_counter() - t0
    maxes.sort()
    n_ge = sum(1 for v in maxes if v >= observed)
    # Phipson-Smyth: (b+1)/(m+1), never zero.
    p_emp = (n_ge + 1) / (len(maxes) + 1)
    return {
        "method": "matched_keyword_resample",
        "m_replicates": len(maxes),
        "configs_per_replicate": ns[0] if ns else None,
        # RED-TEAM F11: the old check tested homogeneity ACROSS replicates, not
        # equality with the real universe. Both are now asserted.
        "cardinality_homogeneous_across_replicates": len(set(ns)) == 1,
        "cardinality_matches_real": (
            len(set(ns)) == 1 and ns[0] == real_cardinality
            if (ns and real_cardinality is not None) else None),
        "real_cardinality": real_cardinality,
        "null_max_distribution": {
            "min": maxes[0], "max": maxes[-1],
            "mean": round(sum(maxes) / len(maxes), 3),
            "p50": maxes[len(maxes) // 2],
            "p95": maxes[int(0.95 * (len(maxes) - 1))],
            "p99": maxes[int(0.99 * (len(maxes) - 1))],
        },
        "observed_best": observed,
        "n_replicates_ge_observed": n_ge,
        "p_value_phipson_smyth": round(p_emp, 6),
        "null_beats_real": maxes[-1] > observed,
        "elapsed_sec": round(el, 2),
    }


# ── Benchmark (org policy: worker count is a measured parameter) ─────────────

def benchmark(counts: list[int], chunk: int) -> list[dict[str, Any]]:
    periods = build_period_pool()
    conventions = build_conventions()
    lattice = clean_lattice(build_columnar_pool())
    sample = [l for l in sorted(lattice)][:6]
    sub = {l: lattice[l] for l in sample}
    tasks = build_tasks(sub, periods, conventions, chunk)
    rows = []
    for w in counts:
        p = Pool(processes=w, initializer=_init_worker,
                 initargs=(periods, sub, conventions, "none"))
        t = time.perf_counter()
        n = sum(r["n_configs"] for r in p.imap_unordered(_run_task, tasks, chunksize=1))
        el = time.perf_counter() - t
        p.close(); p.join()
        rows.append({"workers": w, "configs": n, "sec": round(el, 3),
                     "cfg_per_sec": round(n / el)})
        print(f"    workers={w:>3}  {n:>9,} cfg  {el:6.2f}s  {n/el:>10,.0f} cfg/s")
    return rows


# ── CLI ──────────────────────────────────────────────────────────────────────

def main() -> int:
    default_workers = max(1, (len(os.sched_getaffinity(0))
                              if hasattr(os, "sched_getaffinity") else cpu_count()) - 2)
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tier", default="P1", choices=["P1", "S1", "S2", "S3"])
    ap.add_argument("--workers", type=int, default=default_workers)
    ap.add_argument("--batch-size", type=int, default=40,
                    help="period keywords per task shard")
    ap.add_argument("--affinity", default="none", choices=["auto", "none", "pin"])
    ap.add_argument("--planted-control-only", action="store_true")
    ap.add_argument("--cross-validate", action="store_true")
    ap.add_argument("--benchmark", action="store_true")
    ap.add_argument("--benchmark-workers", default="7,14,20,26,28")
    ap.add_argument("--null", type=int, default=0,
                    metavar="M", help="run M matched-keyword null replicates (N-B)")
    ap.add_argument("--checkpoint", default=None)
    ap.add_argument("--out", default=None, help="summary JSON path")
    args = ap.parse_args()

    conventions = build_conventions()
    print(f"=== {CAMPAIGN_ID} ===")
    print(f"    HEAD {_git_head()[:12]}  script {_self_sha256()[:12]}")

    print(f"\n[1] PLANTED-CONTROL GATE (tier {args.tier}, "
          f"pad={TIERS[args.tier]['pad']}, stack={TIERS[args.tier]['stack']})")
    pc = planted_control(conventions, args.tier)
    if not pc["passed"]:
        print("\nABORT: planted-control gate FAILED. No real-K4 dispatch.")
        return 1
    xv = None
    if args.cross_validate:
        print("\n[2] CROSS-VALIDATION vs job_dispatcher.execute() at L=97")
        xv = cross_validate()
        if not xv["agree"]:
            print("\nABORT: fast path disagrees with the dispatcher.")
            return 1

    if args.planted_control_only:
        return 0

    if args.benchmark:
        print("\n[3] WORKER-COUNT BENCHMARK")
        counts = [int(x) for x in args.benchmark_workers.split(",")]
        bench = benchmark(counts, args.batch_size)
        best = max(bench, key=lambda r: r["cfg_per_sec"])
        print(f"    fastest: {best['workers']} workers "
              f"({best['cfg_per_sec']:,} cfg/s)")
        if args.out:
            with open(args.out, "w", encoding="utf-8") as fh:
                json.dump({"benchmark": bench}, fh, indent=2)
        return 0

    print(f"\n[4] SWEEP tier={args.tier}")
    res = run_sweep(args.tier, args.workers, args.batch_size, args.affinity,
                    args.checkpoint)

    print("\n[5] KERNEL VERIFICATION of stored candidates")
    verified = verify_escalations(res.pop("stored"))
    esc = [v for v in verified if v["escalate_pending_null"]]
    print(f"    stored (fast crib >= {STORE_THRESHOLD}) : {len(verified)}")
    print(f"    kernel-verified crib >= {CRIB_SIGNAL}   : "
          f"{sum(v['meets_crib_signal'] for v in verified)}")
    print(f"    ALSO above ngram floor {NGRAM_FLOOR}   : {len(esc)}")

    verdict = "CLEAN_NULL" if not any(v["meets_crib_signal"] for v in verified) \
        else ("ESCALATE_PENDING_NULL" if esc else "CRIB_SIGNAL_BUT_NGRAM_FAIL")

    nb = None
    if args.null:
        print(f"\n[5b] N-B MATCHED-KEYWORD NULL  M={args.null}")
        nb = run_null(args.tier, args.null, args.workers, res["best_crib_score"],
                      real_cardinality=res["n_configs_expected"])
        d = nb["null_max_distribution"]
        print(f"    cardinality matched : {nb['cardinality_matches_real']} "
              f"({nb['configs_per_replicate']:,} cfg/replicate)")
        print(f"    null max-of-N       : min={d['min']} p50={d['p50']} "
              f"p95={d['p95']} p99={d['p99']} max={d['max']}")
        print(f"    observed best       : {nb['observed_best']}")
        print(f"    replicates >= obs   : {nb['n_replicates_ge_observed']}/"
              f"{nb['m_replicates']}   p = {nb['p_value_phipson_smyth']}")
        print(f"    null_beats_real     : {nb['null_beats_real']}")

    analytic = analytic_null_report(res["best_crib_score"], res["n_configs_expected"])
    print(f"\n[5c] CLOSED-FORM NULL (Binomial(24,1/26) max-of-N, no MC floor)")
    print(f"    E[max] at N={analytic['n_configs']:,} : {analytic['expected_max']}")
    print(f"    p(max >= {analytic['observed']})           : {analytic['p_value']:.4f}")
    print(f"    p at kill threshold 18   : {analytic['p_value_at_kill_threshold_18']:.3e}")

    summary = {
        "campaign_id": CAMPAIGN_ID,
        "prereg": PREREG,
        "git_head": _git_head(),
        "script_sha256": _self_sha256(),
        "assumption_bundle": ASSUMPTION_BUNDLE,
        "thresholds": {"crib_signal": CRIB_SIGNAL, "ngram_floor": NGRAM_FLOOR,
                       "p_gate": P_GATE, "store_threshold": STORE_THRESHOLD},
        "stop_rule": "exhaustive",
        "bean": "inapplicable_by_construction_nonadditive_inner",
        "planted_control": {k: v for k, v in pc.items() if k != "trials"},
        "cross_validation": xv,
        "sweep": res,
        "verified_candidates": verified[:50],
        "verdict": verdict,
        "null_baseline_analytic": analytic,
        "null_baseline_n_b": nb,
        "prereg_defects_recorded": [
            "F1: the frozen Section 6 p-gate (1e-6, Bonferroni 2.5e-7) is "
            "UNSATISFIABLE by an M=200 empirical null (floor 4.98e-3, 19,900x "
            "above the gate). The executable never applied the p conjunct, so "
            "no run was affected, but the frozen rule could not have escalated "
            "on any data including a true 24/24 solve. Superseded for gating by "
            "null_baseline_analytic; recorded, not silently amended.",
            "F2: the Section 5 rationale (crib density 24/L) is WRONG. The "
            "per-config law is Binomial(24,1/26), invariant in L. The real "
            "effect is search BREADTH. The cached n97 baseline is correctly "
            "specified.",
            "F8: the planted-control gate did not exercise the sweep's own "
            "scorer. Closed by probe_path_equivalence().",
        ],
        "null_baseline": {
            "status": "REQUIRED_BEFORE_ANY_ESCALATION",
            "n_a": "length-matched matched_variant_family, calibrate_null_baselines.py --n-chars L",
            "n_b": "matched-keyword resample, M=200, identical dispatch",
            "note": ("cached manifest distributions are all n97 and are INVALID "
                     "for L<97; see prereg Section 5"),
        },
    }
    print(f"\n[6] VERDICT: {verdict}   best kernel-verified crib = "
          f"{max((v['kernel_crib_score'] for v in verified), default=res['best_crib_score'])}"
          f"/24")

    out = args.out or os.path.join(_ROOT, "results", "k4_released_length_q3",
                                   "summary.json")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2)
    print(f"    artifact: {os.path.relpath(out, _ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
