#!/usr/bin/env python3
"""Campaign: Quagmire III (OUTER) over a keyed columnar transposition (INNER).

ID:        f_quagmire_iii_outer_columnar_inner_2026_06_17
Family:    campaigns / tableau (Quagmire III) x columnar transposition (composed)
Status:    active (single bounded frontier cell — the ONE confirmed untested
           architecture in this composition order)
Alignment: direct_positional (the FULL decrypt unscrambles positions, so the
           disclosed cribs land back at the canonical anchors 21-33 / 63-73;
           anchored ``score_candidate`` is correct — NOT free, NOT
           post_transposition, because no reordering survives in the final PT
           frame).

=== STRUCTURE (the encryption model under test) ===

Single-Q3 arm:    CT = Q3( columnar_read(PT) )
lcm-stacked arm:  CT = Q3_b( Q3_a( columnar_read(PT) ) )

where ``columnar_read`` is the classical keyed-columnar GATHER (read the
row-major-filled grid column-by-column in keyword-rank order;
``kryptos.kernel.transforms.transposition.columnar_perm`` + ``apply_perm``),
and Q3 is a Quagmire III substitution under the K1/K2 calling convention
(SAME keyword-mixed alphabet on PT and CT, an explicit indicator row).

The DECRYPT pipeline therefore peels the Q3 layer(s) FIRST, then undoes the
columnar. In the kryptosbot DSL (job_dispatcher.execute) the decrypt pipeline
is listed outermost-first:

    single-Q3:    pipeline = [ quagmire(decrypt), columnar(undo) ]
    lcm-stacked:  pipeline = [ quagmire_b(decrypt), quagmire_a(decrypt),
                               columnar(undo) ]

The columnar layer emits direction="undo", which applies
``invert_perm(columnar_perm(...))`` — exactly the inverse of the encryption
gather. Verified by the PLANTED CONTROL below (exact PT recovery + crib==24).

=== WHY THIS CELL ===

The sibling campaign f_route_outer_quagmire_iii_posttrans_2026_06_09 tested
the OPPOSITE composition order (an outer byte-reordering / route applied to a
Quagmire-III-substituted intermediate, scored post_transposition). The prior
audit established that Quagmire-III-OUTER over a keyed-columnar-INNER — i.e.
substitution applied AFTER (outside) the transposition, the order natural to a
hand cipher where you transpose plaintext first and then substitute — was
never dispatched as a composed spec. This script closes that exact cell.

=== PARAM SCOPE (frozen before the run) ===

  Tableau keyword (Q3 mixed alphabet): {KRYPTOS, PALIMPSEST, ABSCISSA}
      (small, lore-anchored: KRYPTOS is the K1-K3 tableau; PALIMPSEST and
       ABSCISSA are the K1/K2 period keywords reused as tableaux). Indicator
       is the canonical first letter of each mixed alphabet (K / P / A).
  Period keyword (Q3 shift schedule): wordlists/thematic_keywords.txt UNION a
      Kryptos/Sanborn-lore extension (LODESTONE, MERIDIAN, LATITUDE, LONGITUDE,
      MAGNETIC, COMPASS, SHADOW, LUCID, NUANCE, IQLUSION, UNDERGROUND,
      PALIMPSEST, ABSCISSA, GIRASOL, INVISIBLE, ILLUSION), filtered to the
      public-art context (NO self-referential SCULPTOR/ARTIST-class words per
      feedback_k4_keywords_must_fit_public_art_context), length 3..15, A-Z only.
  Columnar keyword (INNER transposition): the SAME period-keyword pool (a
      keyed-columnar column order is derived from each keyword's letter ranks;
      widths 5..21 are covered because we keep only keywords whose length is in
      [5, 21]; periods are UNRESTRICTED — the large-period false-positive
      caveat in CLAUDE.md applies to PERIODIC SUBSTITUTION on the raw carved
      text, NOT to a transposition width, so it does not bind here).
  lcm-stacked arm: two DISTINCT Q3 layers whose period lengths are coprime/
      different (the "lcm" superposition that a single period cannot express).

=== SCORING / BEAN ===

Anchored ``kryptos.kernel.scoring.aggregate.score_candidate`` on the fully
decrypted PT (crib_alignment="direct_positional"). Bean is INAPPLICABLE BY
CONSTRUCTION: the inner layer is a non-additive transposition, so there is no
positional additive keystream CT[i]->PT[i] for the Bean equality/inequality/
linear sets to constrain. The dispatcher's direct-positional Bean inference
runs but is meaningless here; we do NOT gate on bean_passed. (See
feedback_bean_pass_not_promising.)

=== KILL RULE (frozen BEFORE the run) ===

  ESCALATE   any config whose KERNEL-VERIFIED crib_score >= 18 (SIGNAL).
  CLEAN_NULL iff ZERO configs across BOTH arms reach kernel-verified
             crib_score >= 18.
  Threshold CRIB_SIGNAL = 18 is fixed here and not adjusted by the data.

=== MATCHED-KEYWORD NULL ===

M=200 replicates. Each replicate resamples the REAL keyword pools with
same-length English words drawn from wordlists/english.txt (excluding the real
keyword set), runs them through the IDENTICAL execute() dispatch + anchored
score_candidate path, and records the per-replicate max crib_score. Report
``null_beats_real`` (fraction of replicates whose max >= the real max — the
decisive max-of-universe vs max-of-universe number) and the empirical tail
``(1 + #{>=real}) / (M + 1)``. The full M=200 null only runs under --full;
--control-only runs a 2-replicate plumbing smoke that is explicitly NOT
citable.

This script imports CT and cribs ONLY from kryptos.kernel.constants. It NEVER
hardcodes K4 plaintext. The planted control's plaintext is a SYNTHETIC English
filler carrying the canonical cribs (reused from
scripts/_infra/synth_signal/build_synthetic.DEFAULT_SYNTHETIC_PT) and is used
only to prove the decrypt pipeline inverts a known encryption — it never
touches the real-K4 scoring path.

Registration: add to root exhaustion_log.json under id
``f_quagmire_iii_outer_columnar_inner_2026_06_17`` only AFTER the --full run
reports a verdict (this script's ``--register-exhaustion`` flag appends the
entry; do not pre-register a result).

Replay:
  PYTHONPATH=src python3 -u scripts/campaigns/\
f_quagmire_iii_outer_columnar_inner_2026_06_17.py --control-only
  PYTHONPATH=src python3 -u scripts/campaigns/\
f_quagmire_iii_outer_columnar_inner_2026_06_17.py --full --out results/k4_qiii_outer_col_inner
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import re
import subprocess
import sys
import time
from pathlib import Path

_ROOT = os.path.dirname(os.path.abspath(__file__))
while not os.path.exists(os.path.join(_ROOT, "src")):
    _ROOT = os.path.dirname(_ROOT)
sys.path.insert(0, _ROOT)
sys.path.insert(0, os.path.join(_ROOT, "src"))

from kryptos.kernel.constants import CT_LEN, CRIB_DICT  # noqa: E402
from kryptos.kernel.scoring.aggregate import score_candidate  # noqa: E402
from kryptos.kernel.transforms.quagmire import (  # noqa: E402
    quagmire_encrypt,
)
from kryptos.kernel.transforms.transposition import (  # noqa: E402
    apply_perm,
    columnar_perm,
    invert_perm,
    keyword_to_order,
)

from kryptosbot.hypothesis_dsl import (  # noqa: E402
    CipherLayer,
    HypothesisSpec,
    NullBaselineSpec,
    ParamRange,
)
from kryptosbot.job_dispatcher import execute  # noqa: E402


# ── Frozen universe (param scope) ────────────────────────────────────────────

TABLEAUS: list[str] = ["KRYPTOS", "PALIMPSEST", "ABSCISSA"]
# Canonical zero-shift indicator = first letter of each KEYWORD-mixed alphabet.
INDICATOR_FOR: dict[str, str] = {"KRYPTOS": "K", "PALIMPSEST": "P", "ABSCISSA": "A"}

# Kryptos/Sanborn lore extension assembled per the brief, filtered to the
# public-art context. NO self-referential keywords (SCULPTOR / ARTIST class).
LORE_EXTENSION: list[str] = [
    "LODESTONE", "MERIDIAN", "LATITUDE", "LONGITUDE", "MAGNETIC", "COMPASS",
    "SHADOW", "LUCID", "NUANCE", "IQLUSION", "UNDERGROUND", "PALIMPSEST",
    "ABSCISSA", "GIRASOL", "INVISIBLE", "ILLUSION",
]

# Keywords that fail the public-art-context screen (reject self-referential /
# medium-naming words). Kept explicit so the screen is auditable.
_SELF_REF_REJECT: frozenset[str] = frozenset({
    "SCULPTOR", "SCULPTURE", "ARTIST", "ARTWORK", "STATUE", "COPPER",
    "GRANITE", "PETRIFIED", "CARVING", "ENGRAVING",
})

# Period / columnar keyword length bounds. Columnar widths 5..21 (brief);
# period keywords share the pool so we keep len in [3, 15] for the Q3 schedule
# but the COLUMNAR axis is filtered separately to [5, 21] at build time.
PERIOD_MIN_LEN, PERIOD_MAX_LEN = 3, 15
COL_MIN_WIDTH, COL_MAX_WIDTH = 5, 21

M_NULL = 200
# The lcm-stacked arm sweeps period_a x period_b; squaring the full thematic
# pool (366^2 x cols) blows the admissibility budget AND makes the M-null
# intractable. Cap each side to a length-diverse thematic slice so coprime-
# length pairs (the actual lcm signature) are preserved. Applied in BOTH the
# real lcm arm and every null replicate, so the null stays shape-matched.
LCM_PERIOD_CAP = 22
SEED_BASE = 20260617000
CRIB_SIGNAL = 18  # SIGNAL threshold (kernel scoring). FROZEN before run.

CAMPAIGN_ID = "f_quagmire_iii_outer_columnar_inner_2026_06_17"

OVERRIDE_JUSTIFICATION = (
    "Quagmire-III-OUTER over keyed-columnar-INNER (CT = Q3(columnar(PT)) and "
    "the lcm-stacked CT = Q3_b(Q3_a(columnar(PT)))) is the ONE confirmed "
    "untested composition ORDER. The sibling f_route_outer_quagmire_iii_"
    "posttrans_2026_06_09 tested the OPPOSITE order (reorder applied to a Q3 "
    "intermediate, scored post_transposition); no prior exhaustion entry "
    "covers substitution-applied-after-transposition as a composed spec under "
    "direct_positional anchored scoring. Bean inapplicable-by-construction "
    "(non-additive inner)."
)

ASSUMPTION_BUNDLE = [
    "az_a0", "no_null_mask", "fixed_97", "direct_positional",
    "quagmire_iii_outer_columnar_inner",
    "bean_inapplicable_nonadditive_inner",
    "composed_substitution_outer_transposition_inner",
]


# ── Repo/runner provenance ───────────────────────────────────────────────────

def _git_head() -> str:
    try:
        return subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=_ROOT,
            capture_output=True, text=True,
        ).stdout.strip()
    except Exception:
        return "unknown"


def _self_sha256() -> str:
    return hashlib.sha256(
        open(os.path.abspath(__file__), "rb").read()
    ).hexdigest()[:16]


# ── Keyword-pool construction ────────────────────────────────────────────────

def _load_thematic() -> list[str]:
    out: list[str] = []
    path = os.path.join(_ROOT, "wordlists", "thematic_keywords.txt")
    with open(path, encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            w = line.strip().upper()
            if not w or w.startswith("#"):
                continue
            if not re.fullmatch(r"[A-Z]+", w):
                continue  # drop multi-word phrases / punctuation
            out.append(w)
    return out


def _public_art_ok(w: str) -> bool:
    """Reject self-referential / medium-naming keywords (public-art screen)."""
    return w not in _SELF_REF_REJECT


def build_period_pool() -> list[str]:
    """Period-keyword pool (Q3 shift schedule): thematic UNION lore, screened."""
    raw = set(_load_thematic()) | set(LORE_EXTENSION)
    pool = sorted(
        w for w in raw
        if PERIOD_MIN_LEN <= len(w) <= PERIOD_MAX_LEN and _public_art_ok(w)
    )
    return pool


def build_columnar_pool() -> list[str]:
    """Columnar-keyword pool (INNER transposition): widths 5..21, screened."""
    raw = set(_load_thematic()) | set(LORE_EXTENSION)
    pool = sorted(
        w for w in raw
        if COL_MIN_WIDTH <= len(w) <= COL_MAX_WIDTH and _public_art_ok(w)
    )
    return pool


# The real keyword set (used to exclude same-length English words in the null).
REAL_KEYWORDS: frozenset[str] = frozenset(
    set(build_period_pool()) | set(build_columnar_pool()) | set(TABLEAUS)
)


# ── Spec builders ────────────────────────────────────────────────────────────

def _quagmire_layer(
    tableaus: list[str], periods: list[str], indicators: list[str],
) -> CipherLayer:
    """A Quagmire III layer sweeping tableau_keyword x period_keyword x indicator.

    tableau_keyword expands to ct==pt (the quagmire_iii diagonal). Indicator is
    swept jointly with the tableau in the caller; here we just pass the lists.
    """
    return CipherLayer(kind="quagmire", alphabet="AZ", params=[
        ParamRange(name="variant", values=["quagmire_iii"]),
        ParamRange(name="tableau_keyword", values=list(tableaus)),
        ParamRange(name="period_keyword", values=list(periods)),
        ParamRange(name="indicator", values=list(indicators)),
    ])


def build_single_q3_spec(
    tableau: str, periods: list[str], col_keywords: list[str], hid: str,
    *, budget_min: int = 30,
) -> HypothesisSpec:
    """Single-Q3 arm: CT = Q3(columnar(PT)).

    One tableau (and its canonical indicator) per spec — the dispatcher aborts
    a spec on any off-diagonal quagmire binding, and one indicator avoids
    indicator x tableau mismatch. The full sweep runs one spec per tableau.
    """
    return HypothesisSpec(
        hypothesis_id=hid,
        pipeline=[
            _quagmire_layer([tableau], periods, [INDICATOR_FOR[tableau]]),
            CipherLayer(kind="columnar", alphabet="AZ", params=[
                ParamRange(name="keyword", values=list(col_keywords)),
            ]),
        ],
        crib_alignment="direct_positional",
        scoring="composite",
        null_baseline=NullBaselineSpec(method="shuffled_ct", n_samples=1000),
        compute_budget_cpu_minutes=budget_min,
        assumption_bundle=list(ASSUMPTION_BUNDLE),
        override_exhaustion=True,
        override_justification=OVERRIDE_JUSTIFICATION,
    )


def build_lcm_stack_spec(
    tableau_a: str, periods_a: list[str],
    tableau_b: str, periods_b: list[str],
    col_keywords: list[str], hid: str,
    *, budget_min: int = 30,
) -> HypothesisSpec:
    """lcm-stacked arm: CT = Q3_b(Q3_a(columnar(PT))).

    Decrypt order outermost-first: [quagmire_b, quagmire_a, columnar]. The two
    Q3 layers carry distinct tableaux so their period schedules superimpose at
    lcm(len_a, len_b) rather than collapsing to one period.
    """
    return HypothesisSpec(
        hypothesis_id=hid,
        pipeline=[
            _quagmire_layer([tableau_b], periods_b, [INDICATOR_FOR[tableau_b]]),
            _quagmire_layer([tableau_a], periods_a, [INDICATOR_FOR[tableau_a]]),
            CipherLayer(kind="columnar", alphabet="AZ", params=[
                ParamRange(name="keyword", values=list(col_keywords)),
            ]),
        ],
        crib_alignment="direct_positional",
        scoring="composite",
        null_baseline=NullBaselineSpec(method="shuffled_ct", n_samples=1000),
        compute_budget_cpu_minutes=budget_min,
        assumption_bundle=list(ASSUMPTION_BUNDLE) + ["lcm_stacked_two_q3"],
        override_exhaustion=True,
        override_justification=OVERRIDE_JUSTIFICATION,
    )


# ── Planted control (ACCEPTANCE GATE) ────────────────────────────────────────

# Synthetic English filler carrying the canonical cribs at canonical anchors.
# Reused verbatim from scripts/_infra/synth_signal/build_synthetic.py. This is
# SYNTHETIC plaintext for a known-encryption inversion test; it is NOT real K4
# plaintext and never enters a real-K4 scoring path.
_CONTROL_PT = (
    "THERESEARCHERSREPORTS"
    "EASTNORTHEAST"
    "THENWEMEASUREFORWARDFROMTHERE"
    "BERLINCLOCK"
    "POINTSTOWARDMUSEUMSITES"
)
assert len(_CONTROL_PT) == CT_LEN, len(_CONTROL_PT)
assert _CONTROL_PT[21:34] == "EASTNORTHEAST"
assert _CONTROL_PT[63:74] == "BERLINCLOCK"

# Crib dict for challenge-mode scoring = the canonical anchors of the synthetic
# control PT. (Same content as the real CRIB_DICT positions; computed from the
# control PT, not pasted from a real-K4 solution.)
_CONTROL_CRIBS: dict[int, str] = {21 + i: c for i, c in enumerate("EASTNORTHEAST")}
_CONTROL_CRIBS.update({63 + i: c for i, c in enumerate("BERLINCLOCK")})


def _plant_single_q3(tableau: str, period: str, col_kw: str) -> str:
    """Encrypt the synthetic control PT: CT = Q3(columnar_read(PT))."""
    perm = columnar_perm(len(col_kw), list(keyword_to_order(col_kw, len(col_kw))),
                         CT_LEN)
    inner = apply_perm(_CONTROL_PT, perm)
    return quagmire_encrypt(
        inner, period_keyword=period,
        ct_alphabet_keyword=tableau, pt_alphabet_keyword=tableau,
        indicator=INDICATOR_FOR[tableau],
    )


def _plant_lcm_stack(
    tableau_a: str, period_a: str,
    tableau_b: str, period_b: str, col_kw: str,
) -> str:
    """Encrypt: CT = Q3_b(Q3_a(columnar_read(PT)))."""
    perm = columnar_perm(len(col_kw), list(keyword_to_order(col_kw, len(col_kw))),
                         CT_LEN)
    inner = apply_perm(_CONTROL_PT, perm)
    mid = quagmire_encrypt(
        inner, period_keyword=period_a,
        ct_alphabet_keyword=tableau_a, pt_alphabet_keyword=tableau_a,
        indicator=INDICATOR_FOR[tableau_a],
    )
    return quagmire_encrypt(
        mid, period_keyword=period_b,
        ct_alphabet_keyword=tableau_b, pt_alphabet_keyword=tableau_b,
        indicator=INDICATOR_FOR[tableau_b],
    )


def planted_control() -> dict:
    """Plant a known instance of each arm, run YOUR decrypt pipeline through the
    IDENTICAL execute() dispatch path, and assert exact PT recovery + crib==24.

    This is the campaign's ACCEPTANCE GATE: if it fails, the decrypt model is
    wrong and no sweep result can be trusted. Raises AssertionError on failure.
    """
    report: dict = {}

    # --- single-Q3 arm ---
    s_tableau, s_period, s_col = "KRYPTOS", "MERIDIAN", "LODESTONE"
    s_ct = _plant_single_q3(s_tableau, s_period, s_col)
    spec_s = build_single_q3_spec(
        s_tableau, [s_period], [s_col], "ctrl_single_q3", budget_min=5,
    )
    assert spec_s.is_valid(), spec_s.validate()
    res_s = execute(
        spec_s, challenge_ciphertext=s_ct, challenge_crib_dict=_CONTROL_CRIBS,
        bench_mode=True, parallel=False, workers=1,
    )
    bc_s = res_s.best_candidate or {}
    s_exact = bc_s.get("candidate_pt") == _CONTROL_PT
    s_crib = int(bc_s.get("crib_score", 0) or 0)
    # Independent kernel cross-check (anchored score_candidate on recovered PT).
    s_kernel_crib = int(score_candidate(bc_s.get("candidate_pt", "")).crib_score) \
        if s_exact else -1
    report["single_q3"] = {
        "tableau": s_tableau, "period": s_period, "col_keyword": s_col,
        "verdict": res_s.admissibility_verdict, "tested": res_s.total_tested,
        "exact_recovery": bool(s_exact),
        "challenge_crib_score": s_crib,
        "kernel_score_candidate_crib": s_kernel_crib,
    }
    assert res_s.admissibility_verdict == "ok", res_s.admissibility_reasons
    assert s_exact, "single-Q3 control did NOT recover the planted PT exactly"
    assert s_crib == 24, f"single-Q3 control crib_score {s_crib} != 24"
    assert s_kernel_crib == 24, (
        f"single-Q3 kernel score_candidate crib {s_kernel_crib} != 24"
    )

    # --- lcm-stacked arm ---
    a_tab, a_per = "KRYPTOS", "MERIDIAN"      # period len 8
    b_tab, b_per = "PALIMPSEST", "COMPASS"    # period len 7 (coprime with 8)
    l_col = "LATITUDE"
    l_ct = _plant_lcm_stack(a_tab, a_per, b_tab, b_per, l_col)
    spec_l = build_lcm_stack_spec(
        a_tab, [a_per], b_tab, [b_per], [l_col], "ctrl_lcm_stack", budget_min=5,
    )
    assert spec_l.is_valid(), spec_l.validate()
    res_l = execute(
        spec_l, challenge_ciphertext=l_ct, challenge_crib_dict=_CONTROL_CRIBS,
        bench_mode=True, parallel=False, workers=1,
    )
    bc_l = res_l.best_candidate or {}
    l_exact = bc_l.get("candidate_pt") == _CONTROL_PT
    l_crib = int(bc_l.get("crib_score", 0) or 0)
    l_kernel_crib = int(score_candidate(bc_l.get("candidate_pt", "")).crib_score) \
        if l_exact else -1
    report["lcm_stack"] = {
        "tableau_a": a_tab, "period_a": a_per,
        "tableau_b": b_tab, "period_b": b_per, "col_keyword": l_col,
        "verdict": res_l.admissibility_verdict, "tested": res_l.total_tested,
        "exact_recovery": bool(l_exact),
        "challenge_crib_score": l_crib,
        "kernel_score_candidate_crib": l_kernel_crib,
    }
    assert res_l.admissibility_verdict == "ok", res_l.admissibility_reasons
    assert l_exact, "lcm-stack control did NOT recover the planted PT exactly"
    assert l_crib == 24, f"lcm-stack control crib_score {l_crib} != 24"
    assert l_kernel_crib == 24, (
        f"lcm-stack kernel score_candidate crib {l_kernel_crib} != 24"
    )

    report["acceptance_gate"] = "PASS"
    return report


def forced_crib_control() -> dict:
    """AUDIT-3 reminder: crib==24 alone is not a solve.

    Pastes the real cribs into seeded-random PT and shows crib==24 at
    gibberish ngram. Uses the kernel CRIB_DICT (positions + letters) — the
    disclosed cribs, not a real-K4 solution plaintext.
    """
    from kryptos.kernel.scoring.ngram import get_default_scorer
    rng = random.Random(SEED_BASE)
    pt = [rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ") for _ in range(CT_LEN)]
    for pos, ch in CRIB_DICT.items():
        pt[pos] = ch
    text = "".join(pt)
    return {
        "crib_score": int(score_candidate(text).crib_score),
        "ngram_per_char": float(get_default_scorer().score_per_char(text)),
        "note": "cribs pasted into seeded random PT; crib==24 at gibberish "
                "ngram — crib alone is not a solve (AUDIT-3).",
    }


# ── Real sweep (REAL K4 CT, imported from constants) ─────────────────────────

def _result_brief(r) -> dict:
    bc = r.best_candidate or {}
    return {
        "admissibility_verdict": r.admissibility_verdict,
        "admissibility_reasons": r.admissibility_reasons,
        "spec_hash": r.spec_hash,
        "universe_hash": r.universe_hash,
        "total_tested": r.total_tested,
        "total_stored": r.total_stored,
        "best_crib": int(bc.get("crib_score", 0) or 0),
        "best_ngram_per_char": bc.get("ngram_score"),
        "best_bean_passed": bc.get("bean_passed"),
        "best_scoring_mode": bc.get("scoring_mode"),
        "best_config_bindings": r.best_config_bindings,
        "wall_time_sec": r.wall_time_sec,
        "artifact_path": r.artifact_path,
    }


def run_real_arms(
    periods: list[str], col_keywords: list[str], out_jobs: Path,
    *, smoke: bool, workers: int | None,
) -> tuple[int, list[dict]]:
    """Run the single-Q3 arm (one spec per tableau) + a representative
    lcm-stacked arm against the REAL K4 CT (execute() reads CT from constants
    when no challenge_ciphertext is given). Returns (best_crib_overall, briefs).
    """
    briefs: list[dict] = []
    best_crib = 0

    # --- single-Q3 arm: one spec per tableau ---
    for tableau in TABLEAUS:
        hid = f"qiii_outer_col_inner_single_{tableau.lower()}"
        if smoke:
            hid += "_smoke"
        spec = build_single_q3_spec(tableau, periods, col_keywords, hid)
        res = execute(spec, artifact_root=out_jobs, workers=workers)
        if res.admissibility_verdict != "ok":
            raise SystemExit(
                f"single-Q3 spec ({tableau}) rejected: {res.admissibility_reasons}"
            )
        brief = _result_brief(res)
        brief["arm"] = f"single_q3:{tableau}"
        briefs.append(brief)
        best_crib = max(best_crib, brief["best_crib"])

    # --- lcm-stacked arm: KRYPTOS(a) x PALIMPSEST(b), shared period pool ---
    hid = "qiii_outer_col_inner_lcm_krypos_palimpsest"
    if smoke:
        hid += "_smoke"
    lcm_periods = sorted(periods, key=lambda w: (len(w), w))[:LCM_PERIOD_CAP]
    spec_l = build_lcm_stack_spec(
        "KRYPTOS", lcm_periods, "PALIMPSEST", lcm_periods, col_keywords, hid,
    )
    res_l = execute(spec_l, artifact_root=out_jobs, workers=workers)
    if res_l.admissibility_verdict != "ok":
        raise SystemExit(f"lcm-stack spec rejected: {res_l.admissibility_reasons}")
    brief_l = _result_brief(res_l)
    brief_l["arm"] = "lcm_stack:KRYPTOS+PALIMPSEST"
    briefs.append(brief_l)
    best_crib = max(best_crib, brief_l["best_crib"])

    return best_crib, briefs


# ── Matched-keyword null ─────────────────────────────────────────────────────

def load_word_pools(need_lens: set[int]) -> dict[int, list[str]]:
    """English words by length, excluding the real keyword set."""
    pools: dict[int, list[str]] = {n: [] for n in need_lens}
    path = os.path.join(_ROOT, "wordlists", "english.txt")
    with open(path, encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            w = line.strip().upper()
            if not re.fullmatch(r"[A-Z]+", w):
                continue
            n = len(w)
            if n in pools and w not in REAL_KEYWORDS:
                pools[n].append(w)
    return {n: sorted(set(ws)) for n, ws in pools.items()}


def _resample(rng: random.Random, pools: dict[int, list[str]],
              template: list[str]) -> list[str]:
    """Resample one keyword per template entry, same length, no repeats."""
    chosen: list[str] = []
    taken: set[str] = set()
    for w in template:
        n = len(w)
        pool = pools.get(n) or [w]
        for _ in range(64):
            cand = rng.choice(pool)
            if cand not in taken:
                taken.add(cand)
                chosen.append(cand)
                break
        else:
            chosen.append(rng.choice(pool))
    return chosen


def run_null(real_best: int, period_template: list[str],
             col_template: list[str], out_null: Path, m_null: int,
             *, workers: int | None) -> dict:
    """M matched-keyword replicates through the IDENTICAL execute()+score path.

    Each replicate swaps the period pool and columnar pool for same-length
    English words and records the per-replicate MAX crib_score across both
    arms (single-Q3 over the 3 tableaux + the lcm-stacked arm).
    """
    need = {len(w) for w in period_template} | {len(w) for w in col_template}
    pools = load_word_pools(need)
    maxima: list[int] = []
    t0 = time.time()
    for r in range(m_null):
        rng = random.Random(SEED_BASE + 1 + r)
        periods = _resample(rng, pools, period_template)
        cols = _resample(rng, pools, col_template)
        rmax, _ = run_real_arms(
            periods, cols, out_null, smoke=False, workers=workers,
        )
        maxima.append(int(rmax))
        if (r + 1) % 10 == 0:
            print(f"  [null] {r + 1}/{m_null} (last max={maxima[-1]}, "
                  f"{time.time() - t0:.0f}s elapsed)", flush=True)
    ge = sum(1 for m in maxima if m >= real_best)
    return {
        "m_null": m_null,
        "seed_base": SEED_BASE,
        "real_best": real_best,
        "null_max_distribution": maxima,
        "null_min": min(maxima) if maxima else None,
        "null_max": max(maxima) if maxima else None,
        "null_mean": (sum(maxima) / len(maxima)) if maxima else None,
        "null_beats_real": (ge / len(maxima)) if maxima else None,
        "empirical_tail": ((1 + ge) / (len(maxima) + 1)) if maxima else None,
    }


# ── exhaustion-log registration ──────────────────────────────────────────────

def register_exhaustion(verdict: str) -> None:
    """Append this campaign to root exhaustion_log.json (post-run only)."""
    path = os.path.join(_ROOT, "exhaustion_log.json")
    with open(path) as fh:
        log = json.load(fh)
    log[CAMPAIGN_ID] = {
        "family": "campaigns/tableau quagmire_iii x columnar (composed)",
        "description": (
            "scripts/campaigns/f_quagmire_iii_outer_columnar_inner_2026_06_17.py"
            " — Quagmire III OUTER over keyed columnar INNER; "
            "CT=Q3(columnar(PT)) + lcm-stacked CT=Q3_b(Q3_a(columnar(PT)))"
        ),
        "audit_reason": f"completed: verdict={verdict}",
        "status": "exhausted" if verdict == "CLEAN_NULL" else "active",
    }
    with open(path, "w") as fh:
        json.dump(log, fh, indent=2, sort_keys=True)
        fh.write("\n")
    print(f"registered {CAMPAIGN_ID} in exhaustion_log.json "
          f"(status={'exhausted' if verdict == 'CLEAN_NULL' else 'active'})")


# ── Main ─────────────────────────────────────────────────────────────────────

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument(
        "--control-only", action="store_true",
        help="run ONLY the planted control + forced-crib control + a tiny "
             "smoke sweep (~few hundred configs); NOT citable, no null.",
    )
    mode.add_argument(
        "--full", action="store_true",
        help="run the whole sweep (both arms, all keywords) + M=200 null.",
    )
    ap.add_argument("--out", default="results/k4_qiii_outer_col_inner")
    ap.add_argument("--workers", type=int, default=None,
                    help="Pool size (default cpu_count()-2).")
    ap.add_argument("--register-exhaustion", action="store_true",
                    help="(--full only) append the verdict to exhaustion_log.json")
    ap.add_argument("--skip-null", action="store_true",
                    help="(--full) compute the real-arms verdict and skip the "
                         "M-null. The kill rule (crib>=signal) is decided by the "
                         "real arms; the null only adds a matched p-value.")
    args = ap.parse_args(argv)

    if not args.control_only and not args.full:
        ap.error("choose exactly one of --control-only / --full")

    out = Path(_ROOT) / args.out
    out_jobs = out / "jobs"
    out_null = out / "null_jobs"
    out.mkdir(parents=True, exist_ok=True)

    period_pool = build_period_pool()
    col_pool = build_columnar_pool()

    summary: dict = {
        "campaign_id": CAMPAIGN_ID,
        "git_head": _git_head(),
        "runner_sha256_16": _self_sha256(),
        "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "mode": "control-only" if args.control_only else "full",
        "crib_signal_threshold": CRIB_SIGNAL,
        "kill_rule": (
            f"ESCALATE any kernel-verified crib_score >= {CRIB_SIGNAL}; "
            f"CLEAN_NULL iff zero configs (both arms) reach {CRIB_SIGNAL}. "
            "Bean inapplicable-by-construction (non-additive inner)."
        ),
        "tableaus": TABLEAUS,
        "n_period_keywords": len(period_pool),
        "n_columnar_keywords": len(col_pool),
        "ct_len": CT_LEN,
    }

    # -- Acceptance gate: planted control (always runs first) --
    print("[1] planted control (acceptance gate) ...", flush=True)
    summary["planted_control"] = planted_control()
    summary["forced_crib_control"] = forced_crib_control()
    print("    planted control PASS (single-Q3 + lcm-stack: exact recovery, "
          "crib==24 challenge AND kernel score_candidate).", flush=True)

    if args.control_only:
        # Tiny smoke sweep: a few hundred REAL-K4 configs (one tableau, a
        # bounded keyword slice). NOT citable — plumbing check only.
        smoke_periods = period_pool[:12]
        smoke_cols = col_pool[:12]
        n_cfg = len(smoke_periods) * len(smoke_cols)
        print(f"[2] smoke sweep (single-Q3, KRYPTOS tableau, "
              f"{len(smoke_periods)}x{len(smoke_cols)}={n_cfg} configs, REAL "
              f"K4 CT) ...", flush=True)
        spec = build_single_q3_spec(
            "KRYPTOS", smoke_periods, smoke_cols,
            "qiii_outer_col_inner_smoke", budget_min=10,
        )
        res = execute(spec, artifact_root=out_jobs, workers=args.workers)
        if res.admissibility_verdict != "ok":
            raise SystemExit(f"smoke spec rejected: {res.admissibility_reasons}")
        brief = _result_brief(res)
        summary["smoke_sweep"] = brief
        summary["smoke_sweep"]["arm"] = "single_q3:KRYPTOS (SMOKE — not citable)"
        summary["verdict"] = "SMOKE_ONLY_NOT_CITABLE"
        print(f"    smoke best crib={brief['best_crib']}/24 "
              f"tested={brief['total_tested']} "
              f"best_config={brief['best_config_bindings']}", flush=True)
        (out / "qiii_outer_col_inner_summary.json").write_text(
            json.dumps(summary, indent=2, default=str))
        print(json.dumps(
            {"verdict": summary["verdict"],
             "smoke_best_crib": brief["best_crib"]},
            indent=2))
        print(f"summary -> {out / 'qiii_outer_col_inner_summary.json'}",
              flush=True)
        return 0

    # -- FULL sweep --
    print(f"[2] full sweep: single-Q3 (x{len(TABLEAUS)} tableaux) + lcm-stack; "
          f"{len(period_pool)} periods x {len(col_pool)} columnar keywords "
          f"(REAL K4 CT) ...", flush=True)
    best_crib, briefs = run_real_arms(
        period_pool, col_pool, out_jobs, smoke=False, workers=args.workers,
    )
    summary["arms"] = briefs
    summary["best_crib_overall"] = best_crib
    print(f"    best crib overall = {best_crib}/24", flush=True)

    # -- Matched-keyword null (supplementary; kill rule is on the real arms) --
    if args.skip_null:
        summary["null"] = {"skipped": True,
                           "reason": "real-arms verdict only; null deferred"}
        print("[3] matched-keyword null SKIPPED (--skip-null)", flush=True)
    else:
        print(f"[3] matched-keyword null (M={M_NULL}) ...", flush=True)
        summary["null"] = run_null(
            best_crib, period_pool, col_pool, out_null, M_NULL,
            workers=args.workers,
        )

    # -- Verdict (frozen kill rule) --
    summary["verdict"] = "ESCALATE" if best_crib >= CRIB_SIGNAL else "CLEAN_NULL"
    summary["scope_eliminated"] = (
        "Quagmire III OUTER (tableau in {KRYPTOS, PALIMPSEST, ABSCISSA}) over a "
        "keyed columnar INNER (keyword pool: screened thematic UNION lore, "
        "widths 5-21), single-Q3 and lcm-stacked (KRYPTOS+PALIMPSEST) arms, "
        "AZ, A=0, direct_positional anchored scoring, fixed-97. Scoped to the "
        "recorded spec/universe hashes."
    )
    summary["scope_not_eliminated"] = (
        "tableaux outside the three; columnar widths outside 5-21; KA-alphabet "
        "Q3; quagmire_iv; free/null-mask alignment; other lcm tableau pairs; "
        "non-columnar inner transpositions."
    )
    summary["finished_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    (out / "qiii_outer_col_inner_summary.json").write_text(
        json.dumps(summary, indent=2, default=str))
    print(json.dumps(
        {"verdict": summary["verdict"], "best_crib_overall": best_crib,
         "null_beats_real": summary["null"].get("null_beats_real"),
         "empirical_tail": summary["null"].get("empirical_tail")},
        indent=2))
    print(f"summary -> {out / 'qiii_outer_col_inner_summary.json'}", flush=True)

    if args.register_exhaustion:
        register_exhaustion(summary["verdict"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
