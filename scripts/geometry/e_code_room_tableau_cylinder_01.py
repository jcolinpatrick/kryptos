#!/usr/bin/env python3
"""
Cipher: Code Room tableau cylinder (substitution families derived from a wrapped KRYPTOS tableau)
Family: geometry
Status: active
Keyspace: 2 layouts (row_per_ring, two_half) x Cc 20..70 x pitch h -2..2 x 2 wraps x 8 carved-tableau variants x (76 + 4*Cc | 88 + 5*Cc) lookups per geometry
Last run: 2026-09-27
Best score: 11/24 at p<=7 (18/24 at p=19, underdetermined); search-matched null p_global=0.16 all p, 0.15 p<=7 (both layouts; two_half alone 0.06 / 0.13), 200 shuffles, seed 20260927

H-B PRE-REGISTRATION [POLICY] (2026-09-27, written before the first real-K4 H-B run).
Opt-in --hf-key-rows (default OFF; OFF output unchanged); writes results/<id>_hb.json.
 Universe: two_half, half_offset 31; Cc 62 = primary cell; Cc 26, 31, 63 = side cells,
 each with its own verdict; h -2..2; both wraps; the 8 tableau variants; every
 enumerate_specs(cc, "two_half") lookup. Key rows = 26 body rows + header + footer rings
 (H and ST lookups; V keys are angles, unchanged). Family = the distinct bijective row
 maps of one config; ADDITIVE and NON_ADDITIVE families both enter.
 Statistic: per family, the exact-crib direct-frame periodic ceiling for p = 1..26 (sum
 over residues mod p of the best single row's crib matches). Survivor = a family whose
 ceiling is 24/24 at some p.
 Null: 200 letter-preserving CT shuffles, seed 20260927 (make_draws), same family set;
 search-matched global p = rank of the real max-z over (signature, p) among all draws.
 The null ranks near-misses only; it never gates the verdict.
 Verdict per cell: CLOSED iff every family's ceiling is < 24 at every p = 1..26.
 24/24 at p <= 7: report row sequence + completed plaintext; language gate = mean
 quadgram log10 >= -5.40 over >= 20 determined non-crib chars (determined = residue
 class holds a crib) in runs >= 4; tied rows: up to 4096 sequences per (family, p);
 pass = PROMOTED to red-team, never "solved". 24/24 only at p >= 8: NOT CLOSED
 (UNDERDETERMINED), same report.
H-B RESULT [INTERNAL RESULT] (recorded after the run; the block above is unchanged):
 all 4 cells CLOSED, 0 survivors; max ceiling Cc 62: 10/24 p<=7, 23/24 all p (OFF
 10/23); side cells 26 11/23, 31 11/20, 63 10/23. Cc 62 null p_global 0.149 all p,
 0.045 p<=7 (driver: a 2-row ADDITIVE family that exists without header/footer keys).
 Reversing the arbitrary same-u tie-break (ring 8, u 31: H vs extra T) leaves every
 verdict and per-period max unchanged (tiebreak_sensitivity).
 Artifact results/<id>_hb.json; repro: --hf-key-rows --null-shuffles 200 --seed 20260927.
"""
# ^^^ STANDARD HEADER (first docstring, parseable without import).
#
# E-CODE-ROOM-TABLEAU-CYLINDER-01 (exploratory spike).
#
# QUESTION. Does any physical way of USING a KRYPTOS-tableau cylinder produce
# a substitution outside the additive family (Vigenere / Beaufort /
# Variant-Beaufort over AZ or KA, i.e. Quagmire-type)? Only the genuinely
# non-additive maps are tested against the K4 cribs (direct positional frame),
# with a matched null.
#
# THE OBJECT. [INTERNAL RESULT] (photo observation; local-only images
# reference/Pictures/coderoom.jpg, captioned "Code Room, 1990", and the user's
# paper model reference/Pictures/coderoom_model.jpg; repro = view the images):
# a perforated cylinder carrying the KRYPTOS tableau (KA body rows, AZ footer,
# label letters), lit from inside so the letters are projected onto walls and
# floor. The cylinder face shows 14 rows (13 KA rows over the AZ footer), and
# the paper model shows two tableau halves side by side on 14 rings,
# [rows N..Z + footer][header + rows A..M], with row N's extra L sitting in the
# header's blank corner. No K1-K4 ciphertext is visible in either image. This
# CONFLICTS with reference/sanborn_body_of_work.md (lines 66 and 111-114:
# "Bronze cylinder with Kryptos Vigenere cipher -- actual K4 text!", "perforated
# with encoded text, half CIA, half KGB"), which is unsourced there; the
# photos are what this script models.
#
# PRIOR ART (stated before writing, per the repo prior-art hook): flat-tableau
# affine multipliers and cross-alphabet Quagmire lookups were already tested
# (docs/elimination_tiers.md: E-TABLEAU-01..20, E-BESPOKE-50). Earlier cylinder
# scripts (grille/e_cipher_cylinder_03, e_cylinder_model_02,
# e_two_panel_cylinder_06, e_panel_rearrange_03) used the cylinder for reading
# orders / key streams, not for substitution families. The AFFINE_DECIMATED
# subclass below is therefore a re-derivation of known territory; the new
# piece is the exact classification of wrap/occlusion/seam-crossing maps.
#
# MODEL (all explicit, all parametrized):
#   * Carved tableau: 28 rows. Row 0 header (blank + A-Z + ABCD), rows 1..26
#     body (label letter A-Z at col 0 + 30 KA letters at cols 1..30, shifted
#     one per row), row 27 footer (= header). Anomaly cells (extra "L" on row N
#     at col 31; the disputed extra "T" on row V at col 31) are optional and
#     are cross-checked against repo transcriptions (tableau_source_report()).
#   * Layout (which tableau cell goes on which ring, at which strip position u):
#       row_per_ring  28 rings, ring r = tableau row r, u = col (the flat
#                     tableau rolled up; an idealization).
#       two_half      14 rings, the photo-observed layout: ring i holds row
#                     14+i (N..Z, footer) at u = col and row i (header, A..M)
#                     at u = half_offset + col. With half_offset = 31 (default)
#                     row N's extra L (col 31) lands on the header's blank
#                     col 0, as on the paper model. This is the layout of the
#                     archived archive/tier_d_removed/e_cylinder_L_fills_blank_01.py
#                     observation (that script only moved the L to [0,0] of a
#                     flat grid; it had no ring model). At Cc = 62 the halves
#                     abut on both sides; Cc < 62 overlaps the halves' ends.
#   * Cylinder: circumference Cc cells, seam offset, helix pitch h. Cell (r, c)
#     sits at angle (u + seam + h*ring) mod Cc on its ring. Cells that share
#     (ring, angle) overlap; overlaps with different letters are CONFLICTS
#     (in two_half they can come from different tableau rows). Overlap only
#     happens inside a ring, so the conflict map does not depend on h or seam
#     (tested). Two cells at the same ring AND strip position (a flat-sheet
#     collision; one instance: two_half ring 8, u 31, label H vs extra T) have
#     no physical layer order: they are ordered by letter (SAME_U_ORDER_DEFAULT,
#     an arbitrary convention; the H-B artifact reports the reversed order).
#   * Wrap direction: "col0_inner" (strip start against the mandrel, later
#     strip positions on top) or "col0_outer" (the reverse). OUTSIDE sees the
#     outermost layer, INSIDE the innermost, PROJECTION / FLOOR (light through
#     all layers) only cells whose overlapping layers agree.
#   * Views: OUTSIDE (angle increasing), INSIDE and wall PROJECTION (mirror,
#     angle decreasing), FLOOR projection (angle order kept, ring order
#     reversed; photo: floor arcs keep left-to-right order, flipped top to
#     bottom), SEE-THROUGH (front angle t paired with back angle 2a - t),
#     VERTICAL (fixed angle down the rings), HELICAL (angle advances k per ring).
#
# DERIVED CIPHERS ("how would a clerk in a code room use it"):
#   H  (horizontal): PT is found in a reference row (header / footer / first
#      body row, K1/K2 convention; two_half also "split" = header for key rows
#      A..M, footer for N..Z, i.e. the alphabet ring of the key row's own half)
#      by scanning its ring from the row's col-0 position in the PT view's
#      reading direction (first occurrence); CT is read on the key row's ring
#      at (a) the same physical angle, (b) the same scan index counted from the
#      key row's own col-0 position in the CT view's direction, or (c) the
#      reflected angle axis2 - t (see-through into the back of that ring).
#   ST (see-through, same ring): PT on the front of key row k's ring, CT = the
#      letter behind it at axis2 - t (in two_half this crosses halves, so the
#      header / footer can be the back).
#   V  (vertical / helical): PT is found down the label column (or first body
#      column); the procedure is only available where that column is actually
#      visible (letter on top == the row's own cell), otherwise the row is
#      partial. The key is a column at angle t_k advancing k_hel per ring; CT
#      is the letter where that column crosses the PT's ring. On the 14-ring
#      two_half layout two PT letters share every ring, so V rows can never be
#      bijective (pigeonhole; tested).
#   Key rows are the 26 body rows (header / footer carry no key label), chosen
#   via the label column or via the row's first body letter; both are
#   relabelings of the same set of row maps, so the family (set of bijective
#   row maps) is what gets classified and tested.
#
# CLASSIFIER (exact): a family is ADDITIVE iff there exist pa, ca in
# {AZ, KA, rev AZ, rev KA}, a sign and per-row offsets with
# ca_idx(E_k(P)) == sign*pa_idx(P) + off(k) for ALL entries. Otherwise
# NON_ADDITIVE with best-fit agreement and the breaking cells, plus a subclass:
# AFFINE_DECIMATED (exact with a multiplier m != +-1), GENERALIZED_QUAGMIRE
# (additive over some other alphabet pair; exact closure-group test),
# ROW_MIXTURE (every row classical on its own), SINGLE_ROW or IRREGULAR. The
# degenerate one-row identity family (CT = PT) is ADDITIVE but named IDENTITY.
#
# K4 TEST (NON_ADDITIVE families only, direct CT[i] -> PT[i] frame): for each
# crib position the set of rows with E_k(PT) == CT (emitted for the top
# signatures), the attainable crib ceiling for periodic key-row sequences
# p = 1..26, and a matched null of seeded letter-preserving shuffles of CT
# evaluated through the SAME family set (search-matched global statistic).
# Also run per layout and restricted to each family's individually
# non-additive rows. Bean sets are not used anywhere.
#
# No interpretation is written here; see results JSON.

from __future__ import annotations

import argparse
import ast
import hashlib
import itertools
import json
import logging
import os
import platform
import random
import signal
import sys
import time
from collections import Counter
from dataclasses import asdict, dataclass
from typing import Any, Iterable, Sequence

_ROOT = os.path.dirname(os.path.abspath(__file__))
while not os.path.exists(os.path.join(_ROOT, "src")):
    _parent = os.path.dirname(_ROOT)
    if _parent == _ROOT:
        raise RuntimeError("could not locate repo root (directory containing src/)")
    _ROOT = _parent
if os.path.join(_ROOT, "src") not in sys.path:
    sys.path.insert(0, os.path.join(_ROOT, "src"))

from kryptos.kernel.alphabet import KA as _KA_ALPHABET  # noqa: E402
from kryptos.kernel.constants import ALPH, CRIB_DICT, CT, MOD  # noqa: E402

LOG = logging.getLogger("e_code_room_tableau_cylinder_01")

SCRIPT_ID = "e_code_room_tableau_cylinder_01"
RESULTS_PATH = os.path.join(_ROOT, "results", f"{SCRIPT_ID}.json")

# ── Alphabets ───────────────────────────────────────────────────────────────
AZ: str = ALPH
KA: str = _KA_ALPHABET.sequence
AZ_IDX: dict[str, int] = {c: i for i, c in enumerate(AZ)}
KA_IDX: dict[str, int] = {c: i for i, c in enumerate(KA)}
assert MOD == 26 and len(KA) == 26 and set(KA) == set(AZ)

# Letter -> position tables for the classifier (letters are AZ ints 0..25).
ALPHABETS: dict[str, str] = {"AZ": AZ, "KA": KA, "rAZ": AZ[::-1], "rKA": KA[::-1]}
ALPHA_POS: dict[str, tuple[int, ...]] = {
    name: tuple(seq.index(AZ[i]) for i in range(26)) for name, seq in ALPHABETS.items()
}
CANONICAL_ALPHABETS: tuple[str, ...] = ("AZ", "KA")
UNITS_26: tuple[int, ...] = tuple(m for m in range(1, 26) if m % 2 and m != 13)

# ── Carved tableau ──────────────────────────────────────────────────────────
N_ROWS = 28
HEADER_ROW = 0
FOOTER_ROW = 27
BODY_ROWS = tuple(range(1, 27))
LABEL_COL = 0
FIRST_BODY_COL = 1
LAST_BODY_COL = 30

# Anomaly cells (row, col, letter); col 0 = label column, row 14 = key N.
# Provenance (checked cell-by-cell by tableau_source_report / tests). Fidelity
# label: [INTERNAL RESULT] agreement with agent-written repo transcriptions;
# no primary / photo transcription of the carved tableau was checked here.
#   EXTRA_L: docs/anomaly_registry.md section B1 says row "N" is one character
#     too long and that H-I-L-L reads down the right side; section F2 gives
#     "Tableau side: 867 (including extra L)". Col 31 is INFERRED from the
#     HILL reading (last letters of rows L, M, N, O; tested) and agrees with
#     scripts/tableau/e_tableau_overlay.py (TABLEAU_ROWS_RAW),
#     scripts/tableau/e_tableau_comparison.py (KRYPTOS_RAW),
#     scripts/grille/e_grille_08_reconstruction.py (TABLEAU_ROWS),
#     scripts/grille/e_grille_19_tableau_mask.py (TABLEAU) etc., which all put
#     it at the end of row N (32nd character, col 31).
#   EXTRA_T (end of row V): disputed. Repo-wide census (repo_row_v_census(),
#     2026-09-27): 9 scripts carry it (e_grille_08, e_grille_17, e_grille_18,
#     e_grille_19, e_mengen_grille_01, e_unscramble_02, grille_mask_decrypt,
#     grille_t_analysis, grille_verify) and 11 omit it (e_tableau_overlay,
#     e_tableau_comparison, e_tableau_reflow_grille,
#     e_cylinder_shifted_overlay_02, yar_grille_* ...). None is an independent
#     primary transcription; e_grille_19 asserts "as on sculpture" without a
#     cited source. anomaly_registry B1 does not mention it and its 867 count
#     excludes it. -> parameter include_extra_T, default False.
EXTRA_L_CELL: tuple[int, int, str] = (14, 31, "L")
EXTRA_T_CELL: tuple[int, int, str] = (22, 31, "T")

TABLEAU_TRANSCRIPTIONS: tuple[tuple[str, str], ...] = (
    ("scripts/tableau/e_tableau_overlay.py", "TABLEAU_ROWS_RAW"),
    ("scripts/tableau/e_tableau_comparison.py", "KRYPTOS_RAW"),
    ("scripts/grille/e_grille_08_reconstruction.py", "TABLEAU_ROWS"),
    ("scripts/grille/e_grille_19_tableau_mask.py", "TABLEAU"),
    ("scripts/grille/e_mengen_grille_01_band_reading.py", "TABLEAU_ROWS"),
    ("scripts/grille/grille_verify.py", "TABLEAU_ROWS"),
)


@dataclass(frozen=True)
class TableauOptions:
    """Which carved elements are present on the wrapped sheet."""

    include_header: bool = True
    include_footer: bool = True
    include_label_col: bool = True
    include_extra_L: bool = True
    include_extra_T: bool = False

    def tag(self) -> str:
        def b(x: bool) -> str:
            return "1" if x else "0"
        return (f"hdr{b(self.include_header)}ftr{b(self.include_footer)}"
                f"lab{b(self.include_label_col)}L{b(self.include_extra_L)}"
                f"T{b(self.include_extra_T)}")


def ideal_cell(r: int, c: int) -> str | None:
    """Letter of the anomaly-free tableau at (row, col), None for blank/outside."""
    if r in (HEADER_ROW, FOOTER_ROW):
        return AZ[(c - 1) % 26] if FIRST_BODY_COL <= c <= LAST_BODY_COL else None
    if 1 <= r <= 26:
        if c == LABEL_COL:
            return AZ[r - 1]
        if FIRST_BODY_COL <= c <= LAST_BODY_COL:
            return KA[(r - 1 + c - 1) % 26]
    return None


Tableau = tuple[dict[int, int], ...]  # per row: {col: AZ letter index}


def build_carved_tableau(opts: TableauOptions = TableauOptions()) -> Tableau:
    """Build the carved tableau as 28 rows of {col: letter-int}."""
    rows: list[dict[int, int]] = []
    for r in range(N_ROWS):
        row: dict[int, int] = {}
        skip = (r == HEADER_ROW and not opts.include_header) or (
            r == FOOTER_ROW and not opts.include_footer)
        if not skip:
            for c in range(LABEL_COL, LAST_BODY_COL + 1):
                if c == LABEL_COL and not opts.include_label_col:
                    continue
                ch = ideal_cell(r, c)
                if ch is not None:
                    row[c] = AZ_IDX[ch]
        rows.append(row)
    for flag, (r, c, ch) in ((opts.include_extra_L, EXTRA_L_CELL),
                             (opts.include_extra_T, EXTRA_T_CELL)):
        if flag:
            rows[r][c] = AZ_IDX[ch]
    return tuple(rows)


def tableau_as_strings(tab: Tableau) -> list[str]:
    """Render rows as strings (blank col 0 -> space) for comparison/printing."""
    out = []
    for row in tab:
        if not row:
            out.append("")
            continue
        width = max(row) + 1
        out.append("".join(AZ[row[c]] if c in row else " " for c in range(width)))
    return out


def load_repo_transcription(relpath: str, varname: str) -> list[str] | None:
    """Read a module-level list-of-str literal from a repo script via ast (no import)."""
    path = os.path.join(_ROOT, relpath)
    try:
        with open(path, encoding="utf-8") as fh:
            tree = ast.parse(fh.read(), filename=path)
    except (OSError, SyntaxError) as exc:
        LOG.warning("transcription %s unreadable: %s", relpath, exc)
        return None
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id == varname for t in node.targets):
            try:
                value = ast.literal_eval(node.value)
            except ValueError as exc:
                LOG.warning("transcription %s:%s not a literal: %s", relpath, varname, exc)
                return None
            if isinstance(value, list) and all(isinstance(v, str) for v in value):
                return value
    return None


def transcription_cells(rows: Sequence[str]) -> dict[tuple[int, int], str]:
    """Map a 28-row transcription to {(row, col): letter}; header w/o blank starts at col 1."""
    cells: dict[tuple[int, int], str] = {}
    for r, text in enumerate(rows):
        start = 0
        if r in (HEADER_ROW, FOOTER_ROW) and not text.startswith(" ") and len(text) == 30:
            start = 1
        for i, ch in enumerate(text):
            if ch.isalpha():
                cells[(r, start + i)] = ch.upper()
    return cells


ROW_V_WITH_T = "VUVWXZKRYPTOSABCDEFGHIJLMNQUVWXT"
ROW_V_PLAIN = "VUVWXZKRYPTOSABCDEFGHIJLMNQUVWX"


def repo_row_v_census(subdirs: Sequence[str] = ("scripts", "src")) -> dict[str, Any]:
    """Which repo .py files carry row V with / without the trailing extra T."""
    with_t, without_t = [], []
    self_rel = os.path.relpath(os.path.abspath(__file__), _ROOT)  # quotes both patterns
    for sub in subdirs:
        base = os.path.join(_ROOT, sub)
        for dirpath, _dirs, files in os.walk(base):
            for name in files:
                if not name.endswith(".py"):
                    continue
                path = os.path.join(dirpath, name)
                try:
                    with open(path, encoding="utf-8", errors="replace") as fh:
                        text = fh.read()
                except OSError as exc:
                    LOG.warning("census: %s unreadable: %s", path, exc)
                    continue
                rel = os.path.relpath(path, _ROOT)
                if rel == self_rel:
                    continue
                if ROW_V_WITH_T in text:
                    with_t.append(rel)
                if any(ROW_V_PLAIN + q in text for q in ("'", '"')):
                    without_t.append(rel)
    return {"pattern_with_T": ROW_V_WITH_T, "pattern_without_T": ROW_V_PLAIN + "<quote>",
            "dirs": list(subdirs), "n_with_T": len(with_t), "n_without_T": len(without_t),
            "with_T": sorted(with_t), "without_T": sorted(without_t)}


def tableau_source_report() -> dict[str, Any]:
    """Diff every repo transcription against the anomaly-free tableau."""
    ideal = {(r, c): ideal_cell(r, c) for r in range(N_ROWS) for c in range(0, 32)}
    ideal_cells = {k: v for k, v in ideal.items() if v is not None}
    report: dict[str, Any] = {"sources": [], "ideal_letter_count": len(ideal_cells)}
    for relpath, var in TABLEAU_TRANSCRIPTIONS:
        rows = load_repo_transcription(relpath, var)
        entry: dict[str, Any] = {"path": relpath, "variable": var, "found": rows is not None}
        if rows is not None:
            cells = transcription_cells(rows)
            extra = sorted((r, c, ch) for (r, c), ch in cells.items() if (r, c) not in ideal_cells)
            missing = sorted((r, c) for (r, c) in ideal_cells if (r, c) not in cells)
            changed = sorted((r, c, cells[(r, c)], v) for (r, c), v in ideal_cells.items()
                             if (r, c) in cells and cells[(r, c)] != v)
            entry.update({"n_rows": len(rows), "n_letters": len(cells), "extra_cells": extra,
                          "missing_cells": missing, "changed_cells": changed,
                          "has_extra_L": EXTRA_L_CELL in extra,
                          "has_extra_T": EXTRA_T_CELL in extra})
        report["sources"].append(entry)
    doc = os.path.join(_ROOT, "docs", "anomaly_registry.md")
    try:
        with open(doc, encoding="utf-8") as fh:
            text = fh.read()
        report["anomaly_registry"] = {
            "path": "docs/anomaly_registry.md",
            "B1_heading_present": "### B1. Extra letter \"L\" on the tableau" in text,
            "B1_says_row_N": "(row \"N\")" in text,
            "states_867_including_extra_L": "Tableau side: 867 (including extra L)" in text,
            "mentions_extra_T": ("extra T" in text) or ("extra \"T\"" in text),
        }
    except OSError as exc:
        report["anomaly_registry"] = {"error": str(exc)}
    with_l = [s["path"] for s in report["sources"] if s.get("has_extra_L")]
    with_t = [s["path"] for s in report["sources"] if s.get("has_extra_T")]
    n_found = sum(1 for s in report["sources"] if s["found"])
    report["extra_L_sources"] = with_l
    report["extra_T_sources"] = with_t
    census = repo_row_v_census()
    report["row_V_repo_census"] = census
    registry_excludes_t = bool(report.get("anomaly_registry", {}).get(
        "states_867_including_extra_L"))
    report["disagreement"] = {
        "extra_T_row_V": bool(
            (with_t and len(with_t) < n_found)
            or (census["n_with_T"] and census["n_without_T"])
            or (with_t and registry_excludes_t)),
        "sampled_sources_with_T": f"{len(with_t)}/{n_found}",
        "repo_scripts_with_T_vs_without": f"{census['n_with_T']} vs {census['n_without_T']}",
        "note": "Extra T at end of row V is carried by some repo transcriptions only (none is an "
                "independent primary transcription; e_grille_19 asserts 'as on sculpture' with no "
                "cited source); parametrized (include_extra_T), default False. 866 ideal letters "
                "+ extra L = 867 matches docs/anomaly_registry.md F2; + extra T would be 868.",
    }
    report["fidelity_label"] = (
        "[INTERNAL RESULT] built tableau agrees cell-by-cell with the sampled agent-written repo "
        "transcriptions; no primary or photo transcription was checked")
    report["carved_letter_count"] = {
        "L_only": sum(len(r) for r in build_carved_tableau(TableauOptions())),
        "L_and_T": sum(len(r) for r in build_carved_tableau(TableauOptions(include_extra_T=True))),
    }
    return report


# ── Cylinder geometry ───────────────────────────────────────────────────────
LAYOUTS: tuple[str, ...] = ("row_per_ring", "two_half")
TWO_HALF_SPLIT = 14                         # rows 14..27 (N..Z, footer) = first half
DEFAULT_HALF_OFFSET = LAST_BODY_COL + 1     # 31: row N col 31 lands on header col 0
PHOTO_CC_TWO_HALF = 2 * DEFAULT_HALF_OFFSET  # 62: halves abut on both sides


@dataclass(frozen=True)
class Geometry:
    """Cylinder: circumference cc, seam offset, helix pitch h, wrap direction, layout."""

    cc: int
    h: int = 0
    seam: int = 0
    wrap: str = "col0_inner"  # col0_inner: later strip positions lie on top (outside)
    layout: str = "row_per_ring"
    half_offset: int = DEFAULT_HALF_OFFSET  # two_half only: strip position of half 2's col 0


@dataclass(frozen=True)
class View:
    name: str
    direction: int       # +1 angle increasing, -1 decreasing (mirror)
    layer: str           # outer | inner | all
    ring_order: int = 1  # +1 rings top-down, -1 reversed (floor projection)


VIEWS: dict[str, View] = {v.name: v for v in (
    View("OUTSIDE", +1, "outer"),
    View("INSIDE", -1, "inner"),
    View("PROJECTION", -1, "all"),       # wall projection: left-right mirror
    View("FLOOR", +1, "all", -1),        # floor projection: order kept, rings flipped
)}


def layer_rule(view: View, wrap: str) -> str:
    """Which overlapping layer a view sees: high strip pos, low strip pos, or consistent-only."""
    if view.layer == "all":
        return "consistent"
    outer_is_high = wrap == "col0_inner"
    if view.layer == "outer":
        return "high" if outer_is_high else "low"
    return "low" if outer_is_high else "high"


def n_rings(geo: Geometry) -> int:
    if geo.layout == "row_per_ring":
        return N_ROWS
    if geo.layout == "two_half":
        return N_ROWS - TWO_HALF_SPLIT
    raise ValueError(f"unknown layout {geo.layout!r}")


def cell_place(r: int, c: int, geo: Geometry) -> tuple[int, int]:
    """(ring, strip position u) of tableau cell (r, c), before seam / pitch / wrap-around."""
    if geo.layout == "row_per_ring":
        return r, c
    if geo.layout == "two_half":
        if r >= TWO_HALF_SPLIT:
            return r - TWO_HALF_SPLIT, c
        return r, geo.half_offset + c
    raise ValueError(f"unknown layout {geo.layout!r}")


def half_of(r: int, geo: Geometry) -> int:
    """Which sheet half a tableau row is on (always 0 for row_per_ring)."""
    return 1 if geo.layout == "two_half" and r < TWO_HALF_SPLIT else 0


def cell_angle(r: int, c: int, geo: Geometry) -> int:
    ring, u = cell_place(r, c, geo)
    return (u + geo.seam + geo.h * ring) % geo.cc


def conflict_map(tab: Tableau, cc: int, h: int = 0, seam: int = 0,
                 layout: str = "row_per_ring",
                 half_offset: int = DEFAULT_HALF_OFFSET) -> dict[str, Any]:
    """Overlaps on a cylinder of circumference cc; conflicts = different letters."""
    geo = Geometry(cc=cc, h=h, seam=seam, layout=layout, half_offset=half_offset)
    buckets: dict[tuple[int, int], list[tuple[int, int, int, int]]] = {}
    for r, row in enumerate(tab):
        for c in row:
            ring, u = cell_place(r, c, geo)
            buckets.setdefault((ring, cell_angle(r, c, geo)), []).append((u, r, c, row[c]))
    conflicts, consistent = [], 0
    for (ring, a), cells in sorted(buckets.items()):
        if len(cells) < 2:
            continue
        cells.sort()
        if len({x for *_, x in cells}) > 1:
            conflicts.append({"ring": ring, "angle": a, "rows": [r for _, r, _, _ in cells],
                              "cols": [c for _, _, c, _ in cells],
                              "letters": [AZ[x] for *_, x in cells]})
        else:
            consistent += 1
    return {"cc": cc, "layout": layout, "n_conflicts": len(conflicts),
            "n_consistent_overlaps": consistent, "conflicts": conflicts}


# Same-strip-position collisions (MODEL convention, documented after the H-B run; the
# default below is what every committed number used). Two carved cells on one ring at
# the SAME strip position u are a flat-sheet collision where the two_half halves meet,
# not a wrap overlap, so no layer order between them is physical. Convention
# "letter_asc": within equal u the cells sort by letter index ascending, so rule "high"
# shows the later letter, "low" the earlier one, and "consistent" neither (they
# differ). "letter_desc" reverses it and exists for the sensitivity check only.
# Census (same_u_collisions, tested): the only instance is two_half, half_offset 31,
# ring 8, u 31: row H's label "H" (col 0) vs row V's disputed extra "T" (col 31), in
# the label + extra-T variants. row_per_ring has none (ring = row, u = col).
SAME_U_ORDERS: tuple[str, ...] = ("letter_asc", "letter_desc")
SAME_U_ORDER_DEFAULT = "letter_asc"


def same_u_collisions(variants: Sequence[TableauOptions], layout: str = "two_half",
                      half_offset: int = DEFAULT_HALF_OFFSET) -> list[dict[str, Any]]:
    """Every (variant, ring, u) holding >= 2 carved cells. Same ring and same u means
    the same angle for every Cc, h and seam, so this census does not depend on them."""
    geo = Geometry(cc=PHOTO_CC_TWO_HALF, layout=layout, half_offset=half_offset)
    out: list[dict[str, Any]] = []
    for opts in variants:
        by: dict[tuple[int, int], list[tuple[int, int, str]]] = {}
        for r, row in enumerate(build_carved_tableau(opts)):
            for c in row:
                by.setdefault(cell_place(r, c, geo), []).append((r, c, AZ[row[c]]))
        out.extend({"variant": opts.tag(), "layout": layout, "ring": ring, "u": u,
                    "cells": [{"row": r, "col": c, "letter": x} for r, c, x in cells]}
                   for (ring, u), cells in sorted(by.items()) if len(cells) > 1)
    return out


class Cylinder:
    """A carved tableau wrapped on a cylinder, with per-view resolved rings."""

    def __init__(self, tab: Tableau, geo: Geometry,
                 same_u_order: str = SAME_U_ORDER_DEFAULT) -> None:
        if same_u_order not in SAME_U_ORDERS:
            raise ValueError(f"same_u_order must be one of {SAME_U_ORDERS}, got {same_u_order!r}")
        self.tab = tab
        self.geo = geo
        self.cc = geo.cc
        self.same_u_order = same_u_order
        self.n_rings = n_rings(geo)
        self.ring_of: tuple[int, ...] = tuple(cell_place(r, LABEL_COL, geo)[0]
                                              for r in range(N_ROWS))
        # per ring: angle -> [(strip position u, letter)] sorted inner (low u) to outer;
        # equal u (a flat-sheet collision) is ordered by SAME_U_ORDER* (see above)
        self.layers: list[dict[int, list[tuple[int, int]]]] = [{} for _ in range(self.n_rings)]
        for r, row in enumerate(tab):
            for c in row:
                ring, u = cell_place(r, c, geo)
                self.layers[ring].setdefault(cell_angle(r, c, geo), []).append((u, row[c]))
        for by_angle in self.layers:
            for cells in by_angle.values():
                if same_u_order == "letter_asc":
                    cells.sort()                                   # (u, letter) ascending
                else:
                    cells.sort(key=lambda x: (x[0], -x[1]))        # letter descending in u
        self._res: dict[tuple[int, str], list[int]] = {}
        self._occ: dict[tuple[int, str, int], list[tuple[int, int] | None]] = {}

    def start(self, r: int) -> int:
        """Angle of tableau row r's own start (label column position) on its ring."""
        return cell_angle(r, LABEL_COL, self.geo)

    def resolved(self, ring: int, rule: str) -> list[int]:
        """Visible letter per angle on a physical ring (-1 = empty or unresolved conflict)."""
        key = (ring, rule)
        got = self._res.get(key)
        if got is not None:
            return got
        out = [-1] * self.cc
        for a, cells in self.layers[ring].items():
            if rule == "high":
                out[a] = cells[-1][1]
            elif rule == "low":
                out[a] = cells[0][1]
            else:
                first = cells[0][1]
                out[a] = first if all(x == first for _, x in cells) else -1
        self._res[key] = out
        return out

    def first_occurrence(self, r: int, rule: str, direction: int) -> list[tuple[int, int] | None]:
        """letter -> (scan index t, angle) of its first occurrence on row r's ring,
        scanning the whole ring from row r's start."""
        key = (r, rule, direction)
        got = self._occ.get(key)
        if got is not None:
            return got
        ring = self.resolved(self.ring_of[r], rule)
        occ: list[tuple[int, int] | None] = [None] * 26
        s0 = self.start(r)
        for t in range(self.cc):
            a = (s0 + direction * t) % self.cc
            x = ring[a]
            if x >= 0 and occ[x] is None:
                occ[x] = (t, a)
        self._occ[key] = occ
        return occ


# ── Lookup specs and family construction ────────────────────────────────────
@dataclass(frozen=True)
class LookupSpec:
    """One clerk procedure. kind: H | ST | V."""

    kind: str
    ref: str = "header"          # H: header|footer|first_body|split ; V: label|first_body
    pt_view: str = "OUTSIDE"
    ct_view: str = "OUTSIDE"
    align: str = "angle"         # H: angle|index|reflect ; ST: reflect ; V: helical
    axis2: int = 0               # reflect / ST: 2a mod cc
    rot: int = 0                 # H angle: rotation of key rings relative to ref ring
    k_hel: int = 0               # V: angle advance per ring (0 = vertical)

    def key(self) -> str:
        if self.kind == "H":
            extra = f":ax{self.axis2}" if self.align == "reflect" else (
                f":rot{self.rot}" if self.rot else "")
            return f"H:{self.ref}:{self.pt_view}>{self.ct_view}:{self.align}{extra}"
        if self.kind == "ST":
            return f"ST:{self.pt_view}>{self.ct_view}:ax{self.axis2}"
        return f"V:{self.ref}:{self.pt_view}:k{self.k_hel}"


REF_RING = {"header": HEADER_ROW, "footer": FOOTER_ROW, "first_body": 1}  # ref -> tableau row
H_VIEW_PAIRS: tuple[tuple[str, str], ...] = (
    ("OUTSIDE", "OUTSIDE"), ("INSIDE", "INSIDE"), ("PROJECTION", "PROJECTION"),
    ("FLOOR", "FLOOR"), ("OUTSIDE", "INSIDE"), ("INSIDE", "OUTSIDE"),
)
K_HEL_RANGE: tuple[int, ...] = (-2, -1, 0, 1, 2)

# H-B (opt-in): the header and footer rings (plain A-Z, no key label) as extra
# selectable key rows. Default OFF everywhere, so the committed full run and its
# tests are unchanged. They are selectable by row id only ("row0" / "row27"):
# their key_label / key_first entries are -1 so key_row_table never sees them.
HF_KEY_ROWS: tuple[int, ...] = (HEADER_ROW, FOOTER_ROW)
HF_ROW_IDS: tuple[str, ...] = tuple(f"row{k}" for k in HF_KEY_ROWS)


def selectable_key_rows(hf_key_rows: bool = False) -> tuple[int, ...]:
    """Tableau rows usable as H / ST key rows: the 26 body rows, plus (H-B, opt-in) the
    header and footer. V lookups key on angles, so this does not apply to them."""
    if hf_key_rows:
        return (HEADER_ROW,) + BODY_ROWS + (FOOTER_ROW,)
    return BODY_ROWS


def ref_row_for(ref: str, k: int, geo: Geometry) -> int:
    """Tableau row holding the PT alphabet for key row k ("split": the alphabet row of
    k's own sheet half, i.e. header for A..M and footer for N..Z on two_half)."""
    if ref == "split":
        return HEADER_ROW if half_of(k, geo) == half_of(HEADER_ROW, geo) else FOOTER_ROW
    return REF_RING[ref]


def h_refs(layout: str) -> tuple[str, ...]:
    """H reference rows swept per layout ("split" == "header" on row_per_ring)."""
    return ("header", "footer", "first_body") + (("split",) if layout == "two_half" else ())


def n_specs(cc: int, layout: str = "row_per_ring") -> int:
    n_ref = len(h_refs(layout))
    return n_ref * (2 * len(H_VIEW_PAIRS) + cc) + cc + 2 * len(VIEWS) * len(K_HEL_RANGE)


def enumerate_specs(cc: int, layout: str = "row_per_ring") -> list[LookupSpec]:
    """All lookup procedures swept at circumference cc (n_specs(cc, layout) of them)."""
    specs: list[LookupSpec] = []
    for ref in h_refs(layout):
        for pv, cv in H_VIEW_PAIRS:
            for align in ("angle", "index"):
                specs.append(LookupSpec("H", ref, pv, cv, align))
        for ax in range(cc):
            specs.append(LookupSpec("H", ref, "OUTSIDE", "INSIDE", "reflect", axis2=ax))
    for ax in range(cc):
        specs.append(LookupSpec("ST", "", "OUTSIDE", "INSIDE", "reflect", axis2=ax))
    for ref in ("label", "first_body"):
        for vname in VIEWS:
            for k in K_HEL_RANGE:
                specs.append(LookupSpec("V", ref, vname, vname, "helical", k_hel=k))
    return specs


@dataclass
class FamilyRows:
    """Row maps of one family: rows[i][P] = CT letter or -1; ids = row identifiers."""

    rows: list[tuple[int, ...]]
    ids: list[str]
    key_label: list[int]        # key letter via label column (-1 unavailable)
    key_first: list[int]        # key letter via first body letter (-1 unavailable)


def _h_family(cyl: Cylinder, spec: LookupSpec, hf_key_rows: bool = False) -> FamilyRows:
    wrap = cyl.geo.wrap
    pv, cv = VIEWS[spec.pt_view], VIEWS[spec.ct_view]
    pt_rule, ct_rule = layer_rule(pv, wrap), layer_rule(cv, wrap)
    cc = cyl.cc
    rows, ids, klab, kfirst = [], [], [], []
    for k in selectable_key_rows(hf_key_rows):
        occ = cyl.first_occurrence(ref_row_for(spec.ref, k, cyl.geo), pt_rule, pv.direction)
        ring = cyl.resolved(cyl.ring_of[k], ct_rule)
        s_k = cyl.start(k)
        row = []
        for p in range(26):
            o = occ[p]
            if o is None:
                row.append(-1)
                continue
            t, th = o
            if spec.align == "angle":
                a = th + spec.rot
            elif spec.align == "index":
                a = s_k + cv.direction * t
            else:  # reflect
                a = spec.axis2 - th
            row.append(ring[a % cc])
        rows.append(tuple(row))
        ids.append(f"row{k}")
        if k in HF_KEY_ROWS:  # no key label: selectable by row id only (H-B)
            klab.append(-1)
            kfirst.append(-1)
            continue
        lab = ring[s_k]
        klab.append(lab if (LABEL_COL in cyl.tab[k] and lab == cyl.tab[k][LABEL_COL]) else -1)
        kfirst.append(ring[(s_k + cv.direction) % cc])
    return FamilyRows(rows, ids, klab, kfirst)


def _st_family(cyl: Cylinder, spec: LookupSpec, hf_key_rows: bool = False) -> FamilyRows:
    wrap = cyl.geo.wrap
    pv, cv = VIEWS[spec.pt_view], VIEWS[spec.ct_view]
    cc = cyl.cc
    rows, ids, klab, kfirst = [], [], [], []
    for k in selectable_key_rows(hf_key_rows):
        occ = cyl.first_occurrence(k, layer_rule(pv, wrap), pv.direction)
        back = cyl.resolved(cyl.ring_of[k], layer_rule(cv, wrap))
        row = []
        for p in range(26):
            o = occ[p]
            row.append(-1 if o is None else back[(spec.axis2 - o[1]) % cc])
        rows.append(tuple(row))
        ids.append(f"row{k}")
        if k in HF_KEY_ROWS:  # no key label: selectable by row id only (H-B)
            klab.append(-1)
            kfirst.append(-1)
            continue
        front = cyl.resolved(cyl.ring_of[k], layer_rule(pv, wrap))
        s_k = cyl.start(k)
        lab = front[s_k]
        klab.append(lab if (LABEL_COL in cyl.tab[k] and lab == cyl.tab[k][LABEL_COL]) else -1)
        kfirst.append(front[(s_k + pv.direction) % cc])
    return FamilyRows(rows, ids, klab, kfirst)


def _v_family(cyl: Cylinder, spec: LookupSpec) -> FamilyRows:
    view = VIEWS[spec.pt_view]
    rule = layer_rule(view, cyl.geo.wrap)
    cc = cyl.cc
    pt_col = LABEL_COL if spec.ref == "label" else FIRST_BODY_COL
    loc = [-1] * 26  # PT letter -> ring where it is found down the PT column (body rows)
    for r in BODY_ROWS:
        own = cyl.tab[r].get(pt_col)
        x = cyl.resolved(cyl.ring_of[r], rule)[cell_angle(r, pt_col, cyl.geo)]
        # The PT column must actually be visible here: a letter from another column (or
        # another row) lying on top of it means this procedure is unavailable (partial).
        if own is None or x != own:
            continue
        if loc[x] < 0:
            loc[x] = cyl.ring_of[r]
    n = cyl.n_rings
    rings = [cyl.resolved(i, rule) for i in range(n)]

    def height(ring: int) -> int:  # ring position in this view's top-to-bottom order
        return ring if view.ring_order > 0 else n - 1 - ring

    rows, ids, klab, kfirst = [], [], [], []
    for tk in range(cc):
        row = []
        for p in range(26):
            rp = loc[p]
            row.append(-1 if rp < 0 else rings[rp][(tk + spec.k_hel * height(rp)) % cc])
        rows.append(tuple(row))
        ids.append(f"angle{tk}")
        hr, fr = cyl.ring_of[HEADER_ROW], cyl.ring_of[1]
        klab.append(rings[hr][(tk + spec.k_hel * height(hr)) % cc])
        kfirst.append(rings[fr][(tk + spec.k_hel * height(fr)) % cc])
    return FamilyRows(rows, ids, klab, kfirst)


def build_family(cyl: Cylinder, spec: LookupSpec, hf_key_rows: bool = False) -> FamilyRows:
    """Construct all row maps of one lookup procedure on one cylinder.

    hf_key_rows (H-B, opt-in, default False): also use the header and footer rings as
    H / ST key rows. V lookups key on angles and ignore it.
    """
    if spec.kind == "H":
        return _h_family(cyl, spec, hf_key_rows)
    if spec.kind == "ST":
        return _st_family(cyl, spec, hf_key_rows)
    if spec.kind == "V":
        return _v_family(cyl, spec)
    raise ValueError(f"unknown lookup kind {spec.kind!r}")


def is_bijective(row: Sequence[int]) -> bool:
    return -1 not in row and len(set(row)) == 26


def split_bijective(fam: FamilyRows) -> tuple[list[tuple[int, ...]], dict[str, int]]:
    """Distinct bijective rows (sorted) + counts of rejected rows by reason."""
    keep: set[tuple[int, ...]] = set()
    reasons: Counter = Counter()
    for row in fam.rows:
        if -1 in row:
            reasons["partial"] += 1
        elif len(set(row)) != 26:
            reasons["non_injective"] += 1
        else:
            keep.add(row)
    return sorted(keep), dict(reasons)


def family_digest(rows: Sequence[Sequence[int]]) -> str:
    h = hashlib.blake2b(digest_size=12)
    for row in rows:
        h.update(bytes(row))
    return h.hexdigest()


# ── Exact classifier ────────────────────────────────────────────────────────
_QUAG = {("AZ", "AZ"): "plain", ("KA", "KA"): "Quagmire III", ("AZ", "KA"): "Quagmire II",
         ("KA", "AZ"): "Quagmire I"}
_BASE = {("AZ", "AZ"): "over AZ", ("KA", "KA"): "over KA", ("AZ", "KA"): "PT-AZ -> CT-KA",
         ("KA", "AZ"): "PT-KA -> CT-AZ"}


def additive_name(pa: str, ca: str, sign: int) -> str:
    """Classical name of ca_idx(C) = sign*pa_idx(P) + off (pa, ca in {AZ, KA})."""
    if (pa, ca) not in _BASE:
        return f"{'+' if sign > 0 else '-'}{pa} -> {ca}"
    if sign > 0:
        return f"Vigenere/Variant-Beaufort {_BASE[(pa, ca)]} ({_QUAG[(pa, ca)]})"
    return f"Beaufort {_BASE[(pa, ca)]} ({_QUAG[(pa, ca)]}-type Beaufort)"


def _row_offset_exact(row: Sequence[int], pa: tuple[int, ...], ca: tuple[int, ...],
                      mult: int) -> int | None:
    off = (ca[row[0]] - mult * pa[0]) % 26
    for p in range(1, 26):
        if (ca[row[p]] - mult * pa[p]) % 26 != off:
            return None
    return off


def exact_offsets(rows: Sequence[Sequence[int]], pa_name: str, ca_name: str,
                  mult: int) -> list[int] | None:
    """Per-row offsets if ca(E_k(P)) == mult*pa(P) + off(k) holds for every entry."""
    pa, ca = ALPHA_POS[pa_name], ALPHA_POS[ca_name]
    offs = []
    for row in rows:
        off = _row_offset_exact(row, pa, ca, mult)
        if off is None:
            return None
        offs.append(off)
    return offs


def agreement(rows: Sequence[Sequence[int]], pa_name: str, ca_name: str, sign: int) -> int:
    """Best number of entries satisfying the additive law with per-row free offsets."""
    pa, ca = ALPHA_POS[pa_name], ALPHA_POS[ca_name]
    total = 0
    for row in rows:
        cnt = [0] * 26
        for p in range(26):
            cnt[(ca[row[p]] - sign * pa[p]) % 26] += 1
        total += max(cnt)
    return total


def _best_fit(rows: Sequence[Sequence[int]], max_cells: int = 24) -> dict[str, Any]:
    # Reversed alphabets are exactly a sign flip (rX(P) = 25 - X(P)), so the
    # 8 canonical combos give every attainable agreement (tested).
    total = 26 * len(rows)
    best: tuple[int, str, str, int] | None = None
    for pa_name in CANONICAL_ALPHABETS:
        for ca_name in CANONICAL_ALPHABETS:
            for sign in (1, -1):
                cand = (agreement(rows, pa_name, ca_name, sign), pa_name, ca_name, sign)
                if best is None or cand[0] > best[0]:
                    best = cand
    assert best is not None
    agree, pa_name, ca_name, sign = best
    pa, ca = ALPHA_POS[pa_name], ALPHA_POS[ca_name]
    cells = []
    for ri, row in enumerate(rows):
        diffs = [(ca[row[p]] - sign * pa[p]) % 26 for p in range(26)]
        mode = Counter(diffs).most_common(1)[0][0]
        for p in range(26):
            if diffs[p] != mode and len(cells) < max_cells:
                cells.append({"row": ri, "pt": AZ[p], "ct": AZ[row[p]]})
    return {"pa": pa_name, "ca": ca_name, "sign": sign, "agreement": round(agree / total, 5),
            "n_breaking": total - agree, "breaking_cells": cells}


def perm_compose(a: Sequence[int], b: Sequence[int]) -> tuple[int, ...]:
    """(a o b)[x] = a[b[x]]."""
    return tuple(a[b[x]] for x in range(26))


def perm_inverse(a: Sequence[int]) -> tuple[int, ...]:
    inv = [0] * 26
    for i, x in enumerate(a):
        inv[x] = i
    return tuple(inv)


def _cycle_type(a: Sequence[int]) -> list[int]:
    seen, lengths = [False] * 26, []
    for i in range(26):
        if not seen[i]:
            n, j = 0, i
            while not seen[j]:
                seen[j] = True
                j = a[j]
                n += 1
            lengths.append(n)
    return sorted(lengths)


def _gcd(a: int, b: int) -> int:
    while b:
        a, b = b, a % b
    return a


def perm_order(a: Sequence[int]) -> int:
    order = 1
    for n in _cycle_type(a):
        order = order * n // _gcd(order, n)
    return order


def generalized_quagmire(rows: Sequence[Sequence[int]]) -> bool:
    """Exact: exist ANY alphabets pa, ca with ca(E_k(P)) = pa(P) + off(k) for all rows.

    Equivalent to: every R_k = E_k o E_0^-1 lies in <sigma> for one 26-cycle sigma,
    i.e. the group G generated by the R_k is a subgroup of the cyclic group of a
    26-cycle. Such subgroups are exactly: cyclic of order d | 26, generated by an
    element with d-cycles only (a power of a 26-cycle is fixed-point-free with equal
    cycles, and every such element is one). Tested via the closure of G (aborted
    past 26 elements), so the answer does not depend on row order or on which
    generator happens to have the largest order.
    """
    if len(rows) <= 1:
        return True
    ident = tuple(range(26))
    inv0 = perm_inverse(rows[0])
    gens = {perm_compose(r, inv0) for r in rows} - {ident}
    group, frontier = {ident}, [ident]
    while frontier:
        nxt = []
        for g in frontier:
            for s in gens:
                x = perm_compose(s, g)
                if x not in group:
                    group.add(x)
                    if len(group) > 26:
                        return False
                    nxt.append(x)
        frontier = nxt
    d = len(group)
    if 26 % d:
        return False
    if d == 1:
        return True
    for g in group:
        if perm_order(g) == d:  # G cyclic; generator must have only d-cycles
            return set(_cycle_type(g)) == {d}
    return False  # G not cyclic (e.g. dihedral of order 26)


IDENTITY_ROW: tuple[int, ...] = tuple(range(26))
IDENTITY_NAME = "IDENTITY (degenerate: CT = PT)"
SUBSTANTIVE_AGREEMENT = 0.95  # NON_ADDITIVE "substantive" if best-fit agreement below this


def classify_family(rows: Sequence[Sequence[int]]) -> dict[str, Any]:
    """Exact ADDITIVE / NON_ADDITIVE classification of a set of bijective row maps.

    Raises ValueError unless every row is a permutation of range(26) (a partial row's
    -1 would otherwise index the last alphabet position).
    """
    if not rows:
        return {"class": "EMPTY"}
    for i, row in enumerate(rows):
        if len(row) != 26 or sorted(row) != list(range(26)):
            raise ValueError(f"classify_family: row {i} is not a bijection of the 26 letters")
    matches = []
    for pa_name in ALPHABETS:
        for ca_name in ALPHABETS:
            for sign in (1, -1):
                offs = exact_offsets(rows, pa_name, ca_name, sign)
                if offs is not None:
                    matches.append((pa_name, ca_name, sign, offs))
    if matches:
        canon = [m for m in matches if m[0] in CANONICAL_ALPHABETS and m[1] in CANONICAL_ALPHABETS]
        pa_name, ca_name, sign, offs = (canon or matches)[0]
        degenerate = all(tuple(r) == IDENTITY_ROW for r in rows)
        return {"class": "ADDITIVE",
                "equivalent": IDENTITY_NAME if degenerate else additive_name(pa_name, ca_name,
                                                                             sign),
                "degenerate_identity": degenerate,
                "pa": pa_name, "ca": ca_name, "sign": sign,
                "n_distinct_offsets": len(set(offs)),
                "all_equivalents": sorted({additive_name(m[0], m[1], m[2]) for m in canon}),
                "n_exact_combos_incl_reversed": len(matches)}
    affine = None
    for pa_name in CANONICAL_ALPHABETS:
        for ca_name in CANONICAL_ALPHABETS:
            for m in UNITS_26:
                if m in (1, 25) or affine is not None:
                    continue
                if exact_offsets(rows, pa_name, ca_name, m) is not None:
                    affine = {"pa": pa_name, "ca": ca_name, "multiplier": m}
    gq = generalized_quagmire(rows)
    n_row_add = sum(1 for r in rows if row_is_additive(r))
    if len(rows) == 1:
        sub = "SINGLE_ROW"  # one non-additive simple substitution; group test is vacuous
    elif affine:
        sub = "AFFINE_DECIMATED"
    elif gq:
        sub = "GENERALIZED_QUAGMIRE"
    elif n_row_add == len(rows):
        sub = "ROW_MIXTURE"  # every row is classical on its own, no joint alphabet law
    else:
        sub = "IRREGULAR"
    best_fit = _best_fit(rows)
    n_row_non_add = len(rows) - n_row_add
    return {"class": "NON_ADDITIVE", "subclass": sub, "affine": affine,
            "generalized_quagmire": gq, "n_rows": len(rows),
            "n_rows_individually_additive": n_row_add,
            "n_rows_non_additive": n_row_non_add,
            # Not just one ring broken by occlusion: >= 2 non-additive rows, or a best-fit
            # additive law that misses more than 5% of the cells.
            "substantive": n_row_non_add >= 2 or best_fit["agreement"] < SUBSTANTIVE_AGREEMENT,
            "best_fit": best_fit}


def row_is_additive(row: Sequence[int]) -> bool:
    """A single row is a shift between two of {AZ, KA} (+/-); reversed alphabets are covered."""
    return any(exact_offsets([row], pa, ca, s) is not None
               for pa in CANONICAL_ALPHABETS for ca in CANONICAL_ALPHABETS for s in (1, -1))


# ── Known-answer gate (K1 / K2 through the cylinder path) ───────────────────
KNOWN_ANSWER_SOURCE = "kryptosbot/self_test.py"


def load_known_answer_panels() -> dict[str, dict[str, str]]:
    """Extract _K1/_K2 Panel(...) literals from kryptosbot/self_test.py via ast."""
    path = os.path.join(_ROOT, KNOWN_ANSWER_SOURCE)
    with open(path, encoding="utf-8") as fh:
        tree = ast.parse(fh.read(), filename=path)
    panels: dict[str, dict[str, str]] = {}
    for node in tree.body:
        if not (isinstance(node, ast.Assign) and isinstance(node.value, ast.Call)):
            continue
        names = [t.id for t in node.targets if isinstance(t, ast.Name)]
        if not names or names[0] not in ("_K1", "_K2"):
            continue
        kw = {k.arg: k.value for k in node.value.keywords if k.arg}
        panels[names[0][1:].lower()] = {
            "ciphertext": ast.literal_eval(kw["ciphertext"]),
            "plaintext": ast.literal_eval(kw["known_plaintext"]),
            "keyword": ast.literal_eval(kw["known_keyword"]),
        }
    return panels


def key_row_table(fam: FamilyRows, select: str) -> dict[int, tuple[int, ...]]:
    """Key letter -> bijective row map, via label column or first body letter."""
    keys = fam.key_label if select == "label" else fam.key_first
    table: dict[int, tuple[int, ...]] = {}
    dup: set[int] = set()
    for row, k in zip(fam.rows, keys):
        if k < 0 or not is_bijective(row):
            continue
        if k in table and table[k] != row:
            dup.add(k)
        table[k] = row
    for k in dup:
        del table[k]
    return table


def cylinder_decrypt(ciphertext: str, keyword: str, fam: FamilyRows, select: str) -> str:
    """Decrypt with a periodic keyword whose letters select key rows of `fam`."""
    table = key_row_table(fam, select)
    inverses = {k: perm_inverse(row) for k, row in table.items()}
    out, j = [], 0
    for ch in ciphertext:
        if ch not in AZ_IDX:
            out.append(ch)
            continue
        k = AZ_IDX[keyword[j % len(keyword)]]
        j += 1
        if k not in inverses:
            raise KeyError(f"key letter {AZ[k]} has no selectable bijective row")
        out.append(AZ[inverses[k][AZ_IDX[ch]]])
    return "".join(out)


GATE_GEOMETRY = Geometry(cc=26, h=0, seam=0, wrap="col0_inner")
GATE_SPEC = LookupSpec("H", "first_body", "OUTSIDE", "OUTSIDE", "angle")


def known_answer_gate(tab_opts: TableauOptions = TableauOptions(),
                      geo: Geometry = GATE_GEOMETRY,
                      spec: LookupSpec = GATE_SPEC,
                      tab: Tableau | None = None) -> dict[str, Any]:
    """OUTSIDE@26 K1/K2 convention through the cylinder code path must decrypt K1/K2.

    `tab` overrides the carved tableau (used for corrupted-cell negative controls).
    """
    panels = load_known_answer_panels()
    fam = build_family(Cylinder(tab if tab is not None else build_carved_tableau(tab_opts), geo),
                       spec)
    out: dict[str, Any] = {"source": KNOWN_ANSWER_SOURCE, "geometry": asdict(geo),
                           "spec": spec.key(),
                           "tableau": "custom" if tab is not None else tab_opts.tag(),
                           "key_select": "first_body", "panels": {}}
    ok = True
    for name in ("k1", "k2"):
        if name not in panels:
            out["panels"][name] = {"error": "panel not found in source"}
            ok = False
            continue
        p = panels[name]
        try:
            pt = cylinder_decrypt(p["ciphertext"], p["keyword"], fam, "first_body")
        except KeyError as exc:
            out["panels"][name] = {"keyword": p["keyword"], "exact": False, "error": str(exc)}
            ok = False
            continue
        exact = pt == p["plaintext"]
        mism = sum(1 for a, b in zip(pt, p["plaintext"]) if a != b)
        mism += abs(len(pt) - len(p["plaintext"]))
        out["panels"][name] = {"keyword": p["keyword"], "ct_len": len(p["ciphertext"]),
                               "exact": exact, "mismatches": mism}
        ok = ok and exact
    out["passed"] = ok
    return out


# Two-half (photo) layout at the photo-consistent circumference. The K1/K2 procedure
# is the flat one: PT located in row A, CT at the same column index of the key row
# (align "index"), key rows selected by first body letter. It runs on the sheet
# WITHOUT the label column: with labels visible, the col-0 scan of row A finds the
# label "A" first and every row map becomes non-injective (recorded, tested).
TWO_HALF_GATE_GEOMETRY = Geometry(cc=PHOTO_CC_TWO_HALF, h=0, seam=0, wrap="col0_inner",
                                  layout="two_half")
TWO_HALF_GATE_SPEC = LookupSpec("H", "first_body", "OUTSIDE", "OUTSIDE", "index")
TWO_HALF_GATE_TABLEAU = TableauOptions(include_label_col=False)
SPLIT_SPEC = LookupSpec("H", "split", "OUTSIDE", "OUTSIDE", "angle")


def flat_lookup_rows(tab: Tableau, ref_row_of: Any) -> list[tuple[int, ...]]:
    """Flat-tableau oracle (no cylinder code): PT at its first column in ref_row_of(k)
    among cols 1..30, CT = row k at that column. Returns distinct bijective rows."""
    rows = set()
    for k in BODY_ROWS:
        ref = tab[ref_row_of(k)]
        col_of: dict[int, int] = {}
        for c in range(FIRST_BODY_COL, LAST_BODY_COL + 1):
            if c in ref and ref[c] not in col_of:
                col_of[ref[c]] = c
        row = tuple(tab[k].get(col_of.get(p, -1), -1) for p in range(26))
        if is_bijective(row):
            rows.add(row)
    return sorted(rows)


def two_half_known_answer() -> dict[str, Any]:
    """Known-answer checks for the photo-observed two_half layout at Cc = 62."""
    geo = TWO_HALF_GATE_GEOMETRY
    out: dict[str, Any] = {
        "k1_k2_gate": known_answer_gate(TWO_HALF_GATE_TABLEAU, geo, TWO_HALF_GATE_SPEC),
        "k1_k2_same_procedure_with_label_column": known_answer_gate(TableauOptions(), geo,
                                                                    TWO_HALF_GATE_SPEC),
    }
    no_l = TableauOptions(include_extra_L=False)
    flat = flat_lookup_rows(build_carved_tableau(no_l),
                            lambda k: ref_row_for("split", k, geo))
    split_no_l = family_for(no_l, geo, SPLIT_SPEC)
    out["split_header_AM_footer_NZ"] = {
        "spec": SPLIT_SPEC.key(),
        "flat_oracle_n_rows": len(flat),
        "flat_oracle_class": classify_family(flat).get("equivalent") if flat else None,
        "no_extra_L_equals_flat_oracle": split_no_l == flat and len(flat) == 26,
    }
    fam = build_family(Cylinder(build_carved_tableau(TableauOptions()), geo), SPLIT_SPEC)
    rows, reasons = split_bijective(fam)
    out["split_as_carved"] = {
        "n_bijective_rows": len(rows), "rejected": reasons,
        "rejected_key_rows": [AZ[k - 1] for k, row in zip(BODY_ROWS, fam.rows)
                              if not is_bijective(row)],
        "class": classify_family(rows).get("equivalent") if rows else None,
        "note": "row N's extra L sits in the header's blank corner (ring 0, angle 31), so the "
                "header scan finds PT 'L' there and reads the label column for keys A..M",
    }
    out["passed"] = bool(out["k1_k2_gate"]["passed"]
                         and out["split_header_AM_footer_NZ"]["no_extra_L_equals_flat_oracle"])
    return out


# ── K4 periodic crib ceiling + matched null ─────────────────────────────────
CRIB_POSITIONS: tuple[int, ...] = tuple(sorted(CRIB_DICT))
CRIB_PT: tuple[int, ...] = tuple(AZ_IDX[CRIB_DICT[p]] for p in CRIB_POSITIONS)
N_CRIB = len(CRIB_POSITIONS)
PERIODS: tuple[int, ...] = tuple(range(1, 27))
DISCRIMINATING_MAX_P = 7


def crib_signature(rows: Sequence[Sequence[int]]) -> bytes:
    """Distinct rows restricted to crib PT letters, flattened (all the ceiling depends on)."""
    sub = sorted({bytes(row[p] for p in CRIB_PT) for row in rows})
    return b"".join(sub)


def signature_rows(sig: bytes) -> list[bytes]:
    return [sig[i:i + N_CRIB] for i in range(0, len(sig), N_CRIB)]


def make_draws(n_null: int, seed: int) -> list[str]:
    """Draw 0 = real CT; draws 1..n = seeded letter-preserving shuffles of CT."""
    rng = random.Random(seed)
    letters = list(CT)
    out = [CT]
    for _ in range(n_null):
        rng.shuffle(letters)
        out.append("".join(letters))
    return out


def draw_crib_matrix(draws: Sequence[str]) -> list[tuple[int, ...]]:
    return [tuple(AZ_IDX[d[p]] for p in CRIB_POSITIONS) for d in draws]


_RESIDUES: list[list[int]] = [[pos % p for pos in CRIB_POSITIONS] for p in PERIODS]


def matching_rows(rows: Sequence[Sequence[int]], ct_crib: Sequence[int]) -> list[list[int]]:
    """Per crib position i: the row indices k with E_k(crib PT_i) == CT_i (rows are
    crib-restricted, i.e. row[i] = CT letter the row assigns to crib position i's PT)."""
    return [[k for k, row in enumerate(rows) if row[i] == ct_crib[i]] for i in range(N_CRIB)]


def crib_position_rows(sig: bytes, ct_crib: Sequence[int] | None = None) -> dict[str, Any]:
    """Auditable per-position attainability for one crib signature (real CT by default)."""
    rows = signature_rows(sig)
    if ct_crib is None:
        ct_crib = draw_crib_matrix([CT])[0]
    sets = matching_rows(rows, ct_crib)
    return {
        "signature_rows_ct_at_cribs": ["".join(AZ[x] for x in r) for r in rows],
        "per_crib_position": [{"pos": pos, "pt": AZ[CRIB_PT[i]], "ct": AZ[ct_crib[i]],
                               "rows": sets[i]} for i, pos in enumerate(CRIB_POSITIONS)],
    }


def ceilings_python(rows: Sequence[Sequence[int]], ct_crib: Sequence[int]) -> list[int]:
    """Attainable crib ceiling per period p (max over per-residue row choices)."""
    s_rows = matching_rows(rows, ct_crib)
    out = []
    for res in _RESIDUES:
        cnt: dict[tuple[int, int], int] = {}
        for i in range(N_CRIB):
            ri = res[i]
            for k in s_rows[i]:
                key = (ri, k)
                cnt[key] = cnt.get(key, 0) + 1
        best: dict[int, int] = {}
        for (ri, _k), v in cnt.items():
            if v > best.get(ri, 0):
                best[ri] = v
        out.append(sum(best.values()))
    return out


class NumpyCeiling:
    """Vectorized ceiling over all draws at once (outer parallelism = processes)."""

    def __init__(self, draw_mat: Sequence[Sequence[int]]) -> None:
        import numpy as np  # local import: main() caps native threads before this
        self.np = np
        self.draws = np.asarray(draw_mat, dtype=np.int16)  # (D, 24)
        cols, starts = [], []
        for res, p in zip(_RESIDUES, PERIODS):
            starts.append(len(cols))
            for rho in range(p):
                cols.append([1.0 if r == rho else 0.0 for r in res])
        self.onehot = np.asarray(cols, dtype=np.float32).T  # (24, sum p)
        self.starts = np.asarray(starts, dtype=np.intp)

    def __call__(self, rows: Sequence[Sequence[int]]) -> list[list[int]]:
        np = self.np
        e = np.asarray([list(r) for r in rows], dtype=np.int16)          # (m, 24)
        match = (e[None, :, :] == self.draws[:, None, :]).astype(np.float32)  # (D, m, 24)
        counts = match @ self.onehot                                        # (D, m, sum p)
        best = counts.max(axis=1)                                           # (D, sum p)
        agg = np.add.reduceat(best, self.starts, axis=1)                    # (D, 26)
        return np.rint(agg).astype(np.int64).tolist()


def signature_matrix(sig: bytes, draw_mat: Sequence[Sequence[int]], engine: str,
                     np_kernel: NumpyCeiling | None = None) -> list[list[int]]:
    """(draws x periods) ceiling matrix for one crib signature."""
    rows = signature_rows(sig)
    if engine == "numpy":
        assert np_kernel is not None
        return np_kernel(rows)
    return [ceilings_python(rows, d) for d in draw_mat]


def summarize_matrix(x: Sequence[Sequence[int]]) -> dict[str, Any]:
    """Per-period stats of draw 0 vs draws 1.., plus exchangeable z-vectors over all draws."""
    n_draw = len(x)
    n_null = n_draw - 1
    obs = list(x[0])
    null_mean, p_emp = [], []
    z_all = [float("-inf")] * n_draw
    z_disc = [float("-inf")] * n_draw
    for pi, p in enumerate(PERIODS):
        col = [x[j][pi] for j in range(n_draw)]
        null_mean.append(sum(col[1:]) / n_null)
        p_emp.append((1 + sum(1 for v in col[1:] if v >= col[0])) / (n_null + 1))
        mu = sum(col) / n_draw
        sd = (sum((v - mu) ** 2 for v in col) / n_draw) ** 0.5
        for j in range(n_draw):
            z = (col[j] - mu) / sd if sd > 0 else 0.0
            if z > z_all[j]:
                z_all[j] = z
            if p <= DISCRIMINATING_MAX_P and z > z_disc[j]:
                z_disc[j] = z
    best_pi = min(range(len(PERIODS)), key=lambda i: (p_emp[i], -obs[i]))
    return {"obs": obs, "null_mean": [round(v, 3) for v in null_mean],
            "p_emp": [round(v, 5) for v in p_emp], "best_period": PERIODS[best_pi],
            "best_p_emp": p_emp[best_pi], "z_all": z_all, "z_disc": z_disc}


# ── Sweep definition (declared before running) ──────────────────────────────
SWEEP_CC: tuple[int, ...] = tuple(range(20, 71))
SWEEP_H: tuple[int, ...] = (-2, -1, 0, 1, 2)
SWEEP_WRAP: tuple[str, ...] = ("col0_inner", "col0_outer")
SWEEP_VARIANTS: tuple[TableauOptions, ...] = tuple(
    TableauOptions(include_label_col=lab, include_extra_L=el, include_extra_T=et)
    for lab in (True, False) for el in (True, False) for et in (False, True))
SWEEP_LAYOUTS: tuple[str, ...] = LAYOUTS
FOCUS_CC: tuple[int, ...] = (26, 27, 30, 31, 32, 33)
FOCUS_CC_TWO_HALF: tuple[int, ...] = (31, 58, 60, 61, 62, 63, 64)
DEFAULT_NULL = 200
DEFAULT_SEED = 20260927


def sweep_task(task: tuple[str, int, int, str, tuple[int, ...]]) -> dict[str, Any]:
    """Worker: one (layout, tableau variant, cc, wrap) over all pitches and lookups."""
    layout, vi, cc, wrap, hs = task
    opts = SWEEP_VARIANTS[vi]
    tab = build_carved_tableau(opts)
    specs = enumerate_specs(cc, layout)
    counts: Counter = Counter()
    families: dict[str, dict[str, Any]] = {}
    cache: dict[str, dict[str, Any]] = {}
    n_configs = 0
    for h in hs:
        cyl = Cylinder(tab, Geometry(cc=cc, h=h, seam=0, wrap=wrap, layout=layout))
        for spec in specs:
            n_configs += 1
            rows, reasons = split_bijective(build_family(cyl, spec))
            align_tag = spec.align if spec.kind == "H" else spec.kind
            if not rows:
                counts[(layout, spec.kind, align_tag, cc, "NO_BIJECTIVE_ROWS")] += 1
                continue
            dig = family_digest(rows)
            cls = cache.get(dig)
            if cls is None:
                cls = classify_family(rows)
                cache[dig] = cls
            counts[(layout, spec.kind, align_tag, cc, cls["class"])] += 1
            ent = families.get(dig)
            if ent is None:
                ent = {"class": cls, "n_rows": len(rows), "count": 0, "examples": [],
                       "kinds": set(), "cc_values": set(), "layouts": set(),
                       "cc_by_layout": {}, "rejected_rows": reasons}
                if cls["class"] == "NON_ADDITIVE":
                    ent["signature"] = crib_signature(rows)
                    non_add = [r for r in rows if not row_is_additive(r)]
                    ent["signature_non_additive_rows"] = crib_signature(non_add) if non_add \
                        else b""
                families[dig] = ent
            ent["count"] += 1
            ent["kinds"].add(spec.kind)
            ent["cc_values"].add(cc)
            ent["layouts"].add(layout)
            ent["cc_by_layout"].setdefault(layout, set()).add(cc)
            if len(ent["examples"]) < 3:
                ent["examples"].append(f"{opts.tag()}|{layout}|cc={cc}|h={h}|wrap={wrap}|"
                                       f"{spec.key()}")
    return {"counts": counts, "families": families, "n_configs": n_configs}


def k4_task(payload: tuple[list[bytes], list[tuple[int, ...]], str]) -> dict[str, Any]:
    """Worker: evaluate a chunk of crib signatures on all draws."""
    sigs, draw_mat, engine = payload
    kern = NumpyCeiling(draw_mat) if engine == "numpy" else None
    n_draw = len(draw_mat)
    zmax_all = [float("-inf")] * n_draw
    zmax_disc = [float("-inf")] * n_draw
    xmax = [[0] * len(PERIODS) for _ in range(n_draw)]
    summaries = []
    for sig in sigs:
        x = signature_matrix(sig, draw_mat, engine, kern)
        s = summarize_matrix(x)
        for j in range(n_draw):
            if s["z_all"][j] > zmax_all[j]:
                zmax_all[j] = s["z_all"][j]
            if s["z_disc"][j] > zmax_disc[j]:
                zmax_disc[j] = s["z_disc"][j]
            xj, mj = x[j], xmax[j]
            for pi in range(len(PERIODS)):
                if xj[pi] > mj[pi]:
                    mj[pi] = xj[pi]
        summaries.append({"obs": s["obs"], "null_mean": s["null_mean"], "p_emp": s["p_emp"],
                          "best_period": s["best_period"], "best_p_emp": s["best_p_emp"],
                          "z_obs_all": round(s["z_all"][0], 4),
                          "z_obs_disc": round(s["z_disc"][0], 4),
                          "n_rows": len(sig) // N_CRIB})
    return {"summaries": summaries, "zmax_all": zmax_all, "zmax_disc": zmax_disc, "xmax": xmax}


# ── Parallel plumbing (org policy flags) ────────────────────────────────────
def discover_cpus() -> list[int]:
    if hasattr(os, "sched_getaffinity"):
        return sorted(os.sched_getaffinity(0))
    n = getattr(os, "process_cpu_count", os.cpu_count)() or 1
    return list(range(n))


def read_topology() -> dict[str, Any]:
    """Linux CPU topology (graceful elsewhere): SMT sibling map and NUMA nodes."""
    topo: dict[str, Any] = {"cpus": discover_cpus(), "siblings": {}, "numa": {}}
    for cpu in topo["cpus"]:
        path = f"/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list"
        try:
            with open(path, encoding="utf-8") as fh:
                topo["siblings"][cpu] = fh.read().strip()
        except OSError:
            continue
    node_dir = "/sys/devices/system/node"
    try:
        for name in sorted(os.listdir(node_dir)):
            if name.startswith("node") and name[4:].isdigit():
                with open(os.path.join(node_dir, name, "cpulist"), encoding="utf-8") as fh:
                    topo["numa"][name] = fh.read().strip()
    except OSError as exc:
        topo["numa_error"] = str(exc)
    topo["smt_exposed"] = any(("," in v or "-" in v) for v in topo["siblings"].values())
    return topo


def _worker_init(cpu_plan: list[int] | None, counter: Any) -> None:
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    if cpu_plan and hasattr(os, "sched_setaffinity"):
        with counter.get_lock():
            idx = counter.value
            counter.value += 1
        cpu = cpu_plan[idx % len(cpu_plan)]
        try:
            os.sched_setaffinity(0, {cpu})
        except OSError as exc:
            LOG.warning("pinning worker %d to cpu %d failed: %s", idx, cpu, exc)


def make_pool(workers: int, affinity: str) -> Any:
    import multiprocessing as mp
    plan = None
    if affinity == "pin":
        plan = discover_cpus()[:max(1, workers)]
        LOG.info("affinity=pin: worker i -> cpu %s", plan)
    counter = mp.Value("i", 0)
    return mp.Pool(processes=workers, initializer=_worker_init, initargs=(plan, counter))


def _run_pool(func: Any, tasks: Sequence[Any], workers: int, chunksize: int,
              affinity: str, ordered: bool) -> list[Any]:
    if workers <= 1 or len(tasks) <= 1:
        return [func(t) for t in tasks]
    pool = make_pool(min(workers, len(tasks)), affinity)
    try:
        it = (pool.imap if ordered else pool.imap_unordered)(func, tasks,
                                                             chunksize=max(1, chunksize))
        out = list(it)
        pool.close()
    except KeyboardInterrupt:
        pool.terminate()
        raise
    finally:
        pool.join()
    return out


NATIVE_THREAD_VARS = ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS",
                      "NUMEXPR_NUM_THREADS")


def set_native_thread_caps() -> dict[str, str]:
    """Processes are the outer parallel layer, so cap BLAS/OpenMP pools at 1 thread."""
    for var in NATIVE_THREAD_VARS:
        os.environ.setdefault(var, "1")
    return {v: os.environ.get(v, "") for v in NATIVE_THREAD_VARS}


def environment_report(workers: int, affinity: str, engine: str) -> dict[str, Any]:
    flags: list[str] = []
    try:
        with open("/proc/cpuinfo", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("flags"):
                    flags = line.split(":", 1)[1].split()
                    break
    except OSError as exc:
        LOG.debug("no /proc/cpuinfo: %s", exc)
    try:
        import numpy
        np_ver: str | None = numpy.__version__
    except ImportError:
        np_ver = None
    return {"python": platform.python_version(), "numpy": np_ver,
            "platform": platform.platform(), "cpu_flags_count": len(flags),
            "cpu_flags_selected": [f for f in ("avx2", "avx512f", "avx512bw", "popcnt", "bmi2")
                                   if f in flags],
            "workers": workers, "affinity": affinity, "engine": engine,
            "native_threads": {v: os.environ.get(v, "") for v in NATIVE_THREAD_VARS},
            "topology": read_topology()}


def merge_sweep(results: Iterable[dict[str, Any]]) -> dict[str, Any]:
    counts: Counter = Counter()
    families: dict[str, dict[str, Any]] = {}
    n_configs = 0
    for res in results:
        counts.update(res["counts"])
        n_configs += res["n_configs"]
        for dig, ent in res["families"].items():
            cur = families.get(dig)
            if cur is None:
                families[dig] = ent
                continue
            cur["count"] += ent["count"]
            cur["kinds"] |= ent["kinds"]
            cur["cc_values"] |= ent["cc_values"]
            cur["layouts"] |= ent["layouts"]
            for lay, ccs in ent["cc_by_layout"].items():
                cur["cc_by_layout"].setdefault(lay, set()).update(ccs)
            for ex in ent["examples"]:
                if len(cur["examples"]) < 3:
                    cur["examples"].append(ex)
    return {"counts": counts, "families": families, "n_configs": n_configs}


def run_sweep(cc_values: Sequence[int], h_values: Sequence[int], wraps: Sequence[str],
              variant_idx: Sequence[int], workers: int, batch_size: int, affinity: str,
              layouts: Sequence[str] = SWEEP_LAYOUTS) -> dict[str, Any]:
    """Parallel sweep over (layout, variant, cc, wrap) tasks; returns merged family registry."""
    tasks = [(lay, vi, cc, w, tuple(h_values)) for lay in layouts for cc in cc_values
             for vi in variant_idx for w in wraps]
    t0 = time.perf_counter()
    merged = merge_sweep(_run_pool(sweep_task, tasks, workers, batch_size, affinity, False))
    merged["seconds"] = time.perf_counter() - t0
    merged["n_tasks"] = len(tasks)
    return merged


def run_k4(signatures: list[bytes], n_null: int, seed: int, engine: str, workers: int,
           chunk: int, affinity: str, return_draw_max: bool = False) -> dict[str, Any]:
    """Crib ceilings of every signature on the real CT and all null draws.

    return_draw_max (opt-in, H-B): also return the per-draw max ceiling per period
    (draw 0 = real CT) under "draw_max_ceiling"; the default output is unchanged.
    """
    dmat = draw_crib_matrix(make_draws(n_null, seed))
    chunks = [signatures[i:i + chunk] for i in range(0, len(signatures), chunk)]
    t0 = time.perf_counter()
    parts = _run_pool(k4_task, [(c, dmat, engine) for c in chunks], workers, 1, affinity, True)
    n_draw = len(dmat)
    out: dict[str, Any] = {"n_signatures": len(signatures), "n_null": n_null, "seed": seed,
                           "engine": engine, "seconds": time.perf_counter() - t0,
                           "summaries": [s for p in parts for s in p["summaries"]]}
    if not parts:
        return out
    zmax_all = [max(p["zmax_all"][j] for p in parts) for j in range(n_draw)]
    zmax_disc = [max(p["zmax_disc"][j] for p in parts) for j in range(n_draw)]
    xmax = [[max(p["xmax"][j][pi] for p in parts) for pi in range(len(PERIODS))]
            for j in range(n_draw)]
    per_p = []
    for pi, p in enumerate(PERIODS):
        col = [xmax[j][pi] for j in range(n_draw)]
        per_p.append({"period": p, "obs_max_ceiling": col[0],
                      "null_mean_of_max": round(sum(col[1:]) / n_null, 3),
                      "null_max_of_max": max(col[1:]),
                      "p_emp": round((1 + sum(1 for v in col[1:] if v >= col[0])) /
                                     (n_null + 1), 5)})
    out["global"] = {
        "statistic": "max over (crib signature, period) of exchangeable z; p = fraction of "
                     "all draws (real + null) whose max-z >= the real one (search-matched)",
        "z_obs_all_periods": round(zmax_all[0], 4),
        "p_global_all_periods": round(sum(1 for z in zmax_all if z >= zmax_all[0]) / n_draw, 5),
        "z_obs_p_le_7": round(zmax_disc[0], 4),
        "p_global_p_le_7": round(sum(1 for z in zmax_disc if z >= zmax_disc[0]) / n_draw, 5),
        "null_zmax_all_quantiles": _quantiles(zmax_all[1:]),
        "per_period_max_ceiling": per_p,
    }
    if return_draw_max:
        out["draw_max_ceiling"] = xmax
    return out


def _quantiles(v: Sequence[float]) -> dict[str, float]:
    s = sorted(v)
    if not s:
        return {}
    pick = lambda q: round(s[min(len(s) - 1, int(q * len(s)))], 4)  # noqa: E731
    return {"q05": pick(0.05), "q50": pick(0.5), "q95": pick(0.95), "max": round(s[-1], 4)}


# ── Property checks (mirror, see-through, rotation, helical) ────────────────
def family_for(opts: TableauOptions, geo: Geometry, spec: LookupSpec,
               hf_key_rows: bool = False) -> list[tuple[int, ...]]:
    return split_bijective(build_family(Cylinder(build_carved_tableau(opts), geo), spec,
                                        hf_key_rows))[0]


IDEALIZED = TableauOptions(include_label_col=False, include_extra_L=False, include_extra_T=False)


def view_algebra_table(cc: int = 26, layout: str = "row_per_ring") -> list[dict[str, Any]]:
    """Classify the canonical H/ST/V lookups at cc for idealized and as-carved sheets."""
    table = []
    variants = {"idealized_body(no label, no anomalies)": IDEALIZED,
                "as_carved(label + extra L)": TableauOptions(),
                "as_carved(label + extra L + extra T)": TableauOptions(include_extra_T=True)}
    refs = ("header", "first_body") + (("split",) if layout == "two_half" else ())
    specs = [LookupSpec("H", ref, pv, cv, al) for ref in refs
             for pv, cv in H_VIEW_PAIRS for al in ("angle", "index")]
    specs += [LookupSpec("H", "first_body", "OUTSIDE", "INSIDE", "reflect", axis2=0),
              LookupSpec("ST", "", "OUTSIDE", "INSIDE", "reflect", axis2=0),
              LookupSpec("ST", "", "OUTSIDE", "INSIDE", "reflect", axis2=1)]
    specs += [LookupSpec("V", "label", v, v, "helical", k_hel=k) for v in ("OUTSIDE", "INSIDE")
              for k in (0, 1)]
    for vname, opts in variants.items():
        for wrap in SWEEP_WRAP:
            for h in (0, 1):
                cyl = Cylinder(build_carved_tableau(opts),
                               Geometry(cc=cc, h=h, wrap=wrap, layout=layout))
                for spec in specs:
                    rows, reasons = split_bijective(build_family(cyl, spec))
                    cls = classify_family(rows) if rows else {"class": "NO_BIJECTIVE_ROWS"}
                    table.append({"tableau": vname, "layout": layout, "cc": cc, "wrap": wrap,
                                  "h": h, "spec": spec.key(),
                                  "n_bijective_rows": len(rows), "rejected": reasons,
                                  "class": cls["class"], "equivalent": cls.get("equivalent"),
                                  "subclass": cls.get("subclass"), "affine": cls.get("affine"),
                                  "agreement": (cls.get("best_fit") or {}).get("agreement")})
    return table


def property_checks() -> dict[str, Any]:
    """Algebraic expectations from the task, verified (or refuted) in code."""
    g26 = Geometry(cc=26)
    res: dict[str, Any] = {}
    out_f = family_for(IDEALIZED, g26, LookupSpec("H", "first_body", "OUTSIDE", "OUTSIDE"))
    in_f = family_for(IDEALIZED, g26, LookupSpec("H", "first_body", "INSIDE", "INSIDE"))
    res["outside_at_26_class"] = classify_family(out_f).get("equivalent")
    res["inside_at_26_same_view_angle_class"] = classify_family(in_f).get("equivalent")
    res["inside_equals_outside_same_view_angle"] = out_f == in_f
    cross = family_for(IDEALIZED, g26, LookupSpec("H", "first_body", "OUTSIDE", "INSIDE", "index"))
    res["cross_view_index_class"] = classify_family(cross).get("equivalent")
    st = family_for(IDEALIZED, g26, LookupSpec("ST", "", "OUTSIDE", "INSIDE", "reflect", axis2=3))
    ident = tuple(range(26))
    res["see_through_involution"] = bool(st) and all(perm_compose(r, r) == ident for r in st)
    res["see_through_ka_sum_constant_per_row"] = bool(st) and all(
        len({(KA_IDX[AZ[p]] + KA_IDX[AZ[r[p]]]) % 26 for p in range(26)}) == 1 for r in st)
    res["see_through_class"] = classify_family(st).get("equivalent")
    res["see_through_n_distinct_rows"] = len(st)
    seam_ok = all(
        family_for(TableauOptions(), Geometry(cc=cc, seam=s, h=h, layout=lay), spec) ==
        family_for(TableauOptions(), Geometry(cc=cc, seam=0, h=h, layout=lay), spec)
        for lay, ccs in (("row_per_ring", (26, 27, 31)), ("two_half", (31, 60, 62)))
        for cc in ccs for s in (1, 5) for h in (0, 1)
        for spec in (LookupSpec("H", "header", "OUTSIDE", "OUTSIDE", "angle"),
                     LookupSpec("H", "split", "FLOOR", "FLOOR", "index"),
                     LookupSpec("V", "label", "INSIDE", "INSIDE", "helical", k_hel=1)))
    res["seam_rotation_invariant"] = seam_ok
    # Reflections: a seam shift s moves the see-through axis, axis2 -> axis2 - 2s.
    res["reflect_seam_equals_axis_shift"] = all(
        family_for(TableauOptions(), Geometry(cc=cc, seam=s, h=1, layout=lay),
                   LookupSpec(kind, ref, "OUTSIDE", "INSIDE", "reflect", axis2=ax)) ==
        family_for(TableauOptions(), Geometry(cc=cc, seam=0, h=1, layout=lay),
                   LookupSpec(kind, ref, "OUTSIDE", "INSIDE", "reflect", axis2=(ax - 2 * s) % cc))
        for lay, cc in (("row_per_ring", 27), ("two_half", 62)) for s in (1, 4)
        for kind, ref in (("ST", ""), ("H", "header")) for ax in (0, 9))
    base = family_for(IDEALIZED, g26, LookupSpec("H", "header", "OUTSIDE", "OUTSIDE", "angle"))
    res["relative_rotation_is_key_offset_cc26"] = all(
        family_for(IDEALIZED, g26, LookupSpec("H", "header", "OUTSIDE", "OUTSIDE", "angle",
                                              rot=s)) == base for s in range(1, 26))
    hel_ok = True
    for cc in (26, 29, 31):
        for h in (-1, 0, 2):
            for k in (-1, 1, 2):
                a = family_for(TableauOptions(), Geometry(cc=cc, h=h),
                               LookupSpec("V", "label", "INSIDE", "INSIDE", "helical", k_hel=k))
                b = family_for(TableauOptions(), Geometry(cc=cc, h=h - k),
                               LookupSpec("V", "label", "INSIDE", "INSIDE", "helical", k_hel=0))
                hel_ok = hel_ok and a == b
    res["helical_k_equals_pitch_shift"] = hel_ok
    tab_t = build_carved_tableau(TableauOptions(include_extra_T=True))
    res["conflicts_independent_of_pitch_and_seam"] = all(
        conflict_signature(conflict_map(tab_t, cc, layout=lay)) ==
        conflict_signature(conflict_map(tab_t, cc, h=h, seam=s, layout=lay))
        for lay, ccs in (("row_per_ring", (20, 26, 27, 30, 31)), ("two_half", (31, 58, 62)))
        for cc in ccs for h in (-2, 1, 3) for s in (0, 7))
    # Photo layout at Cc = 62: the as-carved sheet has no conflict, and row N's extra L
    # is the visible letter at the header's blank corner (header col 0).
    tab = build_carved_tableau(TableauOptions())
    g62 = Geometry(cc=PHOTO_CC_TWO_HALF, layout="two_half")
    cyl62 = Cylinder(tab, g62)
    corner = cyl62.resolved(cyl62.ring_of[HEADER_ROW], "consistent")[cyl62.start(HEADER_ROW)]
    res["two_half_cc62_as_carved_conflict_free"] = conflict_map(
        tab, PHOTO_CC_TWO_HALF, layout="two_half")["n_conflicts"] == 0
    res["two_half_extra_L_fills_header_corner"] = (
        corner == AZ_IDX["L"] and cyl62.ring_of[HEADER_ROW] == cyl62.ring_of[EXTRA_L_CELL[0]])
    # 14 rings < 26 letters: every vertical / helical read maps two PT letters to one ring.
    res["two_half_vertical_reads_never_bijective"] = all(
        not family_for(opts, Geometry(cc=cc, h=h, layout="two_half"),
                       LookupSpec("V", ref, v, v, "helical", k_hel=k))
        for opts in (TableauOptions(), IDEALIZED) for cc in (31, 62) for h in (0, 1)
        for ref in ("label", "first_body") for v in ("OUTSIDE", "FLOOR") for k in (-1, 0, 2))
    return res


# Boolean property checks that must all hold (they gate --self-test and the full run).
REQUIRED_PROPERTIES: tuple[str, ...] = (
    "inside_equals_outside_same_view_angle", "see_through_involution",
    "see_through_ka_sum_constant_per_row", "seam_rotation_invariant",
    "reflect_seam_equals_axis_shift", "relative_rotation_is_key_offset_cc26",
    "helical_k_equals_pitch_shift", "conflicts_independent_of_pitch_and_seam",
    "two_half_cc62_as_carved_conflict_free", "two_half_extra_L_fills_header_corner",
    "two_half_vertical_reads_never_bijective",
)


def failed_properties(props: dict[str, Any]) -> list[str]:
    """Required property names that are missing or not exactly True."""
    return [k for k in REQUIRED_PROPERTIES if props.get(k) is not True]


def conflict_signature(cmap: dict[str, Any]
                       ) -> list[tuple[int, tuple[int, ...], tuple[int, ...], tuple[str, ...]]]:
    """Conflicts with the (pitch/seam dependent) angle dropped: (ring, rows, cols, letters)."""
    return sorted((c["ring"], tuple(c["rows"]), tuple(c["cols"]), tuple(c["letters"]))
                  for c in cmap["conflicts"])


# ── Standard attack contract ────────────────────────────────────────────────
def attack(ciphertext: str, **params: Any) -> list[tuple[float, str, str]]:
    """Decrypt under NON_ADDITIVE cylinder families (a slice) with crib-optimal periodic rows.

    params: layouts (default both), cc_values (default FOCUS_CC for row_per_ring and
    (62,) for two_half), h_values (default (0,)), wraps, tableau (TableauOptions),
    max_period (default 7), top (default 50).
    Returns [(crib_score, plaintext, method), ...] sorted by score descending.
    """
    from kryptos.kernel.scoring.aggregate import score_candidate

    layouts = params.get("layouts", LAYOUTS)
    default_cc = {"row_per_ring": FOCUS_CC, "two_half": (PHOTO_CC_TWO_HALF,)}
    h_values = params.get("h_values", (0,))
    wraps = params.get("wraps", SWEEP_WRAP)
    opts = params.get("tableau", TableauOptions())
    max_p = int(params.get("max_period", DISCRIMINATING_MAX_P))
    top = int(params.get("top", 50))
    ct_idx = [AZ_IDX[c] for c in ciphertext.upper() if c in AZ_IDX]
    cribs = [(pos, AZ_IDX[ch]) for pos, ch in sorted(CRIB_DICT.items()) if pos < len(ct_idx)]
    tab = build_carved_tableau(opts)
    seen: set[str] = set()
    out: list[tuple[float, str, str]] = []
    geos = [Geometry(cc=cc, h=h, wrap=wrap, layout=lay) for lay in layouts
            for cc in params.get("cc_values", default_cc[lay]) for h in h_values
            for wrap in wraps]
    for geo in geos:
        cc, h, wrap = geo.cc, geo.h, geo.wrap
        cyl = Cylinder(tab, geo)
        for spec in enumerate_specs(cc, geo.layout):
            rows, _ = split_bijective(build_family(cyl, spec))
            if not rows:
                continue
            dig = family_digest(rows)
            if dig in seen:
                continue
            seen.add(dig)
            if classify_family(rows)["class"] != "NON_ADDITIVE":
                continue
            invs = [perm_inverse(r) for r in rows]
            for p in range(1, max_p + 1):
                choice = []
                for rho in range(p):
                    sc = [sum(1 for pos, pt in cribs
                              if pos % p == rho and r[pt] == ct_idx[pos]) for r in rows]
                    choice.append(max(range(len(rows)), key=sc.__getitem__))
                pt_text = "".join(AZ[invs[choice[i % p]][c]] for i, c in enumerate(ct_idx))
                sb = score_candidate(pt_text)
                out.append((float(sb.crib_score), pt_text,
                            f"cylinder {opts.tag()} {geo.layout} cc={cc} h={h} "
                            f"wrap={wrap} {spec.key()} p={p} rows={choice}"))
    out.sort(key=lambda x: -x[0])
    return out[:top]


# ── Self-test ───────────────────────────────────────────────────────────────
def self_test() -> dict[str, Any]:
    """Fast correctness gate: sources, K1/K2 through the cylinder, algebra, null repro."""
    report: dict[str, Any] = {}
    src = tableau_source_report()
    built_l = tableau_as_strings(build_carved_tableau(TableauOptions()))
    built_lt = tableau_as_strings(build_carved_tableau(TableauOptions(include_extra_T=True)))
    overlay = load_repo_transcription("scripts/tableau/e_tableau_overlay.py", "TABLEAU_ROWS_RAW")
    recon = load_repo_transcription("scripts/grille/e_grille_08_reconstruction.py",
                                    "TABLEAU_ROWS")
    report["tableau_matches_e_tableau_overlay(L only)"] = overlay == built_l
    report["tableau_matches_e_grille_08_reconstruction(L+T)"] = recon == built_lt
    report["extra_L_sources"] = src["extra_L_sources"]
    report["extra_T_sources"] = src["extra_T_sources"]
    report["anomaly_registry"] = src.get("anomaly_registry")
    gate = known_answer_gate()
    report["known_answer_gate"] = gate
    two_half = two_half_known_answer()
    report["two_half_known_answer"] = two_half
    report["properties"] = property_checks()
    report["failed_properties"] = failed_properties(report["properties"])
    d1, d2 = make_draws(5, DEFAULT_SEED), make_draws(5, DEFAULT_SEED)
    report["null_reproducible"] = d1 == d2 and d1[0] == CT and sorted(d1[3]) == sorted(CT)
    report["hb_key_row_flag"] = hb_self_checks()
    report["passed"] = bool(report["tableau_matches_e_tableau_overlay(L only)"]
                            and report["tableau_matches_e_grille_08_reconstruction(L+T)"]
                            and gate["passed"] and two_half["passed"]
                            and not report["failed_properties"]
                            and report["null_reproducible"]
                            and report["hb_key_row_flag"]["passed"])
    return report


# ── Benchmark ───────────────────────────────────────────────────────────────
def benchmark(args: argparse.Namespace) -> dict[str, Any]:
    """Time family build+classify and both K4 ceiling engines; sweep at several worker counts."""
    out: dict[str, Any] = {}
    t0 = time.perf_counter()
    r = sweep_task(("row_per_ring", 0, 27, "col0_inner", (0, 1)))
    dt = time.perf_counter() - t0
    out["build_classify_configs_per_s_1proc"] = round(r["n_configs"] / dt, 1)
    sigs = [ent["signature"] for ent in r["families"].values() if "signature" in ent][:40]
    dmat = draw_crib_matrix(make_draws(args.null_shuffles, args.seed))
    t0 = time.perf_counter()
    py = [signature_matrix(s, dmat, "python") for s in sigs]
    t_py = time.perf_counter() - t0
    out["k4_n_signatures_timed"] = len(sigs)
    out["k4_python_signatures_per_s"] = round(len(sigs) / t_py, 2) if sigs and t_py else None
    try:
        kern = NumpyCeiling(dmat)
        t0 = time.perf_counter()
        nm = [signature_matrix(s, dmat, "numpy", kern) for s in sigs]
        t_np = time.perf_counter() - t0
        out["k4_numpy_signatures_per_s"] = round(len(sigs) / t_np, 2) if sigs and t_np else None
        out["k4_engines_agree"] = py == nm
    except ImportError as exc:
        out["k4_numpy_signatures_per_s"] = None
        out["numpy_error"] = str(exc)
    avail = len(discover_cpus())
    grid = sorted({w for w in (1, 14, 20, 28, args.workers) if 1 <= w <= avail})
    timing: dict[int, list[float]] = {}
    for w in grid:
        for _rep in range(2):
            res = run_sweep(tuple(range(24, 40)), (0, 1), SWEEP_WRAP, (0, 4), w,
                            args.batch_size, "none" if args.affinity == "auto" else args.affinity)
            timing.setdefault(w, []).append(round(res["seconds"], 3))
    out["sweep_slice(cc24-39,h0-1,2 variants)_seconds_by_workers"] = timing
    return out


# ── H-B: header / footer rings as selectable key rows (opt-in) ─────────────
# Pre-registration: the module docstring (H-B PRE-REGISTRATION) and HB_PREREG below,
# written before the first real-K4 H-B run. Nothing here runs unless --hf-key-rows.
RESULTS_PATH_HB = os.path.join(_ROOT, "results", f"{SCRIPT_ID}_hb.json")
HB_LAYOUT = "two_half"
HB_PRIMARY_CC = PHOTO_CC_TWO_HALF              # 62: the photo-consistent cell
HB_SIDE_CC: tuple[int, ...] = (26, 31, 63)
HB_CC: tuple[int, ...] = (HB_PRIMARY_CC,) + HB_SIDE_CC
HB_H: tuple[int, ...] = SWEEP_H
HB_WRAP: tuple[str, ...] = SWEEP_WRAP
HB_VARIANTS: tuple[TableauOptions, ...] = SWEEP_VARIANTS
HB_SURVIVOR_MAX_P = DISCRIMINATING_MAX_P       # 7
HB_QUADGRAM_MIN = -5.40
HB_MIN_CHARS = 20
HB_MIN_RUN = 4
HB_ENUM_CAP = 4096
HB_TOP = 20
HB_DETAIL_CAP = 50                              # survivors reported in full per cell
HB_PREREG: dict[str, Any] = {
    "written": "2026-09-27, before the first real-K4 H-B run (module docstring)",
    "flag": "--hf-key-rows (default OFF; OFF output unchanged)",
    "layout": HB_LAYOUT, "half_offset": DEFAULT_HALF_OFFSET,
    "primary_cell_cc": HB_PRIMARY_CC, "side_cells_cc": list(HB_SIDE_CC),
    "h": list(HB_H), "wraps": list(HB_WRAP),
    "tableau_variants": [o.tag() for o in HB_VARIANTS],
    "lookups": "every enumerate_specs(cc, 'two_half') lookup (88 + 5*cc per geometry)",
    "key_rows": "26 body rows + header (row0) + footer (row27) for H and ST lookups; V keys "
                "are angles and are unchanged",
    "family": "distinct bijective row maps of one config; ADDITIVE and NON_ADDITIVE both enter",
    "statistic": "per family: exact-crib direct-frame periodic ceiling, p = 1..26 (sum over "
                 "residues mod p of the best single row's crib matches)",
    "survivor_rule": "a family whose ceiling is 24/24 at some p",
    "null": {"shuffles": DEFAULT_NULL, "seed": DEFAULT_SEED, "draws": "make_draws (draw 0 = "
             "real CT, 1..n letter-preserving shuffles)", "global_statistic": "rank of the "
             "real max exchangeable z over (signature, p) among all draws (search-matched)",
             "role": "ranks near-misses only; never gates the verdict"},
    "verdict_rule": {
        "CLOSED": "every family's ceiling < 24 at every p = 1..26 (per cell)",
        "SURVIVOR_P_LE_7": "some family reaches 24/24 at p <= 7: report row sequence, "
                           "completed plaintext and the language gate",
        "NOT_CLOSED_UNDERDETERMINED": "24/24 only at p >= 8: same report",
        "language_gate": {"min_mean_quadgram_log10": HB_QUADGRAM_MIN,
                          "min_determined_noncrib_chars": HB_MIN_CHARS,
                          "min_run_length": HB_MIN_RUN,
                          "determined": "position whose residue class mod p holds a crib",
                          "tie_enumeration_cap": HB_ENUM_CAP,
                          "pass_means": "PROMOTED to red-team, never 'solved'"},
    },
}
# What "OFF output unchanged" (HB_PREREG["flag"]) covers, stated precisely after the run.
HB_OFF_OUTPUT_SCOPE: dict[str, str] = {
    "full_run_artifact": "a flag-OFF full run reproduces results/<id>.json on every field "
                         "except run_utc, environment, runtime / seconds and the 'examples' "
                         "strings; those come from imap_unordered completion order in the "
                         "committed sweep (pre-existing; H-B does not touch that path)",
    "self_test": "NOT unchanged: --self-test output gains the hb_key_row_flag block and its "
                 "top-level 'passed' also requires that block (by design)",
}
# Reporting-only changes made after the first real-K4 H-B run (verdict inputs untouched).
HB_POST_RUN_ADDITIONS: tuple[str, ...] = (
    "builder, after run 1: cells[*].max_z_drivers and the in_off_family_set flag on reported "
    "signatures; run 2 vs run 1: 0 differences on shared fields",
    "fixer round 1: change_accounting[*].ceiling_delta union-bound fields and bound_scope; "
    "gate hf_split_angle_identity_split_reflect_not; the language gate compares the "
    "unrounded mean (no survivors, so no artifact number moved)",
    "fixer round 2: model_conventions (same-u tie-break rule + collision census), "
    "tiebreak_sensitivity (reversed tie-break rebuild), off_output_scope, this list",
)

_QUADGRAMS: Any = None


def _quadgram_scorer() -> Any:
    global _QUADGRAMS
    if _QUADGRAMS is None:
        from kryptos.kernel.scoring.ngram import NgramScorer
        _QUADGRAMS = NgramScorer.from_file(os.path.join(_ROOT, "data", "english_quadgrams.json"))
    return _QUADGRAMS


def quadgram_run_score(plaintext: str, crib_positions: Sequence[int]) -> dict[str, Any]:
    """Mean quadgram log10 over maximal runs (>= HB_MIN_RUN) of determined non-crib letters.

    Same rule as e_typo_matrix_transposition_01.quadgram_run_score: '?' (undetermined)
    and crib positions break runs; total log10 / number of quadgrams; unseen = floor.
    "mean" is UNROUNDED (as in the typo engine), so the gate compares the exact value;
    round only when reporting.
    """
    cset = set(crib_positions)
    runs: list[tuple[int, int]] = []
    start: int | None = None
    for i in range(len(plaintext) + 1):
        ok = i < len(plaintext) and i not in cset and "A" <= plaintext[i] <= "Z"
        if ok and start is None:
            start = i
        elif not ok and start is not None:
            if i - start >= HB_MIN_RUN:
                runs.append((start, i))
            start = None
    sc = _quadgram_scorer()
    total, n_q, n_chars = 0.0, 0, 0
    for a, b in runs:
        seg = plaintext[a:b]
        n_chars += b - a
        for i in range(len(seg) - 3):
            total += sc.log_probs.get(seg[i:i + 4], sc._floor)
            n_q += 1
    return {"mean": (total / n_q) if n_q else None, "n_chars": n_chars,
            "n_quadgrams": n_q, "runs": runs}


def language_gate(plaintext: str, crib_positions: Sequence[int] = CRIB_POSITIONS
                  ) -> tuple[bool, str, dict[str, Any]]:
    """PRE-REGISTERED H-B language gate: >= 20 determined non-crib chars in runs >= 4 and
    mean quadgram log10 >= -5.40. A pass means PROMOTED to red-team, never solved.
    The comparison uses the unrounded mean (typo-engine rule); notes show 4 decimals."""
    sc = quadgram_run_score(plaintext, crib_positions)
    if sc["n_chars"] < HB_MIN_CHARS:
        return False, f"only {sc['n_chars']} determined non-crib chars (< {HB_MIN_CHARS})", sc
    if sc["mean"] is None or sc["mean"] < HB_QUADGRAM_MIN:
        shown = "None" if sc["mean"] is None else f"{sc['mean']:.4f}"
        return False, f"mean quadgram {shown} < {HB_QUADGRAM_MIN}", sc
    return True, f"mean quadgram {sc['mean']:.4f} over {sc['n_chars']} chars", sc


def rows_with_ids(fam: FamilyRows) -> tuple[list[tuple[int, ...]], list[list[str]]]:
    """Distinct bijective rows (sorted, as split_bijective) with the ids producing each."""
    by_row: dict[tuple[int, ...], list[str]] = {}
    for rid, row in zip(fam.ids, fam.rows):
        if is_bijective(row):
            by_row.setdefault(row, []).append(rid)
    rows = sorted(by_row)
    return rows, [by_row[r] for r in rows]


def periodic_solutions(rows: Sequence[Sequence[int]], ids: Sequence[Sequence[str]],
                       ciphertext: str, p: int, cap: int = HB_ENUM_CAP) -> dict[str, Any]:
    """Exact-crib periodic row sequences of period p that reach the ceiling, decrypted.

    rows are FULL row maps (PT letter -> CT letter). Residue classes without a crib are
    free (plaintext '?'). Ties are enumerated up to `cap` sequences; each candidate is
    scored by the pre-registered language gate; the best 3 are returned.
    """
    ct = [AZ_IDX[c] for c in ciphertext]
    classes: dict[int, list[int]] = {}
    for pos in CRIB_POSITIONS:
        classes.setdefault(pos % p, []).append(pos)
    ties: dict[int, list[int]] = {}
    ceiling = 0
    for r, poss in sorted(classes.items()):
        cnt = [sum(1 for pos in poss if row[AZ_IDX[CRIB_DICT[pos]]] == ct[pos]) for row in rows]
        best = max(cnt)
        ceiling += best
        ties[r] = [k for k, v in enumerate(cnt) if v == best]
    n_seq = 1
    for r in ties:
        n_seq *= len(ties[r])
    out: dict[str, Any] = {"period": p, "ceiling": ceiling, "n_tied_sequences": n_seq,
                           "n_free_residues": p - len(classes), "candidates": []}
    if ceiling < N_CRIB:
        return out
    invs = [perm_inverse(r) for r in rows]
    residues = sorted(ties)
    scored: list[tuple[float, dict[str, Any]]] = []
    for combo in itertools.islice(itertools.product(*(ties[r] for r in residues)), cap):
        choice = dict(zip(residues, combo))
        pt = "".join(AZ[invs[choice[i % p]][c]] if (i % p) in choice else "?"
                     for i, c in enumerate(ct))
        ok, why, sc = language_gate(pt)
        mean = sc["mean"]
        scored.append((-99.0 if mean is None else mean, {
            "row_sequence": [ids[choice[r]] if r in choice else "free" for r in range(p)],
            "plaintext": pt, "language_pass": ok, "language_note": why,
            "quadgram_mean": None if mean is None else round(mean, 4),
            "n_determined_noncrib_chars": sc["n_chars"],
            "uses_header_or_footer": any(set(ids[choice[r]]) & set(HF_ROW_IDS)
                                         for r in choice)}))
    scored.sort(key=lambda mc: (not mc[1]["language_pass"], -mc[0]))   # unrounded mean
    cands = [c for _m, c in scored]
    out["n_enumerated"] = len(cands)
    out["truncated"] = n_seq > cap
    out["n_language_pass"] = sum(1 for c in cands if c["language_pass"])
    out["candidates"] = cands[:3]
    return out


def _lookup_tag(spec: LookupSpec) -> str:
    return f"H:{spec.align}" if spec.kind == "H" else spec.kind


def _crib_matches(row: Sequence[int], ct_crib: Sequence[int]) -> int:
    """Crib positions a FULL row map satisfies (E(PT_i) == CT_i)."""
    return sum(1 for i in range(N_CRIB) if row[CRIB_PT[i]] == ct_crib[i])


def _cfg_key(cfg: tuple[int, int, int, str, LookupSpec]) -> tuple[Any, ...]:
    vi, cc, h, wrap, spec = cfg
    return (cc, vi, h, wrap, spec.key())


def _cfg_str(cfg: tuple[int, int, int, str, LookupSpec]) -> str:
    vi, cc, h, wrap, spec = cfg
    return f"{HB_VARIANTS[vi].tag()}|{HB_LAYOUT}|cc={cc}|h={h}|wrap={wrap}|{spec.key()}"


def _hb_register(reg: dict[str, dict[str, Any]], dig: str, cls: dict[str, Any],
                 rows: list[tuple[int, ...]], cfg: tuple[int, int, int, str, LookupSpec],
                 look: str) -> dict[str, Any]:
    ent = reg.get(dig)
    if ent is None:
        ent = reg[dig] = {"class": cls, "n_rows": len(rows), "count": 0,
                          "signature": crib_signature(rows), "cc": set(), "lookups": set(),
                          "examples": [], "example_cfg": cfg, "n_configs_changed": 0}
    ent["count"] += 1
    ent["cc"].add(cfg[1])
    ent["lookups"].add(look)
    if len(ent["examples"]) < 3:
        ent["examples"].append(_cfg_str(cfg))
    return ent


def hb_task(task: tuple[int, int, str, tuple[int, ...]]) -> dict[str, Any]:
    """Worker: one (tableau variant, cc, wrap) of the H-B universe, all pitches and lookups.

    Every config is built twice: key rows OFF (26 body rows, the committed model) and ON
    (+ header + footer). Returns both family registries, the OFF -> ON change pairs and
    the rows the header / footer add.
    """
    vi, cc, wrap, hs = task
    tab = build_carved_tableau(HB_VARIANTS[vi])
    real = draw_crib_matrix([CT])[0]
    counts: Counter = Counter()
    fams: dict[str, dict[str, dict[str, Any]]] = {"off": {}, "on": {}}
    pairs: dict[tuple[str, str], dict[str, Any]] = {}
    added: dict[tuple[int, ...], dict[str, Any]] = {}
    cache: dict[str, dict[str, Any]] = {}
    for h in hs:
        cyl = Cylinder(tab, Geometry(cc=cc, h=h, seam=0, wrap=wrap, layout=HB_LAYOUT))
        for spec in enumerate_specs(cc, HB_LAYOUT):
            look = _lookup_tag(spec)
            cfg = (vi, cc, h, wrap, spec)
            fam_on = build_family(cyl, spec, hf_key_rows=True)
            rows_off = split_bijective(build_family(cyl, spec))[0]
            rows_on = split_bijective(fam_on)[0]
            off_set = set(rows_off)
            if not off_set <= set(rows_on):
                raise AssertionError(f"H-B: body rows changed with the flag ON at {_cfg_str(cfg)}")
            counts[(cc, look, "configs")] += 1
            for rid, row in zip(fam_on.ids, fam_on.rows):
                if rid in HF_ROW_IDS:
                    state = ("non_bijective" if not is_bijective(row) else
                             "duplicates_body_row" if row in off_set else "new_row")
                    counts[(cc, look, f"{rid}:{state}")] += 1
            digs: dict[str, str | None] = {}
            for side, rows in (("off", rows_off), ("on", rows_on)):
                if not rows:
                    counts[(cc, look, f"{side}:NO_BIJECTIVE_ROWS")] += 1
                    digs[side] = None
                    continue
                dig = family_digest(rows)
                cls = cache.get(dig)
                if cls is None:
                    cls = cache[dig] = classify_family(rows)
                counts[(cc, look, f"{side}:{cls['class']}")] += 1
                digs[side] = dig
                _hb_register(fams[side], dig, cls, rows, cfg, look)
            if rows_on == rows_off:
                continue
            counts[(cc, look, "changed")] += 1
            don = digs["on"]
            assert don is not None
            fams["on"][don]["n_configs_changed"] += 1
            new_rows = sorted(set(rows_on) - off_set)
            key = (digs["off"] or "", don)
            pe = pairs.get(key)
            if pe is None:
                doff = digs["off"]
                pe = pairs[key] = {
                    "class_off": fams["off"][doff]["class"]["class"] if doff else
                    "NO_BIJECTIVE_ROWS",
                    "class_on": fams["on"][don]["class"]["class"],
                    "sig_off": fams["off"][doff]["signature"] if doff else b"",
                    "sig_on": fams["on"][don]["signature"],
                    "sig_added": crib_signature(new_rows), "n_added": len(new_rows),
                    "cc": set(), "lookups": set(), "count": 0, "example": _cfg_str(cfg)}
            pe["count"] += 1
            pe["cc"].add(cc)
            pe["lookups"].add(look)
            for row in new_rows:
                a = added.get(row)
                if a is None:
                    rc = classify_family([row])
                    a = added[row] = {
                        "crib_matches_real_ct": _crib_matches(row, real),
                        "row_class": rc.get("equivalent") or f"NON_ADDITIVE:{rc.get('subclass')}",
                        "ids": set(), "cc": set(), "lookups": set(), "count": 0}
                a["ids"].update(i for i, r in zip(fam_on.ids, fam_on.rows)
                                if r == row and i in HF_ROW_IDS)
                a["cc"].add(cc)
                a["lookups"].add(look)
                a["count"] += 1
    return {"counts": counts, "fams": fams, "pairs": pairs, "added": added}


def merge_hb(parts: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Merge hb_task outputs (in task order, so examples are deterministic)."""
    counts: Counter = Counter()
    fams: dict[str, dict[str, dict[str, Any]]] = {"off": {}, "on": {}}
    pairs: dict[tuple[str, str], dict[str, Any]] = {}
    added: dict[tuple[int, ...], dict[str, Any]] = {}
    for part in parts:
        counts.update(part["counts"])
        for side in ("off", "on"):
            for dig, ent in part["fams"][side].items():
                cur = fams[side].get(dig)
                if cur is None:
                    fams[side][dig] = ent
                    continue
                cur["count"] += ent["count"]
                cur["n_configs_changed"] += ent["n_configs_changed"]
                cur["cc"] |= ent["cc"]
                cur["lookups"] |= ent["lookups"]
                cur["examples"] = (cur["examples"] + ent["examples"])[:3]
                if _cfg_key(ent["example_cfg"]) < _cfg_key(cur["example_cfg"]):
                    cur["example_cfg"] = ent["example_cfg"]
        for key, pe in part["pairs"].items():
            cur = pairs.get(key)
            if cur is None:
                pairs[key] = pe
                continue
            cur["count"] += pe["count"]
            cur["cc"] |= pe["cc"]
            cur["lookups"] |= pe["lookups"]
        for row, a in part["added"].items():
            cur = added.get(row)
            if cur is None:
                added[row] = a
                continue
            cur["count"] += a["count"]
            for f in ("ids", "cc", "lookups"):
                cur[f] |= a[f]
    return {"counts": counts, "fams": fams, "pairs": pairs, "added": added}


def _hb_family_record(dig: str, ent: dict[str, Any]) -> dict[str, Any]:
    cls = {k: v for k, v in ent["class"].items() if k != "best_fit"}
    if "best_fit" in ent["class"]:
        bf = ent["class"]["best_fit"]
        cls["best_fit"] = {k: bf[k] for k in ("pa", "ca", "sign", "agreement", "n_breaking")}
    return {"id": dig, "n_rows": ent["n_rows"], "n_configs": ent["count"],
            "n_configs_where_hf_changed_family": ent["n_configs_changed"],
            "cc": sorted(ent["cc"]), "lookups": sorted(ent["lookups"]),
            "examples": ent["examples"], "class": cls}


def _residue_best(rows: Sequence[bytes], ct_crib: Sequence[int], p: int) -> list[int]:
    """Best single-row crib matches per residue class mod p (crib-restricted rows)."""
    res = _RESIDUES[PERIODS.index(p)]
    best = [0] * p
    for row in rows:
        cnt = [0] * p
        for i in range(N_CRIB):
            if row[i] == ct_crib[i]:
                cnt[res[i]] += 1
        best = [max(a, b) for a, b in zip(best, cnt)]
    return best


def hb_change_accounting(cc: int, merged: dict[str, Any],
                         real: Sequence[int]) -> dict[str, Any]:
    """How many configs / families change when the header and footer become key rows, and
    why: per-residue identity delta = sum_r max(0, best_added_r - best_off_r), which is
    bounded, PER CHANGE PAIR, by the union of crib positions matched by ALL the rows that
    pair adds. That union can exceed the best SINGLE added row's matches
    (max_added_row_crib_matches_real_ct), so the single-row figure is not the bound; the
    cell-level bound is max_added_rows_union_crib_matches_over_pairs."""
    counts = merged["counts"]
    looks = sorted({lk for (c, lk, _w) in counts if c == cc})
    by_look = {lk: {w: n for (c, l2, w), n in sorted(counts.items()) if c == cc and l2 == lk}
               for lk in looks}
    tot: Counter = Counter()
    for d in by_look.values():
        tot.update(d)
    off_digs = {d for d, e in merged["fams"]["off"].items() if cc in e["cc"]}
    on_digs = {d for d, e in merged["fams"]["on"].items() if cc in e["cc"]}
    pairs = {k: v for k, v in merged["pairs"].items() if cc in v["cc"]}
    transitions = Counter(f"{v['class_off']} -> {v['class_on']}" for v in pairs.values())
    n_pos_any = n_pos_le7 = 0
    max_delta = [0] * len(PERIODS)
    identity_ok = bound_ok = True
    max_union = max_union_pos = 0
    worst: list[dict[str, Any]] = []
    for (doff, don), pe in pairs.items():
        off_rows = signature_rows(pe["sig_off"]) if pe["sig_off"] else []
        on_rows = signature_rows(pe["sig_on"])
        add_rows = signature_rows(pe["sig_added"])
        c_off = ceilings_python(off_rows, real) if off_rows else [0] * len(PERIODS)
        c_on = ceilings_python(on_rows, real)
        union = sum(1 for i in range(N_CRIB) if any(r[i] == real[i] for r in add_rows))
        delta = [b - a for a, b in zip(c_off, c_on)]
        max_union = max(max_union, union)
        if any(delta):
            max_union_pos = max(max_union_pos, union)
        for pi, p in enumerate(PERIODS):
            b_off = _residue_best(off_rows, real, p)
            b_add = _residue_best(add_rows, real, p)
            identity_ok &= delta[pi] == sum(max(0, x - y) for x, y in zip(b_add, b_off))
            bound_ok &= 0 <= delta[pi] <= union
            max_delta[pi] = max(max_delta[pi], delta[pi])
        if any(delta):
            n_pos_any += 1
            if any(delta[:HB_SURVIVOR_MAX_P]):
                n_pos_le7 += 1
            worst.append({"off": doff or None, "on": don, "example": pe["example"],
                          "class_off": pe["class_off"], "class_on": pe["class_on"],
                          "ceiling_off": c_off, "ceiling_on": c_on, "delta": delta,
                          "added_rows_union_crib_matches": union})
    worst.sort(key=lambda w: (-max(w["delta"][:HB_SURVIVOR_MAX_P]), -max(w["delta"]),
                              w["example"]))
    added = {r: a for r, a in merged["added"].items() if cc in a["cc"]}
    return {
        "configs": tot["configs"],
        "configs_changed": tot["changed"],
        "configs_changed_by_lookup": {lk: d.get("changed", 0) for lk, d in by_look.items()},
        "hf_row_states_by_lookup": {lk: {w: n for w, n in d.items() if w.startswith("row")}
                                    for lk, d in by_look.items()},
        "off_config_classes": {w[4:]: n for w, n in sorted(tot.items()) if w.startswith("off:")},
        "on_config_classes": {w[3:]: n for w, n in sorted(tot.items()) if w.startswith("on:")},
        "n_distinct_families_off": len(off_digs), "n_distinct_families_on": len(on_digs),
        "n_on_families_not_in_off": len(on_digs - off_digs),
        "n_distinct_change_pairs": len(pairs),
        "class_transitions(distinct pairs)": dict(sorted(transitions.items())),
        "n_distinct_added_rows": len(added),
        "added_row_classes": dict(sorted(Counter(a["row_class"] for a in added.values()).items())),
        "added_row_ids": dict(sorted(Counter("+".join(sorted(a["ids"]))
                                             for a in added.values()).items())),
        "added_row_crib_matches_real_ct_hist": dict(sorted(Counter(
            a["crib_matches_real_ct"] for a in added.values()).items())),
        "max_added_row_crib_matches_real_ct": max(
            (a["crib_matches_real_ct"] for a in added.values()), default=0),
        "ceiling_delta": {
            "n_pairs_with_delta_gt0_any_p": n_pos_any,
            "n_pairs_with_delta_gt0_p_le_7": n_pos_le7,
            "max_delta_per_period": max_delta,
            "identity_delta_eq_sum_r_max0(best_added_r - best_off_r)": identity_ok,
            "bound_delta_le_crib_positions_matched_by_added_rows": bound_ok,
            "bound_scope": "per change pair: delta <= union of crib positions matched by "
                           "all rows the pair adds (not the best single added row)",
            "max_added_rows_union_crib_matches_over_pairs": max_union,
            "max_added_rows_union_crib_matches_over_pairs_with_delta_gt0": max_union_pos,
            "top_changes": worst[:10],
        },
    }


def hb_verdict(max_ceiling: Sequence[int]) -> str:
    """The pre-registered per-cell verdict rule applied to a per-period max ceiling."""
    if max(max_ceiling) < N_CRIB:
        return "CLOSED"
    if max(max_ceiling[:HB_SURVIVOR_MAX_P]) >= N_CRIB:
        return "SURVIVOR_P_LE_7"
    return "NOT_CLOSED_UNDERDETERMINED"


def hb_tiebreak_task(task: tuple[int, int, str, tuple[int, ...]]) -> dict[str, Any]:
    """Sensitivity worker (reporting only, added after the H-B run): rebuild one (variant,
    cc, wrap) with the default and the reversed same-u tie-break (SAME_U_ORDERS), flag OFF
    and ON; count configs whose bijective rows change; register both family sets."""
    vi, cc, wrap, hs = task
    tab = build_carved_tableau(HB_VARIANTS[vi])
    counts: Counter = Counter()
    fams: dict[str, dict[str, dict[str, bytes]]] = {
        o: {"off": {}, "on": {}} for o in SAME_U_ORDERS}
    for h in hs:
        geo = Geometry(cc=cc, h=h, seam=0, wrap=wrap, layout=HB_LAYOUT)
        cyls = {o: Cylinder(tab, geo, same_u_order=o) for o in SAME_U_ORDERS}
        for spec in enumerate_specs(cc, HB_LAYOUT):
            for side, hf in (("off", False), ("on", True)):
                rows = {o: split_bijective(build_family(c, spec, hf))[0]
                        for o, c in cyls.items()}
                counts[side, "configs"] += 1
                if rows[SAME_U_ORDERS[0]] != rows[SAME_U_ORDERS[1]]:
                    counts[side, "changed"] += 1
                    counts[side, f"changed:{_lookup_tag(spec)}"] += 1
                for o, rs in rows.items():
                    if rs:
                        dig = family_digest(rs)
                        if dig not in fams[o][side]:
                            fams[o][side][dig] = crib_signature(rs)
    return {"cc": cc, "counts": counts, "fams": fams}


def hb_tiebreak_sensitivity(merged: dict[str, Any], parts: Sequence[dict[str, Any]],
                            ccs: Sequence[int], real: Sequence[int]) -> dict[str, Any]:
    """Per cell: does the arbitrary same-u tie-break move any family, ceiling or verdict?
    Also checks that the default-order rebuild reproduces the main sweep's family sets."""
    ref_o, alt_o = SAME_U_ORDERS

    def col_max(sigs: Iterable[bytes]) -> list[int]:
        obs = [ceilings_python(signature_rows(s), real) for s in sigs]
        return [max((o[pi] for o in obs), default=0) for pi in range(len(PERIODS))]

    per_cc: dict[int, Any] = {}
    for cc in ccs:
        mine = [p for p in parts if p["cc"] == cc]
        counts: Counter = Counter()
        for p in mine:
            counts.update(p["counts"])
        cell: dict[str, Any] = {}
        for side in ("off", "on"):
            got = {o: {d: s for p in mine for d, s in p["fams"][o][side].items()}
                   for o in SAME_U_ORDERS}
            main = {d for d, e in merged["fams"][side].items() if cc in e["cc"]}
            mx = {o: col_max(set(got[o].values())) for o in SAME_U_ORDERS}
            cell[side] = {
                "n_configs": counts[side, "configs"],
                "n_configs_whose_family_changes": counts[side, "changed"],
                "changed_by_lookup": {k[1].split(":", 1)[1]: n for k, n in sorted(counts.items())
                                      if k[0] == side and k[1].startswith("changed:")},
                "default_rebuild_equals_main_sweep": set(got[ref_o]) == main,
                f"n_families_{ref_o}": len(got[ref_o]), f"n_families_{alt_o}": len(got[alt_o]),
                f"n_families_only_{ref_o}": len(set(got[ref_o]) - set(got[alt_o])),
                f"n_families_only_{alt_o}": len(set(got[alt_o]) - set(got[ref_o])),
                f"max_ceiling_per_period_{ref_o}": mx[ref_o],
                f"max_ceiling_per_period_{alt_o}": mx[alt_o],
                "max_ceilings_equal": mx[ref_o] == mx[alt_o],
                f"verdict_rule_{ref_o}": hb_verdict(mx[ref_o]),
                f"verdict_rule_{alt_o}": hb_verdict(mx[alt_o]),
            }
        per_cc[cc] = cell
    return {
        "label": "[INTERNAL RESULT] reporting only (added after the H-B run; the "
                 "pre-registered numbers use the default and are unchanged)",
        "default": ref_o, "alternative": alt_o,
        "per_cc": per_cc,
        "verdict_invariant_all_cells": all(
            c["on"][f"verdict_rule_{ref_o}"] == c["on"][f"verdict_rule_{alt_o}"]
            for c in per_cc.values()),
        "max_ceilings_invariant_all_cells": all(
            c[s]["max_ceilings_equal"] for c in per_cc.values() for s in ("off", "on")),
        "default_rebuild_equals_main_sweep_all_cells": all(
            c[s]["default_rebuild_equals_main_sweep"] for c in per_cc.values()
            for s in ("off", "on")),
    }


def hb_cell(cc: int, merged: dict[str, Any], n_null: int, seed: int, engine: str,
            workers: int, chunk: int, affinity: str, real: Sequence[int]) -> dict[str, Any]:
    """Pre-registered H-B test for one Cc cell: ceilings of every ON family, survivors,
    null, verdict."""
    on = {d: e for d, e in merged["fams"]["on"].items() if cc in e["cc"]}
    off = {d: e for d, e in merged["fams"]["off"].items() if cc in e["cc"]}
    sig_to: dict[bytes, list[str]] = {}
    for d, e in on.items():
        sig_to.setdefault(e["signature"], []).append(d)
    sigs = sorted(sig_to)
    k4 = run_k4(sigs, n_null, seed, engine, workers, chunk, affinity, return_draw_max=True)
    obs = [s["obs"] for s in k4["summaries"]]
    obs_py = [ceilings_python(signature_rows(s), real) for s in sigs]
    off_obs = [ceilings_python(signature_rows(s), real)
               for s in sorted({e["signature"] for e in off.values()})]
    col_max = lambda rows: [max((r[pi] for r in rows), default=0)  # noqa: E731
                            for pi in range(len(PERIODS))]
    by_class: dict[str, list[list[int]]] = {}
    for s, o in zip(sigs, obs):
        for cls in sorted({on[d]["class"]["class"] for d in sig_to[s]}):
            by_class.setdefault(cls, []).append(o)
    surv_idx = [i for i, o in enumerate(obs) if max(o) >= N_CRIB]
    survivors = []
    for i in surv_idx[:HB_DETAIL_CAP]:
        members = sorted(sig_to[sigs[i]], key=lambda d: _cfg_key(on[d]["example_cfg"]))
        ent = on[members[0]]
        vi, cc_ex, h, wrap, spec = ent["example_cfg"]  # any config of the family will do
        fam = build_family(Cylinder(build_carved_tableau(HB_VARIANTS[vi]),
                                    Geometry(cc=cc_ex, h=h, wrap=wrap, layout=HB_LAYOUT)),
                           spec, hf_key_rows=True)
        rows, ids = rows_with_ids(fam)
        if family_digest(rows) != members[0]:
            raise AssertionError(f"H-B survivor rebuild mismatch for {_cfg_str(ent['example_cfg'])}")
        p24 = [p for p, v in zip(PERIODS, obs[i]) if v >= N_CRIB]
        survivors.append({"ceiling": obs[i], "periods_at_24": p24,
                          "n_families": len(members),
                          "family": _hb_family_record(members[0], ent),
                          "solutions": [periodic_solutions(rows, ids, CT, p) for p in p24]})
    null_max = k4.get("draw_max_ceiling", [])[1:]
    n_null_24_le7 = sum(1 for x in null_max if max(x[:HB_SURVIVOR_MAX_P]) >= N_CRIB)
    n_null_24_any = sum(1 for x in null_max if max(x) >= N_CRIB)
    max_on, max_off = col_max(obs), col_max(off_obs)
    verdict = hb_verdict(max_on)
    promoted = any(c["language_pass"] for s in survivors for sol in s["solutions"]
                   for c in sol["candidates"] if sol["period"] <= HB_SURVIVOR_MAX_P)
    off_sig_set = {e["signature"] for e in off.values()}

    def top_entry(i: int) -> dict[str, Any]:
        s = dict(k4["summaries"][i])
        members = sorted(sig_to[sigs[i]], key=lambda d: -on[d]["count"])
        s["n_families"] = len(members)
        s["in_off_family_set(exists without header/footer keys)"] = sigs[i] in off_sig_set
        s["families"] = [_hb_family_record(d, on[d]) for d in members[:2]]
        s["crib_position_rows_real_ct"] = crib_position_rows(sigs[i])
        return s

    summ = k4["summaries"]
    ranked = sorted(range(len(sigs)), key=lambda i: (-max(obs[i][:HB_SURVIVOR_MAX_P]),
                                                     -max(obs[i]), -summ[i]["z_obs_all"]))
    top = [top_entry(i) for i in ranked[:HB_TOP]]
    # Reporting only (added after run 1; numbers unchanged): the signatures that carry
    # the global max-z statistics, i.e. what the search-matched p-values are about.
    by_z_disc = sorted(range(len(sigs)), key=lambda i: (-summ[i]["z_obs_disc"],
                                                        -summ[i]["z_obs_all"]))
    by_z_all = sorted(range(len(sigs)), key=lambda i: (-summ[i]["z_obs_all"],
                                                       -summ[i]["z_obs_disc"]))
    return {
        "cc": cc, "role": "primary" if cc == HB_PRIMARY_CC else "side",
        "verdict": verdict, "promoted_to_red_team": promoted,
        "n_on_families": len(on),
        "n_on_families_by_class": dict(sorted(Counter(e["class"]["class"]
                                                      for e in on.values()).items())),
        "n_on_crib_signatures": len(sigs),
        "n_off_families": len(off), "n_off_crib_signatures": len(off_obs),
        "engines_agree_on_real_ct": obs == obs_py,
        "max_ceiling_per_period_on": max_on, "max_ceiling_per_period_off": max_off,
        "max_ceiling_p_le_7_on": max(max_on[:HB_SURVIVOR_MAX_P]),
        "max_ceiling_all_p_on": max(max_on),
        "max_ceiling_per_period_on_by_class": {c: col_max(v) for c, v in sorted(by_class.items())},
        "n_survivor_signatures": len(surv_idx), "survivors": survivors,
        "null": {"n_null": n_null, "seed": seed, "global": k4.get("global"),
                 "n_null_draws_reaching_24_p_le_7": n_null_24_le7,
                 "n_null_draws_reaching_24_any_p": n_null_24_any},
        "top_signatures": top,
        "max_z_drivers": {"p_le_7": [top_entry(i) for i in by_z_disc[:5]],
                          "all_p": [top_entry(i) for i in by_z_all[:5]]},
        "seconds": round(k4["seconds"], 2),
    }


def hb_prereg_deviations(args: argparse.Namespace) -> list[str]:
    """Anything in this run that departs from the pre-registered H-B universe / null."""
    dev = []
    if args.null_shuffles != DEFAULT_NULL:
        dev.append(f"null_shuffles={args.null_shuffles} (pre-registered {DEFAULT_NULL})")
    if args.seed != DEFAULT_SEED:
        dev.append(f"seed={args.seed} (pre-registered {DEFAULT_SEED})")
    if args.quick:
        dev.append("--quick: Cc 62 and h 0 only")
    if (tuple(HB_CC), tuple(HB_H), tuple(HB_WRAP), tuple(o.tag() for o in HB_VARIANTS)) != (
            (HB_PREREG["primary_cell_cc"], *HB_PREREG["side_cells_cc"]), tuple(HB_PREREG["h"]),
            tuple(HB_PREREG["wraps"]), tuple(HB_PREREG["tableau_variants"])):
        dev.append("universe constants differ from HB_PREREG")
    return dev


def committed_off_crosscheck(merged: dict[str, Any], ccs: Sequence[int],
                             path: str = RESULTS_PATH) -> dict[str, Any]:
    """OFF-side config classes per Cc vs the committed artifact's configs_by_cc (read-only)."""
    try:
        with open(path, encoding="utf-8") as fh:
            art = json.load(fh)
    except (OSError, ValueError) as exc:
        return {"artifact": os.path.relpath(path, _ROOT), "available": False, "error": str(exc)}
    ref = art.get("classification", {}).get("configs_by_cc", {}).get(HB_LAYOUT, {})
    out: dict[str, Any] = {"artifact": os.path.relpath(path, _ROOT), "available": True,
                           "per_cc": {}}
    for cc in ccs:
        got: Counter = Counter()
        for (c, _lk, w), n in merged["counts"].items():
            if c == cc and w.startswith("off:"):
                got[w[4:]] += n
        out["per_cc"][cc] = {"hb_off": dict(sorted(got.items())),
                             "committed": ref.get(str(cc)),
                             "equal": dict(got) == ref.get(str(cc))}
    out["all_equal"] = all(v["equal"] for v in out["per_cc"].values())
    return out


def planted_header_solution(period: int = 4, body_idx: Sequence[int] = (3, 10, 20)
                            ) -> dict[str, Any]:
    """Planted known answer that NEEDS a header key row: two_half Cc = 62, the K1/K2 index
    procedure (no label column), residue 0 keyed by the header ring. The plaintext is
    English filler with the cribs overlaid from CRIB_DICT (never hard-coded)."""
    filler = ("ATDAWNTHEPARTYWENTOUT" + "-" * 13 + "ANDWALKEDSLOWLYALONGTHEROADTO" + "-" * 11
              + "TOWERWHERETHEYWAITEDFOR")
    pt = "".join(CRIB_DICT.get(i, ch) for i, ch in enumerate(filler))
    assert len(pt) == len(CT) and "-" not in pt, "crib positions no longer cover the filler gaps"
    cyl = Cylinder(build_carved_tableau(TWO_HALF_GATE_TABLEAU), TWO_HALF_GATE_GEOMETRY)
    fam_on = build_family(cyl, TWO_HALF_GATE_SPEC, hf_key_rows=True)
    header = fam_on.rows[fam_on.ids.index("row0")]
    seq = [header] + [fam_on.rows[fam_on.ids.index(f"row{k}")] for k in body_idx]
    assert len(seq) == period
    ct = "".join(AZ[seq[i % period][AZ_IDX[ch]]] for i, ch in enumerate(pt))
    ct_crib = [AZ_IDX[ct[p]] for p in CRIB_POSITIONS]
    rows_on, ids_on = rows_with_ids(fam_on)
    rows_off = split_bijective(build_family(cyl, TWO_HALF_GATE_SPEC))[0]
    c_on = ceilings_python(signature_rows(crib_signature(rows_on)), ct_crib)
    c_off = ceilings_python(signature_rows(crib_signature(rows_off)), ct_crib)
    sol = periodic_solutions(rows_on, ids_on, ct, period)
    best = sol["candidates"][0] if sol["candidates"] else {}
    recovered = bool(
        is_bijective(header) and header not in rows_off
        and c_on[period - 1] == N_CRIB and c_off[period - 1] < N_CRIB
        and sol["n_tied_sequences"] == 1 and best.get("plaintext") == pt
        and set(best["row_sequence"][0]) <= set(HF_ROW_IDS) and best.get("language_pass"))
    return {"period": period, "plaintext": pt, "ciphertext": ct,
            "ceiling_on_at_p": c_on[period - 1], "ceiling_off_at_p": c_off[period - 1],
            "row_sequence": best.get("row_sequence"), "language_note": best.get("language_note"),
            "recovered": recovered}


def hb_self_checks() -> dict[str, Any]:
    """Fast checks of the opt-in key-row flag (gates --self-test and --hf-key-rows)."""
    res: dict[str, Any] = {}
    cyl = Cylinder(build_carved_tableau(TableauOptions()), TWO_HALF_GATE_GEOMETRY)
    hs = [LookupSpec("H", "first_body", "OUTSIDE", "OUTSIDE", "index"),
          LookupSpec("H", "header", "OUTSIDE", "INSIDE", "reflect", axis2=5),
          LookupSpec("H", "first_body", "INSIDE", "INSIDE", "angle"),
          LookupSpec("ST", "", "OUTSIDE", "INSIDE", "reflect", axis2=3)]
    body_ids = [f"row{k}" for k in BODY_ROWS]
    off = [build_family(cyl, s) for s in hs]
    on = [build_family(cyl, s, hf_key_rows=True) for s in hs]
    res["hf_off_keys_are_the_26_body_rows"] = all(f.ids == body_ids for f in off)
    res["hf_on_adds_header_and_footer"] = all(
        f.ids == [HF_ROW_IDS[0]] + body_ids + [HF_ROW_IDS[1]] for f in on)
    res["hf_on_body_rows_and_labels_unchanged"] = all(
        a.rows == b.rows[1:27] and a.key_label == b.key_label[1:27]
        and a.key_first == b.key_first[1:27] for a, b in zip(off, on))
    res["hf_rows_carry_no_key_label"] = all(
        (f.key_label[0], f.key_label[27], f.key_first[0], f.key_first[27]) == (-1,) * 4
        for f in on)
    # Angle / reflect lookups with a NON-split reference read only the ring: header == row N,
    # footer == row M there. With "split" the header / footer key row takes its own half's
    # alphabet ring as the PT reference instead: for ANGLE that is the identity at Cc = 62,
    # for REFLECT it is a reflection of that ring (neither the identity nor the partner row).
    res["hf_angle_reflect_equal_ring_partner"] = all(
        f.rows[0] == f.rows[14] and f.rows[27] == f.rows[13] for f in on[1:3])
    ident = tuple(range(26))
    sp_ang = build_family(cyl, LookupSpec("H", "split", "OUTSIDE", "OUTSIDE", "angle"),
                          hf_key_rows=True)
    sp_ref = build_family(cyl, LookupSpec("H", "split", "OUTSIDE", "INSIDE", "reflect",
                                          axis2=5), hf_key_rows=True)
    res["hf_split_angle_identity_split_reflect_not"] = bool(
        cyl.cc == PHOTO_CC_TWO_HALF and sp_ang.rows[0] == sp_ang.rows[27] == ident
        and all(sp_ref.rows[i] not in (ident, sp_ref.rows[j]) for i, j in ((0, 14), (27, 13))))
    v = LookupSpec("V", "label", "INSIDE", "INSIDE", "helical", k_hel=1)
    res["hf_v_lookup_unaffected"] = build_family(cyl, v).rows == build_family(
        cyl, v, hf_key_rows=True).rows
    planted = planted_header_solution()
    res["hf_planted_header_solution_recovered"] = planted["recovered"]
    res["planted"] = {k: planted[k] for k in ("period", "ceiling_on_at_p", "ceiling_off_at_p",
                                               "row_sequence", "language_note")}
    res["passed"] = all(v is True for k, v in res.items() if k.startswith("hf_"))
    return res


def run_hb(args: argparse.Namespace, engine: str, affinity: str) -> dict[str, Any]:
    """The pre-registered H-B run (see module docstring / HB_PREREG)."""
    ccs = (HB_PRIMARY_CC,) if args.quick else tuple(HB_CC)
    hs = (0,) if args.quick else tuple(HB_H)
    tasks = [(vi, cc, w, hs) for cc in ccs for vi in range(len(HB_VARIANTS)) for w in HB_WRAP]
    t0 = time.perf_counter()
    merged = merge_hb(_run_pool(hb_task, tasks, args.workers, args.batch_size, affinity, True))
    sweep_s = time.perf_counter() - t0
    LOG.info("H-B sweep: %d tasks, %d configs, %.1fs", len(tasks),
             sum(n for (_c, _l, w), n in merged["counts"].items() if w == "configs"), sweep_s)
    real = draw_crib_matrix([CT])[0]
    chunk = max(1, 32 * args.batch_size)
    cells = {cc: hb_cell(cc, merged, args.null_shuffles, args.seed, engine, args.workers, chunk,
                         affinity, real) for cc in ccs}
    changes = {cc: hb_change_accounting(cc, merged, real) for cc in ccs}
    for cc in ccs:
        LOG.info("H-B cell Cc=%d: %s (max ceiling p<=7 %d, all p %d)", cc, cells[cc]["verdict"],
                 cells[cc]["max_ceiling_p_le_7_on"], cells[cc]["max_ceiling_all_p_on"])
    all_sigs = sorted({e["signature"] for e in merged["fams"]["on"].values()})
    comb = run_k4(all_sigs, args.null_shuffles, args.seed, engine, args.workers, chunk, affinity)
    chg_sigs = sorted({pe["sig_on"] for pe in merged["pairs"].values()
                       if HB_PRIMARY_CC in pe["cc"]})
    chg = run_k4(chg_sigs, args.null_shuffles, args.seed, engine, args.workers, chunk,
                 affinity) if chg_sigs else {}
    # Reporting only (added after the run): the same-u tie-break sensitivity.
    t1 = time.perf_counter()
    tiebreak = hb_tiebreak_sensitivity(
        merged, _run_pool(hb_tiebreak_task, tasks, args.workers, args.batch_size, affinity,
                          True), ccs, real)
    tiebreak["seconds"] = round(time.perf_counter() - t1, 2)
    LOG.info("H-B same-u tie-break sensitivity: verdict invariant %s, maxima invariant %s",
             tiebreak["verdict_invariant_all_cells"], tiebreak["max_ceilings_invariant_all_cells"])
    primary = cells[HB_PRIMARY_CC]
    return {
        "script": f"scripts/geometry/{SCRIPT_ID}.py", "mode": "H-B (--hf-key-rows)",
        "run_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "repro": f"PYTHONPATH=src python3 -u scripts/geometry/{SCRIPT_ID}.py --hf-key-rows"
                 + (" --quick" if args.quick else "")
                 + f" --null-shuffles {args.null_shuffles} --seed {args.seed}",
        "preregistration": HB_PREREG,
        "prereg_deviations": hb_prereg_deviations(args),
        "frame": "direct positional CT[i] -> PT[i]; exact cribs; no transposition; Bean sets "
                 "unused",
        "universe": {"cc": list(ccs), "h": list(hs), "wraps": list(HB_WRAP),
                     "tableau_variants": [o.tag() for o in HB_VARIANTS], "n_tasks": len(tasks),
                     "n_configs": sum(n for (_c, _l, w), n in merged["counts"].items()
                                      if w == "configs"),
                     "n_distinct_on_families": len(merged["fams"]["on"]),
                     "n_distinct_off_families": len(merged["fams"]["off"]),
                     "sweep_seconds": round(sweep_s, 2)},
        "verdict": {"primary_cell_cc": HB_PRIMARY_CC, "primary": primary["verdict"],
                    "primary_promoted_to_red_team": primary["promoted_to_red_team"],
                    "side_cells": {cc: cells[cc]["verdict"] for cc in ccs if cc != HB_PRIMARY_CC},
                    "label": "[INTERNAL RESULT]"},
        "committed_off_crosscheck": committed_off_crosscheck(merged, ccs),
        "change_accounting": changes,
        "cells": cells,
        "null_all_cells_combined": {"n_crib_signatures": len(all_sigs),
                                    "global": comb.get("global")},
        "null_changed_families_only_primary": {"n_crib_signatures": len(chg_sigs),
                                               "global": chg.get("global")},
        "model_conventions": {
            "same_u_tiebreak": {
                "default": SAME_U_ORDER_DEFAULT,
                "rule": "two cells on one ring at the same strip position u (a flat-sheet "
                        "collision, not a wrap overlap) have no physical layer order; they "
                        "sort by letter index ascending, so 'high' shows the later letter, "
                        "'low' the earlier one, 'consistent' neither",
                "status": "[POLICY] arbitrary model convention, undocumented until after "
                          "the H-B run; every pre-registered number uses it",
                "collisions": same_u_collisions(HB_VARIANTS, HB_LAYOUT)},
        },
        "tiebreak_sensitivity": tiebreak,
        "off_output_scope": HB_OFF_OUTPUT_SCOPE,
        "post_run_reporting_additions": list(HB_POST_RUN_ADDITIONS),
    }


def _print_hb_summary(res: dict[str, Any], path: str) -> None:
    print("=" * 72)
    print(f"{SCRIPT_ID} H-B: header/footer rings as selectable key rows (two_half)")
    u = res["universe"]
    print(f"configs {u['n_configs']:,}  ON families {u['n_distinct_on_families']:,}  "
          f"OFF families {u['n_distinct_off_families']:,}  deviations {res['prereg_deviations']}")
    xc = res["committed_off_crosscheck"]
    print(f"OFF config classes == committed artifact: {xc.get('all_equal')}")
    for cc, cell in res["cells"].items():
        ch = res["change_accounting"][cc]
        g = cell["null"]["global"] or {}
        print(f"Cc={cc} [{cell['role']}] {cell['verdict']}  max ceiling p<=7 "
              f"{cell['max_ceiling_p_le_7_on']}/24, all p {cell['max_ceiling_all_p_on']}/24 "
              f"(OFF {max(cell['max_ceiling_per_period_off'][:HB_SURVIVOR_MAX_P])}/"
              f"{max(cell['max_ceiling_per_period_off'])})  families {cell['n_on_families']} "
              f"sigs {cell['n_on_crib_signatures']}")
        print(f"   null z={g.get('z_obs_all_periods')} p={g.get('p_global_all_periods')} | "
              f"p<=7 z={g.get('z_obs_p_le_7')} p={g.get('p_global_p_le_7')}; "
              f"changed configs {ch['configs_changed']}/{ch['configs']}, new families "
              f"{ch['n_on_families_not_in_off']}, max delta p<=7 "
              f"{max(ch['ceiling_delta']['max_delta_per_period'][:HB_SURVIVOR_MAX_P])}")
        drv = (cell.get("max_z_drivers") or {}).get("p_le_7") or []
        if drv:
            f = drv[0]["families"][0]
            print(f"   p<=7 max-z driver: {f['class']['class']} {f['n_rows']} rows, obs[:7] "
                  f"{drv[0]['obs'][:HB_SURVIVOR_MAX_P]}, exists without header/footer keys: "
                  f"{drv[0]['in_off_family_set(exists without header/footer keys)']}")
    print(f"results -> {os.path.relpath(path, _ROOT)}  ({res['runtime_seconds']}s)")


# ── Main ────────────────────────────────────────────────────────────────────
TOP_SIGNATURES = 50
SCOPE_NOTES: dict[str, str] = {
    "object": "[INTERNAL RESULT] photo observation (reference/Pictures/coderoom.jpg, "
              "coderoom_model.jpg; local-only): tableau cylinder, 14 visible rows, paper model "
              "shows [rows N..Z + footer][header + rows A..M] on 14 rings with row N's extra L in "
              "the header's blank corner; no K1-K4 ciphertext visible. Conflicts with the "
              "unsourced reference/sanborn_body_of_work.md ('actual K4 text!', 'half CIA, half "
              "KGB').",
    "layouts": "row_per_ring = idealized flat tableau rolled up (28 rings); two_half = the "
               "photo-observed layout (14 rings, half_offset 31; photo-consistent Cc = 62).",
    "key_rows": "Key rows are the 26 body rows. Header and footer carry no key label and are "
                "never key rows; they enter as PT alphabets (H refs) and, on two_half, as the "
                "back / angle-aligned cells of body rows sharing their ring.",
    "pt_scan": "Reference rows are scanned from the row's col-0 position; a visible label (or, on "
               "two_half, the extra L in the header corner) is found first and hijacks that PT "
               "letter. This is kept as a physical reading; label-free variants are swept too.",
    "vertical": "V lookups require the PT column to be visible; on two_half they are never "
                "bijective (14 rings < 26 letters).",
    "floor": "FLOOR view = light through all layers, angle order kept, ring order reversed (V).",
}


def _family_record(dig: str, ent: dict[str, Any]) -> dict[str, Any]:
    cls = dict(ent["class"])
    if "best_fit" in cls:
        bf = dict(cls["best_fit"])
        bf["breaking_cells"] = bf["breaking_cells"][:8]
        cls["best_fit"] = bf
    return {"id": dig, "n_rows": ent["n_rows"], "n_configs": ent["count"],
            "kinds": sorted(ent["kinds"]), "layouts": sorted(ent["layouts"]),
            "cc_by_layout": {lay: sorted(v) for lay, v in sorted(ent["cc_by_layout"].items())},
            "examples": ent["examples"], "class": cls}


def _json_default(o: Any) -> Any:
    if isinstance(o, (set, frozenset)):
        return sorted(o)
    if isinstance(o, bytes):
        return o.hex()
    return str(o)


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Code Room tableau cylinder: derived substitution "
                                             "families, exact classifier, K4 crib ceiling + null")
    ap.add_argument("--workers", type=int, default=len(discover_cpus()))
    ap.add_argument("--batch-size", type=int, default=4,
                    help="sweep tasks per chunk; K4 signatures per task = 32*batch-size")
    ap.add_argument("--affinity", choices=("auto", "none", "pin"), default="auto",
                    help="auto = none for this short CPU-bound run")
    ap.add_argument("--benchmark", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--quick", action="store_true",
                    help="sweep FOCUS_CC + FOCUS_CC_TWO_HALF and h=0 only")
    ap.add_argument("--engine", choices=("auto", "python", "numpy"), default="auto")
    ap.add_argument("--null-shuffles", type=int, default=DEFAULT_NULL)
    ap.add_argument("--seed", type=int, default=DEFAULT_SEED)
    ap.add_argument("--hf-key-rows", action="store_true",
                    help="H-B (opt-in): header and footer rings as selectable key rows; runs "
                         "the pre-registered two_half H-B universe (see module docstring) and "
                         "writes results/<id>_hb.json. Default OFF = the committed full run.")
    ap.add_argument("--out", default=None,
                    help="default results/<id>.json, or results/<id>_hb.json with --hf-key-rows")
    ap.add_argument("--quiet", action="store_true")
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.WARNING if args.quiet else (
        logging.DEBUG if args.verbose else logging.INFO), format="%(levelname)s %(message)s")
    native = set_native_thread_caps()
    affinity = "none" if args.affinity == "auto" else args.affinity
    engine = args.engine
    if engine == "auto":
        try:
            import numpy  # noqa: F401
            engine = "numpy"
        except ImportError:
            engine = "python"

    if args.self_test:
        rep = self_test()
        print(json.dumps(rep, indent=1, default=_json_default))
        return 0 if rep["passed"] else 1
    if args.benchmark:
        env = environment_report(args.workers, affinity, engine)
        rep = benchmark(args)
        print(json.dumps({"environment": env, "benchmark": rep}, indent=1, default=_json_default))
        return 0

    t_start = time.perf_counter()
    if args.hf_key_rows:
        out_path = os.path.abspath(args.out or RESULTS_PATH_HB)
        if out_path == os.path.abspath(RESULTS_PATH):
            LOG.error("H-B mode must not overwrite the committed artifact %s", RESULTS_PATH)
            return 4
    gate = known_answer_gate()
    if not gate["passed"]:
        LOG.error("K1/K2 known-answer gate FAILED through the cylinder path: %s", gate)
        return 2
    LOG.info("K1/K2 gate passed: %s", {k: v["exact"] for k, v in gate["panels"].items()})
    two_half_gate = two_half_known_answer()
    if not two_half_gate["passed"]:
        LOG.error("two_half known-answer checks FAILED: %s", two_half_gate)
        return 2
    props = property_checks()
    bad = failed_properties(props)
    if bad:
        LOG.error("required property checks FAILED: %s -- not writing results", bad)
        return 3
    if args.hf_key_rows:
        hb_checks = hb_self_checks()
        if not hb_checks["passed"]:
            LOG.error("H-B key-row flag checks FAILED: %s -- not writing results", hb_checks)
            return 3
        res = run_hb(args, engine, affinity)
        res["environment"] = {**environment_report(args.workers, affinity, engine),
                              "native_threads_set": native}
        res["gates"] = {"known_answer_gate_passed": gate["passed"],
                        "two_half_known_answer_passed": two_half_gate["passed"],
                        "failed_properties": bad, "hb_key_row_flag": hb_checks}
        res["runtime_seconds"] = round(time.perf_counter() - t_start, 2)
        os.makedirs(os.path.dirname(out_path), exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as fh:
            json.dump(res, fh, indent=1, default=_json_default)
        _print_hb_summary(res, out_path)
        return 0
    args.out = args.out or RESULTS_PATH
    cc_values = tuple(sorted(set(FOCUS_CC) | set(FOCUS_CC_TWO_HALF))) if args.quick \
        else SWEEP_CC
    h_values = (0,) if args.quick else SWEEP_H
    sweep = run_sweep(cc_values, h_values, SWEEP_WRAP, tuple(range(len(SWEEP_VARIANTS))),
                      args.workers, args.batch_size, affinity, SWEEP_LAYOUTS)
    fams = sweep["families"]
    LOG.info("sweep: %d configs, %d distinct families, %.1fs", sweep["n_configs"], len(fams),
             sweep["seconds"])
    non_add = {d: e for d, e in fams.items() if e["class"]["class"] == "NON_ADDITIVE"}
    sig_to_fams: dict[bytes, list[str]] = {}
    for d, e in non_add.items():
        sig_to_fams.setdefault(e["signature"], []).append(d)
    sigs = sorted(sig_to_fams)
    LOG.info("K4 test: %d NON_ADDITIVE families -> %d distinct crib signatures", len(non_add),
             len(sigs))
    chunk = max(1, 32 * args.batch_size)
    k4 = run_k4(sigs, args.null_shuffles, args.seed, engine, args.workers, chunk, affinity)
    for sig, s in zip(sigs, k4["summaries"]):
        members = sorted(sig_to_fams[sig], key=lambda d: -non_add[d]["count"])
        s["n_families"] = len(members)
        s["layouts"] = sorted({lay for d in members for lay in non_add[d]["layouts"]})
        s["families"] = [_family_record(d, non_add[d]) for d in members[:2]]
        s["_sig"] = sig
    ranked = sorted(k4["summaries"], key=lambda s: (s["best_p_emp"], -s["z_obs_all"]))
    for rank, s in enumerate(ranked):
        sig = s.pop("_sig")
        if rank < TOP_SIGNATURES:
            s["crib_position_rows_real_ct"] = crib_position_rows(sig)
    # Same null, restricted: per layout, and to each family's individually non-additive rows.
    k4_by_layout = {}
    for lay in SWEEP_LAYOUTS:
        lay_sigs = sorted({e["signature"] for e in non_add.values() if lay in e["layouts"]})
        res = run_k4(lay_sigs, args.null_shuffles, args.seed, engine, args.workers, chunk,
                     affinity)
        k4_by_layout[lay] = {"n_crib_signatures": len(lay_sigs), "global": res.get("global")}
    na_sigs = sorted({e["signature_non_additive_rows"] for e in non_add.values()
                      if e["signature_non_additive_rows"]})
    res = run_k4(na_sigs, args.null_shuffles, args.seed, engine, args.workers, chunk, affinity)
    k4_non_add_rows = {"n_crib_signatures": len(na_sigs), "global": res.get("global"),
                       "n_families_without_non_additive_rows": sum(
                           1 for e in non_add.values() if not e["signature_non_additive_rows"])}

    by_kind: dict[str, Counter] = {}
    by_cc: dict[str, dict[int, Counter]] = {}
    for (lay, kind, align, cc, cls), n in sweep["counts"].items():
        by_kind.setdefault(f"{lay}|{kind}:{align}", Counter())[cls] += n
        by_cc.setdefault(lay, {}).setdefault(cc, Counter())[cls] += n
    subclass = Counter(e["class"].get("subclass") for e in non_add.values())
    subclass_by_layout = Counter((lay, e["class"].get("subclass")) for e in non_add.values()
                                 for lay in e["layouts"])
    subclass_by_kind = Counter((e["class"].get("subclass"), k) for e in non_add.values()
                               for k in e["kinds"])
    distinct_class = Counter(e["class"]["class"] for e in fams.values())
    distinct_class_by_layout = Counter((lay, e["class"]["class"]) for e in fams.values()
                                       for lay in e["layouts"])
    additive_names = Counter(e["class"]["equivalent"] for e in fams.values()
                             if e["class"]["class"] == "ADDITIVE")
    affine_mults = Counter(e["class"]["affine"]["multiplier"] for e in non_add.values()
                           if e["class"].get("affine"))

    def na_counts(ents: list[dict[str, Any]]) -> dict[str, int]:
        return {
            "n_non_additive": len(ents),
            "n_substantive(>=2 non-additive rows or best-fit agreement < 0.95)":
                sum(1 for e in ents if e["class"]["substantive"]),
            "n_with_ge2_non_additive_rows":
                sum(1 for e in ents if e["class"]["n_rows_non_additive"] >= 2),
            "n_best_fit_agreement_below_0.95":
                sum(1 for e in ents if e["class"]["best_fit"]["agreement"] < SUBSTANTIVE_AGREEMENT),
            "n_multirow_all_but_at_most_one_row_additive":
                sum(1 for e in ents if e["n_rows"] >= 2 and e["class"]["n_rows_non_additive"] <= 1),
            "n_zero_non_additive_rows(pure ROW_MIXTURE)":
                sum(1 for e in ents if e["class"]["n_rows_non_additive"] == 0),
        }

    conflicts: dict[str, dict[str, Any]] = {lay: {} for lay in SWEEP_LAYOUTS}
    focus_cc = {"row_per_ring": FOCUS_CC, "two_half": FOCUS_CC_TWO_HALF}
    for lay in SWEEP_LAYOUTS:
        for opts in SWEEP_VARIANTS:
            tab = build_carved_tableau(opts)
            conflicts[lay][opts.tag()] = {
                "n_conflicts_by_cc": {cc: conflict_map(tab, cc, layout=lay)["n_conflicts"]
                                      for cc in SWEEP_CC},
                "focus": {cc: conflict_map(tab, cc, layout=lay) for cc in focus_cc[lay]},
            }
    top_non_add = sorted(non_add.items(), key=lambda kv: -kv[1]["count"])[:40]
    result = {
        "script": f"scripts/geometry/{SCRIPT_ID}.py",
        "run_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "repro": f"PYTHONPATH=src python3 -u scripts/geometry/{SCRIPT_ID}.py"
                 + (" --quick" if args.quick else "")
                 + f" --null-shuffles {args.null_shuffles} --seed {args.seed}",
        "environment": {**environment_report(args.workers, affinity, engine),
                        "native_threads_set": native},
        "sweep_definition": {
            "layouts": list(SWEEP_LAYOUTS), "two_half_half_offset": DEFAULT_HALF_OFFSET,
            "cc": list(cc_values), "h": list(h_values), "seam": 0, "wrap": list(SWEEP_WRAP),
            "tableau_variants": [o.tag() for o in SWEEP_VARIANTS],
            "views": {v.name: asdict(v) for v in VIEWS.values()},
            "h_view_pairs": [list(p) for p in H_VIEW_PAIRS], "k_hel": list(K_HEL_RANGE),
            "lookups_per_geometry": {
                "row_per_ring": "76 + 4*cc (H angle/index 3 refs x 12, H reflect 3*cc, ST cc, "
                                "V 40)",
                "two_half": "88 + 5*cc (H angle/index 4 refs x 12 incl. split, H reflect 4*cc, "
                            "ST cc, V 40)"},
            "null_shuffles": args.null_shuffles, "seed": args.seed,
            "primary_statistic": "global exchangeable max-z over (crib signature, p=1..26)",
            "secondary_statistic": "same, restricted to p<=7",
            "scope_notes": SCOPE_NOTES,
        },
        "tableau_sources": tableau_source_report(),
        "known_answer_gate": gate,
        "known_answer_two_half": two_half_gate,
        "property_checks": props,
        "view_algebra_cc26": view_algebra_table(26),
        "view_algebra_two_half_cc62": view_algebra_table(PHOTO_CC_TWO_HALF, "two_half"),
        "conflict_maps": conflicts,
        "classification": {
            "n_configs": sweep["n_configs"], "n_distinct_families": len(fams),
            "distinct_by_class": dict(distinct_class),
            "distinct_by_layout_and_class": {f"{a}|{b}": n for (a, b), n in
                                             sorted(distinct_class_by_layout.items())},
            "configs_by_kind": {k: dict(v) for k, v in sorted(by_kind.items())},
            "configs_by_cc": {lay: {cc: dict(v) for cc, v in sorted(d.items())}
                              for lay, d in sorted(by_cc.items())},
            "non_additive_subclasses(distinct)": dict(subclass),
            "non_additive_subclasses_by_layout(distinct)": {f"{a}|{b}": n for (a, b), n in
                                                            sorted(subclass_by_layout.items())},
            "non_additive_subclass_by_kind(distinct)": {f"{a}|{b}": n for (a, b), n in
                                                         sorted(subclass_by_kind.items())},
            "non_additive_counts": {
                "all": na_counts(list(non_add.values())),
                **{lay: na_counts([e for e in non_add.values() if lay in e["layouts"]])
                   for lay in SWEEP_LAYOUTS}},
            "affine_multipliers(distinct)": dict(affine_mults),
            "additive_equivalents(distinct)": dict(additive_names),
            "top_non_additive_families_by_config_count": [_family_record(d, e)
                                                          for d, e in top_non_add],
            "seconds": round(sweep["seconds"], 2),
        },
        "k4_test": {
            "frame": "direct positional CT[i] -> PT[i]; no transposition; Bean sets unused",
            "n_non_additive_families": len(non_add), "n_crib_signatures": len(sigs),
            "global": k4.get("global"), "engine": engine, "seconds": round(k4["seconds"], 2),
            "global_by_layout": k4_by_layout,
            "global_non_additive_rows_only": k4_non_add_rows,
            "best_p_emp_histogram": dict(sorted(Counter(
                round(s["best_p_emp"], 3) for s in k4["summaries"]).items())[:30]),
            "top_signatures": ranked[:TOP_SIGNATURES],
        },
        "runtime_seconds": round(time.perf_counter() - t_start, 2),
    }
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=1, default=_json_default)
    _print_summary(result, args.out)
    return 0


def _print_summary(res: dict[str, Any], path: str) -> None:
    c = res["classification"]
    k = res["k4_test"]
    gate = {n: v["exact"] for n, v in res["known_answer_gate"]["panels"].items()}
    gate2 = {n: v["exact"] for n, v in
             res["known_answer_two_half"]["k1_k2_gate"]["panels"].items()}
    print("=" * 72)
    print(f"{SCRIPT_ID}: Code Room tableau cylinder")
    print(f"K1/K2 known-answer gate through cylinder path: row_per_ring@26 {gate} | "
          f"two_half@62 (no label col) {gate2}")
    print(f"configs {c['n_configs']:,}  distinct families {c['n_distinct_families']:,}  "
          f"by class {c['distinct_by_class']}")
    print(f"  by layout: {c['distinct_by_layout_and_class']}")
    print(f"NON_ADDITIVE subclasses (distinct): {c['non_additive_subclasses(distinct)']}")
    print(f"NON_ADDITIVE counts: {c['non_additive_counts']['all']}")
    print(f"K4: {k['n_non_additive_families']:,} non-additive families -> "
          f"{k['n_crib_signatures']:,} crib signatures ({k['engine']}, {k['seconds']}s)")

    def fmt(g: dict[str, Any] | None) -> str:
        if not g:
            return "n/a (no signatures)"
        return (f"z={g['z_obs_all_periods']:.2f} p={g['p_global_all_periods']} | p<=7: "
                f"z={g['z_obs_p_le_7']:.2f} p={g['p_global_p_le_7']}")

    g = k.get("global") or {}
    print(f"  global max-z all p: {fmt(g)}")
    for lay, v in k["global_by_layout"].items():
        print(f"  layout {lay} ({v['n_crib_signatures']} sigs): {fmt(v['global'])}")
    v = k["global_non_additive_rows_only"]
    print(f"  non-additive rows only ({v['n_crib_signatures']} sigs): {fmt(v['global'])}")
    if g:
        for row in g["per_period_max_ceiling"][:10]:
            print(f"  p={row['period']:2d} max ceiling obs={row['obs_max_ceiling']:2d}/24 "
                  f"null mean={row['null_mean_of_max']:.2f} null max={row['null_max_of_max']} "
                  f"p_emp={row['p_emp']}")
    print(f"results -> {os.path.relpath(path, _ROOT)}  ({res['runtime_seconds']}s)")


if __name__ == "__main__":
    sys.exit(main())
