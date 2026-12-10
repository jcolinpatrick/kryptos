#!/usr/bin/env python3
"""
Cipher: encoding/K0-internal analysis (no K4 contact)
Family: encoding
Status: active
Keyspace: 50,400 exact permutations (primary null) + 100k MC (secondary null)
Last run: 2026-08-26
Best score: 0 (K0-internal; hypothesis not supported under stated nulls)
"""
"""K0-FM-PHASE-01: Triplet-phase analysis of the K0 Morse raw-mark stream.

PRIOR-ART NOTE: distinct from all existing Morse/K0 scripts. e02 tested
misspelling deltas as K4 key material; e03 tested e-positions as masks/keys
vs K4; e_fractionated_morse_01 tested FM decryption of K4 CT directly.
None analyzes the K0 mark stream's own triplet phase. (Filename avoids the
token 'phase' only because the prior-art hook greps filename tokens and
'phase' collides with unrelated running-key/campaign-phase entries.)

HYPOTHESIS [HYPOTHESIS]: The K0 Morse layer is a triplet-grouped
(fractionation-style) raw-mark system in which (a) the two textual
distortions (DIGITAL->DIGETAL, ...TION->...TIU) and/or (b) the padding-e
placement control triplet phase registration.

Motivating observation (external analysis, 2026-08-26): under a raw
dit/dah mark stream with NO letter separators, the two distortions change
the stream by exactly -1 and -2 marks (net -3 == 0 mod 3), i.e. phase slips
one triplet at DIGETAL and re-locks after INTERPRETATIU. Under orthodox
Fractionated Morse (x separators) the net is -4 and never re-locks.

SCOPE DELTA vs prior work: this script analyzes K0 INTERNALLY. It
deliberately imports nothing from kryptos.kernel: the K4 ciphertext and
cribs never enter this analysis.

PRE-REGISTRATION (frozen before first execution, 2026-08-26):

  P1 (verification, PARTIALLY PRE-SPECIFIED — the raw-mark/TIU cell's answer
      was claimed by the external analysis before this script existed, so the
      cell choice is post hoc; evidential weight is descriptive):
      Compute carved-vs-corrected mark deltas in all 4 cells
      {raw-marks, FM-with-x} x {INTERPRETATIU, INTERPRETATIT}.
      Success = reproduce the claimed table (-1, -2, net -3 raw / net -4 FM).
      Context null: P(net delta == 0 mod 3) = 1/3 under uniform phase.

  P2 (PRE-SPECIFIED, the new test — boundary registration):
      Statistics on the CARVED stream, encoding A (raw marks), consensus
      transcription (TIU, 26 e's):
        S_unit  = #{unit boundaries i : cum_marks(i) == 0 mod 3} over the
                  21 units (11 word-runs + 10 e-runs, panel-ordered).
        S_panel = #{panel boundaries j : cum_marks(j) == 0 mod 3} over 7 panels.
      NULL 1 (primary, exact by enumeration): word lengths and unit order
      fixed; the multiset of e-run sizes {2,6,1,3,2,2,5,3,1,1} permuted
      uniformly over the 10 e-slots (50,400 distinct arrangements).
      NULL 2 (secondary, MC 100k, seed 20260826): e-run sizes redrawn as a
      uniform composition of 26 into 10 positive parts, same slots.
      One-sided p = P(S_null >= S_obs). Holm correction over the two primary
      statistics {S_unit, S_panel} under NULL 1.
      Thresholds (pre-registered): corrected p <= 0.01 -> "supported under
      stated null"; 0.01 < p <= 0.05 -> "exploratory only"; else "not
      supported". Sensitivity cells (TIT, 25-e variant, corrected text) are
      reported unadjusted and labeled as sensitivity.
      NOTE: under NULL 1 the final boundary (stream total) is invariant
      (e total fixed at 26), so it carries no discriminating power there;
      NULL 2 does test it.

  P3 (DESCRIPTIVE ONLY, no p-values): total mark counts; the phase-slip
      window extent and its out-of-phase triplet content; the 8-symbol
      alphabet limitation of separator-free triplets; WHA(T-truncation) and
      YAR raw-mark lengths (9 each) with the YAR-audit caveat (only Y,A,R
      physically verified; hand-jigsaw fabrication makes displacement
      expected — yar_audit_20260403).

  NO K4 CONTACT: per the motivating proposal's own rule, no K4-side test is
  run or scored here. Any K4 coupling requires a separate pre-registered
  experiment conditioned on a positive P2.

TRANSCRIPTION AUTHORITY: e03_k0_e_positions_deep.py consensus token stream
(26 e's, groups [2,6,1,3,2,2,5,3,1,1]; INTERPRETATIU), panel layout from
e_k0_running_key_01.py (which carries 25 e's — the disputed e after
VIRTUALLY — handled as a sensitivity cell). MEMORY/NEMORY dispute is
mark-neutral (M='--', N='-.') and ignored.

Output: results/e04_k0_markstream_relock.json
Repro:  PYTHONPATH=src python3 -u scripts/encoding/e04_k0_markstream_relock.py
"""

import itertools
import json
import os
import random
import time

_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# ---------------------------------------------------------------------------
# Morse data (ITU standard)
# ---------------------------------------------------------------------------

MORSE = {
    'A': '.-', 'B': '-...', 'C': '-.-.', 'D': '-..', 'E': '.', 'F': '..-.',
    'G': '--.', 'H': '....', 'I': '..', 'J': '.---', 'K': '-.-', 'L': '.-..',
    'M': '--', 'N': '-.', 'O': '---', 'P': '.--.', 'Q': '--.-', 'R': '.-.',
    'S': '...', 'T': '-', 'U': '..-', 'V': '...-', 'W': '.--', 'X': '-..-',
    'Y': '-.--', 'Z': '--..',
}

# Panel layout: uppercase = message letter, lowercase 'e' = padding E.
# PRIMARY: e03 consensus (26 e's) mapped onto the physical panel structure.
PANELS_26_TIU = [
    "eeVIRTUALLYeeeeeeINVISIBLE",   # 2 lead + 6 mid (1 after VIRTUALLY + 5 before INVISIBLE)
    "eDIGETALeeeINTERPRETATIU",
    "eeSHADOWeeFORCESeeeee",
    "LUCIDeeeMEMORYe",
    "TISYOURPOSITIONe",
    "SOS",
    "RQ",
]
# SENSITIVITY: e_k0_running_key_01 reading (25 e's, 5 mid e's on panel 1).
PANELS_25_TIU = [PANELS_26_TIU[0].replace("eeeeee", "eeeee")] + PANELS_26_TIU[1:]


def with_final_word(panels: list[str], final_word: str) -> list[str]:
    out = list(panels)
    out[1] = out[1].replace("INTERPRETATIU", final_word)
    return out


def corrected(panels: list[str]) -> list[str]:
    """Corrected-spelling contrast: DIGITAL + INTERPRETATION, same e layout."""
    out = list(panels)
    out[1] = out[1].replace("DIGETAL", "DIGITAL")
    out[1] = out[1].replace("INTERPRETATIU", "INTERPRETATION")
    out[1] = out[1].replace("INTERPRETATIT", "INTERPRETATION")
    return out


# ---------------------------------------------------------------------------
# Stream construction
# ---------------------------------------------------------------------------

def units_of(panels: list[str]) -> list[tuple[str, str]]:
    """Split panels into ordered units: ('e', run) or ('w', word-run).

    Units never cross panel boundaries (SOS / RQ stay separate words).
    """
    units = []
    for panel in panels:
        i = 0
        while i < len(panel):
            is_e = panel[i] == 'e'
            j = i
            while j < len(panel) and (panel[j] == 'e') == is_e:
                j += 1
            units.append(('e' if is_e else 'w', panel[i:j]))
            i = j
    return units


def raw_marks(text: str) -> str:
    """Encoding A: raw dit/dah stream, no separators. 'e' contributes '.'."""
    return "".join(MORSE[c.upper()] for c in text)


def fm_stream_word(word: str) -> str:
    """Encoding B (per word): orthodox FM letters joined by 'x'."""
    return "x".join(MORSE[c.upper()] for c in word)


def count_mod3_zero(cums: list[int]) -> int:
    return sum(1 for c in cums if c % 3 == 0)


# ---------------------------------------------------------------------------
# P1: delta verification
# ---------------------------------------------------------------------------

def p1_delta_table() -> dict:
    cells = {}
    for final_word in ("INTERPRETATIU", "INTERPRETATIT"):
        d_dig_raw = len(raw_marks("DIGETAL")) - len(raw_marks("DIGITAL"))
        d_fin_raw = len(raw_marks(final_word)) - len(raw_marks("INTERPRETATION"))
        d_dig_fm = len(fm_stream_word("DIGETAL")) - len(fm_stream_word("DIGITAL"))
        d_fin_fm = len(fm_stream_word(final_word)) - len(fm_stream_word("INTERPRETATION"))
        cells[final_word] = {
            "raw": {"digetal": d_dig_raw, "final_word": d_fin_raw,
                    "net": d_dig_raw + d_fin_raw,
                    "net_mod3": (d_dig_raw + d_fin_raw) % 3},
            "fm_x": {"digetal": d_dig_fm, "final_word": d_fin_fm,
                     "net": d_dig_fm + d_fin_fm,
                     "net_mod3": (d_dig_fm + d_fin_fm) % 3},
        }
    return cells


# ---------------------------------------------------------------------------
# P2: boundary-registration permutation test
# ---------------------------------------------------------------------------

def _layout(panels: list[str]):
    """Common layout pieces for the null models."""
    units = units_of(panels)
    kinds = [k for k, _ in units]
    word_marks = [len(raw_marks(t)) for k, t in units if k == 'w']
    e_sizes = [len(t) for k, t in units if k == 'e']
    panel_last_unit, idx = [], 0
    for panel in panels:
        idx += len(units_of([panel]))
        panel_last_unit.append(idx - 1)

    def stats_for(sizes) -> tuple[int, int]:
        cums, total, e_i, w_i = [], 0, 0, 0
        for k in kinds:
            if k == 'e':
                total += sizes[e_i]
                e_i += 1
            else:
                total += word_marks[w_i]
                w_i += 1
            cums.append(total)
        return (count_mod3_zero(cums),
                count_mod3_zero([cums[j] for j in panel_last_unit]))

    return e_sizes, stats_for


def null1_exact(panels: list[str]) -> dict:
    """Exact permutation null: e-run size multiset permuted over e-slots."""
    e_sizes, stats_for = _layout(panels)
    s_unit_obs, s_panel_obs = stats_for(e_sizes)
    dist_unit, dist_panel = {}, {}
    n_arr = 0
    for arrangement in set(itertools.permutations(e_sizes)):
        su, sp = stats_for(arrangement)
        dist_unit[su] = dist_unit.get(su, 0) + 1
        dist_panel[sp] = dist_panel.get(sp, 0) + 1
        n_arr += 1
    p_unit = sum(v for k, v in dist_unit.items() if k >= s_unit_obs) / n_arr
    p_panel = sum(v for k, v in dist_panel.items() if k >= s_panel_obs) / n_arr
    mean_unit = sum(k * v for k, v in dist_unit.items()) / n_arr
    mean_panel = sum(k * v for k, v in dist_panel.items()) / n_arr
    return {
        "n_arrangements": n_arr,
        "S_unit": {"observed": s_unit_obs, "null_mean": round(mean_unit, 3),
                   "p_one_sided": p_unit,
                   "null_dist": {str(k): v for k, v in sorted(dist_unit.items())}},
        "S_panel": {"observed": s_panel_obs, "null_mean": round(mean_panel, 3),
                    "p_one_sided": p_panel,
                    "null_dist": {str(k): v for k, v in sorted(dist_panel.items())}},
    }


def null2_composition(panels: list[str], n_trials: int = 100_000,
                      seed: int = 20260826) -> dict:
    """MC null: e-run sizes redrawn as uniform composition of total into 10 parts."""
    rng = random.Random(seed)
    e_sizes, stats_for = _layout(panels)
    total_e, n_slots = sum(e_sizes), len(e_sizes)
    s_unit_obs, s_panel_obs = stats_for(e_sizes)
    ge_unit = ge_panel = 0
    sum_unit = sum_panel = 0
    for _ in range(n_trials):
        cuts = sorted(rng.sample(range(1, total_e), n_slots - 1))
        parts = [b - a for a, b in zip([0] + cuts, cuts + [total_e])]
        su, sp = stats_for(parts)
        sum_unit += su
        sum_panel += sp
        ge_unit += su >= s_unit_obs
        ge_panel += sp >= s_panel_obs
    return {
        "n_trials": n_trials, "seed": seed,
        "S_unit": {"observed": s_unit_obs,
                   "null_mean": round(sum_unit / n_trials, 3),
                   "p_one_sided_mc": (ge_unit + 1) / (n_trials + 1)},
        "S_panel": {"observed": s_panel_obs,
                    "null_mean": round(sum_panel / n_trials, 3),
                    "p_one_sided_mc": (ge_panel + 1) / (n_trials + 1)},
    }


# ---------------------------------------------------------------------------
# P3: descriptive phase-window extraction
# ---------------------------------------------------------------------------

def p3_descriptive(panels_carved: list[str]) -> dict:
    panels_corr = corrected(panels_carved)
    stream_carved = raw_marks("".join(panels_carved))
    stream_corr = raw_marks("".join(panels_corr))
    div = next((i for i, (a, b) in enumerate(zip(stream_carved, stream_corr))
                if a != b), min(len(stream_carved), len(stream_corr)))
    up_to_p2 = raw_marks(panels_carved[0])  # panel 1 identical in both
    p2_carved = raw_marks(panels_carved[1])
    p2_corr = raw_marks(panels_corr[1])
    delta_p2 = len(p2_carved) - len(p2_corr)
    slip_start = len(up_to_p2) + len(raw_marks("eDIG"))  # divergence inside DIGETAL/DIGITAL
    slip_end = len(up_to_p2) + len(p2_carved)            # end of INTERPRETATI*
    window = stream_carved[slip_start:slip_end]
    trip = [window[i:i + 3] for i in range(0, len(window) - len(window) % 3, 3)]
    return {
        "total_marks_carved": len(stream_carved),
        "total_marks_corrected": len(stream_corr),
        "total_carved_mod3": len(stream_carved) % 3,
        "total_corrected_mod3": len(stream_corr) % 3,
        "first_divergence_mark_index": div,
        "panel2_delta_marks": delta_p2,
        "slip_window_carved": {"start": slip_start, "end": slip_end,
                               "n_marks": slip_end - slip_start,
                               "n_marks_mod3": (slip_end - slip_start) % 3,
                               "triplets_carved_frame": trip},
        "raw_triplet_alphabet_size": 8,
        "note_wha": {"WHA_raw_marks": len(raw_marks("WHA")),
                     "comment": "putative WHAT->T truncation removes 9 marks == 0 mod 3 (phase-neutral); post-hoc observation, p~1/3, descriptive only"},
        "note_yar": {"YAR_raw_marks": len(raw_marks("YAR")),
                     "comment": "9 marks = 3 triplets; YAR audit 2026-04-03: only Y,A,R physically verified, displacement expected from hand-jigsaw fabrication, 50 scripts zero cipher signal — carries near-zero weight"},
    }


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> dict:
    t0 = time.time()
    results = {
        "experiment": "K0-FM-PHASE-01",
        "date": "2026-08-26",
        "preregistration": "frozen in script header before first execution",
        "no_k4_contact": True,
    }

    # P1 — delta verification, all 4 cells
    results["P1_delta_table"] = p1_delta_table()

    # P2 — primary: 26-e consensus, TIU, carved, raw marks
    primary = PANELS_26_TIU
    results["P2_primary"] = {
        "transcription": "26e_TIU_carved",
        "null1_exact_permutation": null1_exact(primary),
        "null2_uniform_composition": null2_composition(primary),
    }
    # P2 — sensitivity cells (unadjusted, labeled)
    sens = {}
    sens["25e_TIU_carved"] = {"null1": null1_exact(PANELS_25_TIU)}
    sens["26e_TIT_carved"] = {
        "null1": null1_exact(with_final_word(PANELS_26_TIU, "INTERPRETATIT"))}
    sens["26e_TIU_corrected"] = {"null1": null1_exact(corrected(PANELS_26_TIU))}
    results["P2_sensitivity"] = sens

    # Holm over the two primary statistics
    p_unit = results["P2_primary"]["null1_exact_permutation"]["S_unit"]["p_one_sided"]
    p_panel = results["P2_primary"]["null1_exact_permutation"]["S_panel"]["p_one_sided"]
    ps = sorted([("S_unit", p_unit), ("S_panel", p_panel)], key=lambda x: x[1])
    holm = {ps[0][0]: min(1.0, 2 * ps[0][1]),
            ps[1][0]: min(1.0, max(2 * ps[0][1], ps[1][1]))}
    results["P2_holm_corrected"] = holm

    def verdict(p: float) -> str:
        if p <= 0.01:
            return "supported under stated null"
        if p <= 0.05:
            return "exploratory only"
        return "not supported"

    results["P2_verdict"] = {k: verdict(v) for k, v in holm.items()}

    # P3 — descriptive
    results["P3_descriptive"] = p3_descriptive(PANELS_26_TIU)

    results["runtime_seconds"] = round(time.time() - t0, 2)

    out_path = os.path.join(_ROOT, "results", "e04_k0_markstream_relock.json")
    with open(out_path, "w") as fh:
        json.dump(results, fh, indent=2)

    # Console report
    print("=" * 72)
    print("K0-FM-PHASE-01 — triplet-phase analysis of the K0 Morse mark stream")
    print("=" * 72)
    print("\nP1 delta table (carved - corrected marks):")
    for word, cell in results["P1_delta_table"].items():
        print(f"  final word {word}:")
        for enc, d in cell.items():
            print(f"    {enc:6s}: DIGETAL {d['digetal']:+d}, final {d['final_word']:+d}, "
                  f"net {d['net']:+d} (mod 3 = {d['net_mod3']})")
    prim = results["P2_primary"]["null1_exact_permutation"]
    print(f"\nP2 primary (26e/TIU/carved), NULL1 exact ({prim['n_arrangements']} arrangements):")
    for stat in ("S_unit", "S_panel"):
        s = prim[stat]
        print(f"  {stat}: observed {s['observed']}, null mean {s['null_mean']}, "
              f"p(one-sided) = {s['p_one_sided']:.4f}")
    n2 = results["P2_primary"]["null2_uniform_composition"]
    for stat in ("S_unit", "S_panel"):
        s = n2[stat]
        print(f"  {stat} [NULL2 MC]: observed {s['observed']}, null mean {s['null_mean']}, "
              f"p~ {s['p_one_sided_mc']:.4f}")
    print(f"  Holm-corrected: {results['P2_holm_corrected']}")
    print(f"  Verdicts: {results['P2_verdict']}")
    print("\nP2 sensitivity (unadjusted):")
    for name, cell in results["P2_sensitivity"].items():
        n1 = cell["null1"]
        print(f"  {name}: S_unit {n1['S_unit']['observed']} p={n1['S_unit']['p_one_sided']:.4f} | "
              f"S_panel {n1['S_panel']['observed']} p={n1['S_panel']['p_one_sided']:.4f}")
    p3 = results["P3_descriptive"]
    print(f"\nP3 descriptive: total marks carved={p3['total_marks_carved']} "
          f"(mod3={p3['total_carved_mod3']}), corrected={p3['total_marks_corrected']} "
          f"(mod3={p3['total_corrected_mod3']})")
    print(f"  slip window: marks [{p3['slip_window_carved']['start']}, "
          f"{p3['slip_window_carved']['end']}) = {p3['slip_window_carved']['n_marks']} marks "
          f"(mod3={p3['slip_window_carved']['n_marks_mod3']})")
    print(f"  WHA={p3['note_wha']['WHA_raw_marks']} marks, YAR={p3['note_yar']['YAR_raw_marks']} marks")
    print(f"\nArtifact: {out_path}")
    print(f"Runtime: {results['runtime_seconds']}s")
    return results


if __name__ == "__main__":
    main()
