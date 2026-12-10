#!/usr/bin/env python3
"""Fit a physical-procedure grammar to K3, to derive Sanborn's procedural vocabulary.

ID:     k3_procedural_grammar
Family: _infra (evidence tool, not an attack)
Origin: 2026-08-23 conversation on procedural vs taxonomic attacks

WHY

"K3 is a keyed double columnar transposition" describes the OUTPUT. It does not
describe what a sculptor did on a sheet of paper. Many procedures produce the
same permutation, and a procedure carries degrees of freedom a cipher name
cannot express: which way the sheet was turned, which corner he started from,
which direction he read.

K3 is 336 characters of ground truth showing exactly how this specific person
moves letters around. It is a training set for his procedural handwriting. So
rather than inventing an operation vocabulary for a K4 procedural search, derive
one: fit a grammar of physical operations to K3 and see which operations are
actually needed.

METHOD

Grammar: write the text into a rows x cols rectangle following one traversal
order, read it out following another. Nine orders are offered (row L->R, row
R->L, horizontal boustrophedon, column top-down, column bottom-up, vertical
boustrophedon, diagonal, spiral CW, spiral CCW) over all 18 rectangle shapes
that divide 336 exactly, giving 1,296 single steps.

Depth-2 search is meet-in-the-middle: forward-apply every step to the
ciphertext, inverse-apply every step to the plaintext, intersect. That covers
all ~1.68M two-step compositions in 2,592 applications.

RESULT (measured, reproduced by --verify)

  * 0 depth-1 solutions; 48 depth-2 solutions.
  * All 48 are the SAME permutation. They are 48 descriptions of one procedure.
  * Only 4 of the 9 traversal orders appear: ROW_LR, ROW_RL, COL_TD, COL_BU.
    Boustrophedon, diagonal and spiral are never needed.
  * 24 of the 48 use the IDENTICAL operation for both steps.
  * That operation, `fill ROW_LR / read COL_BU`, is exactly a 90-degree
    CLOCKWISE turn of the sheet, verified at every rectangle shape.

  So K3 reduces to:

      write the text into a rectangle, turn the sheet 90 degrees clockwise,
      copy the letters out. Do it twice.

  14x24 then 42x8 works, as do 42x8/14x24, 28x12/21x16, 21x16/28x12,
  84x4/7x48 and 7x48/84x4. The two steps commute.

  No keyword. No column ordering. No cryptographic vocabulary at all. The
  derived procedural vocabulary of K3 is two primitives: rectangle(rows, cols)
  and turn90cw().

K1 AND K2 (--panels), measured 2026-08-24

  The same fit FAILS on K1 and K2, and the failure is the measurement.

  * Neither is a transposition at all: the letter multisets differ.
  * Both are POSITIONAL substitutions. The per-position tableau shift
    (ct_idx - pt_idx in the KRYPTOS-mixed alphabet) is exactly periodic:
    period 10 for K1, period 8 for K2, and reading those shifts back through
    the tableau recovers PALIMPSEST and ABSCISSA from ground truth alone.
  * Positional lookup ALONE reproduces each carved ciphertext, so NO geometric
    step remains to be found. `turn90cw` does not appear in K1 or K2.

  The two vocabularies are DISJOINT:

      K1 / K2 : grid_lookup(col = plaintext letter, row = key letter)
                + advance the key letter cyclically.     No rearrangement.
      K3      : rectangle(rows, cols) + turn90cw().      No lookup.

  Both are grid operations. One READS a grid, the other REARRANGES on one.

THE PADDING HABIT, and a correction

  K3's plaintext ends "...CANYOUSEEANYTHINGQ". That terminal Q is not
  punctuation: K2 contains two questions and drops the question mark entirely
  in both ("HOWSTHATPOSSIBLE" is followed directly by "THEYUSED"). Without the
  Q, K3 is 335 = 5 x 67, which admits neither 14x24 nor 42x8. With it, 336
  admits 18 rectangle shapes.

  So Sanborn padded the PLAINTEXT so the geometry would work.

  That is the opposite of a trailing carve-pad model, which pads the ciphertext
  after encryption and leaves the carved length arbitrary. Under K3's
  demonstrated habit the carved length is composite BY CONSTRUCTION. K4's
  carved length is 97, which is prime. So either K4 has no rectangle step, or
  the carved 97 is not the working length in the way a trailing-pad model
  assumes. This tempers, rather than supports, the released-length campaign of
  2026-08-23.

  Caveat on strength: the rectangle habit is evidenced by ONE panel. K1 (63)
  and K2 (369) are composite too and use no rectangle at all, so a composite
  length is not itself evidence of a geometric step.

CONSEQUENCE FOR K4

  Both rectangles are EXACT (14*24 = 42*8 = 336). If that is the habit, it
  constrains K4: 97 is prime and admits no rectangle at all, so either the habit
  breaks or the plaintext is not 97 characters. That is an independent line of
  support for released-length models, derived from ground truth rather than
  assumed. See docs/campaigns/released_length_q3_outer_columnar_inner_2026_08_23.md.

Run:
    PYTHONPATH=src python3 scripts/_infra/k3_procedural_grammar.py
    PYTHONPATH=src python3 scripts/_infra/k3_procedural_grammar.py --verify
"""
from __future__ import annotations

import argparse
import itertools
import os
import re
import sys
from collections import Counter

_ROOT = os.path.dirname(os.path.abspath(__file__))
while not os.path.exists(os.path.join(_ROOT, "src")):
    _ROOT = os.path.dirname(_ROOT)

K3_PT = (
    "SLOWLYDESPARATLYSLOWLYTHEREMAINSOFPASSAGEDEBRISTHATENCUMBEREDTHELOWERPARTOFTHEDOORWAY"
    "WASREMOVEDWITHTREMBLINGHANDSIMADEATINYBREACHINTHEUPPERLEFTHANDCORNERANDTHENWIDENINGTHE"
    "HOLEALITTLEIINSERTEDTHECANDLEANDPEEREDINTHEHOTAIRESCAPINGFROMTHECHAMBERCAUSEDTHEFLAMETO"
    "FLICKERBUTPRESENTLYDETAILSOFTHEROOMWITHINEMERGEDFROMTHEMISTXCANYOUSEEANYTHINGQ"
)

ORDERS = ("ROW_LR", "ROW_RL", "BOUST_H", "COL_TD", "COL_BU",
          "BOUST_V", "DIAG", "SPIRAL_CW", "SPIRAL_CCW")


def load_k3_ct() -> str:
    """K3 ciphertext, read from the single place the repo defines it."""
    src = open(os.path.join(_ROOT, "kryptosbot", "panel_cribs.py"), encoding="utf-8").read()
    m = re.search(r"_K3_CT\s*=\s*\((.*?)\)\s*\n", src, re.S)
    if not m:
        raise RuntimeError("could not locate _K3_CT in kryptosbot/panel_cribs.py")
    ct = "".join(re.findall(r'"([A-Z]*)"', m.group(1)))
    if len(ct) != 336:
        raise RuntimeError(f"K3 ciphertext should be 336 chars, got {len(ct)}")
    return ct


def cells(rows: int, cols: int, order: str) -> list[tuple[int, int]]:
    """Grid cells in the order a person traverses them."""
    if order == "ROW_LR":
        return [(r, c) for r in range(rows) for c in range(cols)]
    if order == "ROW_RL":
        return [(r, c) for r in range(rows) for c in reversed(range(cols))]
    if order == "BOUST_H":
        return [(r, c) for r in range(rows)
                for c in (range(cols) if r % 2 == 0 else reversed(range(cols)))]
    if order == "COL_TD":
        return [(r, c) for c in range(cols) for r in range(rows)]
    if order == "COL_BU":
        return [(r, c) for c in range(cols) for r in reversed(range(rows))]
    if order == "BOUST_V":
        return [(r, c) for c in range(cols)
                for r in (range(rows) if c % 2 == 0 else reversed(range(rows)))]
    if order == "DIAG":
        out: list[tuple[int, int]] = []
        for s in range(rows + cols - 1):
            out += [(r, s - r) for r in range(rows) if 0 <= s - r < cols]
        return out
    if order in ("SPIRAL_CW", "SPIRAL_CCW"):
        out = []
        top, bot, lef, rig = 0, rows - 1, 0, cols - 1
        while top <= bot and lef <= rig:
            out += [(top, c) for c in range(lef, rig + 1)]
            top += 1
            out += [(r, rig) for r in range(top, bot + 1)]
            rig -= 1
            if top <= bot:
                out += [(bot, c) for c in range(rig, lef - 1, -1)]
                bot -= 1
            if lef <= rig:
                out += [(r, lef) for r in range(bot, top - 1, -1)]
                lef += 1
        return out if order == "SPIRAL_CW" else [out[0]] + out[1:][::-1]
    raise ValueError(order)


def step_perm(rows: int, cols: int, fill: str, read: str) -> list[int]:
    """Permutation for: write the text in `fill` order, read it in `read` order."""
    pos = {cell: i for i, cell in enumerate(cells(rows, cols, fill))}
    return [pos[cell] for cell in cells(rows, cols, read)]


def turn90cw(rows: int, cols: int) -> list[int]:
    """Physically turn a rows x cols sheet 90 degrees clockwise, then read normally."""
    return [(rows - 1 - j) * cols + i for i in range(cols) for j in range(rows)]


def apply_(perm: list[int], text: str) -> str:
    return "".join(text[p] for p in perm)


def unapply(perm: list[int], text: str) -> str:
    out: list[str] = [""] * len(text)
    for j, p in enumerate(perm):
        out[p] = text[j]
    return "".join(out)


def all_steps(n: int):
    for rows in range(2, n):
        if n % rows:
            continue
        for fill, read in itertools.product(ORDERS, ORDERS):
            if fill != read:                       # fill == read moves nothing
                yield (rows, n // rows, fill, read)


def fit(ct: str, pt: str):
    steps = list(all_steps(len(ct)))
    depth1 = [s for s in steps if apply_(step_perm(*s), ct) == pt]
    fwd: dict[str, list] = {}
    for s in steps:
        fwd.setdefault(apply_(step_perm(*s), ct), []).append(s)
    depth2 = [(s1, s2) for s2 in steps
              for s1 in fwd.get(unapply(step_perm(*s2), pt), [])]
    return steps, depth1, depth2


def classify_panels() -> int:
    """Structural fit across all three solved panels."""
    sys.path.insert(0, os.path.join(_ROOT, "src"))
    sys.path.insert(0, _ROOT)
    from kryptos.kernel.alphabet import keyword_mixed_alphabet
    from kryptosbot.self_test import _PANELS

    ka = keyword_mixed_alphabet("KRYPTOS")
    idx = {c: i for i, c in enumerate(ka)}
    ind = idx["K"]

    def shifts(ct: str, pt: str) -> list[int]:
        return [(idx[c] - idx[p]) % 26 for c, p in zip(ct, pt)]

    def period_of(seq: list[int]):
        for p in range(1, len(seq) // 2 + 1):
            if all(seq[i] == seq[i % p] for i in range(len(seq))):
                return p
        return None

    def n_rects(n: int) -> int:
        return sum(1 for r in range(2, n) if n % r == 0)

    print(f"  {'panel':<6}{'len':>5}{'transposition':>15}{'positional sub':>17}"
          f"{'rect shapes':>13}")
    for name in ("k1", "k2", "k3"):
        p = _PANELS[name]
        ct, pt = p.ciphertext, p.known_plaintext
        per = period_of(shifts(ct, pt))
        print(f"  {name:<6}{len(ct):>5}{str(Counter(ct) == Counter(pt)):>15}"
              f"{(f'yes, period {per}' if per else 'no'):>17}{n_rects(len(ct)):>13}")

    print()
    for name in ("k1", "k2"):
        p = _PANELS[name]
        s_ = shifts(p.ciphertext, p.known_plaintext)
        per = period_of(s_)
        key = "".join(ka[(v + ind) % 26] for v in s_[:per])
        recon = "".join(ka[(idx[ch] + s_[i % per]) % 26]
                        for i, ch in enumerate(p.known_plaintext))
        print(f"  {name}: shifts recover {key!r} (declared {p.known_keyword!r}, "
              f"match={key == p.known_keyword})")
        print(f"      positional lookup alone reproduces the carved CT: {recon == p.ciphertext}"
              f"   -> no geometric step remains")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--panels", action="store_true",
                    help="structural fit across K1, K2 and K3 instead of the K3 grammar")
    ap.add_argument("--verify", action="store_true",
                    help="assert the documented result and exit nonzero on drift")
    args = ap.parse_args()

    if args.panels:
        return classify_panels()

    ct = load_k3_ct()
    assert Counter(ct) == Counter(K3_PT), "K3 is not a pure transposition"
    steps, depth1, depth2 = fit(ct, K3_PT)

    n = len(ct)
    perms = {tuple(step_perm(*s1)[p] for p in step_perm(*s2)) for s1, s2 in depth2}
    used = {o for s1, s2 in depth2 for o in (s1[2], s1[3], s2[2], s2[3])}
    same_op = [(s1, s2) for s1, s2 in depth2 if s1[2:] == s2[2:]]
    rot_pairs = [(s1, s2) for s1, s2 in depth2
                 if step_perm(*s1) == turn90cw(s1[0], s1[1])
                 and step_perm(*s2) == turn90cw(s2[0], s2[1])]

    print(f"  K3: {n} chars, pure transposition")
    print(f"  grammar: {len(ORDERS)} traversal orders x {len({s[0] for s in steps})} "
          f"rectangle shapes = {len(steps):,} single steps "
          f"({len(steps)**2:,} depth-2 compositions covered)")
    print(f"\n  depth-1 solutions : {len(depth1)}")
    print(f"  depth-2 solutions : {len(depth2)}  ->  {len(perms)} distinct permutation")
    print(f"  orders needed     : {sorted(used)}")
    print(f"  orders never used : {sorted(set(ORDERS) - used)}")
    print(f"  both steps identical : {len(same_op)} of {len(depth2)}")
    print(f"\n  solutions that are literally 'turn the sheet 90 CW', twice: {len(rot_pairs)}")
    for s1, s2 in rot_pairs:
        print(f"     write {s1[0]:>2}x{s1[1]:<2}, turn, copy   then   "
              f"write {s2[0]:>2}x{s2[1]:<2}, turn, copy")
    if rot_pairs:
        s1, s2 = rot_pairs[0]
        out = apply_(turn90cw(*s2[:2]), apply_(turn90cw(*s1[:2]), ct))
        print(f"\n  executing the first of those on the real K3 ciphertext:")
        print(f"     {out[:76]}")
        print(f"     matches K3 plaintext exactly: {out == K3_PT}")

    if args.verify:
        ok = (len(depth1) == 0 and len(depth2) == 48 and len(perms) == 1
              and used == {"ROW_LR", "ROW_RL", "COL_TD", "COL_BU"}
              and len(same_op) == 24 and len(rot_pairs) == 6)
        print(f"\n  VERIFY: {'PASS' if ok else 'FAIL (documented result drifted)'}")
        return 0 if ok else 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
