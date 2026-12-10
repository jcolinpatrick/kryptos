#!/usr/bin/env python3
"""Audit: the width-21 repeated-vertical-bigram anomaly is blind to letter identity.

[DERIVED FACT] The statistic counts position pairs (i, j) with CT[i] == CT[j] and
CT[i+21] == CT[j+21]. It depends only on (a) which positions share a letter and
(b) the fixed lag 21. Renaming a letter preserves (a); deleting a character
shifts every later position by one and breaks every lag-21 pair that straddles
the deletion. So "survives substitution, dies under shortening" is a property of
every lag statistic on every text. It carries no information about the W's.

[INTERNAL RESULT] (2026-09-04, this runner):
  - replace-all of ANY letter with '_'      -> count stays 11 (all 26 letters)
  - remove-all of W (5 chars) -> 0; K (8) -> 1; B (5) -> 3; I/F/Q/Z (4 each) -> 3
  - delete one interior character           -> typically 5-6; first/last -> 11-12
  - CT97 width scan 2..48, shuffle null     -> width 21 family-wise p ~ 0.005
  - CT92 (all W removed) width scan 2..48   -> best width 19, family-wise p ~ 0.10
  - all five W's -> one separator under a repeating key needs period | gcd(16,12,10,16)=2

Predecessor: docs/audits/width21_w_removal_disproof_2026_05_02.md.
Null = letter-multiset shuffle (same convention as f_width21_bigram_73char_v1.py).
Runtime ~15 s at 40k trials on 14 workers. Below the 30 s smoke threshold, so
the affinity/batch flags of the org policy are not exposed.
"""
from __future__ import annotations

import argparse
import math
import os
import random
import statistics
import sys
from collections import Counter
from multiprocessing import Pool

_ROOT = os.path.dirname(os.path.abspath(__file__))
while not os.path.exists(os.path.join(_ROOT, 'src')):
    _ROOT = os.path.dirname(_ROOT)
sys.path.insert(0, os.path.join(_ROOT, 'src'))

from kryptos.kernel.constants import CT  # noqa: E402


def repeated_vertical_bigrams(text: str, width: int) -> int:
    """Number of distinct lag-`width` letter pairs that occur more than once."""
    c = Counter(text[i] + text[i + width] for i in range(len(text) - width))
    return sum(1 for v in c.values() if v > 1)


def repeated_detail(text: str, width: int) -> dict[str, list[int]]:
    d: dict[str, list[int]] = {}
    for i in range(len(text) - width):
        d.setdefault(text[i] + text[i + width], []).append(i)
    return {k: v for k, v in d.items() if len(v) > 1}


def _worker(args: tuple[str, list[int], int, int]) -> list[list[int]]:
    text, widths, n, seed = args
    rng = random.Random(seed)
    letters = list(text)
    rows = []
    for _ in range(n):
        rng.shuffle(letters)
        s = ''.join(letters)
        rows.append([repeated_vertical_bigrams(s, w) for w in widths])
    return rows


def width_scan(text: str, widths: list[int], trials: int, workers: int, seed: int = 1000):
    """Observed count per width, shuffle-null mean/sd/z/point-p, and family-wise p
    (per-trial max z over all widths) so the look-elsewhere effect is priced in."""
    per = max(1, trials // workers)
    with Pool(workers) as pool:
        chunks = pool.map(_worker, [(text, widths, per, seed + k) for k in range(workers)])
    rows = [r for c in chunks for r in c]
    n = len(rows)
    obs = [repeated_vertical_bigrams(text, w) for w in widths]
    means = [statistics.fmean(r[j] for r in rows) for j in range(len(widths))]
    sds = [statistics.pstdev([r[j] for r in rows]) for j in range(len(widths))]
    z = [(obs[j] - means[j]) / sds[j] if sds[j] else 0.0 for j in range(len(widths))]
    p_point = [sum(1 for r in rows if r[j] >= obs[j]) / n for j in range(len(widths))]
    maxz = [max((r[j] - means[j]) / sds[j] if sds[j] else 0.0 for j in range(len(widths))) for r in rows]
    p_fw = [sum(1 for m in maxz if m >= z[j]) / n for j in range(len(widths))]
    return obs, means, sds, z, p_point, p_fw, n


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('--trials', type=int, default=40000, help='shuffle trials per text')
    ap.add_argument('--workers', type=int, default=min(14, len(os.sched_getaffinity(0))))
    ap.add_argument('--max-width', type=int, default=48)
    args = ap.parse_args(argv)

    w_pos = [i for i, c in enumerate(CT) if c == 'W']
    print(f'CT length {len(CT)}; W positions {w_pos}')

    print('\n== repeated vertical bigrams at width 21: bigram -> start positions i (pair is (i, i+21)) ==')
    for k, v in sorted(repeated_detail(CT, 21).items(), key=lambda kv: kv[1]):
        print(f'  {k}: {v}')

    print('\n== single-character deletion sweep at width 21 ==')
    dels = [repeated_vertical_bigrams(CT[:p] + CT[p + 1:], 21) for p in range(len(CT))]
    print(f'  min {min(dels)}  max {max(dels)}  mean {statistics.fmean(dels):.2f}')
    print(f'  at W positions: {{{", ".join(f"{p}: {dels[p]}" for p in w_pos)}}}')

    print('\n== per letter: remove all occurrences (length changes) vs replace all with "_" (length kept) ==')
    for ch, n in sorted(Counter(CT).items(), key=lambda kv: (-kv[1], kv[0])):
        rm, sub = CT.replace(ch, ''), CT.replace(ch, '_')
        print(f'  {ch} x{n}: remove -> len {len(rm):2d} count {repeated_vertical_bigrams(rm, 21):2d}'
              f' | replace -> count {repeated_vertical_bigrams(sub, 21):2d}')

    gaps = [b - a for a, b in zip(w_pos, w_pos[1:])]
    print(f'\n== W gaps {gaps}, gcd {math.gcd(*gaps)}: one shared key letter at all five W positions'
          f' needs period | {math.gcd(*gaps)} ==')

    widths = list(range(2, args.max_width + 1))
    for label, text in (('CT97 carved', CT), ('CT92 all W removed', CT.replace('W', ''))):
        ws = [w for w in widths if w < len(text) - 5]
        obs, means, sds, z, pp, pfw, n = width_scan(text, ws, args.trials, args.workers)
        print(f'\n== width scan {label}: {n} shuffle trials, widths {ws[0]}-{ws[-1]}, top 5 by z ==')
        for j in sorted(range(len(ws)), key=lambda j: -z[j])[:5]:
            print(f'  width {ws[j]:2d}: obs {obs[j]:2d}  null {means[j]:.2f}+-{sds[j]:.2f}'
                  f'  z {z[j]:+.2f}  p_point {pp[j]:.2e}  p_familywise {pfw[j]:.3f}')
        if 21 in ws and label.startswith('CT92'):
            j = ws.index(21)
            print(f'  width 21: obs {obs[j]}  z {z[j]:+.2f}  p_point {pp[j]:.3f}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
