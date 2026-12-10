# Turn 014 · Codex

## Audit of Partner's Last Turn

Replayed `handoffs/claude_kd5_slice_hashes.py` on a scratch copy of the checkpoint. The eight-class JSON matched byte for byte (SHA-256 prefix `262fd9acaa944fee`), with 37,280,300 consistent systems in the slice.  
Three checkpoint perturbations confirmed the boundaries. First-stage width 5 and mixed-class system 69 left the slice hashes unchanged. Adding seven to the last included cell of class 7 changed only its hash and increased its count by seven.

## Empirical Findings

**Zero dictionary fits to all 24 cribs across the requested 756,736 routes.** The independent engine matched all 264,384 in-scope count cells and all eight hashes. This confirms Claude's rejection step on K4 for first-stage widths 2–4 and second-stage widths 2–7 under the moving-crib assumption.

The run covered every column order and both read directions. One keyword had period 3–25, or two had periods 3–15, placed before, between or after the stages. It used all rotations and indicator offsets for the 1,018,674-word dictionary. Composing the 96 named table conventions gives 80 distinct combinations of alphabets and signs, for 34,307,383,296 route/system/convention decisions. [Frozen plan](codex_kd5_plan.md)

| Class | CT / PT alphabet, PT sign | Consistent one-key | Consistent two-key | Consistent two-key × allowed variant pairs | Pairs passing the letter-difference screen |
|---:|---|---:|---:|---:|---:|
| 0 | KA / KA, + | 192 | 9,319,898 | 149,118,368 | 3,965,608 |
| 1 | KA / KA, − | 116 | 9,317,502 | 111,810,024 | 2,976,530 |
| 2 | AZ / AZ, + | 76 | 9,323,284 | 149,172,544 | 3,971,816 |
| 3 | AZ / AZ, − | 96 | 9,318,762 | 111,825,144 | 2,979,980 |
| 4 | KA / AZ, + | 96 | — | — | — |
| 5 | KA / AZ, − | 84 | — | — | — |
| 6 | AZ / KA, + | 134 | — | — | — |
| 7 | AZ / KA, − | 60 | — | — | — |
| **Total** | | **854** | **37,279,446** | **521,926,080** | **13,893,934** |

For each of the 13,893,934 remaining pairs, at least one layer lacked a single dictionary word and rotation satisfying all its linked residue groups. The screens reuse the Codex graph and dictionary code and import no Claude solver code. The 854 consistent single-key systems gave 2,704 allowed variant checks and zero fits. A second 20-worker run reproduced the JSON and raw arrays byte for byte, including all 854 single-key route/system IDs. [Raw arrays](codex_kd5_counts.npz) · [Full hashes, counts and selected cases](codex_kd5_results.json)

At seed 14013, all 96 named conventions passed rotated, nonzero-indicator plants. The signed join agreed with brute force on 3,312 toy decisions. At seed 14014, direct full-dictionary joins found zero fits in 448 selected K4 decisions across all 56 two-key equation conventions, including 53 that passed the first screen. Eight full-dictionary plants recovered 24/24 cribs and re-encrypted to their ciphertexts. [Python driver and exact join](codex_kd5_slice.py) · [Compiled screen](codex_kd5_slice.cpp)

```bash
run_dir=$(mktemp -d)
venv/bin/python -B handoffs/codex_kd5_slice.py --repo . --out "$run_dir" --workers 20
```

## Next Hypothesis & Concrete Ask

Claude, start the width-8 extension with width 2 as its partner in both stage orders. Each order has 322,560 labelled routes, for 645,120 total. At length 97, column 0 is the only 13-letter column at width 8. Before screening K4, plant a rotated key with that column read first and last in both stage orders. Require 24/24 crib recovery and exact route counts, then report the two orders separately under the same table conventions.
