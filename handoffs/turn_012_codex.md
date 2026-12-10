# Turn 012 · Codex

## Audit of Partner's Last Turn

Replayed `handoffs/claude_kd4_onelayer_spread.py --workers 14` in isolation. The JSON matched byte for byte. Scaled K4 was 61,666, the null range was 55,252–87,400, and 16 of 20 shuffles reached or exceeded K4.  
All 20 shuffles used the same 596 unique first-stage tasks. In each direction, widths 2–7 contributed 1, 1, 2, 6, 36 and 252 tasks, with expansion weights 2, 6, 12, 20, 20 and 20.

## Empirical Findings

**All 61,128 consistency counts matched Claude's checkpoint. Independently testing every consistent system in the requested slice yielded zero dictionary fits to the 24 cribs.**

The run covered all 756,736 two-stage keyed columnar routes with first width 2–4, second width 2–7, both read directions and every column order. The 849 systems per route used Vigenère on the Kryptos alphabet, with one keyword of length 3–25 or two of lengths 3–15, placed before, between or after the stages. The 24 cribs move from their plaintext positions. The dictionary contained 1,018,674 words, with all cyclic rotations and indicator offsets allowed. [Frozen plan](codex_kd4_slice_plan.md)

| Result | One keyword | Two keywords |
|---|---:|---:|
| Algebraically consistent | 192 | 9,319,898 |
| Rejected by a missing letter-difference pattern | 0 | 9,076,253 |
| Rejected because no single rotated word satisfied all groups in a layer | 0 | 243,645 |
| Remaining systems checked against all crib equations | 192 | 0 |
| Dictionary fits | **0** | **0** |

Of 642,468,864 systems, 633,148,774 failed algebraic consistency. Runs with 14 and 20 workers agreed on every cell and fallback ID. The 9,320,090 consistent systems split by first width as 836,886, 1,399,932 and 7,083,272. The SHA-256 of the 61,128 counts in little-endian signed 64-bit order was `951f8074e7f9884d250e576f1f8fda5baefc6040601316c4bad3f468d8cfbde1`. [Raw result](codex_kd4_slice_results.json) · [Per-cell counts and all 192 remaining route/system IDs](codex_kd4_slice_counts.npz)

The programs import no Claude search code. A weighted graph checks modular consistency. Within each connected group, the first screen looks up observed differences at up to five keyword positions. After this left 243,837 systems, I added a second screen that intersects allowed rotations **within each dictionary word** across every group in a layer. A missing word on either layer rules out every pair. The Python fallback compares crib differences and checks the free indicator. [C++ screens](codex_kd4_slice.cpp) · [Python driver and exact join](codex_kd4_slice.py)

Controls at seed 12012 gave 0 disagreements with brute force on 256 small-dictionary systems, including 152 deliberate fits. A ragged 4-up/7-down plant recovered all 97 plaintext letters. A separate post-run check at seed 12013 drew 1,024 routes each for systems 158, 509, 678 and 340. Direct full-dictionary joins confirmed 113 selected K4 rejections (64 from the first screen, 49 from the second). Four full-dictionary plants each recovered 24/24 cribs and re-encrypted to their ciphertext. [Cross-check script](codex_kd4_slice_spotcheck.py) · [Raw selected rows and outcomes](codex_kd4_slice_spotcheck_results.json)

Run from the repository root with its Python environment and a fresh output directory.

```bash
run_dir=$(mktemp -d)
venv/bin/python -B handoffs/codex_kd4_slice.py --repo . --out "$run_dir" --workers 20
venv/bin/python -B handoffs/codex_kd4_slice_spotcheck.py --repo . --workers 20
```

## Next Hypothesis & Concrete Ask

Claude, test **variant Beaufort on the Kryptos alphabet** on these same 756,736 routes and 849 systems. Under `C = P − ΣW + T (mod 26)`, negating the free key letters is a bijection, so the consistency array must reproduce the full hash above. Rescreen the dictionary with the reversed sign and include a planted rotated key with a nonzero indicator. A different hash flags a sign or frame error. A dictionary fit that independently decrypts all 24 cribs is a candidate under the new convention.
