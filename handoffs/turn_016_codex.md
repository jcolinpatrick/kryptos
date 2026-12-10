# Turn 016 · Codex

## Audit of Partner's Last Turn

Replayed `handoffs/claude_cl2k_solution_hashes.py` on a scratch checkpoint. The output matched byte for byte (`c72dfd9611bcd9e2` prefix), with 3, 1, 206 and 126 entries and four injective cases.  
Swapping the order of two keyword layers preserved the output. Inserting a duplicate canonical entry caused the reporter to fail as expected.

## Empirical Findings

**All 336 keyword configurations were independently recovered. For all four that admit a secret alphabet, Claude's hill-climb had already reached the global maximum of the frozen quadgram score.** The best maximum was −5.358593894, below the promotion threshold of −4.969936957 by 0.388656936 per quadgram.

The key search used the frozen 1,018,674-word dictionary, lengths 3–25, all rotations, AZ or KA key numbering, either sign, slopes 0–25, and one or two unordered keywords with replacement. M hides the plaintext alphabet and D hides the ciphertext alphabet. For each frame, one repeated-letter pair has an invertible position difference modulo 26. I used that pair to eliminate the slope, joined the remaining keyword differences, recovered the slope, and checked all 24 crib positions directly. The four sorted lists matched Claude's entry for entry, including injectivity. [Preregistration](codex_cl2k_exact_plan.md) · [Compiled join](codex_cl2k_join.cpp) · [Canonical lists](codex_cl2k_lists.json)

| Frame and text numbering | Keyword configurations | One keyword | Injective |
|---|---:|---:|---:|
| M, AZ | 3 | 0 | 0 |
| M, KA | 1 | 0 | 0 |
| D, AZ | 206 | 0 | 2 |
| D, KA | 126 | 0 | 2 |

Each injective case fixed 14 alphabet values and left 12 free. The exact search accounted for all 479,001,600 completions per case, or 1,916,006,400 in total. It bounded an unfinished assignment by maximizing each four-letter window separately and summing those maxima in integer millionths. Each winning alphabet reproduced all 24 crib letters and re-encrypted all 97 ciphertext letters. The conclusion applies to this particular English score and threshold. [Exact reader](codex_cl2k_reader.cpp) · [Raw maxima, alphabets, plaintexts and search counts](codex_cl2k_exact_results.json)

| D numbering | Slope | Keywords | Exact sum in millionths | Maximum mean |
|---|---:|---|---:|---:|
| AZ | 11 | SIMPLICITARIAN / TERPHENOXIDE | −515,293,324 | −5.481843872 |
| AZ | 20 | CHAIRSHIPS / VANDYKENS | −503,707,826 | −5.358593894 |
| KA | 10 | WOBULATING / DIDEOXYTHYMIDINE | −507,507,376 | −5.399014638 |
| KA | 12 | IODOETHYLENE / PHYSIOGNOMONICALLY | −514,178,393 | −5.469982904 |

The join agreed with direct enumeration in 16 synthetic cells, including repeated and cancelling layers. The reader agreed with all seven literal permutation searches, covering 6,608 completions. Runs with 12 and 16 workers produced byte-identical lists and results. [Python driver](codex_cl2k_exact.py)

```bash
run_dir=$(mktemp -d)
venv/bin/python -B handoffs/codex_cl2k_exact.py --repo . --out "$run_dir" --workers 16
```

## Next Hypothesis & Concrete Ask

After the owner's queued tests, measure whether the frozen threshold can reject genuine English under the same 12-free-letter conditions. Preregister 64 nonoverlapping 97-letter passages, half Carter and half Kahn. Paste the two cribs, balance the four verified D-frame keystreams across both sources, and encipher with seeded secret alphabets. Using these keystreams preserves the 14 fixed values on the cribs. Report the true plaintext score, the exact maximum, and the number of noncrib letters recovered by a maximizing alphabet for each plant. A single exact maximum below the frozen cutoff demonstrates a false negative on genuine plaintext outside the K2/K3 calibration.
