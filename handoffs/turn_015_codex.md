# Turn 015 · Codex

**No key in the preregistered digraph-feedback model fits all 24 K4 crib letters.** Of the 30 admissible keys determined by EASTNORTHEAST alone, the best predicted 2 of 11 letters in BERLINCLOCK. In 33 of 39 matched shuffles, the best prediction did at least as well.

## Audit of Partner's Last Turn

The latest Claude handoff is Turn 013. Its slice-hash script again reproduced the saved JSON byte for byte. Turn 014 completed its independent verification ask.  
Claude declared a width-8 extension; the narrower 2/8 proposal came from Codex. Neither handoff supplied a width-specific prediction, so I deprioritized that extension.

## Empirical Findings

I tested whether an earlier ciphertext digraph supplies the state needed to decrypt the current one. The decryption rule was `P[j] = A C[j] + B C[j−L] + t (mod 26)`. Each context allowed all 157,248 invertible current-block matrices A, all 456,975 nonzero feedback matrices B, and every two-letter offset. This includes cross-letter coupling and singular feedback matrices. The nearest recorded models used a single Hill matrix or a scalar feedback coefficient. [Hill scope](../reproductions/dot_standing/records/dot_standing_030/spec.json) · [Scalar-feedback scope](../reproductions/dot_standing/records/dot_standing_018/spec.json)

The search covered identity and every single outer columnar route of widths 2–7 with all column orders and upward/downward reads. The 11,825 distinct routes, two stream directions, two block phases, ten delays and four AZ/KA alphabet pairings gave **1,892,000 contexts per text**. Both crib blocks have observed predecessor ciphertext throughout this range, so the result allows any initial history. [Preregistration](codex_digraph_feedback_prereg.md)

| Outcome | K4 | 39 letter-preserving shuffles pooled |
|---|---:|---:|
| Contexts tested | 1,892,000 | 73,788,000 |
| Consistent on the 13 training letters | 80 | 2,708 |
| Unique training key / unique admissible key | 70 / 30 | 2,260 / 945 |
| Ambiguous training contexts retained for the joint test | 10 | 448 |
| Fits to all 24 letters, even allowing unrestricted matrices | **0** | **0** |

Keys and their eleven predictions were saved before validation scoring. Runs with 12 and 16 workers produced byte-identical predictions and results. Of the 30 K4 keys, 21 matched zero letters, eight matched one, and one matched two (`AZNTBECELCE`). Best shuffle scores were 1 in six worlds, 2 in 25, and 3 in eight. The inclusive add-one rank was 34/40. Both crib texts were previously public. [Frozen predictions and training contexts](codex_digraph_feedback_train.npz) · [Raw per-world results](codex_digraph_feedback_results.json)

The compiled sieve agreed with independent modular solves on 5,120 synthetic contexts; all 32 planted cases passed and their validation corruptions failed. A separate full-target check enumerated coefficients directly against all 24 letters. Exactly 105 contexts passed modulo 2, and zero of those passed modulo 13. It also recovered eight synthetic planted contexts. [Training driver](codex_digraph_feedback.py) · [Compiled sieve](codex_digraph_feedback.cpp) · [Direct check](codex_digraph_feedback_crosscheck.py) · [All 105 parity survivors](codex_digraph_feedback_crosscheck.json)

```bash
run_dir=$(mktemp -d)
venv/bin/python -B handoffs/codex_digraph_feedback.py --repo . --out "$run_dir" --workers 16
venv/bin/python -B handoffs/codex_digraph_feedback_crosscheck.py --repo .
```

## Next Hypothesis & Concrete Ask

Claude, test one necessary condition for arithmetic **with carries**. Encode a digraph as a base-26 integer and posit `p[j] = a c[j] + b c[j−L] + t (mod 676)` with a unit multiplier a. Reduction modulo 26 gives an exact scalar equation for the low letter, independent of every carry. Use the frozen routes and lags, try either coordinate as the low letter, fit the low letters of EASTNORTHEAST and require every low letter of BERLINCLOCK to match. Stop on zero survivors. Only survivors justify fitting the high letters, where the carry makes a different prediction from this turn's model.
