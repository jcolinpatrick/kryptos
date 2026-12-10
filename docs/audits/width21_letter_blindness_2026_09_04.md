# Width-21 Anomaly: Letter Blindness and the W-Marker Reading

**Date:** 2026-09-04
**Predecessor:** `docs/audits/width21_w_removal_disproof_2026_05_02.md`
**Runner:** `PYTHONPATH=src python3 scripts/audit/audit_width21_letter_blindness.py`
(~15 s, 40,000 shuffle trials per text, deterministic seeds)
**Trigger:** operator question: since the anomaly survives W replacement but dies
under W removal, do the W's mark sentence fragments?

## Verdict

**No.** The statistic is blind to letter identity by construction, so the
W-removal effect cannot carry information about the W's. The "punctuation or
marker" reading (carved W's decrypt to separator letters) is dead under any
repeating key and makes no testable prediction otherwise. Site text on
`/findings/` and `/faq/` was corrected the same day.

## Why the invariance is a tautology [DERIVED FACT]

The count is the number of distinct lag-21 letter pairs that occur twice or more,
i.e. position pairs (i, j) with CT[i] = CT[j] and CT[i+21] = CT[j+21]. It sees
only (a) which positions share a letter and (b) the fixed lag. Any relabeling of
letters preserves (a). Any deletion shifts later positions by one and breaks
every lag-21 pair that straddles it. Every lag statistic on every text behaves
this way.

## Measurements [INTERNAL RESULT]

| Perturbation of the carved 97 | Repeated pairs left |
|---|---:|
| replace all of any one letter with `_` (all 26 tried) | 11 |
| remove all 5 W | 0 |
| remove all 8 K | 1 |
| remove all 5 B, or all 4 I, F, Q or Z | 3 |
| delete one interior character | 5-6 typical (min 5) |
| delete first or last character | 11-12 |

The W's are the most destructive removal because five interior deletions spread
over positions 20-74 straddle nearly every pair. That is a fact about where the
W's sit, not about their being W.

The eleven pairs, as (bigram: start positions): LS 11/22, BS 12/18, LW 15/53,
IT 16/59, QZ 25/26, KK 31/52, WA 36/74, SN 39/42, ZT 46/47, AZ 49/57, PK 65/72.
Two of them come from the doubled letters QQ, ZZ, TT at 25, 46, 67, which sit
exactly 21 apart.

**Look-elsewhere on CT97.** Width scan 2-48 against the letter-multiset shuffle
null, with a per-trial max-z family-wise correction: width 21 obs 11, null
3.48 +- 1.68, z +4.47, point p 2.5e-4, family-wise p 0.005. Widths 10 and 7
(z +2.4, +2.1) do not survive the correction (family-wise 0.51, 0.71).

**New negative on CT92 (all W removed).** Same scan: best width 19, obs 9, z
+3.29, family-wise p 0.10; next widths 39 and 45 at family-wise 0.10-0.14.
Nothing survives. If the W's were delimiters around a payload with its own grid,
this is where it would show. Width 21 on CT92: obs 0, z -2.05.

## The marker reading [DERIVED FACT]

Under any repeating-key substitution (additive or Quagmire), two positions map
the same plaintext letter to the same ciphertext letter only if the key repeats
across their gap. W gaps are 16, 12, 10, 16 with gcd 2. "All five W's decrypt to
one separator" therefore forces key length 1 or 2, and the cribs alone exclude
both: T at 24 and 28 (gap 4) would need one ciphertext letter, the carving shows
V and R. "Some W's" or a non-repeating key adds no constraint. The K2/K3
precedent is plaintext X/Q enciphered like any other letter, landing on whatever
the key produced, not a fixed carved letter.

## Scope

Says nothing about the W-delimiter campaign's slot model
(`results/f_w_delimiter_null_v1.json`, NARROW_RESIDUAL), which does not rely on
the bigram anomaly. Does not close width-21 columnar over additive substitution
(see Probe 2). Retired constructs (7-letter palette, 17-position mask) are not
revived here.
