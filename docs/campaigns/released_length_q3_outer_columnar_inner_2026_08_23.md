# Pre-registration: released-length Q3-OUTER over columnar-INNER (real K4)

**Date:** 2026-08-23
**Branch:** `ctf-paradigm-local`
**Kernel commit at freeze:** `a3cf4a77a6cc2f5087b8bf04658b56ffdedff4be`
**Status:** PRE-REGISTERED, NOT YET RUN. Frozen before any real-K4 observable.
**Campaign ID:** `f_released_length_q3_outer_columnar_inner_2026_08_23`
**Supersedes nothing.** Extends the scope of
`f_quagmire_iii_outer_columnar_inner_2026_06_17` along one axis its own
`assumption_bundle` declares out of scope (`fixed_97`).

**Justification probe (committed, reproducible):**
`scripts/campaigns/prereg_released_length_blindness_probe_2026_08_23.py`

**Provenance of the architecture:** Colin's operating directive of 2026-06-17
(`feedback_ctf_window_into_k4_2026_06_17`), recorded as a directive and NOT
auto-promoted to `[PUBLIC FACT]`. Real-K4 admissibility and conditional-null
gates apply to any candidate this campaign produces.

---

## 0. The one-line claim this pre-registration rests on

> The 2026-06-17 campaign ran the right architecture in the wrong frame. If K4
> is `Q3(columnar(PT))` with `|PT| < 97`, that campaign was measurably blind to
> it, and the blindness is near-total once the carve padding exceeds two
> characters.

This is measured, not argued. See §1.

---

## 1. Why this cell: the measured blindness

`f_quagmire_iii_outer_columnar_inner_2026_06_17` closed CLEAN_NULL with a best
kernel-verified `crib_score` of **7/24** over 366 period keywords x 360
columnar keywords x 3 tableaux. Note that 7 is **exactly** the maximum of the
cached `crib_score__matched_variant_family__AZ__n97` null distribution
(100,000 samples, `null_baselines/manifest.json`). The run landed on the noise
ceiling, not below it.

That campaign's `assumption_bundle` contains the literal entry `fixed_97`. The
question this pre-registration asks is what that assumption cost.

**Probe design.** Plant a known solution (both disclosed cribs at their
canonical anchors 21-33 and 63-73), encrypt it under the model at length `L`,
append `97 - L` filler characters, then decrypt the same carved text twice:
once in the correct frame (`CT[:L]`, columnar grid length `L`) and once in the
2026-06-17 frame (`CT[:97]`, columnar grid length 97).

**Result** (seed 7, 126 planted controls over the 42 clean `(L, width)` pairs
with `L` in [74, 97] and width in [4, 21]):

| Frame | mean `crib_score` | max | escalations (>= 18) | above n97 null max (> 7) |
|---|---:|---:|---:|---:|
| Correct (`L`) | 24.00 | 24 | 126/126 | 126/126 |
| Fixed-97 | 5.87 | 20 | 6/126 | 23/126 |

Broken out by carve-padding size:

| Padding | n | escalations (>= 18) | above null max (> 7) |
|---|---:|---:|---:|
| `pad <= 2` (L >= 95) | 21 | 6 | 16 |
| **`pad >= 3` (L <= 94)** | **105** | **0** | **7** |

**Seed stability** (seeds 7, 11, 23, 101, 999): the `pad >= 3` escalation count
is **0/105 in every run**; the correct frame recovers 24/24 in every run; the
fixed-97 mean stays in [5.79, 5.98].

**Reading.** The fixed-97 frame retains partial sensitivity only when the
padding is one or two characters, where the two frames nearly coincide. For
three or more padding characters it is effectively blind: a true solution would
have been reported as noise. Therefore the 2026-06-17 CLEAN_NULL is consistent
with **either** "no true key in the pool" **or** "true key in the pool, wrong
length". Those two are not distinguished by that result, and this campaign
distinguishes them.

**Structural corollary (why the length axis is not arbitrary).** 97 is prime.
For every width in [4, 21] a columnar grid on 97 characters is maximally
ragged; **no width divides 97**. Requiring a complete rectangular grid, which
is what a hand cipher executed on ruled paper most naturally produces, forces
`|PT| != 97` and collapses the `(length, width)` lattice from 432 pairs to 42.
The length axis is therefore not a free parameter bolted on to rescue a dead
hypothesis; it is the axis the prime carve length was always pointing at.

---

## 2. Encryption model under test

```
  PT           true plaintext, |PT| = L, 74 <= L <= 96
  E1 = columnar_read(PT, width w, col_order from keyword)      |E1| = L
  E2 = Q3(E1, tableau, period_keyword, indicator)              |E2| = L
  CT97 = pad(E2)                                               |CT97| = 97
```

`pad` places `97 - L` carve-filler characters, either all trailing (primary) or
all leading (secondary S2). The decrypt therefore peels: strip the padding,
peel Q3, undo the columnar at grid length `L`.

**Why `L >= 74`:** crib position 73 (`BERLINCLOCK`'s last character) must exist
in the plaintext frame. `L = 74` is the hard floor.

**Why the disclosed crib indices survive under trailing padding.** With all
padding after position `L - 1`, and `L >= 74`, positions 0..73 are identical in
the carved frame and the true frame. Sanborn's index disclosures therefore
require no reinterpretation, and **anchored `score_candidate` remains the
correct scorer**. This is the single reason the primary tier can keep the
strong anchored 24-point statistic instead of falling back to free alignment.
Under leading padding (S2) the indices shift by `97 - L` and the cribs must be
re-anchored, which is why S2 is secondary and separately corrected.

**Bean:** INAPPLICABLE BY CONSTRUCTION. The inner layer is a non-additive
transposition, so no positional additive keystream `CT[i] -> PT[i]` exists for
`BEAN_EQ` / `BEAN_INEQ` / `BEAN_LINEAR` to constrain. `bean_passed` is recorded
but is **not** a gate (`feedback_bean_pass_not_promising`).

**Retired-claim guard:** the padding model is a contiguous block at one end. It
is NOT a null mask, does NOT reference `CONSENSUS_NULL_POSITIONS`, and does NOT
revive the retired `{B,G,I,K,O,W,Z}` palette. No position-selection rule of any
kind is used in the primary or secondary tiers.

---

## 3. Frozen parameters (two-tier, per `feedback_two_tier_preregistration`)

Pools are the **same** as 2026-06-17 so the comparison is a clean differential
on the length axis alone: `wordlists/thematic_keywords.txt` filtered to `[A-Z]+`
and screened by the public-art rule (`feedback_k4_keywords_must_fit_public_art_context`).
Measured pool sizes at this commit: **365** period keywords (length 3-15),
**359** columnar keywords (length 5-21), **3** tableaux
{KRYPTOS, PALIMPSEST, ABSCISSA} with canonical indicators {K, P, A}.

**Alphabet-pair convention axis (new, 2 values).** 2026-06-17 tested only the
diagonal `ct_alphabet == pt_alphabet == tableau`. Added here:

- `conv_diag`: `ct_alphabet_keyword = pt_alphabet_keyword = tableau` (the K1/K2
  convention when tableau = KRYPTOS; regression-locked by
  `tests/test_transforms.py::test_k1_groundtruth`).
- `conv_fixed_ct`: `ct_alphabet_keyword = "KRYPTOS"`, `pt_alphabet_keyword = tableau`.

| Tier | Grid | Padding | Scoring | Configs | Core-min |
|---|---|---|---|---:|---:|
| **P1** (primary) | clean only (`w \| L`) | trailing | anchored | 2,146,200 | 2.2 |
| S1 | ragged allowed | trailing | anchored | 18,082,830 | 18.6 |
| S2 | clean only | leading | anchored, re-anchored cribs | 2,146,200 | 2.2 |
| S3 | clean only | trailing | anchored | 47,216,400 | 48.5 |
| | | | **total** | **69,591,630** | **71.5** |

S3 is the lcm-stacked arm, `CT = Q3_b(Q3_a(columnar(PT)))`, with the second
period pool capped at the same 22-word length-diverse coprime slice used in
2026-06-17. S3 costs roughly 2x per config (two substitution layers), so its
budget carries a 2x factor in §8.

**Free-alignment arm: deliberately EXCLUDED from this pre-registration.** It
requires length-matched *free* null baselines that do not exist (§5), and free
scoring lowers the crib threshold from 24 to 13 while widening the search. Any
free arm is a separate pre-registration with its own multiplicity budget. This
closes the cross-scorer escape hatch.

---

## 4. Planted-control gate (MUST pass before any real-K4 dispatch)

The campaign aborts unless, for a sample covering at least 10 distinct `L`
values across both arms and both conventions:

1. round-trip is exact (`decrypt(encrypt(PT)) == PT`), and
2. anchored `crib_score == 24` on the recovered plaintext.

The probe in §1 already demonstrates this at 126/126 for the single-Q3 arm.
The gate must be re-run inside the campaign script, against the dispatcher
path actually used, before real CT is touched.

**AUDIT-3 acknowledgement:** `crib_score == 24` on a planted control proves the
pipeline is wired correctly. It is **not** evidence about K4, and per
`project_bean_vacuous_when_cribs_pasted_2026_08_23` a forced-crib string can
reach 24 with `bean_passed` while being gibberish. Escalation therefore
requires the n-gram floor in §6, not crib score alone.

---

## 5. Null model: the cached baselines are INVALID here

**This is the methodological crux and it must not be skipped.**

Every distribution in `null_baselines/manifest.json` is calibrated at
`n_chars = 97` (verified: 27 distributions, all keyed `...__n97`). This
campaign scores plaintexts of length `L` in [74, 96]. Comparing an `L = 84`
observation against an `n97` null is a misspecified null of exactly the kind
`conditional-null-methodology` exists to prevent: the crib density
(24 fixed positions out of `L` rather than out of 97) rises as `L` falls, so
the `n97` null is **anti-conservative** at short `L`.

Two nulls are required, both frozen here:

| Null | Method | n | Purpose |
|---|---|---|---|
| **N-A** length-matched family null | `calibrate_null_baselines.py --n-chars L` for each `L` in the tested set, `matched_variant_family`, AZ, anchored | 50,000 per `L` | per-length noise ceiling |
| **N-B** matched-keyword null | M = 200 replicates; resample the real pools with same-length words from `wordlists/english.txt` excluding `REAL_KEYWORDS`; identical dispatch and scoring path | 200 per arm | matches search **breadth**, not just length |

N-B is the primary inferential null because it matches breadth and length
simultaneously and is self-calibrating per arm. N-A is reported alongside so
the result is comparable to the rest of the repo's record. `null_beats_real`
must be reported for both.

**Anti-drift:** N-A must be rebuilt at the campaign's own HEAD. Per
`project_null_cache_head_pin_deploy_loop_2026_08_23`, a commit between
calibration and run re-stales the cache. Calibrate, run, and only then commit.

---

## 6. Kill rule and thresholds (FROZEN before the run)

Frozen now, not adjustable by the data:

```
CRIB_SIGNAL          = 18     kernel-verified anchored crib_score
NGRAM_FLOOR          = -6.20  non-crib per-char quadgram score
                              (crib_paste_artifact:v1 threshold)
P_GATE               = 1e-6   family-wise, vs N-B
```

- **ESCALATE** a config iff **all three** hold: kernel-verified
  `crib_score >= 18` **and** non-crib per-char n-gram `> -6.20` **and**
  family-wise `p <= 1e-6` against N-B.
- **CLEAN_NULL** iff zero configs across all executed tiers reach
  `crib_score >= 18`.
- **INCONCLUSIVE** if any tier is budget-cut or times out. A timeout is
  never a disproof (`feedback_pool_worker_no_per_task_timeout`).

The n-gram conjunct is mandatory and is the direct lesson of
`project_bean_vacuous_when_cribs_pasted_2026_08_23`: with cribs at fixed
positions, crib score alone is satisfiable by non-language.

**Multiplicity.** Bonferroni over the number of **tiers actually executed**
(at most 4), applied to the N-B family-wise p-value. Within a tier the
max-of-N statistic is already breadth-corrected by construction, because N-B
resamples the same pools at the same cardinality. Tiers are declared here in
advance so the correction cannot be shrunk after the fact by silently dropping
a tier from the count.

---

## 7. Scope statement

**Scope this campaign CAN eliminate (on a CLEAN_NULL outcome):**
`CT = Q3(columnar(PT))` and `CT = Q3_b(Q3_a(columnar(PT)))`, over the stated
365 x 359 x 3 x 2 pool product, at plaintext lengths 74-96 with contiguous
single-block carve padding at one end, anchored direct-positional scoring, AZ
base alphabet, indicator fixed to each tableau's canonical first letter.

**Scope this campaign explicitly does NOT eliminate:**

- keys outside the thematic + lore pool (the binding constraint identified by
  `project_k4_q3_outer_columnar_cleannull_2026_06_17` remains **key discovery**);
- non-contiguous or rule-generated null masks (that is the GAP-09 program,
  separately pre-registered);
- free / non-anchored crib alignment (excluded by §3);
- `L < 74`, which the disclosed crib at position 73 forbids under this frame;
- non-columnar inner transpositions (route, Myszkowski, rail fence, grille);
- three-or-more substitution layers, and Quagmire I/II/IV proper;
- KA-base-alphabet variants of the columnar layer;
- any model breaking the assumption that the disclosed indices refer to the
  plaintext frame.

**Assumption bundle** (to be written verbatim into the spec):

```
["az_a0", "released_length_74_96", "contiguous_carve_pad_single_block",
 "direct_positional", "quagmire_iii_outer_columnar_inner",
 "bean_inapplicable_nonadditive_inner",
 "composed_substitution_outer_transposition_inner",
 "anchored_scoring_only", "length_matched_null_required"]
```

Note it drops `fixed_97` and `no_null_mask` and replaces them with explicit
released-length terms. That substitution is the entire content of this
campaign.

---

## 8. Declared compute budget (BEFORE the run, per disproof-protocol)

Measured throughput: **16,212 configs/second/core** (single core, `L = 84`,
quagmire decrypt + inverse perm + `score_candidate`).

| Tier | Configs | Core-min | Wall @ 26 workers |
|---|---:|---:|---:|
| P1 | 2,146,200 | 2.2 | ~7 s |
| S1 | 18,082,830 | 18.6 | ~45 s |
| S2 | 2,146,200 | 2.2 | ~7 s |
| S3 (2x layer factor) | 47,216,400 | 97.0 | ~4 min |
| N-A calibration (23 lengths x 50k) | ~27 | ~65 s |
| N-B nulls (200 replicates x 4 tiers) | ~290 | ~11 min |

**`compute_budget_cpu_minutes = 600`** declared per spec (roughly 4x headroom
over the ~425 core-min estimate). Worker count: 26
(`max(1, cpu_count() - 2)`); the box is 28 vCPU, 2 NUMA nodes, no SMT. The
workload is CPU-bound pure-Python bytecode, so `ProcessPoolExecutor` over
length-sharded chunks is the correct model, not threads. Checkpoint per
`(tier, L)` shard so a kill is resumable.

---

## 9. Implementation notes

**Dispatch path (no DSL change required).** `job_dispatcher.execute()` accepts
`challenge_ciphertext`, and `_build_pipeline_config` receives
`text_length=challenge_length` (line 2335). Passing
`challenge_ciphertext=CT[:L]` therefore drives the columnar translator's grid
length to `L` through the already-validated path. Build **one HypothesisSpec
per length**, 23 specs per arm, rather than adding a `length` `ParamRange`.

**Hard guardrail.** Pass `challenge_ciphertext` ONLY. Do **not** pass
`challenge_crib_dict`, and do not set `KRYPTOS_CRIB_DICT_OVERRIDE`. That env
var is K4Bench-only; using it on a real-K4 path is a correctness violation
(CLAUDE.md). Real cribs must continue to come from `kryptos.kernel.constants`.
A campaign-level assertion should fail closed if either is set.

**Reuse, do not rewrite.** `columnar_perm(width, col_order, length)` already
takes an explicit `length` and fills ragged grids correctly;
`quagmire_encrypt` / `quagmire_decrypt` already carry the K1/K2 convention
regression lock; `score_candidate` accepts sub-97 plaintexts. No new cipher
code is needed. Model the campaign script on
`scripts/campaigns/f_quagmire_iii_outer_columnar_inner_2026_06_17.py`.

**Registration.** On completion, append to root `exhaustion_log.json` (not
`scripts/EXHAUSTION.json`, retired), emit `results/k4_released_length_q3/summary.json`
carrying `spec_hash`, `universe_hash`, both null records, and the frozen
thresholds, and file a memory note.

---

## 10. Commands

```bash
# 0. Reproduce the justification probe (this doc's §1 numbers)
PYTHONPATH=src python3 scripts/campaigns/prereg_released_length_blindness_probe_2026_08_23.py

# 1. Build length-matched null baselines (REQUIRED; run at campaign HEAD).
#    P1/S2/S3 touch only the 13 lengths admitting a clean grid; S1 (ragged)
#    touches all 23. Calibrate the full 74..96 range if S1 will be run.
for L in $(seq 74 96); do
  PYTHONPATH=src python3 -u scripts/_infra/calibrate_null_baselines.py --n-chars $L
done

# 2. Planted-control gate (must pass before real CT is touched)
PYTHONPATH=src python3 -u scripts/campaigns/f_released_length_q3_outer_columnar_inner_2026_08_23.py \
    --planted-control-only

# 3. Primary tier
PYTHONPATH=src python3 -u scripts/campaigns/f_released_length_q3_outer_columnar_inner_2026_08_23.py \
    --tier P1 --workers 26

# 4. Secondary tiers
PYTHONPATH=src python3 -u scripts/campaigns/f_released_length_q3_outer_columnar_inner_2026_08_23.py \
    --tier S1,S2,S3 --workers 26
```

---

## 11. Honest expectation

The modal outcome is CLEAN_NULL. `project_k4_q3_outer_columnar_cleannull_2026_06_17`
already relocated the binding constraint from architecture to **key discovery**,
and this campaign does not add a single new key; it reuses the same pool. If
the true key is outside the 365-word thematic pool, releasing the length axis
cannot find it, and the result will be another correctly-scoped negative.

What the campaign genuinely buys, either way, is the removal of a **measured**
blind spot. Right now the repo cannot distinguish "wrong architecture or wrong
key" from "right architecture, right key, wrong frame", because §1 shows the
existing negative would look identical in both worlds. After this run, that
ambiguity is gone for the tested pool. A negative here makes the 2026-06-17
CLEAN_NULL mean what it was informally taken to mean, which it does not
currently mean.

It should not be oversold beyond that. This does not test a new idea about
K4; it repairs the scope of an existing test.

---

## 12. Red-team requirement before execution

Per `feedback_red_team_before_swings`, run `red-team-disprover` against this
pre-registration before dispatch. Specific questions to put to it:

1. Is the trailing-padding model actually consistent with how Sanborn stated
   the crib indices, or is §2's "indices survive" argument circular?
2. Does the clean-rectangle restriction in P1 smuggle in an aesthetic prior
   that the hand-cipher argument does not support?
3. Is N-B genuinely breadth-matched once the length axis multiplies the
   universe, or does the max-of-N statistic need a per-length correction?
4. Does `pad >= 3` blindness survive if the true model has padding split
   across both ends, which neither P1 nor S2 covers?

---

# AMENDMENT + RESULT (2026-08-23, post-run)

Recorded after execution. The frozen thresholds in §6 were **not** touched;
every change below is a correction of fact discovered while implementing, and
each is flagged so the pre-registration stays tamper-evident.

## A1. §9 was wrong about the dispatcher (MEASURED)

The proposed route, `execute(challenge_ciphertext=CT[:L])`, does not work.
`_validate_challenge_inputs` **rejects** `challenge_ciphertext` unless
`challenge_crib_dict` is also supplied, and supplying it switches the worker to
the K4Bench known-answer branch (`job_dispatcher.py:2053-2069`): crib scoring is
replaced by `_score_known_cribs`, `bean_passed` is forced to `False`, and **no
n-gram is emitted at all**. The §6 kill rule needs the n-gram conjunct, so that
path cannot express this cell.

The campaign therefore runs the **direct-kernel path**, which
`.claude/skills/disproof-protocol` permits ("Hand-run scripts must explicitly
write the same fields to `results/`"), and is **cross-validated config-for-config
against `job_dispatcher.execute()` at L = 97**, where both paths are defined.
Oracle result: **AGREE** (both max crib 4, both argmax period `ANNEXE`, both
40/40 configs, dispatcher verdict `ok`).

## A2. A second fixed-97 pin, in the escalation guard itself (MEASURED)

`kryptosbot/contracts.py::_non_crib_ngram_per_char_spans` returns the degenerate
sentinel `-99.0` for any plaintext whose length is not exactly 97. Since the
kill rule requires `ngram > -6.20`, reusing that helper would have made the
n-gram conjunct **unsatisfiable for every candidate in this campaign**, silently
converting every result to "crib-paste artifact".

The campaign uses a length-generalized local copy: identical masking spans,
identical `-6.2` threshold, length pin dropped. `contracts.py` is deliberately
**not** modified, because its fixed-97 assumption is correct for the
controller's own fixed-97 paths.

Noting for the record: the fixed-97 assumption was in two places, the scoring
frame and the escalation guard, not one.

## A3. Convention count is 5, not 6 (arithmetic correction)

For `tableau == KRYPTOS`, `conv_diag` and `conv_fixed_ct` are the same
`(ct, pt)` pair. The pair is deduped. Effective distinct conventions: **5**
(`conv_diag` x {KRYPTOS, PALIMPSEST, ABSCISSA}, `conv_fixed_ct` x {PALIMPSEST,
ABSCISSA}).

Corrected P1 cardinality, from the committed script rather than the §3 estimate:
**986** clean (length, columnar-keyword) pairs x **366** period keywords x
**5** conventions = **1,804,380** configs. (§3 said 2,146,200 on a 980/365/6
estimate; `feedback_sweep_coverage_from_script_not_summary` applies, so the
script's figure is authoritative.)

Also for the record: `conv_fixed_ct` with two *different* mixed alphabets is a
Quagmire **IV** instance, so this run partially covers Q-IV at the specific
pairs (KRYPTOS, PALIMPSEST) and (KRYPTOS, ABSCISSA). §7's "Quagmire IV not
eliminated" stands for every other alphabet pair.

## A4. Order-of-operations deviation (disclosed)

§10 sequenced null calibration before the sweep. Executed order was
gate → oracle → benchmark → sweep → null. The kill rule and all thresholds
were frozen before the run and are unchanged; only the order moved, and the
null that was actually consumed (N-B) is computed in-campaign rather than read
from a cache. Consequence: none on the inference.

N-A (the cached length-matched family null) was **not** built, because the
sweep produced no candidate at or above `crib_score` 18 and N-A is therefore
not consumed by any gate. This mirrors the 2026-06-17 precedent
(`--skip-null`, "supplementary, uninformative at best=7").

## A5. A null defect found and fixed mid-run (disclosed)

The first N-B implementation keyed each replicate's crib probes by keyword in a
dict, so a replicate that happened to draw the same English word twice
collapsed the duplicate and ran slightly **fewer** configs than the real
universe (`cardinality_matches_real: False`). Conservative direction, but it
broke exact breadth matching. Fixed to a list, re-run, `cardinality_matches_real:
True` at exactly 1,804,380 cfg/replicate. **The null distribution and p-value
were identical before and after**, confirming negligible impact.

---

## R. Result

| | |
|---|---|
| Verdict | **CLEAN_NULL** |
| Configs | 1,804,380 (expected == run) |
| `universe_hash` | `2ed8df7cf805d5d0aa66d221a41fd902539bac1e46d786b1e4433f57a4e44abe` |
| Best kernel-verified `crib_score` | **8 / 24** |
| Best binding | length 77, `conv_diag`, columnar `RESTRINGING`, period `DISINFORMATION` |
| Candidates at or above STORE (10) | **0** |
| Candidates at or above SIGNAL (18) | **0** |
| Stop rule | exhaustive |
| Wall time | 0.22 s sweep at 8.29M cfg/s on 26 workers |

**Score histogram** (clean geometric decay, no tail):

| crib | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| n | 709,557 | 676,015 | 308,053 | 89,248 | 18,120 | 2,957 | 386 | 40 | 4 |

**N-B matched-keyword null** (M = 200, breadth- and length-matched exactly,
1,804,380 cfg per replicate, both keyword pools resampled from
`wordlists/english.txt` at identical length multisets excluding all real
keywords):

| | min | p50 | p95 | p99 | max |
|---|---:|---:|---:|---:|---:|
| null max-of-N | 7 | **8** | 9 | 10 | 10 |

- replicates >= observed: **190 / 200**
- `p = 0.950` (Phipson-Smyth `(b+1)/(m+1)`)
- `null_beats_real = True`

**The observed best is the null median.** The real thematic keyword pool
performed slightly *worse* than a median random same-shape pool.

### Why §5 mattered, demonstrated

The cached `crib_score__matched_variant_family__AZ__n97` distribution has
max **7** over 100,000 samples. Scored against that invalid null, this
campaign's 8/24 would have read as a new maximum, i.e. a mild anomaly worth
chasing. Against the correct length- and breadth-matched null it is the
**50th percentile of noise**. The n97 cache is anti-conservative at short `L`
exactly as §5 predicted, and this run is the measurement.

### Scope actually closed

Everything in §7 "CAN eliminate", narrowed to what ran: tier **P1 only**
(clean rectangular grids, trailing pad, 5 conventions, the 366/360 thematic
pools). Tiers S1 (ragged grids), S2 (leading pad) and S3 (lcm-stack) were
**not** run and remain open, as does every item in §7's "does NOT eliminate"
list. The binding constraint identified by
`project_k4_q3_outer_columnar_cleannull_2026_06_17` is unchanged: **key
discovery**, not architecture and not length.

### What this buys

The 2026-06-17 CLEAN_NULL is no longer ambiguous between "no key in pool" and
"right key, wrong length". For this pool and this architecture, the second
explanation is now eliminated on clean grids with trailing padding. That is
the whole deliverable, and it is a scope repair, not a new idea about K4.

**Artifact:** `results/k4_released_length_q3/summary.json`
**Registered:** `exhaustion_log.json` key
`f_released_length_q3_outer_columnar_inner_2026_08_23`

---

# SECONDARY TIERS S1 / S2 / S3 (2026-08-23, post-run)

All three pre-registered secondary tiers executed. Frozen thresholds from §6
unchanged. **All four tiers close CLEAN_NULL.**

## S-A. Implementation notes for the secondary tiers

**S2 crib re-anchoring.** §2 froze the leading-pad reading: a carved index `p`
maps to true plaintext index `p - (97 - L)`. That requires `21 - (97 - L) >= 0`,
so **S2 runs 76 <= L <= 96** and drops L = 75 from the clean lattice (12 lengths,
963 pairs). Scoring passes a shifted `crib_dict` to `score_candidate` and shifted
spans to the n-gram mask; the planted control plants the cribs at the shifted
positions and requires all 24 back.

**S3 coprimality.** The lcm arm keeps only period pairs with
`gcd(len(a), len(b)) == 1`: **4,828 of 8,052** pairs survive. A shared factor
means the effective period is not `len_a * len_b`, so those configs are partly
redundant with the single-Q3 arm P1 already covered. Tableau axis is the 6
**ordered distinct** pairs; the outer period pool is a deterministic
length-diverse slice (at most 2 words per length, capped at 22), matching the
2026-06-17 cap.

## S-B. Results

| Tier | Model | Configs | `universe_hash` | Gate | Best | Stored | ≥18 |
|---|---|---:|---|---:|---:|---:|---:|
| **P1** | clean grid, trailing pad | 1,804,380 | `2ed8df7cf805d5d0` | 65/65 | 8/24 | 0 | 0 |
| **S1** | ragged grid, trailing pad | 15,152,400 | `670281be655ed3b2` | 115/115 | 8/24 | 0 | 0 |
| **S2** | clean grid, leading pad | 1,760,460 | `44c3f89e1b6757b7` | 60/60 | 9/24 | 0 | 0 |
| **S3** | lcm-stack, clean grid | 28,562,448 | `4647acbc9951af7f` | 78/78 | 10/24 | 1 | 0 |
| | | **47,279,688** | | **318/318** | | **1** | **0** |

Every tier: `n_configs_run == n_configs_expected`. Stop rule exhaustive.

## S-C. N-B matched-keyword nulls (M = 200 each, cardinality matched exactly)

| Tier | cfg/replicate | min | p50 | p95 | p99 | max | obs | ≥ obs | p |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| P1 | 1,804,380 | 7 | 8 | 9 | 10 | 10 | 8 | 190/200 | 0.950 |
| S1 | 15,152,400 | 8 | 9 | 10 | 10 | 11 | 8 | **200/200** | **1.000** |
| S2 | 1,760,460 | 7 | 8 | 9 | 9 | 10 | 9 | 37/200 | 0.189 |
| S3 | 28,562,448 | 8 | 9 | 10 | 10 | 11 | 10 | 36/200 | 0.184 |

`cardinality_matches_real = True` and `null_beats_real = True` in all four.

**Multiplicity.** Four tiers executed, so the §6 gate is Bonferroni-corrected to
`1e-6 / 4 = 2.5e-7`. The smallest observed p is **0.184**, roughly six orders of
magnitude above even the uncorrected gate. Nothing is close.

**S1 is the strongest negative in the set:** the real thematic keyword pool
underperformed **every one** of 200 random same-shape replicates.

### The null has to grow with the search, and here is the proof

The **same** observed value of 8/24 gives `p = 0.950` in P1's 1.8M-config
universe and `p = 1.000` in S1's 15.2M-config universe, because the null's
max-of-N floor rises with breadth (min 7 → 8, p50 8 → 9). A single fixed
threshold read across tiers of different sizes would have ranked two identical
observations as different findings. This is the same failure mode as §5's n97
cache, one axis over: there, the null was mismatched in **length**; here it
would be mismatched in **breadth**.

## S-D. Anti-overfit note, recorded deliberately

The single stored candidate in 47.3 million configs is, from S3:

| | |
|---|---|
| length | 84 |
| tableaux | KRYPTOS (inner) + ABSCISSA (outer) |
| inner period | **TUTANKHAMUN** |
| outer period | **AMUN** |
| columnar keyword | **OSIRIS** |
| kernel `crib_score` | 10 / 24 |
| non-crib n-gram/char | -6.059 (**passes** the -6.2 floor) |

Three Egyptological keywords, at a clean 84 = 12 × 7 grid, in a project whose K3
plaintext is Howard Carter's tomb-opening passage. It passes the n-gram floor.
It is the single most narratively satisfying object this campaign produced.

**It is noise.** 10 is exactly the S3 null's p99, and 36 of 200 random
same-shape replicates matched or beat it (p = 0.184). It fails the kill rule on
crib score alone, which is the conjunct doing its job.

Recorded here because this is precisely the shape of the historical failure mode
in `docs/methodological_audits.md` AUDIT-3 and the `MEMORY.md` do-not-revive
list: a suggestive keyword triple arriving with a noise-level score. **Do not
revive it.** The frozen kill rule was set before the run for this exact reason.

## S-E. Consolidated scope

**Closed** (four bounded universes, 47,279,688 configs, exhaustive stop rule,
each against its own exactly breadth- and length-matched null): Q3-outer over
keyed-columnar-inner, single and coprime-lcm-stacked, plaintext lengths 74-96,
contiguous single-block carve padding at either end, clean and ragged grids, the
366/360 thematic pools, 5 tableau/convention pairs (single) and 6 ordered
tableau pairs (stacked).

**Still open, unchanged by this campaign:** keys outside the thematic pool;
padding split across *both* ends (neither S2 nor P1 covers it, and it is
red-team question 4 in §12); ragged grids under leading pad or under stacking;
3+ substitution layers; non-coprime stacks; same-tableau stacks; rule-generated
null masks (the GAP-09 program); free alignment; `L < 74`; non-columnar inner
transpositions; KA-base-alphabet columnar variants.

**Verdict on the premise.** The architecture transfer from the Paradigm CTF
(`feedback_ctf_window_into_k4_2026_06_17`) is now tested empty across the whole
released-length envelope, not just at fixed 97. The premise is not refuted, since
provenance is Colin's directive and the key pool is the untested variable. But
the binding constraint identified by
`project_k4_q3_outer_columnar_cleannull_2026_06_17` is confirmed and sharpened:
**key discovery**, not architecture, not length, and not padding geometry.

**Artifacts:** `results/k4_released_length_q3/summary{,_S1,_S2,_S3}.json`
(gitignored; reproducible from the committed script).
**Registered:** `exhaustion_log.json` keys
`f_released_length_q3_outer_columnar_inner_2026_08_23{,_S1,_S2,_S3}`.

---

# RT. RED-TEAM CORRECTIONS (2026-08-23)

Two adversarial agents were run against this campaign after execution: a
red-team disprover on the structural and provenance claims, and a statistical
auditor on the null design. Both re-executed the campaign independently rather
than reading its tables. Both reproduced all four config counts, all four best
scores, and P1's histogram bit-for-bit.

**Nothing below changes a CLEAN_NULL verdict. One finding makes three of the
four verdicts far STRONGER than reported, and simultaneously makes this
document's single most confident sentence wrong.**

Sections 1-12 are the frozen pre-registration and are **not edited**. Their
defects are recorded here. Post-run claims in sections R, S-A..S-E that are
wrong are marked **[WITHDRAWN]** below rather than deleted.

---

## RT-1. [KILLS THE INTERPRETATION] Tiers P1, S1 and S2 were deductively incapable of producing a solution, for any key

**Independently verified.** The Quagmire shift depends only on `j mod p`. A crib
`q -> c` lands at intermediate index `j = iperm[q]` and therefore *requires* the
shift value

    t_q = (ct_idx[CT[j]] - pt_idx[c]) mod 26

which contains **no key letter and no indicator**. Cribs whose intermediate
indices are congruent mod `p` must demand the same `t`, so the maximum crib
score attainable over **all 26^p keys and all 26 indicators** is fixed by the
geometry:

    ceiling = sum over residue classes r of (max multiplicity of t within r)

Verified as a true upper bound over 2,172 + 3,554 random (key, indicator)
decrypts: **zero violations**. Measured over every length 74-96, all 359
columnar keywords and all 5 conventions:

| period length | 3 | 6 | 9 | 12 | **13-15** | 16 | 20 | 24 | **25** |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| max attainable | 9 | 12 | 14 | 17 | **18** | 19 | 21 | 23 | **24** |

**The campaign's period pool is lengths 3-15. Maximum attainable there: 18/24. A
solution needs 24. It first becomes reachable at period length 25.**

The same computation at L = 97 shows the **2026-06-17 campaign was equally
impossible**: max 19/24 over its pool, and only 23/24 even at period 26. The
whole two-campaign lineage searched a space that could not contain the answer.

The observed maxima 8/8/9 are approximately the *mean structural ceiling*. The
sweep measured the geometry of `(L, permutation, period length)`, not the
keyword pool. The N-B null inherits the identical ceiling, which is exactly why
observed sits at the null median. **`p = 0.950` is a tautology, not evidence.**

**S3 ESCAPES this.** With two stacked layers the binding classes are
`j mod lcm(p_a, p_b)`; at coprime periods those are fine enough that 84 of 100
coprime pairs at L = 84 admit a ceiling of 24. **Tier S3's clean null is a
genuine empirical negative.** The red-team report's suggestion that S3 is also
structurally dead is incorrect and is not adopted.

**Consequences.**

- **[WITHDRAWN]** S-E item 4: *"the binding constraint ... is confirmed and
  sharpened: key discovery, not architecture, not length, and not padding
  geometry."* For P1/S1/S2 and for the June campaign this is **backwards**. The
  binding constraint there is **architecture**, and it is refuted deductively,
  independent of keys. The key-discovery framing survives **only for S3**.
- **[WITHDRAWN]** S-E item 3: *"The premise is not refuted, since ... the key
  pool is the untested variable."* For the single-Q3 tiers the key pool is not
  the untested variable; it is an **irrelevant** variable.
- **Upgrade, not a downgrade.** "We searched 18.7M configs and found nothing"
  becomes "no key whatsoever can reach 24/24 at period length <= 24." That is a
  strictly stronger elimination and is banked as such in `exhaustion_log.json`.
- **The only live part of this family** is period keyword length **>= 25**, or
  stacked/aperiodic keys. S-E did not list that as open. It is the open thing.

**Root cause.** Section 2's exemption, *"Bean is INAPPLICABLE BY CONSTRUCTION
... no positional additive keystream exists for the Bean sets to constrain"*, is
literally true and operationally false. The canonical index sets do not
transfer; a **permutation-transformed** version does, trivially, and that is
RT-1. `docs/elimination_tiers.md` already records this class of result as
E-FRAC-35 (*"ALL periods 2-12, 14, 15, 17, 18, 21, 22, 25 eliminated for ANY
transposition + periodic key ... a UNIVERSAL PROOF holding for all 97!
permutations"*). The campaign cited neither E-FRAC-35 nor the kernel's existing
`quagmire_recover_key()`. Declaring Bean inapplicable removed the only
structural check.

**Landed as a reusable pre-filter:** `scripts/_infra/attainable_crib_ceiling.py`
(`--verify`, `--by-period`, `--stacked`). It prunes >99.99% of this family's
universe in seconds. **Run it before spending compute on any campaign in this
family.**

---

## RT-2. [PRE-REGISTRATION DEFECT] The frozen §6 p-gate was unsatisfiable

Recorded, **not** silently amended, because tamper-evidence is the point.

The Phipson-Smyth floor at M = 200 is `1/201 = 4.98e-3`. The frozen gate after
Bonferroni is `2.5e-7`. The floor is **19,900x above the gate**. §6's kill rule
therefore **could not have escalated on any data whatsoever, including a true
24/24 solve**. Reaching the gate empirically needs M ~ 4e6, roughly 131 days.

Mitigation, not exculpation: the executable never applied the p conjunct
(`main()` computes the verdict from crib score and n-gram only), so no run was
affected. The frozen document is what gets cited, and it was defective.

**Superseding gate reference (adopted):** the closed-form
`Binomial(24, 1/26)` max-of-N null. It is exact, has no resolution floor, and at
the kill threshold of 18 gives `p = 6.6e-15` (P1) to `1.0e-13` (S3), clearing
the frozen gate by eight orders of magnitude at zero cost. Implemented as
`analytic_p_max_of_n()`; every artifact now carries `null_baseline_analytic`.
Closed form and Monte Carlo agree within 0.04 on all four tiers.

N-B is retained for the one job it is genuinely good at and which the campaign
never used it for: checking pool exchangeability.

---

## RT-3. [WITHDRAWN] "S1 is the strongest negative in the set"

S-C claimed the real pool *"underperformed every one of 200 random same-shape
replicates."* **False as stated.** Analytic `P(max >= 8)` at S1's breadth is
`0.999999999999951`, so the null's support effectively begins at 8 and the
observed 8 **ties the null minimum**. `n_ge = 200` is structural. `p = 1.000` is
a ceiling artifact and is **uninformative by construction**, not a strong result.

---

## RT-4. [CORRECTED] §5's rationale is wrong: the effect is breadth, not length

§5 asserted the n97 cache is invalid because *"crib density (24 fixed positions
out of L rather than out of 97) rises as L falls."* **That is not how the
statistic works.** It counts matches at 24 **fixed** positions, so the
per-config law is `Binomial(24, 1/26)` and is **invariant in L**, measured over
[74, 97]. The cached distribution is **correctly specified** (mean 0.92097,
sd 0.94086 against exact 0.92308, 0.94211).

`E[max]` as a pure function of N, with no length term, reproduces every
observation to +/-1:

| | N | E[max] | observed |
|---|---:|---:|---:|
| cached n97 baseline | 100,000 | 7.11 | 7 |
| 2026-06-17 campaign | 395,280 | 7.61 | 7 |
| P1 | 1,804,380 | 8.22 | 8 |
| S2 | 1,760,460 | 8.21 | 9 |
| S1 | 15,152,400 | 9.01 | 8 |
| S3 | 28,562,448 | 9.21 | 10 |

**[WITHDRAWN]** the R-section paragraph "Why §5 mattered, demonstrated", and the
S-C sentence *"there, the null was mismatched in length; here it would be
mismatched in breadth."* Both are breadth. The corrective action (build a
breadth-matched null) was right; the reason given for it was wrong.

---

## RT-5. [Q1 ANSWERED: the circularity is real, the verdict survives anyway]

§2's "indices survive" argument conflates two frames:

- **Frame A**, carved-CT index vs pre-pad ciphertext index. Trailing padding
  makes these agree on 0..L-1. This is what §2 proves. True, and irrelevant.
- **Frame B**, ciphertext index vs plaintext index. The inner columnar
  transposition destroys this by design. This is what anchored scoring
  requires. §2 never addresses it.

The argument establishes A and asserts B. The script is honest where the prose
is not: `ASSUMPTION_BUNDLE` contains the literal string `direct_positional`
beside `released_length_74_96`. Tier S2 makes the inconsistency explicit, since
it translates the disclosed index by the pad offset while ignoring the
permutation, which is the larger part of the same translation. P1 and S2 read
the same disclosure two incompatible ways.

**Settled empirically.** The self-consistent ciphertext-frame reading constrains
the post-substitution pre-transposition intermediate `E1` instead. Swept over
all lengths, conventions and periods (84,180 configs): **max 5/24 trailing,
6/24 leading. Deep noise.** So the untested reading is null and the CLEAN_NULLs
survive it. §2's argument remains unsound; the conclusion is rescued by a
measurement the campaign never made.

---

## RT-6. [Q2 ANSWERED: the aesthetic prior stands, and S1 does not neutralize it]

1. The historical claim is **backwards**. Incomplete (ragged) columnar
   transposition is the normal case in classical hand practice; the complete
   rectangle is the textbook special case. "Ruled paper" argues for nothing.
2. The argument is **circular**: "97 is prime, therefore |PT| != 97" only
   follows if the complete rectangle is already assumed. That assumption is the
   free parameter, introduced in the paragraph that denies introducing one.
3. The better argument was available and unused. K3 does use a clean grid on
   336 characters with an author-inserted filler, but that precedent supports
   **plaintext padding before encryption**, not this campaign's model of
   **ciphertext filler appended after encryption**.
4. The prior bites harder than stated, because width is not a free integer, it
   is `len(columnar_keyword)`. **10 of 23 lengths get zero coverage** (74, 79,
   82, 83, 86, 87, 89, 92, 93, 94), coverage of the other 13 ranges from
   **170 keywords (L=90) down to 1 (L=76)**, and the realized widths are
   {5-16, 18, 19}, never 4, 17, 20 or 21. §1's "432 -> 42" corollary describes
   an object the campaign does not run.

S1 does **not** neutralize this: it relaxes only the grid, and it is itself
structurally dead under RT-1. `P1` is a strict subset of `S1`, so S1 contains
P1 rather than supplementing it.

---

## RT-7. [CORRECTED] S3's "length-diverse" outer pool is an alphabetical artifact

`s3_second_pool()` takes `by_len[ln][:2]` from a **sorted** list. Realized pool:

    AMUN ANKH ASWAN CAIRO ABYDOS AMARNA ABSENCE AIRLIFT ABSCISSA BLOCKADE
    AKHENATEN ALABASTER APPARITION ATOMICTIME ANNIHILATED ANTECHAMBER
    ALTGLIENICKE ANKHESENAMUN ASSASSINATION CONSTELLATION ALEXANDERPLATZ
    ANKHESENPAATEN

**19 of 22 begin with "A".** Consequences: S3 tests 22 of 366 outer periods
(6.0%) selected by sort order, so **[WITHDRAWN]** S-E's "coprime-lcm-stacked ...
Closed"; and **11 of 22 (50%) of the outer pool is Egyptological** against
13.7% of the full pool, so the "three Egyptological keywords" coincidence in
S-D is inflated about 3.6x by an undisclosed sampling bias. `AMUN` is the
alphabetically first four-letter word in the pool and was guaranteed to be one
of only 22 candidates.

**The do-not-revive ruling is unchanged and now has two further independent
bases:** a per-length stratified reading, the treatment most favourable to it,
gives p = 0.032, Bonferroni 0.413; and the exact ceiling for that specific
config (L=84, OSIRIS, KRYPTOS+ABSCISSA, inner period length 11) is **18/24**,
so even the optimal free key cannot yield the plaintext there.

---

## RT-8. Remaining corrections

| # | Correction |
|---|---|
| RT-8a | **[WITHDRAWN]** "47,279,688 configs". `P1` is a strict subset of `S1`; the distinct total is **45,475,308**. Effective independent tiers for Bonferroni is **3**, not 4. |
| RT-8b | The §4 planted-control gate did **not** exercise the sweep's own scorer. Its docstring claim "through the SAME scoring call the sweep uses" was **false**: the gate scored a materialized plaintext via `score_candidate`, the sweep uses the `_crib_probe` fast path. An inverted `iperm` would have returned noise for all 47M configs with all 318 controls still passing. **Closed**: `probe_path_equivalence()` is now part of the gate, 200/200 on every tier; independently corroborated at 3,000/3,000 by the red team. |
| RT-8c | The frozen -6.2 n-gram floor is **near-inert**: 81% of random configs pass it (real English scores -4.02). Harmless as an escalation conjunct, but it is not the load-bearing anti-crib-paste guard S-D implied, and the OSIRIS candidate "passing" it at -6.059 is the 55th percentile of noise. |
| RT-8d | **[WITHDRAWN]** S-E's scope. It silently dropped three caveats §3/§7 had declared: the plaintext-frame crib assumption, the **fixed canonical indicator** restriction, and the 22-word S3 outer cap. The `exhaustion_log.json` entries were more honest than the prose. |
| RT-8e | §3's frozen pool sizes (365 period / 359 columnar) were **mis-measured**; the true values at the run commit are **366 / 360**. `wordlists/thematic_keywords.txt` is unchanged across the relevant history. Amendment A3 adopted 366 without flagging that §3 was wrong. Flagged here. |
| RT-8f | Provenance. `_git_head()` records HEAD, not worktree state, and the tree was dirty for every run, so each artifact names a commit whose tree does not contain the script that ran. `script_sha256` is the authoritative code identity. P1's numbers came from a script differing from the final one by 292 insertions / 64 deletions, and P1 was never re-run under the final script; the red team reproduced P1 exactly, so the numbers survive but the chain does not. The four `universe_hash` values were also missing from the S1/S2/S3 log entries, which `.claude/skills/disproof-protocol` lists as a disqualifying failure criterion. **Both fixed.** |
| RT-8g | The §1 blindness probe's stated `n` is ~3x inflated. The Quagmire peel of `carved[:97]` reproduces `E1` exactly on 0..L-1 regardless of period, so the period axis is near-inert: "0/105" is really "0/35 distinct structural cases" and "126/126" is "42/42". Five seeds vary only the filler letters, so seed stability is one replication, not five. **The probe's conclusion survives a harder test**: planting real-pool keywords and running the full June universe per carve gives 0/13 escalations under the correct max-over-universe statistic. |
| RT-8h | Residual-axis blindness. Planting true in-pool solutions and taking the max over all 15,152,400 S1 configs gives **24** for the covered model but **9** for split padding (five variants) and **9** for a non-canonical indicator. The real-K4 maxima (8/8/9/10) are indistinguishable from a true solution with any one unreleased axis wrong. **[WITHDRAWN]** S-E's "tested empty across the whole released-length envelope". |
| RT-8i | `L = 97 x conv_fixed_ct` was never run: June tested only `conv_diag`, this campaign only L in [74,96]. Moot under RT-1 (the L=97 ceiling is 19/24) but a real gap in the stated envelope. |
| RT-8j | Pooling 12-23 lengths into one max-of-N costs 1 crib point of sensitivity at 12 of 13 P1 strata and 3 points at L=76 (which has a single columnar keyword, 1,830 configs, against 311,100 at L=90). Irrelevant to the frozen verdict, since the kill rule is a per-config fixed threshold at 18 where stratified and pooled both fire by 14 orders of magnitude. Relevant to any future max-based use. |
| RT-8k | Two ablations the campaign never ran, both of which **strengthen** the negatives: resampling the tableau axis (which N-B holds fixed) makes the null hotter, p 0.950 -> 1.000; and pool exchangeability shows no systematic bias, z in [-1.07, +1.91] across tiers with opposite signs. |

---

## RT-9. Corrected bottom line

**What is true:** four exhaustive enumerations, exactly reproducible, 45,475,308
distinct configs, detection power verified at 1 through the sweep's own scorer,
zero configs at or above the kill threshold. All four CLEAN_NULL verdicts stand.

**What is stronger than reported:** tiers P1, S1 and S2, and the entire
2026-06-17 campaign, are not merely empty. They are **structurally impossible**:
no key in `26^p`, at any indicator, at any tested length, columnar keyword or
convention, can reach 24/24 at period length <= 24. Banked as a deductive
elimination.

**What is weaker than reported:** the statistical apparatus contributed nothing.
The p-values are decorative, one is a forced ceiling, the gate was
unsatisfiable, and the rationale for building the null was misdiagnosed.

**What was wrong:** the conclusion. Key discovery is **not** the binding
constraint for the single-Q3 tiers; architecture is, and it is deductively
fatal. That framing survives only for S3.

**What is actually open in this family:** single-layer periodic substitution
over transposition at **period keyword length >= 25**; stacked coprime layers
beyond the 22-word alphabetically-biased outer cap; split padding across both
ends; non-canonical indicators; and the 10 lengths with zero clean-grid
coverage. Everything else here is closed, most of it deductively.

**Standing rule adopted:** compute
`scripts/_infra/attainable_crib_ceiling.py` **before** committing compute to any
campaign in this family. It would have saved this one entirely.
