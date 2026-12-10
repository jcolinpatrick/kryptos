# Hypothesis-test harnesses

Deterministic finite harnesses for cipher-family hypotheses that would
otherwise be tested via timeout-prone agent-worker paths. Each harness in
this directory is a **standalone reproducible campaign**: it constructs a
finite universe, runs kernel-verified checks, checkpoints progress, and
returns an explicit epistemic outcome.

## Available harnesses

### `h_slip_tolerant_keystream_harness.py`

The **slip-tolerant keystream** family. Tests the hypothesis that Sanborn
hand-executed a short periodic key (ground truth: K1 period 10, K2 period 8)
across 97 characters and lost his place once or twice, producing a keystream
that is periodic with one or more discontinuities:

```
idx(i) = (i + SUM of deltas d_j for slips s_j <= i) mod p
k[i]   = key[idx(i)]
```

`delta = -1` models a repeated key letter, `+1` a skipped one. Two slips with
opposite deltas model "slipped, then caught himself".

**Admissibility.** The standing elimination quantifies over `k[i] = key[i mod p]`.
A slipped keystream is not of that form, so this is outside its scope. It is
distinct from `e_interrupted_key_vig_01`, whose eight models all use
*data-dependent* stepping driven by `CT[i]` and which never enumerated
full-alphabet keys of length 5-26.

**HEADLINE RESULT: a counting bound kills the hypothesis outright.**
`k[i] = key[idx(i)]` maps key slots onto crib positions, so the number of key
slots cannot be smaller than the number of *distinct* keystream values the cribs
force. No choice of `idx` -- any number of slips, at any positions -- can change
that. The Bean-valid universe takes only two distinct-value counts, 12 and 14,
so **p >= 12 always**. K1 used period 10 and K2 used period 8: both are below the
bound, so no amount of slipping rescues the motivating scenario. This is a
one-line counting argument that subsumes every sweep below.

**Method: deductive, not statistical.** Every configuration is *decided*, never
scored. The Bean sets admit exactly 624 valid keystreams at the 24 crib
positions, so a configuration is feasible **iff** some Bean-valid vector is
constant on every block of the induced residue partition. A sound cheap
pre-filter (an inequality pair landing in one residue class) prunes before the
full 624-scan; `is_feasible_reference` is the unoptimized oracle and the test
suite pins their agreement.

Modes: `--self-test` (controls), `--benchmark`, and the sweep itself.

| Result | Value |
|---|---|
| 0 slips | 0 survivors (reproduces the standing elimination) |
| 1 slip | 34 / 5,018 survive, period 26 only |
| 2 slips | 3,584 / 479,258 survive, period 26 only |
| 3 slips | 221,060 / 30,198,298 survive, periods 25 and 26 only |

Sanborn's demonstrated period band (7-11) has **zero** survivors at every slip
budget, as the counting bound requires. The period-26 survivors are
residue-degenerate: 87% place every crib position in its own residue class, so
feasibility restates "24 items fit in 26 bins" rather than identifying a cipher.

**Matched null (shuffled CT, 500 trials, crib positions and content fixed).**
Real K4 survivor counts sit *below* the null mean at every variant, so the
survivors are a property of the parameter count, not of K4:

| variant | real | null mean | null sd | p |
|---|---|---|---|---|
| vigenere | 31 | 34.45 | 17.36 | 0.641 |
| beaufort | 31 | 34.45 | 17.36 | 0.641 |
| var_beaufort | 33 | 34.43 | 17.42 | 0.094 |

**Coverage honesty.** Raw `(p, s, d)` triples overcount badly: 5,018 raw configs
collapse to only **1,095 distinct partitions**, because a slip before the first
crib position is a pure key rotation and a slip after the last is invisible.
Report distinct partitions, never raw configs.

**Known limitations (not closed by this harness).**
1. A novice is at least as likely to drop or duplicate a *plaintext* letter,
   which changes CT length and moves the crib positions. That model is invisible
   here, and PT length is an open question in this project.
2. K1 and K2 were Quagmire III, not plain Vigenere. The frozen Bean sets are
   AZ-derived; a KA-indexed (Quagmire) treatment raises the period floor further,
   to 14-16, which only strengthens the negative.
3. Scope is inherited from the periodic proof it extends: direct CT[i]->PT[i],
   fixed length 97, additive key model, cribs at 21-33 / 63-73.

Per the rules below, this harness does **not** write to `exhaustion_log.json`.

### `h_624_73_nullmask_harness.py`

The 73-real / 24-null / Bean-admissibility family. Tests the hypothesis
that 73 of the 97 characters in K4 CT are "real" ciphertext and 24 are
"nulls" deleted under some positional mask, with the real ciphertext
decrypted by an additive cipher (Vigenere / Beaufort / Variant Beaufort)
using a periodic keyword keystream.

Supports modes:

- `inventory` -- print and write the candidate universe, no evaluation
- `smoke` -- tiny bounded run (small mask + key limits)
- `full` -- full structured enumeration up to `--max-configs`

Built-in parallelism via `multiprocessing.Pool` with a per-worker ngram
scorer initializer. Default worker count is `max(1, cpu_count() - 2)`.

#### How the controller should interpret this harness's output

| Outcome                  | Meaning                                                                                      |
|--------------------------|----------------------------------------------------------------------------------------------|
| `ELIMINATED`             | Full finite coverage completed, zero survivors >= STORE. **Conditional** on stated assumption bundle. NOT a global K4 elimination. |
| `INCONCLUSIVE_BUDGET`    | Budget or time limit hit before full coverage. Partial data; do NOT treat as elimination.   |
| `INCONCLUSIVE_TOOLING`   | Required tooling (e.g. quadgram scorer) unavailable. No epistemic conclusion.               |
| `CANDIDATE_SIGNAL`       | At least one survivor at or above `SIGNAL_THRESHOLD`. **Not** a solution claim. Route through normal Day 5/6 alert + stat-audit + provenance gates before any promotion. |
| `UNINFORMATIVE`          | Full finite coverage completed, but the harness cannot discriminate within its own assumptions (e.g. the frozen Bean sets are N/A because a transposition moved a crib coordinate). **Not** an elimination and **not** a budget problem. |
| `ERROR`                  | Unhandled failure; see `notes` in output JSON.                                              |

#### Rules for controller integration

1. **Timeout is not elimination.** If a run is killed at 30m, the outcome
   must be `INCONCLUSIVE_BUDGET`, never `ELIMINATED`.
2. **Partial coverage is not elimination.** Coverage fraction < 1.0 means
   residual space is untested. Report as inconclusive.
3. **Full finite coverage with zero survivors is a CONDITIONAL elimination**
   within the stated `assumptions` bundle only. It does not falsify any
   mask or key family outside the enumerated set.
4. **Candidate signals still go through Day 5/6 gates.** A result from
   this harness does not bypass stat-audit, ngram floor, provenance gates,
   or the BREAKTHROUGH-fabrication defenses. The harness outputs
   kernel-verified `crib_score` and `bean_passed`; downstream gates do
   the rest.
5. **Nothing here writes to authoritative elimination logs.** The harness
   does not touch `exhaustion_log.json`, `docs/elimination_tiers.md`, or
   the kryptosbot ledger. Promoting an outcome is a separate, deliberate
   step performed only after human review.

#### Reproducing a run

Every output JSON and markdown report embeds an exact reproduction command.
Assumptions bundle + universe hash are pinned into the checkpoint; resume
refuses to continue across bundle or universe changes unless `--force` is
passed (and the override is recorded in the output `notes`).

#### Known limitations

- Mask universe is the **structured** union of head/tail blocks, periodic
  steps, residue classes, width-derived rows and columns. It is NOT a full
  C(73, 24) ~ 1.9e17 enumeration (physically infeasible). Random sampled
  masks are available behind a flag and explicitly labelled non-exhaustive.
- Key universe is the thematic wordlist (~400 words) with optional english
  short-word breadth (capped). Random or programmatic key generators are
  not in scope for this harness.
- Bean admissibility is fully applicable only for **crib-preserving** masks
  (the primary family). Non-crib-preserving masks are labelled
  `assumption_violated` and contribute zero to the scoring pool.
- A null hypothesis in which the 24 "nulls" obey a *content-level* rule
  (specific letters in the null palette) rather than a *positional* rule
  is NOT tested here. That belongs to a separate stego-layer harness.

#### Typical command lines

```bash
# Inventory only — no evaluation, cheap:
PYTHONPATH=src python3 scripts/hypothesis_tests/h_624_73_nullmask_harness.py --mode inventory

# Smoke run:
PYTHONPATH=src python3 scripts/hypothesis_tests/h_624_73_nullmask_harness.py --mode smoke --workers 4

# Full structured coverage with thematic keywords, parallelized:
PYTHONPATH=src python3 scripts/hypothesis_tests/h_624_73_nullmask_harness.py --mode full --workers 24

# Full + english-short breadth (slower):
PYTHONPATH=src python3 scripts/hypothesis_tests/h_624_73_nullmask_harness.py --mode full --workers 24 --include-english-keys --limit-keys 2000

# Resume an interrupted run (same assumptions + universe required):
PYTHONPATH=src python3 scripts/hypothesis_tests/h_624_73_nullmask_harness.py --mode full --workers 24 --resume
```
