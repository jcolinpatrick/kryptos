# Complete running-key/columnar search repair

The historical chart01 search selected the best directly scored offset per
source/cipher setting, then kept ten settings before reversing transposition.
A synthetic regression shows this can discard a correct full solution: its
direct score is 1/24, versus 4/24 for the retained wrong offset, although full
decryption recovers all 97 letters.

`scripts/running_key/e_chart_01_complete.py` replaces that heuristic with exact
column-placement constraints. It retains all source offsets and rejects a
branch only on a necessary crib contradiction under the complete composition.
The legacy entry point delegates to this engine and now requires explicit
`--input` and `--output` paths. It refuses to overwrite results, rejects duplicate
JSON keys, and records input/engine hashes. Limits return INCONCLUSIVE.

## Reproducible bounded request

The committed request is
[`chart01_complete_request_20260918.json`](../../scripts/running_key/fixtures/chart01_complete_request_20260918.json),
SHA-256 `2344d28fea60f3c522a0bba562fbfdfae29d45a25e44061781016df3c5dbc2c9`.
It preserves 15 named source constructions derived from canonical K1/K2/K3,
repairing unsupported NUALCE, a malformed K2 ending and omitted K3 letters.
K2 explicitly uses carved-stream IDBYROWS. The labelled K3_correct source
changes only DESPARATLY to DESPERATELY; it is a counterfactual spelling variant.

Every complete nonwrapping 97-letter source window is included; shorter K1
sources use every cyclic phase. Identical key strings are deduplicated while
retaining all aliases. The request contains 1,770 distinct key streams and
5,296 named source/offset aliases.

The fixed family uses width-eight left-aligned row filling followed by
top-to-bottom column reading in every column order; AZ/KA alphabets; Vigenere,
Beaufort and Variant Beaufort; and both substitution/transposition orders.
Its 21,240 key/mode cells represent 856,396,800 parameter bindings implicitly.
These are not independent trials or individually executed decryptions.

The completed search found **zero exact matches to all 24 public cribs**.
An independent implementation using column-to-rank bipartite matching agreed.
Other sources, the corrected K2 ending, widths, alignments, alphabets and
additional mechanisms are outside this result. No general running-key or
composite-cipher exclusion follows.

From the repository root, choose a new output path:

```bash
python3 scripts/running_key/e_chart_01_running_key.py \
  --input scripts/running_key/fixtures/chart01_complete_request_20260918.json \
  --output /tmp/chart01_replay_new.json
python3 -m pytest tests/test_chart_01_complete.py -q
```

## Validation and retained evidence

All 68 development tests passed, including independent exhaustive small-width
comparisons, both orders, ragged columns, cipher variants, the old-pruning
counterexample, invalid inputs, limit status and both CLI entry points.
The regression fixture is committed under `tests/fixtures/` and does not depend
on an ignored research directory.

Before target execution, 24 newly generated 97-letter controls recovered the
exact planted plaintext, key/offset and column order. Each was the unique
plaintext survivor and independently re-encrypted exactly. These controls used
69 source windows and covered all 12 cipher modes twice; they validate recovery
within that synthetic distribution, not K4's mechanism.

The separate verifier passed 96 deterministic planted checks and a literal
40,320-permutation comparison before its target replay. All 169,920 possible
key/mode/long-column-rank cases conflict already at one of crib positions
24, 32, 64 or 72 (zero-based). This post-run observation explains fast rejection;
it is not new held-out evidence.

The complete historical script, source audit, frozen protocol, control cases,
independent implementation, results and checksums remain in the local ignored
bundle `analysis_runs/composite_running_key_repair_20260918/`. That bundle is
not included in this commit and must be retained separately. Historical result
files and authoritative elimination ledgers were not changed.

The existing `scripts/_infra/build_experiment_ledger.py` chart01 entry still
uses the historical ELIMINATED/6-of-24/840K summary. That entry cannot certify
complete composite coverage: the old runner pruned offsets, and the saved
historical summary does not match its actual source/width/output schema. Use
this note's exact scope for the repaired result; the legacy ledger was left
untouched. The original script is also recoverable from Git history.
