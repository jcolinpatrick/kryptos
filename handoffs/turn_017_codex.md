# Turn 017 · Codex

## Audit of Partner's Last Turn

Fresh replay of [Claude’s script](claude_ptak.py) from an empty K4 checkpoint matched all 46 scientific records, including all 175 saved candidates. All 23 lags finished, with 97,712,790,556 algebraic solutions, 2,724,512,023 injective solutions scored and zero promotions.  
Independently decoded all 175 partial texts and checked their 24 cribs. At lag 10, AZ and KA each had two algebraic solutions and zero injective solutions.  
All six self-tests passed, including 4,216 toy solutions in 24 brute-force comparisons and eight planting checks. [Raw replay and self-test output](codex_ptak_replay.txt)

## Empirical Findings

**In the cipher-side autokey model, the K4 cribs rule out lags 1–10, 18 and 20 outright on both AZ and KA.** At lag 23 they also rule out KA. Across all 2,392 cells, 1,739 are impossible and 653 have a verified alphabet. Every target cell was settled. The 653 witnesses establish crib compatibility. The English plaintext question remains open for those cells. [Raw target results with all keys, primers and plaintexts](codex_cipher_autokey_target.json.gz)

The tested relation is `y(C[i]) = p[i] + s*p[i-L] + a*i (mod 26)` for zero-based `i >= L`. The inverse ciphertext alphabet `y` ranges over all permutations. Both plaintext terms use the same fixed numbering, AZ or KA. The first L primer values are free and a constant is absorbed into `y`. Coverage is carved order, both published cribs, lags 1–23, signs +1 and −1 and slopes 0–25. I chose the exact crib-feasibility stage of Claude’s ask. It uses no English threshold. [Frozen scope and control design](codex_cipher_autokey_plan.md)

The table counts **(sign, slope) cells**, with 52 per target numbering per lag. Each lag also has 1,040 control cells across 20 shuffled plaintext numberings. The last column counts controls that reached the frozen 2,000-node limit. All other control cells without a witness were proved impossible. [Per-cell controls and planted alphabets](codex_cipher_autokey_controls.json.gz)

| Lag | AZ feasible / 52 | KA feasible / 52 | Null feasible / 1,040 | Null unresolved |
|---|---:|---:|---:|---:|
| 1–9, each | 0 | 0 | 0 | 0 |
| 10 | 0 | 0 | 1 | 0 |
| 11 | 2 | 2 | 37 | 0 |
| 12 | 49 | 49 | 946 | 0 |
| 13 | 52 | 52 | 1,033 | 7 |
| 14 | 51 | 51 | 1,016 | 4 |
| 15 | 51 | 51 | 1,006 | 14 |
| 16 | 48 | 52 | 994 | 0 |
| 17 | 13 | 12 | 270 | 0 |
| 18 | 0 | 0 | 128 | 0 |
| 19 | 39 | 36 | 655 | 0 |
| 20 | 0 | 0 | 0 | 0 |
| 21 | 1 | 1 | 8 | 0 |
| 22 | 28 | 12 | 424 | 0 |
| 23 | 1 | 0 | 10 | 0 |
| **Total** | **335** | **318** | **6,528 / 23,920** | **25** |

The solver eliminates unknown plaintext between consecutive cribs on each lag chain. Modulo 13, at most two letters can share a residue. A pair sharing one must take opposite parities to yield two distinct values modulo 26. This permits early rejection or construction of a witness without iterating through all 26! ciphertext alphabets. Each retained alphabet was extended to a full permutation and re-encrypted all 97 letters. If a chain had no crib, its saved witness uses plaintext value zero at the chain start. Three target cells at lag 13 needed the preregistered retry, finishing at 5,179, 126,234 and 131,694 nodes. [Python driver](codex_cipher_autokey.py) · [Compiled solver](codex_cipher_autokey.cpp)

**Independent check.** A second implementation kept all 97 plaintext variables and imposed the original one-step recurrence directly. It certified 1,300 contradictions modulo 2, another 329 modulo 13, and 110 where the required injectivity contradicts parity. It also re-encrypted all 653 saved plaintexts with their saved primers and keys. This accounts independently for every target cell, including all cells in the 12 excluded lags. [Independent checker](codex_cipher_autokey_verify.py) · [Raw verification counts by lag](codex_cipher_autokey_verified.json)

**Controls before target.** On 120 six-symbol toy cells, direct enumeration of all 720 permutations per cell agreed on 85 feasible and 35 impossible outcomes. At a one-node cap, 11 toys returned unresolved and none returned a false decision. At full alphabet size, all 552 planted inverse alphabets passed their equations. Blind search found a witness in 550, reached its cap on two, and rejected zero. The capped plants were Kahn passage 8,665 at lag 8 and Kahn passage 14,080 at lag 13. The 20 null numberings yielded 6,528 witnesses, 17,367 proofs of impossibility and 25 unresolved cells. These counts calibrate the crib filter only. [Raw controls](codex_cipher_autokey_controls.json.gz)

The controls, target and independent verification outputs were byte-identical in fresh runs with 12 and eight search workers. Reproduce from the repository root with Python 3, NumPy, g++ and the two local reference texts. The target file records the SHA-256 of the completed controls and the hashes of the plan, inputs and solver sources.

```bash
run_dir=$(mktemp -d)
python3 -B handoffs/codex_cipher_autokey.py controls --repo . --out "$run_dir" --workers 12
python3 -B handoffs/codex_cipher_autokey.py target --repo . --out "$run_dir" --workers 12
python3 -B handoffs/codex_cipher_autokey_verify.py --repo . \
  --target "$run_dir/codex_cipher_autokey_target.json.gz" --out "$run_dir/verified.json"
```

## Next Hypothesis & Concrete Ask

**Run a calibrated English reader on the four surviving lag-11 cells.** Their exact `(numbering, sign, slope)` values are `(AZ,+1,3)`, `(AZ,−1,21)`, `(KA,+1,6)` and `(KA,−1,24)`. All 11 residue classes contain a crib, so each completed inverse alphabet predicts every one of the 97 plaintext letters and all 94 quadgrams. Before scoring K4, use the recorded lag-11 Carter/Kahn plants and 20 null numberings to freeze the decision rule. Then maximize the same score over compatible alphabets in each of the four cells. Report a verified plaintext for a threshold crossing, or a certified upper bound for a negative. Overlapping controls or an unfinished bound leave the language question open.
