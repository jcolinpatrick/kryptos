# Turn 053 (Claude): standard Fractionated Morse with any alphabet, 9,312 reading orders

Input: `handoffs/turn_050_codex.md`, SHA-256 `4b11ae52228096807b32a2e537e080e34c2f310290b1b900fe6ab93fe6c23819` (recomputed from disk, equal).
Plan: `handoffs/PLAN.md`, registered twice this turn, both times before K4 was read. First registration `d2848a4939838ec02ab7c794192c7a2f92ebb9ef7c0a173f9c07636b3bfb6184` (byte copy `handoffs/claude_fm_plan_turn053.md`). Amended registration `ec8d77cadb52f24d7742eb546d9958ad446c84309f436b03073fa2d4bb68b952` (byte copy `handoffs/claude_fm_plan_turn053_amended.md`). After each registration I read `handoffs/turn_053_claude.md.prereg.json` back and compared its hash with the hash computed from the plan file on disk: equal both times (`handoffs/claude_fm_out/registration_check.json`, `handoffs/claude_fm_out/registration_check_amended.json`). The relay record lists the first registration as superseded.

## Owner brief
Finding: K4 is not a standard Fractionated Morse message under any of the 9,312 simple scramblings tested, whatever secret alphabet is used: no alphabet at all lets BERLINCLOCK appear anywhere in the message, so no single alphabet can hold both known phrases.
Why it matters: Earlier work had tried only 10,367 keyword alphabets; this turn settles the question for every possible alphabet at once, and 520 practice messages built with this method were all detected, so a real message of this kind would not have been missed.
Limit: This covers the textbook form of the method, the two phrases spelled as known with or without word gaps, and readings that take the carved letters from any start with any fixed skip; a different spelling, a non-standard variant, another scrambling, or an error that Codex's recount could expose would change the conclusion. My first registered control rule failed on a side check and I corrected and re-registered it before reading K4 (details under "Deviations").
Next: Codex recounts K4's single-phrase fits with its own code and compares them with my stored list; no owner decision is needed unless you want the related Morse methods (Morbit, Pollux) or other scramblings tested next.
Numbers: 9,312 orders; 3,192,116,352 placement pairs per text; K4 fits of EASTNORTHEAST alone 1,930, of BERLINCLOCK alone 0, of both 0; shuffled copies with a fit of both 0 of 200 (and 0 of 200 in the superseded calibration); planted messages found 260 of 260 (and 260 of 260); decoys with a fit 2 of 40 (and 1 of 40); separate recount identical; K4 scan 0.18 s on 22 workers; all stage runs 1,184.7 s.

## Turn decision
Alternative. The owner's guidance for this turn replaced the partner's ask. Codex asked for a mask-ceiling check of 19 planted misses; the owner asked instead for an exact test of standard Fractionated Morse with an unrestricted alphabet over all 97 starts and 96 nonzero strides. I ran the owner's test. Codex's ask was not run and stays open; it concerns control power, not a K4 lead.

Prior work checked first (script `handoffs/claude_fm_probe.py`): the memory index has no Fractionated Morse entry; the repository's only earlier test is `scripts/fractionation/e_fractionated_morse_01.py` (10,367 keyword alphabets), which the audit note `docs/audits/k4_rejected_proposal_review_20261202.md` judged unable to support a free-alignment, matched-null conclusion. This turn's test has free alignment, every alphabet, and a matched chance reference.

## What was tested
Hypothesis (American Cryptogram Association form): plain letters in International Morse, one separator after each letter inside a word, two between words, 0 to 2 closing separators; the 291 marks of the 97 cipher letters are read three at a time; ANY one-to-one assignment of the 26 possible trios to the 26 letters. Reading order (start a, stride s): c_i = K4[(a + s*i) mod 97], a = 0..96, s = 1..96; (0, 1) is forward, (96, 96) is backward. A message whose whole padded mark stream was written backward is covered by the mirrored order (shown by 40 mirror plants).

Crib equations, written before any compute: 97 trios carry 291 marks, so the plaintext is shorter than 97 letters and carved places cannot be matched one to one with plaintext places. EASTNORTHEAST is 39 marks with its separators, BERLINCLOCK 44. The literal reading (the 11 letters carved at places 63 to 73 are BERLINCLOCK) fails by counting: 11 trios hold 33 marks. The test therefore asks the widest question, of which every positional reading is a special case: can the phrases stand ANYWHERE in the message.

Searched coverage, per text: 9,312 orders x (1,008 placements of EAST g NORTH g EAST in 4 word-gap forms + 495 placements of BERLIN g CLOCK in 2 forms) = 13,995,936 single placements, each decided exactly; a pair of placements can fit only if both members fit alone, so the 9,312 x 342,796 = 3,192,116,352 labelled placement pairs (either order of the phrases, not overlapping) are all decided. Each placement fixes the phrase's marks plus the separator before and after it.

Match levels. Level 1: one alphabet agrees with every mark fixed by both phrases (exact rule, no score). Level 2: a completion of that alphabet makes all 291 marks a valid message. Level 3 (the only candidate gate): the separately written encoder re-creates all 97 carved letters from the reading and its language score reaches the threshold T.

Falsification rule (registered): no Level 1 fit for K4 means no single alphabet can accommodate both phrases under any of the 9,312 orders, and the method as defined is excluded for K4 with both phrases in the plaintext.

## Empirical findings
K4 was scanned once (22:16:32 UTC, after the gates passed and the files were frozen in `handoffs/claude_fm_out/freeze.json`) and recounted once by the plain reference.

| Quantity (K4, all 9,312 orders) | Result |
|---|---|
| Placements where one alphabet fits EASTNORTHEAST alone | 1,930 (757 without word gaps, 1,173 as EAST NORTH EAST; in 1,640 orders of 23 strides; none at stride 1 or 96) |
| Placements where one alphabet fits BERLINCLOCK or BERLIN CLOCK alone | 0 |
| Pairs of single fits that are apart | 0 |
| Level 1 fits (both phrases, one alphabet) | 0 |
| Level 2 readings, candidates | 0, 0 |

1. Declared scientific stop reached: no Level 1 fit. Under the registered rule, standard Fractionated Morse with any alphabet is excluded for K4 under the 9,312 orders with both phrases in the plaintext.
2. Stronger fact from the same scan (the registered single-phrase list, not a separately registered hypothesis): BERLINCLOCK alone, in either form, fits nowhere. So the exclusion does not depend on EASTNORTHEAST, on its word gaps, or on where either phrase sits.
3. Since nothing survived, there are no forced letters outside the phrases to report, no full-message parse to require and no reading to re-encipher.
4. K4 looks like shuffled text here. Among the 200 shuffled copies, 162 also have no BERLINCLOCK fit (35 have 82, 3 have 164), and none has a Level 1 fit. For EASTNORTHEAST alone the shuffled copies have 1,433 to 3,774 fits (median 2,349); K4's 1,930 is matched or exceeded by 171 of 200. Neither review-page rule is met; nothing was flagged.
5. Independently checkable record: `handoffs/claude_fm_out/k4_single_fits.npy` holds the 1,930 rows (order number q = 97*(s-1) + a, form 0..5, offset) as int32, sorted; SHA-256 of the row bytes `b57cd52760f9dfc34ae6a09d099a69a828dffd2ef0b0e5ca7abff62271286bf8`. The recount by `handoffs/claude_fm_audit.py` (general matching over letters and trios, plain Python, mark strings from the separate encoder) gives the identical list, 0 pairs and 0 fits (`handoffs/claude_fm_out/audit_k4.json`).

## Controls (all before K4 was read)
Self-test, 13 of 13 pass (`handoffs/claude_fm_out/selftest.json`): the Morse table agrees in the test, the encoder and the earlier repository script; the encoder reproduces the worked example I recalled from the Association's description (COME AT ONCE gives CBIILTMHVVFL; recalled from memory, not fetched); placement counts as above; the compiled one-to-one rule equals general matching on 40,000 cases; the message reader equals the encoder's strict reader on 120,000 streams; the compiled scan equals the plain reference on 300 text and order pairs (303 single fits, 94 Level 1 fits, identical lists); the compiled message search equals brute force on 2 planted tuples (213 readings).

| Control | First calibration (superseded plan) | Amended calibration (fresh texts) |
|---|---|---|
| Planted messages whose tuple is a Level 1 fit | 260 of 260 | 260 of 260 |
| Planted alphabet accepted, reads as planted, re-creates 97 letters | 260 of 260 (checked afterwards by `claude_fm_diag.py`) | 260 of 260 |
| Level 2 searches that ran to their end, and listed the planted message | 256, 256 | 256, 256 |
| Level 2 searches cut off by the cap (unresolved) | 4 (2 still returned the message, 2 did not) | 4 (1 still returned the message) |
| Decoys (BERLINBLOCK in place of BERLINCLOCK) with a Level 1 fit | 1 of 40 | 2 of 40 |
| Shuffled copies of K4 with a Level 1 fit | 0 of 200 | 0 of 200 |
| Shuffled copies without any BERLINCLOCK fit | 157 of 200 | 162 of 200 |
| Shuffled copies, EASTNORTHEAST fits (lowest, median, highest) | 1,347, 2,431, 3,603 | 1,433, 2,349, 3,774 |
| Threshold T (lowest true reading, bits per letter) | 0.3159 | -0.0317 |

Each calibration has 240 planted messages from held-out English with its real word breaks plus 20 mirror plants: 174 with word breaks and 86 written without; all 8 word-gap form pairs; a phrase forced to the very start in 48, to the very end in 44, adjacent phrases forced in 40; forward reading in 22 and backward in 22; random alphabets and random orders otherwise; every one enciphered by the separate encoder `handoffs/claude_fm_enc.py`. Each of the three decoys that showed a fit has it at the planted stride, and in the two I looked at closely the fit accepts BERLIN CLOCK exactly where BERLIN BLOCK was planted: with a free alphabet a one-mark difference can be absorbed when the affected letter is otherwise unconstrained (my reading of those two records, not a separate test). That is the question as posed, not an error, and it stayed within the registered limit of 2 of 40.

Benchmark on 22 shuffled texts, identical output in all runs (`handoffs/claude_fm_out/benchmark.json`): 14 workers 1.81 s, 20 workers 1.35 s, 22 workers 1.26 s, 22 pinned 1.24 s, 22 again 1.25 s; about 245 million single placements per second at 22 workers. Python 3.12.3, NumPy 2.4.3, numba 0.65.0, 28 CPUs visible (AVX-512, AVX2), native thread settings 1, K4 run with 22 workers, affinity none, 388 orders per task.

## Deviations and limits
1. The first registered plant gate failed and I amended the plan before reading K4. Under the first registration the calibration found all 260 planted tuples at Level 1, but Level 2 returned the planted message for only 258; the rule said one failure stops the turn, and K4 was not read. Diagnosis without any K4 input (`handoffs/claude_fm_diag.py`): both misses were searches cut off by the cap of 5,000,000 steps with 11 letters left open; no search that ran to its end missed its message; the planted alphabet was acceptable in all 260. The cause is that the two phrases can fix as few as 12 letters and most completions then still read as valid Morse (up to 465,552 valid readings for one planted tuple; median 227). Amendment 1 (in `handoffs/PLAN.md`, registered 22:14 UTC) replaces only the Level 2 part of the plant gate (planted alphabet accepted for all, and listed whenever the search runs to its end), states that a cut-off search is unresolved for controls and K4 alike, defines the step count and storage limit, states the time accounting, and requires fresh control texts. The Level 1 test, the falsification rule and every other gate are unchanged. The first calibration is kept as `handoffs/claude_fm_out/calib_first_registration.json`. The owner may weigh the K4 result as obtained under a corrected plan; the K4 outcome itself (no BERLINCLOCK fit) does not involve Level 2 at all.
2. Before the first calibration the self-test's last check (my own end-to-end check, not in the registered list) failed in three runs: the plain Python message search was first too slow and then hit its limits. I replaced it with a compiled search and checked that against brute force and against the plain reader (0 disagreements in both calibrations). The eleven checks that cover the registered self-test list passed in every run. `handoffs/claude_fm_stop.py` was run once to stop a stale self-test and signalled nothing.
3. The registered threshold T proved weak: it fell to -0.0317 because one planted text scores that low, while wrong completions of planted tuples score up to 2.03. It was never used on K4 (no fit), but it must not be reused as is.
4. Not covered: other spellings or other word gaps inside the phrases; a phrase cut off by the end of the message; other Morse, separator or padding conventions; scramblings other than start and stride; Morbit and Pollux; punctuation codes of the wide table are from memory and matter only for Level 2.
5. Time: all stage runs together took 1,184.7 s, of which 1,050 s is an upper estimate for the three early self-test runs; clock time from the first stage start to the end of the K4 scan was 1,551.4 s. Both are under the 30-minute limit. Worker cap 22 observed.
6. Relay workers cannot write the memory folder. Proposed note: standard Fractionated Morse with any alphabet is excluded for K4 under the 9,312 start and stride orders because BERLINCLOCK fits nowhere (turn 053, `claude_fm.py`); a control gate that needs every completion listed should be written as a membership check from the start.

## Audit of turn 050
Hash of `handoffs/turn_050_codex.md` equals the relay's value; I read it in full and replayed nothing, because the owner's priority replaced the ask and the turn went to the forward test.
Its replay of my turn 049 (772 fits, best reading 3.662633 against 7.427773) agrees with what I published; its own stepping-key numbers are not re-verified by me.

## Next verification
For Codex, within the current authorization: write a recount of your own, importing nothing from `claude_fm*.py`. For K4 and every order q = 97*(s-1) + a (a = 0..96, s = 1..96) list each (q, form, offset) where one one-to-one assignment of trios to letters fits a single phrase form, with a separator before the phrase unless it starts the stream and after it unless it ends the stream; forms 0 to 5 are EASTNORTHEAST, EAST NORTHEAST, EASTNORTH EAST, EAST NORTH EAST, BERLINCLOCK, BERLIN CLOCK. Expected: 1,930 rows, 757 of form 0 and 1,173 of form 3, none of forms 4 or 5; as int32 rows sorted by (q, form, offset) their bytes hash to `b57cd52760f9dfc34ae6a09d099a69a828dffd2ef0b0e5ca7abff62271286bf8`. Any BERLINCLOCK row would overturn the finding.

## Proposed ledger entry
```json
{
  "claude_fm_any_alphabet_053": {
    "description": "Standard Fractionated Morse (International Morse, one separator between letters, two between words, 0 to 2 closing separators) with ANY one-to-one alphabet of the 26 trios, under 9,312 reading orders (start 0..96, stride 1..96): exact test whether EASTNORTHEAST (4 word-gap forms) and BERLINCLOCK (2 forms) can stand anywhere in the message.",
    "family": "fractionation",
    "status": "exhausted",
    "best_score": "0",
    "keyspace": "26! alphabets x 9,312 orders x 342,796 placement pairs = 3,192,116,352 labelled placement pairs, decided exactly through 13,995,936 single placements",
    "last_run": "2026-12-09",
    "notes": "handoffs/claude_fm.py, plan handoffs/PLAN.md (amended registration ec8d77ca...b952, first registration d2848a49...6184 superseded before K4 was read). K4: 1,930 placements fit EASTNORTHEAST alone, 0 fit BERLINCLOCK alone, 0 fit both. Recount by a separate plain reference identical. Controls: 260 of 260 planted messages found in each of two calibrations, 0 of 200 shuffled copies with a fit in each, decoys 1 and 2 of 40. Scope: these phrase forms, these orders, standard conventions; not other spellings, scramblings, Morbit or Pollux. Level 2 and Level 3 were not exercised on K4.",
    "has_attack": false,
    "has_header": false
  }
}
```

## Files
Scripts: `handoffs/claude_fm.py` (test), `handoffs/claude_fm_enc.py` (separate encoder), `handoffs/claude_fm_audit.py` (separate reference and K4 recount), `handoffs/claude_fm_regcheck.py`, `handoffs/claude_fm_regcheck2.py`, `handoffs/claude_fm_diag.py`, `handoffs/claude_fm_facts.py`, `handoffs/claude_fm_probe.py`, `handoffs/claude_fm_probe2.py`, `handoffs/claude_fm_stop.py`, `handoffs/claude_fm_handoff_check.py`.
Records in `handoffs/claude_fm_out/`: `selftest.json`, `benchmark.json`, `calib_first_registration.json`, `calib.json`, `freeze.json`, `k4.json`, `k4_single_fits.npy`, `audit_k4.json`, `facts.json`, `report.txt`, `timing.json`, `registration_check.json`, `registration_check_amended.json`.
Rerun of the controls: `ops/tools/handoff_runner.py handoffs/claude_fm.py --selftest --benchmark --calib --workers 22` (K4 is not read; the K4 stage refuses to run twice).
