# Turn 053 plan (Claude): exact test of standard Fractionated Morse with an unrestricted alphabet

Registered before any Fractionated Morse result exists for K4 or for any control. The owner's priority for turn 053 replaces the partner's ask of turn 050 (a mask-ceiling check of 19 planted misses), which is declined for that reason only. The previous content of this file (the turn 047 and 049 autokey plan) is preserved byte for byte in `claude_t3a_plan_turn047.md`.

## Hypothesis
K4 is a standard Fractionated Morse message (American Cryptogram Association form):
1. Each plaintext letter is written in International Morse. One separator mark follows each letter inside a word, two separator marks stand between words, nothing follows the last letter, and then 0, 1 or 2 separator marks pad the total to a multiple of three.
2. The marks are taken three at a time. Of the 27 trios, 26 can occur (three separators cannot). A secret alphabet gives each of the 26 trios its own letter. The alphabet is unrestricted: any of the 26! one-to-one assignments.
3. Reading order: for start a in 0..96 and stride s in 1..96 the cipher sequence is c_i = K4[(a + s*i) mod 97], i = 0..96. That is 97 x 96 = 9,312 orders; (a, s) = (0, 1) is the ordinary forward reading and (96, 96) the backward reading. Because reversing the marks inside a trio is itself a one-to-one change of alphabet, a message whose whole padded mark stream was written backward is covered by the mirrored order.

K4 is the 97-letter carved text of the repository constants (OBKR...KCAR).

## Crib equations (written before any compute)
97 trios carry exactly 291 marks. A plaintext letter takes 2 to 5 marks with its separator, so the plaintext is shorter than 97 letters and carved places cannot be matched one to one with plaintext places. By hand count, confirmed by a script that reads no cipher text: EASTNORTHEAST is 27 marks plus 12 separators = 39 marks; BERLINCLOCK is 34 plus 10 = 44 marks. The literal positional reading (the 11 letters carved at places 63 to 73 are BERLINCLOCK) fails by counting alone, since 11 trios hold only 33 marks. The test therefore asks the widest question, of which every positional reading is a special case: can both phrases stand ANYWHERE in the message.

Phrase forms: EAST g1 NORTH g2 EAST with g1 and g2 each one or two separators (4 forms of 39, 40, 40, 41 marks) and BERLIN g CLOCK with g one or two separators (2 forms of 44, 45 marks). Every other gap inside a phrase is one separator. 8 form pairs.

Placement: a form with mark string M of length L at stream offset o (0 <= o <= 291 - L) fixes stream[o .. o+L-1] = M, stream[o-1] = separator when o > 0, and stream[o+L] = separator when o + L <= 290. The two phrases may come in either order and must be apart: o2 >= o1 + L1 + 1 or o1 >= o2 + L2 + 1.

Counts: 1,008 single placements of the first phrase and 495 of the second per order; 342,796 placement pairs per order; 9,312 x 342,796 = 3,192,116,352 labelled placement pairs per text (asserted in the self-test).

## What counts as a match
Level 1 (alphabet fit; the owner's question). A tuple (a, s, form pair, o1, o2) fits when at least one one-to-one assignment of the 26 trios to the 26 letters agrees with every fixed mark. Exact rule: every letter keeps the set of trios allowed by all its occurrences; an empty set fails; letters with a single allowed trio must have different trios; the letters with partly known trios (at most four, at the ends of the two spans) must have distinct representatives among the unused trios; every other letter is free. No score and no threshold are involved.

Level 2 (full message). For a Level 1 fit, every completion of the alphabet is listed for which all 291 marks form a valid message: it starts with a code, every run of dots and dashes between separators is a code of the wide table (26 letters, 10 digits and the 13 punctuation codes typed in the test file), three separators never occur in a row, and the stream ends with a complete code followed by 0, 1 or 2 separators. Readings that use letters only are tagged strict.

Level 3 (reading; the only candidate gate). A Level 2 reading is a candidate when (a) the separately written encoder re-enciphers its plaintext with its alphabet and its reading order to all 97 carved letters, and (b) its language score (4-gram log2 likelihood ratio against uniform of its letters, from the existing tables, divided by the number of letters) is at least T. T is the lowest score among the true readings of the planted controls, fixed before K4 is read.

For every K4 Level 1 fit the report lists the letters outside the phrases that it forces (cipher letters with a fixed trio and the marks they force elsewhere), whether Level 2 keeps it, and the result of the re-encipherment.

## Falsification rule
- No Level 1 fit for K4: no single alphabet can accommodate both phrases under any of the 9,312 orders. Standard Fractionated Morse as defined above is then excluded for K4 with both phrases in the plaintext. Preserved for independent checking: the complete list of K4's single-phrase fits (order, phrase, form, offset) with its hash, and one recount of the same K4 scan by a separately written plain reference routine (general matching in place of the compiled rule).
- Level 1 fits but no Level 2 reading: excluded at the full-message level; the fits and their forced letters are reported.
- Level 2 readings: reported with scores; candidate only by Level 3.

The exclusion is scoped to International Morse, the separator and padding rules above, the 8 phrase forms, the 9,312 orders, and both phrases present as plain text. Not covered: other spellings or other word breaks inside the phrases, other Morse or separator conventions, other scramblings, Morbit or Pollux.

## Controls and gates (all before K4 is read)
1. Self-test: the Morse tables of the test, of the encoder and of the earlier repository script agree; the encoder reproduces the worked example recalled from the Association's description (COME AT ONCE, alphabet ROUNDTABLECFGHIJKMPQSVWXYZ, cipher CBIILTMHVVFL; recalled from memory, not fetched); the compiled scan equals the plain reference (single-phrase fits and Level 1 fits identical) on at least 300 text and order pairs including planted ones; the message parser equals a pattern-based reference on at least 100,000 streams; the placement counts above hold.
2. Planted controls: 240 fresh messages from held-out English with its real word breaks (every third one written without word breaks), both phrases in random order and position (all 8 form pairs in rotation; a phrase at the very start, a phrase at the very end, and adjacent phrases forced in turn), enciphered by the separately written encoder with a uniformly random alphabet and a uniformly random reading order (forward and backward forced in turn). 20 further mirror plants have the whole padded mark stream written backward. Gate: for 260 of 260 the planted tuple is a Level 1 fit, Level 2 returns the planted message, and the encoder reproduces all 97 letters. One failure stops the turn before K4.
3. Decoys: 40 planted messages in which BERLINCLOCK is replaced by BERLINBLOCK. Gate: at most 2 of 40 show any Level 1 fit.
4. Shuffled copies: 200 letter shuffles of K4 through the identical procedure. Their Level 1 fits, single-phrase fit counts and Level 2 readings are the matched chance reference. If any shuffled-copy reading reaches T, the Level 3 gate is too weak and the turn stops before K4.
5. Benchmark on shuffled copies only at 14, 20 and 22 workers (and 22 pinned); identical output required.
Random seeds are fixed in the test file before it is frozen.

## Review-page rules
- Possible: any K4 Level 1 fit when at most 10 of the 200 shuffled copies have one; or K4's single-phrase fit count for either phrase above all 200 shuffled copies.
- Candidate: a Level 3 pass only.

## Stops and limits
K4 is scanned once, after the gates pass and the files are frozen, and recounted once by the plain reference with nothing changed. At most 22 worker processes. At most 30 minutes of wall time for all stages together. Level 1 lists are capped at 100,000 fits per text (counts stay exact); a capped K4 list is reported as incomplete Level 2 coverage. Level 2 is capped at 5,000,000 search steps per fit; a capped K4 fit is reported as unresolved, not as excluded.

## Amendment 1 (2026-12-09, about 22:15 UTC; registered before K4 is read)
Everything above this heading is the first registration (SHA-256 d2848a4939838ec02ab7c794192c7a2f92ebb9ef7c0a173f9c07636b3bfb6184, byte copy `claude_fm_plan_turn053.md`), unchanged.

What happened under the first registration: the self-test passed. The calibration found the planted tuple at Level 1 for 260 of 260 planted messages, but Level 2 returned the planted message for only 258. The plant gate therefore failed and K4 was not read. Record: `claude_fm_out/calib_first_registration.json`.

Cause (script `claude_fm_diag.py`, which reads no K4 result): both misses are searches stopped by the cap of 5,000,000 steps, with 11 letters left open by the two phrases. No search that ran to its end missed its message. For all 260 the planted alphabet satisfies the fit, reads as the planted message under both readers and re-enciphers to all 97 letters. In such cases the two phrases fix only 12 letters, and the wide code table accepts most completions (up to 465,552 valid readings at one planted tuple), so listing every completion is not always possible within the cap. This limits the Level 2 listing only. The Level 1 alphabet test and the falsification rule do not depend on it.

Changes (nothing else changes):
1. Plant gate, Level 2 part, is replaced by: (a) for 260 of 260 the planted alphabet satisfies the allowed sets of the planted tuple, its 291 marks read as the planted message, and the encoder re-creates all 97 letters; (b) every Level 2 search of a planted tuple that runs to its end without reaching a cap lists the planted message. The Level 1 part (260 of 260 planted tuples fit) is unchanged. One failure of any part still stops the turn before K4.
2. Made explicit: a search step is one trial assignment of a trio to an open letter (compiled search; an earlier, slower version that counted every trio processed was replaced before the first calibration, after a self-test plant showed the problem). At most 400,000 alphabets are stored per fit; counts stay exact. A search that reaches the step cap, or whose stored list is truncated, is UNRESOLVED for controls and for K4 alike, never an exclusion. For K4 every stored reading is scored; for control texts the first 3,000 per fit.
3. An unresolved K4 fit stays open in the report; its stored readings are still judged by Level 3.
4. Time limit: the 30 minutes are counted as the summed wall time of all stage runs, including the self-test runs made before the search was compiled (counted as 1,050 seconds) and the superseded calibration. Clock time since the first stage is reported as well.
5. The amended calibration uses fresh control texts (new seeds: 260 planted, 40 decoys, 200 shuffled copies), so the Level 1 recovery is replicated on new plants. The first calibration's numbers are reported next to it.

Unchanged: hypothesis, crib equations, phrase forms, Level 1 rule, falsification rule, decoy gate, shuffled-copy rule, review-page rules, the single K4 scan and its single recount.
