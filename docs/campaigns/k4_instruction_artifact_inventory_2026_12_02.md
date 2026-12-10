# K4 instruction-artifact inventory (DRAFT, 2026-12-02)

**Status:** working draft. This is an inventory, not a result. Nothing here excludes or supports any K4 model. The "Frozen reading" column is deliberately blank: it is the owner's call, and it must be filled in before any K4 crib is checked.

## 1. Hypothesis

[HYPOTHESIS] Some earlier artifact (K1-K3 text, a sculpture feature, or a Sanborn archive item) encodes **one instruction** for decrypting K4. The instruction would be a choice Sanborn would otherwise have had to write on the worksheet: where to start, how to order the letters, where to reset, or which key or method to use.

Why this version rather than a null cipher hidden among filler letters:

- [PUBLIC FACT, reported] The plaintext is 97 letters with the cribs at their published positions (Kobek, 2025: "It's exactly the right length ... the known plaintexts are exactly in the right position"). The repo's retire-rule for models whose plaintext is not 97 letters is still pending the owner's decision.
- [DERIVED FACT, conditional on the above and on the plaintext carrying no filler of its own] With 97 letters at both ends, deletion alone is ruled out: the ciphertext cannot be the plaintext's letters plus fillers that are simply discarded (the CT73 null-extraction models). This does not rule out every model with an intermediate discard or reconstruction step.
- What stego can still do under a 97-letter plaintext is hide a structural choice. That choice is exactly what the 24 crib letters cannot pin down by themselves.

## 2. Provenance of the "instruction" and "stego" remarks

| Statement | Speaker | Source | Tier |
|---|---|---|---|
| "I will say that I have left instructions in the earlier text that refer to later text." | Sanborn | WIRED Q&A, 2005-01-20 | [PUBLIC FACT] primary interview; confirmed by judge J2 in the CryptoLab strategy review (2026-10-03, item N2) |
| "I masked the English language so it's more of a challenge now." | Scheidt | WIRED Q&A, 2005-01-21 | [PUBLIC FACT] primary interview; confirmed by all three judges (item S1) |
| "there's a masking technique that applied so that the English language wouldn't be available" | presumably Scheidt (no speaker label) | 2015 Kryptos workshop, Bean's transcription on Schmeh's blog, [47:35] | community transcription, not checked against the video |
| "I used a bit of stego when designing the fourth part of Kryptos." | Scheidt, reported | cryptography talk, about 2004-09-17/18, reproduced in John's Collected Kryptos Hints (scirealm.org/KryptosHints.html), which labels the talk "unreliable source, but parts later confirmed directly" | Tier-3, relayed |
| "I also stated that there was a piece relating to Stego, but did not state how or in what context." | Scheidt, quoted | same page, presented as a direct quotation attributed to Scheidt; occasion and medium not stated | relayed quotation, not a verified transcript |
| "a little bit of stego" | Scheidt, relayed by Elonka Dunin | PhreakNIC 26 talk, Nov 2025; `reference/elonka_pn26_kryptos.md` (local-only summary, not a transcript) | Tier-3, secondhand |
| "there needs to be some sort of clue around there as to what the key was or what the key is" | Scheidt, relayed by Elonka Dunin | same talk and notes | Tier-3, secondhand |
| "Who is WW?" "(Former CIA Director) William Webster." | Sanborn | Wired News Q&A, January 2005, as reproduced on the scirealm page (wired.com refused automated fetches, so not checked against the original) | direct testimony, read via a mirror |

No located source ties stego to the index of coincidence. The 2015 workshop transcript does not contain the words stego, steganography, nulls, index of coincidence or IC.

## 3. Standard for an instruction-grade test

A test of an artifact counts as instruction-grade only if all of the following hold:

1. **Frozen in advance.** The artifact, the rule for reading it, and the decryption model it feeds are written down, dated and hashed before any K4 crib is checked.
2. **Menu size declared and charged.** A single frozen reading adds zero menu bits, but it is not a zero-cost choice. If it was selected by comparing several artifacts, layouts or interpretations, record those alternatives and charge them too. A declared menu of n readings costs log2(n) bits, charged against the identification budget. CryptoLab's arbiter sets that budget at 0.5 x 24 x log2(26) = 56.4 bits for a crib-only accept. The parameters of the rest of the model are charged too.
3. **Planted positive control.** The same code recovers a planted plaintext enciphered under the frozen reading.
4. **Matched null.** The same procedure, run on shuffled or random ciphertext, gives the false-positive rate.
5. **Scoped verdict.** A null result names exactly what it excludes.

What breaks the standard: choosing the reading after seeing scores, or a menu with no fixed limit. A sweep over thousands of readings is not wrong, but it is a search, not an instruction, and it should be charged as one.

Classifications used below:

- **SINGLE_FROZEN**: one reading, fixed in advance, tested once.
- **DECLARED_MENU(n)**: a finite menu of n readings declared before results.
- **SWEEP**: many variants searched, with the best score taken.
- **MENTION_ONLY**: the artifact appears, for example as one word in a keyword bank, but no test is about it.

## 4. Inventory

**Audit summary (2026-12-02):**

- Five readings have had a controlled test, and all came back null: K3's turn with the K1/K2 chart (row 9), YAR's width-21 route (row 11), MAGNETIC as a tableau keyword (row 4), the width-31 carved layout (row 13; its row breaks are now sourced to the CIA transcription, physical spacing unverified), and the pad-deletion overlay (row 6, a controlled sweep).
- Two artifacts have never had a valid test: the circled letters on Sanborn's handwritten tableau (row 16) and the IMG_1236 note (row 15). The IMG_1236 re-read (2026-12-02) found nothing testable in it, so only the circled letters remain open.
- Everything else has only uncontrolled sweeps or keyword-bank mentions. Many of those scripts are DEPRECATED or rest on retired constructs: the 7-letter palette, the 17-position consensus null mask, Bean gating in a transposed frame, or E-FRAC-35.

**Grade key:**

- **YES**: at least one SINGLE_FROZEN or DECLARED_MENU test with a pre-registration, a planted control and a matched null.
- **PARTIAL**: a controlled test exists, but it is a sweep, unregistered, or tests something other than an instruction reading.
- **NO**: only uncontrolled sweeps or keyword-bank mentions.
- **NONE**: no valid test of any kind.

| # | Artifact | Literal content (where recorded) | Evidence tier | Best existing test, verdict | Grade | Frozen reading (owner) | n |
|---|---|---|---|---|---|---|---|
| 1 | K2 ending "LAYER TWO" / "ID BY ROWS" | carved `...WESTIDBYROWS`; Sanborn said the intended text was `X LAYER TWO` (`kryptosbot/panel_cribs.py:87-93`; `docs/kryptos_ground_truth.md:100`) | PUBLIC FACT (WIRED 2006). Owner's recorded view: IDBYROWS is an error | K2 text, including XLAYERTWO, as a running key (e_crib_75): null, best 8/24 | NO, as an instruction | | |
| 2 | K2 coordinates | 38°57'6.5"N, 77°8'44"W, spelled out in K2 | PUBLIC FACT | spelled-out coordinates as a running key (e_crib_75): null, best 5/24 | PARTIAL | | |
| 3 | "ONLY WW" | `WHOKNOWSTHEEXACTLOCATIONONLYWW` | PUBLIC FACT text; Sanborn identified WW as William Webster (Wired News Q&A, 2005, read via a mirror) | Webster names as keys, 288 configs, no control: 5/24 (DEPRECATED) | NO | | |
| 4 | Magnetic field, compass rose, lodestone | `THEYUSEDTHEEARTHSMAGNETICFIELD`; the needle is reported pointing ENE and WSW (`docs/anomaly_registry.md` D1) | PUBLIC FACT text; the needle reports conflict | MAGNETIC as a Quagmire III tableau keyword, menu of 5, prereg, 200-replicate null: CLEAN_NULL, 5/24 | YES, keyword reading only | | |
| 5 | LANGLEY | `DOESLANGLEYKNOWABOUTTHIS` | PUBLIC FACT | only as one keyword among 24 in a prereg probe: null, 6/24 | NO | | |
| 6 | X separators and ? marks | X between K2 sentences; 4 ? (3 in K2, 1 ending K3); the ? between K3 and K4 | PUBLIC FACT | E-PADGRILLE-01: prereg deletion menu (8 letter sets x 2 ? modes, 416,087 configs), 1,000-world null, 500/500 plants: CLEAN NEGATIVE, 7/24, p 0.78 | PARTIAL (controlled sweep) | "Use ? to locate the passage. Begin the 97-letter transcription at O." Boundary marker only; consumes no key step. The one-tick reading (? advances the key) is ON HOLD unless another artifact fixes the cipher's starting state (note 6) | 1 (0 bits) |
| 7 | K1 "subtle shading ... nuance of iqlusion" | `BETWEENSUBTLESHADINGANDTHEABSENCEOFLIGHTLIESTHENUANCEOFIQLUSION` (`kryptosbot/panel_cribs.py:76`) | PUBLIC FACT | tested only as a running key (e_crib_75; author build E2): null | NO, as an instruction | | |
| 8 | Misspellings | IQLUSION (K1), UNDERGRUUND (K2), DESPARATLY (K3); the K1 key slip that reads as PALIMPCEST at K1 index 56 (`docs/anomaly_registry.md:53-58`) | PUBLIC FACT. Owner's recorded view: the K2 errors are unintentional | PALIMPCEST overwrite count: menu of periods 1-13 x 6 cells, K1 positive control, 2,000-ciphertext null: null level (unregistered) | PARTIAL | | |
| 9 | K3 method and text, with the K1/K2 coding chart | K3 turn: 8x42, then 24x14, columns read bottom-up; K3 ends `CANYOUSEEANYTHINGQ` | PUBLIC FACT (method reconstructed from the solution) | 2026-12-01 author build: prereg d446692b, plants, 20 shuffles, independent reimplementation: NULL. E-W31RK-01: NULL | YES | | |
| 10 | Morse slabs, including "T IS YOUR POSITION" | `VIRTUALLY INVISIBLE DIGETAL INTERPRETATIU SHADOW FORCES LUCID MEMORY T IS YOUR POSITION SOS RQ`, plus about 26 padding E's (`scripts/encoding/e03_k0_e_positions_deep.py:59-97`); transcriptions differ across scripts | PUBLIC FACT (physical); exact transcription unsettled in the repo | start K4 at 19 or 20 with the Morse phrases as keys, menu of 28, no prereg, no null (DEPRECATED) | NO | HOLD, no menu. No T-based reading frozen: the visible T may be the end of WHAT (note 10) | 0 |
| 11 | YAR raised letters | Y, A, R raised on line 15 (`ENDYAHROHN...`, K3 region) (`reports/yar_anomaly_audit_2026_04_03.md:60-69`) | PUBLIC FACT for Y, A, R (Dunin rubbing, 2002); the 2026-05-29 pixel measurement found R not raised | YAR width-21 route x Quagmire III, menu of 36, prereg, plants, 200-sample null: NULL, 2/24 | YES, that reading only | | |
| 12 | Tableau extra L (sculpture) | extra L ending row N; HILL reads down the right side (`docs/anomaly_registry.md:142-158`) | PUBLIC FACT | Hill cipher algebraically eliminated in the direct frame; controlled tests treat the L only as a layout variant | PARTIAL | | |
| 13 | K4 carved line breaks | `?OBKR` at the end of the row that finishes K3, then 3 rows of 31 (CIA transcription; identical to `scripts/grille/e_grille_08_reconstruction.py:25-54`) | PUBLIC FACT (source record) for the row breaks: CIA transcription, checked 2026-12-02. Physical spacing unverified | E-W31RK-01 on that layout: menu of 112, prereg, power 0.988, matched null: CLEAN NEGATIVE, p 0.624 | YES (layout now sourced; verdict unchanged) | | |
| 14 | Antipodes | order K3, K4, [space], K1, K2, K3, K4, K1, K2; UNDERGRUUND corrected; dots at positions 18 and 20 | PUBLIC FACT (physical); layout photos not in the repo | stream and transition sweeps, no prereg, no null: best 6/24 | NO | Control only: "The dots are punctuation after the two initials in K2 (W.W.) and consume no key steps. The large gap is the boundary after the first K4 copy, before K1 begins again." No transfer to K4 offsets without a separate artifact saying to (note 14) | 1, control only |
| 15 | IMG_1236 sketch note | "encrypted message is included within set of modern day font characters. Could be done to shade an area" (`reference/archive_photo_evidence_inventory.md:69-75`) | primary AAA photo, box/folder not recorded; wording confirmed by blind re-read 2026-12-02; nothing on the page identifies the drawing as Kryptos | blind re-read: constrains no operation, so no test is possible (an older null-mask test used the retired consensus mask) | NONE (nothing to test) | UNFROZEN (owner, 2026-12-02): no grille instruction to freeze | |
| 16 | Circled letters on Sanborn's handwritten tableau | T(8,24), K(14,14), **H(21,21)**, D(5,7) faint, as (row, col) with the upper-left K as (1,1). The doctrine doc's original H(20,22) was corrected 2026-12-02 (see note 16) | primary AAA photos IMG_1223-1235; blind two-examiner extraction, 2026-06-11 | never tested | NONE | "Read only the circled letters, top to bottom in sheet order, as a repeating key starting at its first letter": TKH (clear rings) and DTKH (with the faint D). H at (21,21). No anagrams, rotations, or coordinates turned into key values. Never as a directly aligned repeating substitution key: EASTNORTHEAST alone rules that out (note 16). A route or reset needs its own evidence | 2 (1 bit) |
| 17 | Berlin Clock | the Weltzeituhr per Sanborn, late 2025 (relayed); the Mengenlehreuhr in older work | Tier-3, relayed | many sweeps, none pre-registered or null-controlled; one verdict retracted | NO | | |

## 5. Per-artifact coverage notes

**1. LAYER TWO / ID BY ROWS**
- Controlled tests touch it only indirectly:
  - The K2 text (as carved, with XLAYERTWO, and with X removed) as a running key in `scripts/crib_analysis/e_crib_75_sculpture_running_key_verified.py`. Audit: `docs/audits/sculpture_running_key_verified_2026_11_30.md`; 35.0M configs, two matched nulls, 12/12 planted keys found, best 8/24.
  - The omitted-letter precedent in `e_crib_37` and `e_crib_38`, and E-TYPO-MATRIX-01 (prereg, clean null).
- Instruction readings (Hill + Vigenère in `e05_layer_two`; the Antipodes trim in `e_antipodes_09`; ID BY ROWS as a row mask in `e_k1k3_instruction_keywords_v1`) are DEPRECATED or have no result on disk.

**2. K2 coordinates**
- Digit keys (MFGFZIS and similar): many uncontrolled sweeps, best 8/24. The briefing's DO NOT TEST entry SBD-003 has a null `artifact` field (`docs/session_briefing_claims.json:306`).
- Bearings and distances: about 50K configs, 0-6/24 (`reports/geometry_analysis.md`). A datum defect was fixed 2026-10-06; the reruns gave identical scores.
- UNTESTED: the "digit-native residue" readings from the 2026-07-01 memory note: 38/57/65/77/08/44 as positions, and 385765/770844 as rank keys.

**3. ONLY WW**
- `results/e_cfm_00_drusilla.json` (288 configs, 5/24, DEPRECATED). `e_webster_01` and `e_webster_02` have no results.
- UNTESTED: WW linked to K4's five W's (positions 20, 36, 48, 58, 74), or to the dots on Antipodes.

**4. Magnetic field / compass**
- The YES row: `docs/campaigns/quagmire_tableau_axis_completion_2026_06_09.md`, `results/k4_next_goal/qtab_summary.json`.
- Bearing readings (WSW 247.5°, ENE 67.5°, declination) are uncontrolled. `results/wsw_compass_attack.json` claims about 2M configs in its header but ran in 0.57 s, so the real count is unverified.
- UNTESTED: the 73° bearing, and the LOOMIS survey mark as the "buried" item.

**5. LANGLEY**
- Mentioned only, in keyword pools. The most controlled inclusion is in `docs/campaigns/non_direct_alignment_probe_2026_05_25.md`.

**6. X separators and ? marks**
- `docs/campaigns/pad_removal_grille_overlay_prereg_2026_10_04.md:179-197`; `results/e_padgrille_01/full_prereg_2026_10_04/real.json` (family maximum 7).
- The frozen XGO statistic (`results/e_crib_29_xgo_null_test.json`, p 0.103) tests a coincidence, not a decryption.
- UNTESTED as a dedicated test: K4 starting at the ? (partly covered by the position-0 insertion in `e_crib_37`). The PADGRILLE prereg's section 9 lists layouts it does not close.
- **Frozen reading revised 2026-12-02 (owner):** "Use ? to locate the passage. Begin the 97-letter transcription at O." n = 1, 0 bits. The ? is a boundary marker and consumes no key step.
  - Basis: in CNN's 2005 visit to Antipodes with Sanborn, he points to the ?, confirms OBK immediately after it, and calls the mark a question mark (owner's viewing of the footage). The visit itself is confirmed by the CNN article of 2005-06-20 ("Cracking the code", reproduced on scirealm.org/KryptosHints.html), but the article text does not describe these remarks, and no transcript is in the repo.
  - That is evidence for a boundary marker, not for advancing the key.
  - **Superseded:** the earlier entry, "the ? takes one key step and emits nothing; control O first". Its one-tick test is ON HOLD unless another artifact fixes the cipher's starting state. Without one, a one-step shift is just a phase choice, already covered by any test that sweeps key phase.
- **Precedent check, 2026-12-02:** in K2, the three ? marks take no key step. With ABSCISSA on the KA tableau, K2 decrypts 369/369 when each ? is skipped and 87/369 when each ? consumes a step (repro: `verified_texts()` in `scripts/crib_analysis/e_crib_75_sculpture_running_key_verified.py`, skip rule flipped). So the boundary-marker reading matches the only convention Sanborn is shown to have used in a keyed section; the one-tick reading departs from it.
- K3's plaintext ends `...CANYOUSEEANYTHINGQ`, so this ? can also be read as K3's own question mark (Carter's "Can you see anything?").
- Neither point rules the one-tick reading out. Both lower its prior and belong in any prereg if it is ever un-held.

**7. K1 shading**
- Instruction readings appear only in DEPRECATED blitz scripts and in `e_k1k3_instruction_keywords_v1`. That script has no result on disk (header: "Best score: TBD"), and it uses a hardcoded 24-position mask and a width-7 frame.
- `results/k1k3_instruction_analysis_20260317.md` calls a "two-system model from SHADING + ABSENCE OF LIGHT" CONFIRMED with no test behind it. Do not cite.

**8. Misspellings**
- The PARTIAL row: `analysis_runs/k4_width31_turn_ceiling_20261004/overwrite_count.py` and `misspelled_keyword_scan.py`. The K1 control recovers PALIMPSEST; the K4 scan had 0 hits (best miss 14/24). Neither is registered.
- Readings via wrong letters (CQUAE/EQUAL), deltas, shift values, ciphertext substitutions and tableau swaps: uncontrolled sweeps, mostly DEPRECATED, best 5-6/24.
- UNTESTED: the correct letters {S,L,O,E,I} as a key (`docs/procedural_anomaly_recipes.md:274`).

**9. K3 method, with the K1/K2 chart**
- `analysis_runs/k4_author_build_20261201/RESULT.md` (prereg `w2/PREREG.md`, sha256 d446692b).
- Gaps it leaves, per its RESULT.md:
  - E1 autokey cells at order-A lags 17, 18 and 23-26, and parts of order B;
  - three or more turns;
  - blanks-at-start single turns;
  - key lines from unknown texts;
  - more than one error;
  - nulls, or letters added or dropped.
- Also covered: E-W31RK-01, and the ragged turn (29.6M configs, CLEAN NULL).
- Several old scripts modelled K3 wrongly (columnar KRYPTOS + Vigenère PALIMPSEST), so they do not test its real method.

**10. Morse slabs**
- Settle the transcription first. `scripts/encoding/e03_k0_e_positions_deep.py:59-97`, `e_s_112:53` and `docs/anomaly_registry.md:174,395` disagree: 25 vs 26 E's; INTERPRETATIU, INTERPRETAT or INTERPRETATIT; MEMORY or NEMORY.
- "T IS YOUR POSITION" readings tried so far:
  - rotate K4 to start at 19 or 20 (`e_s_112`, menu of 28);
  - rotation + width-7 column orders (`e_s_144`, 20,160 configs, 6/24);
  - an alphabet starting at T;
  - a keystream starting at T;
  - the T's as grille holes.
- All are DEPRECATED or uncontrolled, and several ride the retired YAR-grille extract or the consensus mask. No reading has a prereg and a null.
- **Hold, 2026-12-02; no menu.** Sources checked:
  - Elonka Dunin's FAQ (elonka.com/kryptos/faq.html): messages "appear to be truncated or disappear as they go under a granite slab, so 'T is your position' may be a portion of a message that says, 'What is your position'".
  - John Wilson's page (scirealm.org/KryptosDetails.html) writes "(Wha)t is your position".
  - Both are hedged inferences from the visible truncation, not reports of the full phrase. The 2005 date was not confirmed from the pages.
  - The local creator-statement inventory (S25, T3) relays Sanborn saying the code continues under the rock.
- If the T ends WHAT, it is not a start marker. Freeze no T-based reading unless better evidence overturns this.
- Elonka's FAQ transcribes "DIGETAL INTERPRETATU": a fourth variant for the transcription dispute above.

**11. YAR**
- `docs/campaigns/yar_w21_q3_posttrans_2026_08_24.md`; `results/yar_w21_q3_posttrans_2026_08_24/summary.json`.
- Campaign_001 F6 packs: 391 specs, analytic null only, max 3/24.
- UNTESTED: YAR as extraction-order markers. GAP-04 still needs an independent square-on photo.

**12. Extra L**
- Hill: `docs/elimination_tiers.md:133` (Tier 1, direct frame).
- The "seeding" instruction basis is withdrawn; the last word of the IMG_1340 note is unreadable.
- Don't confuse this with SPEC-E. Sanborn's handwritten archive tableau shows no row with an extra letter (`docs/archive_aaa_doctrine.md`, item 11), but that is a different object from the sculpture's tableau.

**13. Carved line breaks**
- **Row breaks sourced 2026-12-02.**
  - The CIA's transcription (cia.gov/legacy/headquarters/kryptos-sculpture/, the same page `docs/kryptos_ground_truth.md` A6 cites for the 97 letters) sets the cipher panel in `<br/>`-separated rows.
  - K4's part reads `?OBKR` at the end of the row that finishes K3, then `UOXOGHULBSOLIFBBWFLRVQQPRNGKSSO`, `TWTQSJQSSEKZZWATJKLUDIAWINFBNYP`, `VTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR` (31 each).
  - Checked: those rows hold exactly the kernel's 97 letters, in order. They are identical to the layout in `scripts/grille/e_grille_08_reconstruction.py:25-54`.
  - The panel's row lengths vary from 29 to 33, which fits a transcription of carved rows and not a computed reflow. This is not the `cylinder_viewer` reflow that GAP-09 excludes.
- **Still unverified:** physical spacing, letter widths and positions on the copper. GAP-09 observable O1, as defined (an orthographic photo plus glyph count), is still unmeasured.
- This fixes the layout's provenance, not the experiment: E-W31RK-01 stays CLEAN NEGATIVE.
- Side note: the CIA rows start at K4 indices 4, 35 and 66. None coincides with the W positions [20, 36, 48, 58, 74], so by GAP-09's own O1-to-O5 test, the row breaks give no support to W as a row delimiter. `docs/REAL_K4_GAP09_ACQUISITION_SPEC_2026_05_29.md` was updated 2026-12-02 to match. It also records that the carved-panel photo IMG_1095 shows the same row ends (`…HW?OBKR`, `…NGKSSO`, `…NYP`), so the breaks have two independent sources. And it records that the breaks alone cannot clear GAP-09's T2 gate (best achievable p 3.81e-4 at δ = 0).

**14. Antipodes**
- `results/e_antipodes_08/summary.json` (AUDIT-6); the stream as a running key (17,238 configs); keywords + removal/insertion (about 110K). None has a prereg or a null.
- UNTESTED: the dot positions 18 and 20 as parameters, and the extra space as a start marker.
- **Control reading entered 2026-12-02.** Checked against John Wilson's Antipodes page (scirealm.org/Antipodes.html; KryptosDetails.html credits Elonka's 2004-05-14 visit for the dots):
  - The carved row `VIDXFLGGTEZ?FKZBS.F.DQVGOGIPUFXHHDRKF` decrypts to `ACTLOCATION?ONLYW.W.THISWASHISLASTMES`, so the dots at row positions 18 and 20 fall right after each W.
  - Order: K3, K4, extra space, K1, K2, K3, K4, no extra space, K1, K2.
- The second K4 copy has no gap, and the dots sit in K2. Neither feature supplies a K4 offset without a separate artifact saying to transfer it.
- Antipodes photos are still not in the repo; these are observers' transcriptions, read via a mirror.

**15. IMG_1236**
- **Blind re-read done 2026-12-02.** Record: `analysis_runs/img1236_blind_reread_20261202/README.md` (both reports verbatim, the tiles shown, hashes).
  - Two readers, each shown only the original HEIC at full resolution and never the recorded wording, transcribed the text identically: "encrypted message is / included within set / of modern day font / characters. Could be / done to shade an / area". This matches the recorded wording.
  - The drawing is a tall slab or cylinder with an elliptical top, a door-like opening, placeholder dashes for text, and two rows of non-alphabetic glyphs at the top (`8 8 2 . . = . ∩ =` and `! ! - - · ___`). Nothing on the page identifies it as the Kryptos sculpture, and it is undated. The box/folder is not recorded locally, and the same photo run includes non-Kryptos material.
  - Limitation: two model readers are correlated. A human second reading would be stronger.
  - **Owner's reading, 2026-12-02 (not blind):** agrees with the gallery transcription. The sketch shows a central blank shape surrounded by marks; neither the drawing nor the note says which characters to keep or in what order. Row 15 stays unfrozen; "shade an area" is not to be turned into a grille instruction. This is a human check but not an independent blind one, since the owner had seen the wording.
- **Verdict: constrains no operation.** No layout, counts, positions, letters or rule; "shade an area" names no area; "could be done" is a possibility. A test would require inventing the grille, so per the stop rule there is no test.
  - The only earlier test, `scripts/analysis/e_null_mask_beaufort_deep.py`, used the retired consensus mask and is invalid anyway.
- `reference/archive_photo_evidence_inventory.md` lines 69-75 calls the note a "DIRECT STATEMENT" that "confirms" null masking and a Cardan grille. The page does not support that. Correcting it is the owner's call.
- Reopen only if the box/folder context places the page in Kryptos **and** a companion document specifies an area, layout or rule.

**16. Circled letters**
- **H coordinate corrected 2026-12-02.**
  - The ring is around the H at (21,21): the Q row, 21st cell. This was checked on `analysis_runs/spec_e_circled_tableau_2026_06_11/converted/IMG_1223.jpg`, and on SPEC-E's own `adj_H_colstrip.jpg`, whose left column (column 21: Q, U, V, ... G) reaches the ringed H at its 21st cell.
  - The doctrine doc's (20,22) is the uncircled H diagonally above and to the right.
  - Rows 1-26 are rotations of the KA alphabet, so every letter repeats along each anti-diagonal (row + col constant mod 26). A letter check therefore cannot catch a one-cell slip along that diagonal.
  - The sheet is skewed in the photo, so reading rows by horizontal alignment drifts by up to a row toward the right edge. Follow each row's own letter sequence, or a column from the top.
- **Other three:** T(8,24) and K(14,14) were confirmed on IMG_1223 by that method. D(5,7) is consistent with the photo; its faint ring was not re-adjudicated.
- `docs/archive_aaa_doctrine.md`, item 11, now records H(21,21), with a dated correction note (2026-12-02) that keeps the original H(20,22) visible.
- The frozen set is recorded only in `docs/archive_aaa_doctrine.md`, item 11. `analysis_runs/spec_e_circled_tableau_2026_06_11/` keeps the zoom crops and contact sheet, but has no frozen-set JSON, and its `blind_tiles/` folder is empty.
- Doctrine requires a separate pre-registration for any K4 use. Candidate readings in memory: a tableau-role reading of the ring positions, a link to the K1/K2 keys, and a null for picking 4 of 810 cells.
- **Frozen readings entered 2026-12-02, n = 2 (1 bit).** Circled letters top to bottom in sheet order (D row 5, T row 8, K row 14, H row 21): TKH (clear rings) and DTKH (with D).
  - Alternatives considered and excluded, recorded per section 3 item 2: anagrams, rotations, key values derived from coordinates.
  - The key string does not depend on the H correction: at row 20 or 21, H still comes after K. The correction matters only for coordinate readings, which are excluded.
  - Assumes all four rings are on the one sheet with the "#2" tab, as SPEC-E records.
- **Not as a directly aligned repeating key (2026-12-02).** EASTNORTHEAST alone rules out both readings, for any substitution alphabets and any starting phase (positions 0-indexed):
  - Period 3: the E's at 21 and 30 fall in the same phase, yet encrypt to F and G.
  - Period 4: the T's at 24 and 28 fall in the same phase, yet encrypt to V and R.
  - A periodic substitution must send the same plaintext letter in the same phase to the same ciphertext letter. Positions that differ by a multiple of the period share a phase whatever the start.
  - BERLINCLOCK gives independent contradictions: period 3, the C's at 69 and 72 (M, P); period 4, the L's at 66 and 70 (V, Z).
  - Scope: direct positional alignment, no nulls, no route, no reset. A route or reset needs its own evidence before either reading is testable.
  - The cipher variant and alphabet are still menu choices (for example, Vigenère/Beaufort/variant Beaufort over AZ/KA = 6, 2.6 bits) unless a separate artifact fixes them.

**17. Berlin Clock**
- BERLINCLOCK sits inside K4's plaintext, so it can act as an instruction only if Sanborn's clue releases are treated as pointers.
- `docs/elimination_tiers.md:185` marks "Weltzeituhr permutations ~295M, 14/24 ELIMINATED". That rests on the retired E-FRAC-35, and its source script was not found. Treat it as not established.
- Retracted claim: C-BCLOCK-ROUTE-EMIT-01.
- UNTESTED: a date- or time-driven state machine (for example 1989-11-09) producing the key.

**Gaps worth the owner's attention** (observations, not leads):
- **Strong provenance, no instruction-grade test:** Morse "T IS YOUR POSITION" (row 10), the circled letters (row 16), the Antipodes dots and space (row 14), and the ? before K4 as a start marker (row 6).
- **Prerequisites before any test:**
  - ~~blind re-read of IMG_1236 (row 15)~~ done 2026-12-02: constrains no operation, no test;
  - settle the Morse transcription (row 10);
  - ~~source K4's carved row breaks (row 13)~~ done 2026-12-02 (CIA transcription); physical spacing still unmeasured;
  - restore a frozen-set file for SPEC-E (row 16); the doctrine doc's H coordinate was corrected 2026-12-02.
- **Not coverage:** old results resting on retired constructs (rows 7, 10, 11, 15, 17) should not be cited as coverage.

**Audit method and limits**
- Four read-only agents on 2026-12-02, one per artifact group. Each started from a keyword scan of `scripts/` docstrings (19 artifact patterns, several hundred hits) and classified tests per section 3.
- Spot-checked against the files:
  - the K1-K3 keyword script has no result file;
  - the author-build gaps;
  - the PADGRILLE family maximum;
  - the MAGNETIC prereg and null;
  - the YAR width-21 verdict;
  - GAP-09's undocumented line breaks;
  - the Morse transcription in `e03`;
  - the contents of the SPEC-E folder.
- Limits:
  - MENTION_ONLY counts are approximate.
  - Many scripts have no result artifacts, so whether they ran is unverified.
  - No script was executed.

## 6. How to use this table

1. The owner fills in "Frozen reading" (or a small declared menu) for each artifact worth testing.
2. Rows already covered by an instruction-grade test are skipped.
3. Each remaining row becomes a short pre-registration under `docs/campaigns/`, run through the existing kernel with a planted control and a matched null.
