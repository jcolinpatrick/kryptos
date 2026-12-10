# K4 creator-statement inventory (2026-10-02)

**Status:** live inventory. Created 2026-10-02 on `ctf-paradigm-local`. Owner: this document. Authority: none; it
indexes evidence and admits nothing (see rule 11 below).

One consolidated list of the first-hand statements recorded in this repository about how K4 was built:
what was said, by whom, how the repository labels it, the literal readings proposed, what has already been
tested, and which readings remain untested. No experiment was run to produce it.

## How to read this

- **[POLICY] Sanborn's words are Tier-3 hearsay** (`docs/claims_registry.json` C-SANBORN-01, auto-memory
  `feedback_sanborn_epistemic_weight`); Scheidt's are Tier 2 at best. "[PUBLIC FACT] that Sanborn said X" is
  separate from X itself, which stays testimony. The **released cribs are the exception**: plaintext positions
  21-33 (EASTNORTHEAST) and 63-73 (BERLINCLOCK), 0-indexed, are [PUBLIC FACT].
- **[POLICY] Admission rule 11** (`docs/REAL_K4_PSEUDO_CLUE_PACK_ADMISSION.md` section 11): a creator comment can
  be a prior, never the admission ticket. A campaign drawn from a comment needs independent measurable evidence
  (a calibrated statistic, sculpture geometry, a Bean-derived property, or an archival primary source), bounded
  parameters, and a side-effect prediction. "Public comments alone cannot reopen a bridge campaign."
- **[POLICY] The Paradigm CTF (PK1-PK10) is not a K4 prior** (auto-memory `feedback_ctf_no_bearing_on_k4`,
  reaffirmed 2026-09-27). Nothing below draws on it.
- **Provenance of this file.** Compiled from repository records by a read-only search on 2026-10-02, with spot
  checks of the load-bearing pointers. Pointers are given so each row can be re-checked. Statements whose only
  source is private material (correspondence, the mailing-list archive, `reference/`, `external/`) are
  paraphrased in a few words or listed by pointer only.
- **Statuses** in "Prior tests" come from `exhaustion_log.json` and `results/`. Many thematic scripts are marked
  `active` in the log while their header says DEPRECATED or no result file exists; those are reported as such,
  not as tests.

## 1. Inventory

Label key: **PF** [PUBLIC FACT] · **T2/T3** Tier-2 / Tier-3 testimony · **H** [HYPOTHESIS] · **priv** source is
private (pointer only).

### 1.1 Cribs and alignment

| ID | Statement (paraphrase) | Who, when, source | Label | Prior tests and verdict | Untested readings |
|---|---|---|---|---|---|
| S01 | Plaintext BERLIN 64-69, CLOCK 70-74, NORTHEAST 26-34, EAST 22-25 (1-indexed). | Sanborn via NYT/NPR 2010, 2014, 2020; EAST Aug 2020; full layout in a 2025 image. `docs/sanborn_crib_disclosures_2026_09_28.md` | PF (positions) | Basis of nearly every test under direct alignment; non-direct alignments in the crib-forcing closure; campaign 001 F1 (204 specs, max 4/24) | H-KTR: a transposition applied on both sides of the substitution, `CT[i] = PT[i] + k[sigma(i) mod p]` (`sanborn_crib_disclosures:93`). Prior art found, one direction never tested: section 6 |
| S02 | Carved-letter-to-plaintext alignment: one-to-one per 2011/2013 relays; Sanborn "backed off" in 2019, committing only to 97 characters and BERLIN at 64. | Second-hand relays; `sanborn_crib_disclosures:23-31,68-85`; priv mailing-list note | T3/T4 relay | The co-linear versus transposition question is the Bean frame defect (`docs/elimination_tiers.md` banner; E-FRAC-35 retracted) | Covered by S01's open reading |
| S03 | K4 is 97 characters; the solution is "a 97-character phrase". | Sanborn, NPR 2005 and 2020; Aug 2025 letter | T3 | CT73 / null-mask line assumes 24 nulls (GAP-09) | Plaintext length remains open (auto-memory `feedback_pt_length_open_question`) |
| S13 | "Try both" 97 and 98; look at K4 as both lengths. | 2013 Q&A (public blog); `reference/kryptosfan_findings.md` items 9c, 9o (priv) | T3 | **One omitted letter, every position and letter value (2,548 98-char ciphertexts): clean null.** `e_crib_37` ceiling filter (saturates above p25) and `e_crib_38` Quagmire III x 872 thematic keywords, 2,221,856 configs per mode, best 7/24 (exhausted) | The 98-character readings outside Quagmire III with thematic keywords |

### 1.2 Mechanism statements

| ID | Statement (paraphrase) | Who, when, source | Label | Prior tests and verdict | Untested readings |
|---|---|---|---|---|---|
| S04 | "Two systems" of enciphering the bottom text, itself "a major clue". | Sanborn, 1990 dedication per `docs/two_systems_landscape.md:11` (no primary source cited); `reference/kryptosfan_findings.md` (priv) | T3 | Campaign 001 F2 packs 21-25 (630 specs, max 4/24, C-BRIDGE-01); `f_two_layer_stego_cipher_v1` (206,448 profiles, no joint success); columnar+periodic (31.9M configs, null); null mask+periodic (algebraic, 24-null model only); `two_system` family mostly DEPRECATED | Open cells per `two_systems_landscape.md`: substitution-outer over inner transposition, strongly mixing inner layers, non-columnar 3-layer middle, procedural/physical outers. H: "bottom text" = the K3+K4 plate, so K3's system then K4's (no experiment found) |
| S05 | Designed to unveil itself: pull up one layer to reach the next. | Sanborn, same ~1990 transcript | T3 | Layered ciphers as S04; `code_room_tableau_cylinder_2026_09_27` (no signal in scope); `e_cylindrical_projection_*` logged active, no results | A physical overlay / transparency model (STRUCTURALLY-OPEN) |
| S06 | The bottom plate is enciphered "in a much more difficult fashion". | Sanborn, same transcript | T3 | None (no cipher reading) | - |
| S07 | "Masked the English": K1-K3 allow English statistics; for K4 the technique must be solved first. | **Scheidt**, WIRED 21 Jan 2005 (direct quote); repeated 2007, 2015. `external/ed_scheidt/2026-09-18/REPORT.md` ES051-ES055 (priv) | T2 | Campaign 001 F2 pack 25 (null); E-NULLMASK-PERIODIC (24-null model); null mask + periodic Beaufort (UNSAT, 44,400 CSPs); masked tape probes (`docs/campaigns/masked_tape_probe_2026_05_25.md`); E-STEGO-ORACLE (11,440 masks, nothing); gap09 pathway 2 (15 masks, null); palette family RETIRED | Mask derived from a physical observable (GAP-09, open). **Attribution error:** campaign 001 packs and the registry credit this to Sanborn |
| S08 | K4 has "more than one stage"; a communications scenario where the receiver's identity is concealed. | Scheidt, Oct 2015 workshop and earlier relays; ES092-ES094, ES103, ES111, ES124 (priv) | T2/T3 | Multi-stage as S04; CKM scripts (`e_ckm_exhaustive_02`, 170M configs, best 10/24) | H: a receiver-identity / authentication layer (not proposed as an experiment) |
| S09 | Changing the "language base" favours the designer; K4's shortness hinders breaking. | Scheidt 2020 (A.J. Jacobs, via Bean 2021); ES131, ES116 | T3 | Foreign running keys (identity transposition); any-alphabet co-linear closures (CP-SAT, small parameters); Q1-Q4 results | H: a non-decimal numeric base for the keystream (the source warns against inferring a radix) |
| S10 | "Matrix system"; nobody has recovered "the original matrix"; Scheidt taught him "matrix codes" to modify. | Sanborn, Nov 2003 trip report (public list post; repo copy priv) and 2009 Smithsonian oral history; `reference/ed_scheidt_dossier.md` section 2 (priv) | T3 | `e_sanborn_matrix_method_01` (3,108 configs, best 6/24, exhausted); `e_2d_matrix_keying_01` (26.1M configs, best 9/24); Hill 2x2/3x3 algebraically impossible under direct alignment; phantom log entries `e_grid31_shifting_matrix_04`, `e_s_68_matrix_key_generation` (no script on disk) | Hill composed with a transposition (`docs/anomaly_registry.md` ~437-445); "all possible shifts" of an original matrix beyond keyword / any-alphabet sweeps |
| S11 | "Lousy at math", "anathamath"; methods that avoid mathematics. | Sanborn, NPR 2005 and 2020; 2019 video | T3 | Prior only (hand-executable methods) | - |
| S12 | "Who says it is even a math solution?" | Sanborn; venue and wording vary by document (see contradiction 2) | T3 | Procedural / Final Vector line (`docs/procedural_anomaly_recipes.md`); STRUCTURALLY-OPEN | - |
| S14 | He did not give the CIA "the entire code"; the envelope was partial. | Sanborn, NPR 2005; manuscript line | T3 | Not applicable (provenance caution) | - |
| S30 | A system "unknown to anyone" / never in the literature. | Relays of Dunin (2013) and Gillogly; ES082, ES095, ES098-ES099 | T3 relay | Not testable by definition | - |
| S31 | "A bit of stego" in designing K4. | Scheidt, 2004 relay (flagged weak), Dunin 2025; ES048-ES049 | T3 | Null-mask family as S07 | - |
| S32 | Position- or time-dependent mechanism. | **No direct first-hand statement exists**; the repo's own inference from S23, S33, S34 | H only | `e_s_110_k5_position_cipher` (604,800 configs, best 8/24); `e_explorer_07` DEPRECATED | Same model as H-KTR (section 6) |
| S33 | K5 exists, is 97 characters, shares coded words at K4's positions, coding "similar but not identical". | 2025 reporting (no primary source cited in repo); Aug 2025 letter says only that the riddle "will persist as K5" | T3 (labelled PF in some docs, see contradiction 8) | See S32 | Anything needing K5 ciphertext (unreleased) |
| S34 | Interest in encoding systems using "pattern, light and shadow"; a 1994 "Kryptos Decoding Filter". | Sanborn, NOVA; `reports/sanborn_light_projection.md` | T3 | Code Room cylinder (no signal); cylinder-wrap family (912,384 configs, best 7/24) | Light / shadow-defined null mask (STRUCTURALLY-OPEN) |

### 1.3 K2 correction and "layer two"

| ID | Statement (paraphrase) | Who, when, source | Label | Prior tests and verdict | Untested readings |
|---|---|---|---|---|---|
| S15 | K2 should end "...WEST X LAYER TWO"; a separator character was left off the carving, giving "ID BY ROWS". | Sanborn, April 2006, to the Kryptos Group; `docs/anomaly_registry.md` A1 | Admitted error. **[DERIVED FACT]: with the missing character restored, K2's tail decrypts to coherent English**, so the correction is self-checking | `e05_layer_two`, `e_antipodes_09_layertwo_trim`, `e_ndyahr_neighbor_deletion_and_layer_two` (all DEPRECATED); `e_antipodes_12` LAYERTWO insertion (5/24, noise); campaign 001 F2 pack 24 (null) | H: "layer two" as K4 = a second layer over a K3-style first layer (overlaps S04). Scheidt's relayed "may not have been a mistake" (ES104) is unreconciled with A1 |

### 1.4 Hints, clocks and the installation

| ID | Statement (paraphrase) | Who, when, source | Label | Prior tests and verdict | Untested readings |
|---|---|---|---|---|---|
| S16 | "The most obvious key" that nobody has picked up on. | Attributed to the WSJ in `scripts/campaigns/f_quagmire_cross_alphabet_v1.py:603`; **original not located** | T3, provenance unverified | `f_quagmire_cross_alphabet_v1` (Q1/Q2 cross-alphabet); any-alphabet closures (small parameters); `e_tableau_*`, `e_ka_*` | A systematic list of visible candidate keys beyond the tableau and KRYPTOS |
| S17 | A riddle within a riddle; the final passage leads "in several directions" (the word chosen intentionally). | Sanborn, NPR 22 Nov 2010; Aug 2025 letter | T3 | **None**: no experiment uses "directions" | H: directions as compass, route or plural paths (unproposed) |
| S18 | The released charts may hold "revelations" under forensic study. | Sanborn, NPR 22 Nov 2010; `docs/nyt_k1k2_chart_physical_layout_2026_09_19.md` | PF that he said it | K1/K2 chart forensic pass (local `analysis_runs/`); `docs/k3_chart_layout_and_route_2026_09_19.md` | The K4 chart is sealed (S19) |
| S19 | Coding charts auctioned (RR Auction, $962,500, Nov 2025); K4 chart material sealed; plaintext strips found by Kobek and Byrne (Sept 2025); Sanborn: they discovered it but have neither key nor method. | `docs/kryptos_ground_truth.md:72-82`; NYT 16 Oct 2025; auto-memory `coding_chart_sealed`, `project_paradigm_k4_verification_oracle` | PF (reports) | `e_team_coding_chart` (checkerboard BLOCKED, VIC underdetermined) | Bespoke chart procedure (needs the chart; never list it as obtainable) |
| S20 | The solution relates to Egypt 1986 and the Berlin Wall 1989; the codes are about "delivering a message". | 2025 reporting attributed to Sanborn; attribution to the Aug 2025 letter not supported by the reference copy (contradiction 1) | T3 | RQ-5 table (59/64 eliminated, stale 2026-02-21); date keys `e_s_60`; `e_s_135`; Final Vector artifact keys (4,593 configs, 5/24) | - |
| S21 | "(CLUE) what's the point?" | Sanborn, Aug 2025 open letter (public via elonka.com) | T3 | Final Vector clue phrases (2,233 configs, best 6/24); RQ-4 (2 of 22 readings eliminated) | RQ-4 reading (C), a decimal point / period, not specifically covered |
| S22 | Succession letter: plaintext to be auctioned; AI as a possible verifier. | Aug 2025 open letter | succession context | None (no cipher reading) | - |
| S23 | Only one Berlin clock matters: the Weltzeituhr, which rotates through the world's time zones; elsewhere "a reminder". | Spy Museum Nov 2025 (`reference/elonka_pn26_kryptos.md`, priv); priv correspondence Feb 2026 (file `reference/sanborn_correspondence.md` cited but **not on disk**) | T3 | Weltzeituhr `e_s_127/128/134` (best 4/24, DEPRECATED), `e_s_142` orrery (2.36M tests, 7/24), `e_team_weltzeituhr_procedural` (377 configs, 6/24); Berlin Clock `e_berlin_clock_perm` (188,232 configs, 7/24); Wheatstone clock (327M, 8/24). The E-FRAC-35 "all Weltzeituhr permutations" proof is RETRACTED | H: the clock as a date/time-driven state machine (e.g. 9 Nov 1989) producing the key, beyond the deprecated FSM script |
| S24 | Works with lodestones, compasses and the magnetic field; "Compass cipher" on his handwritten list. | Sanborn, NOVA; AAA IMG_1569; `docs/anomaly_registry.md` D1 | T3 / archival | `e_compass_route_01` (576, 4/24), `e_wsw_compass_attack` (7), `e_s_32` (noise); several compass scripts never run though logged `active` | The never-run compass scripts |
| S25 | The Morse code continues under the rock; the buried phrase is "WHAT IS YOUR POSITION". | Relays and a 2020 email (mailing-list archive, priv) | T3 | Morse family (`e_s_144`, 71,038 configs, 6/24; others noise) | - (registry still lists "T IS YOUR POSITION" as Tier 1, contradiction 7) |
| S26 | Antipodes physical differences (corrected UNDERGROUND, no extra L or YAR, different section order). Private remark about Antipodes (correspondence, priv). | `docs/two_ground_truths.md:57-78`; scirealm analysis | Physical differences PF; remark priv | E-ANTIPODES-01..12 (e.g. `-12` ~110K configs, 6/24; `-11` 0/24); CT-as-running-key eliminated under identity transposition | CT-as-running-key with a non-identity transposition (open per `elimination_tiers.md:307-314`) |
| S27 | Extra L, superscript YAR / DYAHR; the orientation or position of the misaligned letters matters. | Physical facts; 2003 trip report and Dunin 2025 (priv paraphrase); AAA IMG_1340/1342 | Physical PF; remarks T3 | `e_aaa_extra_l_07_corrected` (3,084 configs, 5/24); Hill `e_s_77`, `e_s_151` eliminated; YAR audit (50 scripts, zero signal); campaign 001 F6 null | Orientation or position of the letters not operationalised (needs GAP-04 spatial data); Hill with a transposition |
| S28 | Misspellings IQLUSION, DESPARATLY, DIGETAL: deliberate or evasive answers. | `docs/anomaly_registry.md`; `docs/two_ground_truths.md:88-96` | CLAIMED INTENTIONAL, evasive | `e_typo_matrix_transposition_01` (83,062 exact zeros, clean null); `e02_misspelling_deltas` and related (results unclear) | - |
| S29 | He does not answer method questions; NSA analysts tried many layered systems; the sculpture is meant to be accessible to everyone. | Private correspondence Feb 2026 (quoted in `docs/two_ground_truths.md:111-112` as PRIMARY SOURCE; source file not on disk) | T3 under policy | The composition frame as S04 Accessibility to everyone (solvable from public photographs) as a constraint on physical-mask readings |
| S35 | Miscellany: USGS marker "important to solving K4" (2013 Q&A); manuscript lines on writing an enigmatic plaintext; "4, 8, 10, 26 = Col" is a **retracted OCR phantom**. | `reference/kryptosfan_findings.md` 9n (priv); `docs/archive_aaa_doctrine.md` | T3 | K2 coordinate keys (`e_k2_coordinate_*`) | The USGS marker itself |

## 2. Untested readings, sorted by admissibility (rule 11)

Admissible means independent evidence exists that could carry the admission load. None of these has been run.
Sorting is by evidence and cost, never by how suggestive the quote is.

| Reading | Independent evidence available | Rule-11 status |
|---|---|---|
| H-KTR: a periodic key read through a transposition (S01/S02/S32) | The cribs (PF) and the distinct-value bound (derived) | **Admissible, narrowed** by the 2026-10-02 prior-art check (section 6): short periods are impossible and only one transposition direction was ever tested |
| K3's verified method followed by a second layer ("K3's system then K4's", S04 / S15) | K3's method is a verified, executable fact (`kryptosbot/panel_cribs.py`; unkeyed double rotation 8x42 then 24x14); K3 and K4 share the bottom plate (artifact) | **Candidate**: needs an 11c argument that the plate geometry, not the quote, carries the admission, plus bounded parameters |
| CT-as-running-key with non-identity transposition (S26) | Antipodes is a physical second instance (artifact) | Admissible; listed open by `elimination_tiers.md:307-314` |
| Hill composed with a transposition (S10 / S27) | None beyond the literature; Hill alone is algebraically closed under direct alignment | Needs a structural argument first |
| Clock as a date-driven state machine (S23) | BERLINCLOCK is in the plaintext (PF), but the clock-as-mechanism step is comment-derived | Needs independent evidence |
| Orientation or position of the misaligned letters (S27) | Requires GAP-04 spatial measurements | Blocked on data |
| Transparency / light-shadow mask (S05 / S34) | Requires physical measurements | Blocked on data |
| "Several directions", "most obvious key", receiver-identity layer, USGS marker (S08, S16, S17, S35) | Comment only | **Not admissible** under rule 11 as it stands |

## 3. Contradictions and a privacy flag (flagged, not changed here)

**Privacy flag (owner decision).** Two remarks that the repository labels "Direct communication 2026-02" (S29) are
quoted verbatim in 14 files on the public `origin/main`, among them `docs/two_ground_truths.md:111-112`,
`docs/crypto_field_manual/30_k4_mapping_matrix.md:141`, five `reports/` files and four experiment scripts. List them
with `git grep -lIi -e "kryptos is available to all" -e "many layered systems" origin/main`. Whether that use was
consented is not recorded here. Any removal would need a history decision, so nothing was changed.

1. `docs/two_ground_truths.md:117-118` attributes the Weltzeituhr and "delivering a message" to the Aug 2025 open
   letter. The local reference copy of the letter contains neither. The Weltzeituhr remark is attributed elsewhere to
   the Spy Museum, Nov 2025.
2. "Math solution" has three incompatible provenances: Spy Museum Nov 2025 (`docs/two_ground_truths.md:114`,
   `docs/sanborn_crib_disclosures_2026_09_28.md:100`), "a 1990s-era statement"
   (`docs/exhaustion_audit_2026_04_08.md:101`), and "has not been traced to a source"
   (`docs/research_questions.md:26`, which gives the 2009 oral-history wording instead).
3. "Masked English" is credited to Sanborn in campaign 001 and the registry; the record shows Scheidt said it.
4. `docs/two_ground_truths.md` and `reports/explorer_clue_synthesis.md` label creator statements PUBLIC FACT or
   PRIMARY SOURCE, against C-SANBORN-01. The same applies to `docs/crypto_field_manual/30_k4_mapping_matrix.md`.
5. `docs/archive_aaa_doctrine.md` reads the same IMG_1340 note as "Bottom chart reading" (lines 21, 35, 73) and as
   "Bottom chart seeding" (H-AAA-3, line 51); auto-memory follows "seeding". Its handwritten-tableau extra L claim is
   retracted (line 41).
6. ID BY ROWS: a possible instruction in `two_ground_truths.md:146-150`, an error in `anomaly_registry.md` A1 and
   auto-memory; Scheidt's relayed contrary remark (ES104) is unreconciled.
7. Morse: the registry keeps "T IS YOUR POSITION" at Tier 1; the recorded 2020 confirmation is "WHAT IS".
8. K5: "reported" (RQ-9) versus PUBLIC FACT (`two_ground_truths:119`, `e_s_110` docstring), with no primary source.
9. Plaintext length and crib framing: "CT-position anchored" (auto-memory) versus "plaintext positions, alignment
   never stated" (`sanborn_crib_disclosures`).
10. `docs/two_systems_landscape.md` still cites retired E-FRAC-35 "universal" eliminations.
11. Stale `active` statuses and phantom log entries with no script on disk: `e_grille_09_k5_hypothesis`,
    `e_grid31_shifting_matrix_04`, `e_s_68_matrix_key_generation`, `e_morse_extra_e_keyword_01`,
    `e_two_sys_10_constraint_deduction`.
12. `reference/sanborn_correspondence.md` is cited by auto-memory and docs but is not on disk.
13. "Most obvious key" has no located original source.
14. `docs/sanborn_crib_disclosures_2026_09_28.md:93` says a hit at small periods would be significant for H-KTR. Periods
    below 12-16 are impossible for that model in any order (section 6).

## 4. Related partial inventories

This file is the consolidated index; these remain the detailed sources.

- `docs/sanborn_crib_disclosures_2026_09_28.md`: crib positions, length, the NYT and NPR record.
- `reports/explorer_clue_synthesis.md:9-30`: S1-S16 table (2026-02-20; labels conflict with C-SANBORN-01).
- `docs/two_ground_truths.md:108-120`: "what Sanborn has said about the method" table.
- `external/ed_scheidt/2026-09-18/` (local only): 133 sourced Scheidt statements, ES001-ES133. No Sanborn
  equivalent exists.

## 5. Instrument notes from this session

- **[INTERNAL RESULT] K3 self-test budget.** `kryptosbot/self_test.py --panel all --mode dry-run` reports 2/3: K3
  misses at the default 500 candidates (peak 4/20). `--panel k3 --cycles 12000` solves it (1/1, 0.88 s). Not a
  regression: Round 2 recorded discovery at cycle 9,345 (`docs/maturation/round2/SUMMARY.md:26`).
- **AUDIT-6 evidence location.** The audit's 2026-09-29 re-derivations are described as session-scratchpad work.
  `/tmp` was wiped by the 2026-10-02 power failure, but a rescued copy of a 2026-09-29 kryptos scratchpad exists at
  `/data/vm-backup-prep-2026-09-29/tmp-rescue/-home-cpatrick-kryptos/31ae3543-f886-4416-b68d-fd593c335a2d/scratchpad/wf/`
  (`audit_sculpture_running_key`, `verify_audit_sculpture_running_key`). Whether it holds all three re-derivations
  is not verified.

## 6. Prior-art check: a periodic key read through a transposition (2026-10-02)

**Model (H-KTR).** Transpose the plaintext, apply a periodic additive key, then undo the transposition. Every
plaintext letter stays in its carved slot, so the cribs keep their direct-frame key values. The keystream is
`k_eff[i] = key[sigma(i) mod p]`, a periodic key read in a transposed order. Reproduce with
`PYTHONPATH=src python3 scripts/audit/audit_ktr_prior_art_2026_10_02.py`; the test is
`tests/audit/test_ktr_prior_art.py`.

1. **[DERIVED FACT] Distinct-value bound.** A period-p key supplies at most p distinct values in any order. So p
   must be at least the number of distinct key values at the 24 crib slots:

   | Alphabet | Vigenère | Beaufort | Variant Beaufort |
   |---|---|---|---|
   | AZ | 14 | 12 | 14 |
   | KA | 16 | 14 | 16 |

   This holds for all 97! orderings. The Bean frame defect does not touch it, because no crib moves. It matches the
   2026-09-28 red-team in auto-memory (`project_colinear_crib_evidence_and_keyword_impossibility_2026_09_28`), which
   also found that no word in E-KEYDISC-01's 1,018,674-word dictionary contains a required letter set.
2. **[INTERNAL RESULT] Prior tests were almost entirely vacuous.** E-SOLVE-12 tested periods 2-13, widths 3-12, AZ
   Vigenère and Beaufort: 9,818,640 configurations, 0 consistent. E-SOLVE-05 H21 tested periods 2-7: 277,392
   configurations, best 0. Below the bound a zero is forced, so only E-SOLVE-12's AZ Beaufort periods 12-13 tested
   anything. Variant Beaufort negates Vigenère and shares its consistency pattern. KA alphabets were never tested.
   Both scripts carry DEPRECATED headers and are logged `active`.
3. **[INTERNAL RESULT] The natural direction was never tested.** Both scripts read the key through the columnar
   encryption map. That models "undo a columnar on the plaintext, encrypt, redo the columnar". The hand-natural
   cipher, "columnar on the plaintext, encrypt, undo the columnar", reads the key through the inverse map. On 400
   synthetic true configurations of the natural direction, E-SOLVE-12's own consistency test accepted none. It
   accepted all 400 of its own direction. At widths 3-8 the two families share none of their 46,230 permutations.
4. **Nothing else covers it.** E-FRAC-35 modelled substitution then transposition, which moves the cribs, and is
   retracted. The five `inv_perm[i] % period` scripts also move the cribs. The key-tape campaigns read the key in
   carved order. The efrac54 joint detector scores the transposed key as English running text.
   `e_2d_matrix_keying_01` adds a row key to a column key.

**What survives (not run).** A random-letter key at periods from the bound upward, read through columnar widths
3-12 or the K3 route family, in both directions, for AZ and KA and all three variants. The 2026-09-28 red-team
scoped the periods as the bound to 18. The test is exact crib consistency, followed by a language check of the
non-crib positions for any survivor. E-SOLVE-12 searched a comparable space in 112 s. The preregistration must
measure where the consistency test stops discriminating, using a matched null over the same permutation family.
A zero would be a clean negative for that slice, conditional on the co-linear crib reading. Running it awaits
Colin's decision, as the 2026-09-28 record says.

**Run 2026-10-03: E-KTR-01, 0 promoted** (`docs/campaigns/ktr_keystream_transposition_prereg_2026_10_03.md`). The
campaign was pre-registered and frozen at `cd4d6996`, then run on the real K4 in both directions, with a matched
20-shuffle null.

- At periods 1-20, under all 8 AZ/KA arithmetic cells, every cell is an exact zero in four bands:
  - the natural direction at columnar widths 2-10 and 12;
  - the reverse direction at widths 2-16 and 20;
  - the E-TYPO route family;
  - K3-style double rotations.
- 8 cells passed the shuffle null by chance. Their survivors decrypt to random-level text.
- Not closed: the natural direction at widths 13-20 above p ≈ 12-15 (node cap), and every family at p = 21-26,
  where shuffles survive too.
