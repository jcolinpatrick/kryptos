# Archives of American Art — Doctrine Memo

Source: 532 photos from Jim Sanborn papers, Archives of American Art, Smithsonian Institution (2026-03-27).
Classification per project truth taxonomy.

**[CURATION CAVEAT — 2026-06-11, firsthand researcher observation (Colin):]**
The public AAA deposit has been PURGED of cipher calculations; multiple
folders are RESTRICTED from public view. Consequences, binding for all AAA
interpretation: (1) absence of worked cipher arithmetic in the photographed
corpus is evidence of curation, NOT evidence that no worked papers exist;
(2) any corpus-level null on computational content must carry this caveat;
(3) the restricted folders are a named acquisition target (see
docs/REAL_K4_ACQUISITION_SPECS_2026_06_11.md SPEC-F); (4) the restriction
is itself weak meta-evidence that calculation-bearing material exists and
is treated as sensitive while K4 remains unsolved.

---

## [PUBLIC FACT] — Primary source confirmed

1. **ABSCISSA is a Sanborn research term.** "★⑩ Definition of ABSCISSA" appears as a starred to-do item in Sanborn's handwritten notes (IMG_1340). Combined with "Bottom chart reading" on the same page. ABSCISSA = x-axis of a coordinate system (or of a Vigenère tableau).

2. **Beaufort cipher is in Sanborn's cipher types list** (IMG_1569-1570). Handwritten list also includes: Compass cipher, Morse code, Alphabet code, Cryptonyms. **[CORRECTION 2026-06-05]** Prior versions listed "Overlay, Normandy" as cipher types. PRIMARY RE-READ of IMG_1569/IMG_1571 shows the underlined word is **"OVERLORD"** (Operation Overlord), directly above "Normandy Invasion, H Bomb, Bombing of Dresden" — these are CODENAMES/OPERATIONS in a cryptonyms cluster, NOT cipher methods. There is no "Overlay" cipher in Sanborn's list. (Same misread class as the now-corrected `aaa_image_index.md` entry.)

3. **"I wrote the Plain Text to be [deliberately] enigmatic"** (IMG_1405-1411). K4 plaintext is intentionally cryptic when correctly decrypted.

4. **"He lied"** — Deliberate K2 coordinate change from 38° to 37° (IMG_1381-1389). One degree south.

5. **"Coded" / "Code Breaker" concept sketch** (IMG_1555). **[CLARIFICATION 2026-06-05]** PRIMARY RE-READ: the sketch is two stacked angled sheets/planes, upper labeled "Code Breaker", lower "Coded", with wavy projection lines between — the Filter-Media decoding-filter *metaphor* (light/projection from a "coded" plane read by a "breaker" plane). "Code Breaker"/"Coded" are Sanborn's labels; "overlay placed ON TOP of code" is an *interpretation*, not his wording. This is an artistic concept with no aperture map or dimensions, NOT a confirmed K4 cipher mechanism. Downgrade epistemic weight accordingly.

6. ~~**"4, 8, 10, 26 = Col"** on the ABSCISSA to-do page (IMG_1340). Possibly column widths.~~ **[RETRACTED 2026-04-14]** Colin re-examined the primary source: "4, 8, 10, 26" are the positions of the four question marks Sanborn drew to indicate those positions are NOT enciphered (i.e. literal unknowns in his working copy), and "Col" is an OCR misread of something else. This is bookkeeping, not a cipher hint. Do not cite this finding. Do not generate theories from it. See `memory/feedback_archive_col_notation_is_ocr_phantom.md`. The prior `f_archive_col_notation_v1` campaign that tested the columnar-widths interpretation returned EMPTY and is preserved for its cipher-family closure value (w4/w6/w7/w8/w9 Bean-impossibility, w10 four-survivor enumeration) but the *archival justification* for running it is retracted.

7. **"3 words most"** (IMG_1568). Context: "A choice of 3 words most typified the way of life." Could refer to 3 keywords.

8. ~~**ATBASH** mentioned on same page as ABSCISSA (IMG_1340). Bottom of page reads "ATBA[SH]" or similar.~~ **[RETRACTED 2026-06-05]** PRIMARY RE-READ of IMG_1340 (full page + high-res crops, confirmed independently) shows NO standalone "ATBASH" anywhere. The "ATBA[SH]" reading conflates two separate marks: item (3) "Extra L ... **AT B[ottom]** of Lines / Bottom chart reading" and the right-margin "**AT Aesthetic**". This is the same misread class as the corrected "Overlay"→"OVERLORD" and the retracted "4,8,10,26=Col" (#6). Do not cite ATBASH as archive-supported. NOTE: nothing is revived — standalone Atbash is independently eliminated (`e_atbash_01/02/03`) and Atbash-as-layer is covered by the 11,600-config archive-tableau sweep (max 6/24); the `e_aaa_atbash_layer_02` closure value is preserved, only its *archival justification* is retracted (cf. `f_archive_col_notation_v1`).

9. **Sanborn knew about frequency analysis**: "Frequency Tables forming" on his tradecraft glossary page (IMG_1571).

10. **"Avoid the pitfall of the obvious"** (IMG_1560).

11. **Handwritten Kryptos Vigenère tableau** with some letters CIRCLED (IMG_1223-1235). CORRECTED 2026-06-11 (SPEC-E blind extraction, `analysis_runs/spec_e_circled_tableau_2026_06_11/`): the prior "Row N has the documented extra L" claim is NOT SUPPORTED — two independent blind examiners found no row with a deviant letter count (third index phantom). Frozen circled set: T(8,24), K(14,14), H(21,21) high-confidence pen rings; D(5,7) faint pencil-weight ring, medium. (row, col), upper-left K = (1,1). Grid: 27x30, rows 1-26 keyed KRYPTOS sequence rotations, row 27 standard A-Z; '#2' tab on top edge. Any K4 use of the set requires separate preregistration. **H CORRECTED 2026-12-02:** the original freeze recorded H(20,22). Re-checked on IMG_1223 and on SPEC-E's own `adj_H_colstrip.jpg`, the ring is around the H in row 21 (the row beginning Q), column 21. (20,22) is the uncircled H diagonally above and to the right. Rows are KA rotations, so cell (r,c) = KA[(r+c-2) mod 26] and every letter repeats along each anti-diagonal; checking the letter cannot catch a one-cell slip along it. The photo is skewed, so count along each row's own sequence, not by horizontal alignment. T and K were re-confirmed the same way; D was not re-adjudicated. The letter set and its top-to-bottom order (D, T, K, H) are unchanged. See `docs/campaigns/k4_instruction_artifact_inventory_2026_12_02.md`, note 16.

---

## [HYPOTHESIS] — Archive-supported but not proven

H-AAA-1: ABSCISSA refers to the column-addressing scheme of a Beaufort/Vigenère tableau. A keyword-mixed alphabet (using ABSCISSA or PALIMPSEST) serves as the column header of the cipher chart, changing the CT-to-PT lookup. This is structurally distinct from using the word as a periodic key.

H-AAA-2: "3 words most" = 3 keywords controlling distinct structural parameters. Candidates: KRYPTOS (tableau body), PALIMPSEST (period key or CT alphabet), ABSCISSA (column headers / PT alphabet). This maps to Quagmire IV with two keyword-mixed alphabets.

H-AAA-3: "Bottom chart seeding" = reversed row order in the tableau. Row A maps to the BOTTOM of the chart, row Z to the top. Combined with ABSCISSA column addressing.

H-AAA-4: Overlay/grille mechanism interacts with the cipher layer — not merely a null mask but a structural transformation (reordering, selection). **[BASIS WEAKENED 2026-06-05]** This hypothesis drew on "Overlay" in the IMG_1569 cipher list (now corrected to "OVERLORD", a codename, see #2) and the IMG_1555 concept sketch (now downgraded to artistic metaphor, see #5). The cipher-list support is retracted; only an artistic decoding-filter sketch remains. A physical reorder-overlay is still NOT Bean-eliminated (it breaks direct-positional alignment), but it inherits E-FRAC-39 underdetermination and is unfalsifiable without an external aperture/pierce-pattern datum — Category-B, not an auto-dispatchable sweep. Do not treat as archive-confirmed.

~~H-AAA-5: ATBASH applied as a pre- or post-processing step in combination with a Beaufort tableau. Trivially eliminated as standalone; open as one layer.~~ **[RETRACTED 2026-06-05]** Archival basis falsified: there is no "ATBASH" on IMG_1340 (see #8 — it is "AT B[ottom]"/"Aesthetic"). Atbash-as-layer is in any case covered by the 11,600-config tableau sweep (max 6/24). Do not cite IMG_1340 as motivation for an Atbash layer.

H-AAA-6: The circled letters on the handwritten tableau encode additional information (indicator positions, key material, or a secondary message).

~~H-AAA-7: "4, 8, 10, 26 = Col" are column widths for a transposition grid applied before or after substitution.~~ **[RETRACTED 2026-04-14]** The underlying notation is OCR-misread bookkeeping (question-mark positions), not a cipher instruction. See finding #6 above and `memory/feedback_archive_col_notation_is_ocr_phantom.md`. Do not generate hypotheses that cite this as archival support.

---

## [NEXT TEST] — Prioritized by structural novelty

### T1: Keyword-mixed tableau alphabet sweep (PRIMARY)
**What:** Test Beaufort/Vigenère/Variant Beaufort decryption where the TABLEAU ALPHABET is keyword-mixed using archive-sourced terms (ABSCISSA, PALIMPSEST, ECLIPSE, NORMANDY), with a SEPARATE keyword as the periodic key. This is Quagmire II/III/IV — structurally distinct from prior tests which used only AZ or KA as the tableau base.
**Why:** ABSCISSA = x-axis of chart. If Sanborn needed the word defined, he was using it as a chart-construction parameter, not just a key word. Bean constraints that eliminated periodic on AZ/KA may not apply to ABSCISSA-mixed alphabets.
**Binding priors:** ABSCISSA as chart term [PUBLIC FACT], Beaufort in cipher list [PUBLIC FACT]
**Soft priors:** "3 words most" suggesting multi-keyword system [HYPOTHESIS]

### T2: Bottom-chart orientation variants (SECONDARY)
**What:** Test reversed-row and reversed-column tableau orientations combined with keyword-mixed alphabets.
**Why:** "Bottom chart reading" on same page as ABSCISSA [PUBLIC FACT]. Reversal changes all key values.

### ~~T3: Atbash as pre/post layer (TERTIARY)~~ **[RETRACTED 2026-06-05]**
**What:** ~~Apply Atbash before or after T1's best-performing structural variants.~~
**Why:** ~~ATBASH on same page as ABSCISSA [PUBLIC FACT].~~ **The [PUBLIC FACT] basis is FALSE** — IMG_1340 has no "ATBASH" (it reads "AT B[ottom]"/"Aesthetic"; see #8 and H-AAA-5). Atbash-as-layer is already covered by the 11,600-config tableau sweep (max 6/24, NO SIGNAL). Do not run this tier on archival motivation.

---

## What this does NOT change

- Single-layer periodic polyalphabetic on AZ/KA remains ELIMINATED.
- Autokey remains STRUCTURALLY IMPOSSIBLE regardless of tableau.
- Running-key + columnar on English sources remains eliminated.
- The null-mask provenance gap remains partially open.

---

Created: 2026-03-27
