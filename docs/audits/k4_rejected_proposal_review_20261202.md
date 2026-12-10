# Review of the 34 rejected fractionation proposals — 2026-12-02

Evidence bundle: `analysis_runs/k4_proposal_review_20261202/` (full original records, individual review JSON, translation probes, expected-RED tests, commands and hashes).

All 34 stored proposals were read in full: claim, mechanism, minimal test, kill criteria, and DSL. The invalid blanket rejection is withdrawn for every one. That does not make the individual models viable or executable.

**Disposition: 10 remain structurally excluded as stated; 13 require a coherent model before qualification; 11 contain arms worth scoped evidence review or offline qualification. None is approved for a target search or promoted to a promising lead.** These are proposal counts, not independent cipher families or lost campaigns. Every snapshot has `experiment_ids=[]`, empty outcome/failure fields and a critic rejection: this establishes blocked admission, not expended search compute.

The 11 qualification records reduce to five direct 6x6 Bifid proposals, three direct Trifid proposals, two Morse proposals, and one Bifid-inside-Vigenere proposal. Some have partial older direct algebraic restrictions; missing proof provenance is not evidence of promise. The categories are editorial review dispositions, not rewritten ledger statuses.

## Most useful next action

Start with `2c3a88957422`: a **synthetic** full-pipeline test of Bifid5x5 inside AZ Vigenere. It has a small 56-binding spec and a clear reason the raw25-symbol objection does not apply. Independently generate a 97-letter IJ-compatible plaintext, encrypt Bifid with KRYPTOS/p7 then Vigenere with LANGLEY; require exact decryption and reencryption, with wrong-order and wrong-key controls. First resolve the stored keyword/square_keyword mismatch. This is a useful qualification target because its model is distinguishable and small, not because there is evidence it solves K4. No such target search was run here.

## What later coverage actually covers

- **C3 Bifid6 route-inner:**4 squares (unkeyed/KRYPTOS/PALIMPSEST/ABSCISSA), p2..97,89 nonidentity routes, PT -> route -> Bifid6. It explicitly excludes identity. Thus its34,176 completed bindings do **not** close direct Bifid6, Bifid followed by an outer route, coordinate-stream transpositions, or an additive outer. Its summary hash matches the published45623e05… hash.
- **Trifid27 route-inner:**the same89 nonidentity routes,4 keyword cubes, p2..97, standard LRC, fixed unique+ in cell26. It does **not** close direct Trifid, arbitrary filler positions, repeated-letter cubes or deletion variants. Its summary hash matches c288b05e… . Matching receipts is not rerunning either campaign.
- **Direct algebraic records:**E-S-09-Bifid records contradictions at p3/7/9/13/15/23/25/27/29/31 within actual2..49, despite a source description saying through50. E-S-42 records standard/reverse Bifid p9/10/12/13/14; E-S-42b records standard direct Trifid p9..14; E-S-44 adds Trifid p16 (not requested by these34). These apply only to unchanged ciphertext, canonical plaintext positions, direct standard coordinate maps, and injective symbol grids. They do not cross transposition/additive/perturbation layers. They are **recorded restricted coverage, unverified historical runs in this pass**, not a newly certified exclusion. The referenced E-S-05 source/run was not recovered. No periods marked SURVIVES in a necessary-constraint check are thereby viable solutions.
- **CryptoLab E1–E7:**the inspected scopes are additive/running-key/autokey substitutions with specified alphabets and routes. They supply no general coverage of non-additive Bifid/Trifid/Morse inners. E1/E3 retain their previously recorded UNATTESTED status. The Bazeries-like custom substitution is too unspecified to assert inclusion. No new attestation.
- **Rectangular Bifid:**`results/e_bifid_5x6_ka_INVALIDATION_2026_08_24.md` already voids a many-to-one wrapping/clipping harness. It is evidence against that harness, not an exclusion of every possible reversible mixed-radix construction.
- **Fractionated Morse:**`scripts/fractionation/e_fractionated_morse_01.py` exists; it uses26 ternary trigrams excluding xxx, thematic plus up-to10,000 dictionary inputs. It pads/truncates decoded text to97 and uses anchored crib score, so it cannot substantiate the requested free-alignment, matched-null conclusion. It also ignores its attack(ciphertext) argument in favor of module-global CT. No frozen input/revision/completion receipt establishing the proposed exact search was located. `e_s_144_morse_structural` is a different, deprecated Morse-derived key/route experiment. Historical publication assertions were not verified offline.

## New execution hazard demonstrated without target computation

All 26 nonempty stored DSLs were inspected; their first parameter bindings were passed only through translation, never dispatch/decryption. Eight proposals have no DSL. `translation_probe.json` preserves the raw layers, binding, validation and actual result/error per proposal; it is not a full Cartesian enumeration or a historical replay.

- `6d96576e5b57` requests square_size6 but translates to ordinary 5x5 Bifid. Requests for5 and6 give identical configs.
- `4af6a6306599` requests merge_pair KQ but translates to IJ.
- `d27f36ed0671` puts variant=adfgvx outside params; deserialization drops it, grid_size is ignored, and the result becomes5x5 Bifid at default full-length period followed by a 97-letter route. This is not the proposed194-coordinate operation.
- Numerous other keyword aliases fail explicitly; Trifid/ADFGVX variants are unsupported. Renaming keyword alone would not repair missing6x6 semantics.

Two expected-RED fail-closed regression tests captured the ignored-size/merge defects (2 failed, exit1). The dispatcher and DSL files already contain other owners' edits; this review did not modify them or silently repair stored historical specs. These findings block reuse of those specs until a separately reviewable fix. No executed-result invalidation beyond the admission records is asserted: these34 have no linked experiments.

Twenty-five of the 34 stored kill-criteria lists mention Bean. Those criteria cannot be inherited as generic rejection gates for non-additive fractionation. Any use must justify the particular additive layer, alphabet and position frame. The model review above does not restore those gates.

## Per-proposal decisions

“Structural” means the exact stated output model cannot reproduce the raw26-symbol ciphertext; adding an undeclared restoration/re-encoding layer would be a new hypothesis. “Specification” means the proposal does not define one coherent invertible model. “Qualification” means review an explicit residual arm, not resume a campaign. All raw prose/DSL/bounds remain in `proposal_snapshot.json` alongside this report.

### a5954c2dec34 — Bifid 6x6 Polybius (alphanumeric square, length-preserving fractionation)

**QUALIFICATION** · B6

Model: Direct 36-symbol A-Z0-9 Bifid; five seeds, p5/7/9/11/13.

Coverage: S09 records p7/9/13; S42 also p9/13. p5/11 depend on an E-S-05 reference whose execution/source was not recovered. C3 excludes identity and does not close this direct model.

Issues: keyword is not square_keyword; grid_size is not implemented. Discard Bean kill criterion for this non-additive model.

Next: Recover/check the direct algebraic certificates before qualifying any residual seed-period cell.

### 0a3dfc9b7aa0 — Stage B perturbation + Bifid 6x6 Polybius fractionation

**SPECIFICATION** · B6-H2

Model: Bifid6 after an asserted archive-anchored Hamming-2 correction, prose p3..15 versus DSL p5/7/9/11/13.

Coverage: Canonical-CT algebraic proofs and C3 do not cover altered CT. No frozen H2 input corpus or anchor receipt is supplied by this proposal.

Issues: DSL contains no executable perturbation; square_size unsupported and keyword alias wrong.

Next: Identify the actual frozen correction corpus and independently sourced anchor; otherwise hold this arm.

### 59790c969c54 — Polybius-then-Vigenere with KA-keyed 5x6 fractionation grid

**SPECIFICATION** · RECT

Model: Rectangular 5x6 fractionation plus KA Vigenere; prose p4..10/top200 versus DSL Bifid p5/7/9 and four fixed keys.

Coverage: The separate e_bifid_5x6_ka result was explicitly VOID for many-to-one coordinate repair. E1 tests additive substitution, not this non-additive inner.

Issues: A mixed-radix recombination rule, four cells, and inverse are missing; DSL decrypt order contradicts the Polybius-then-Vigenere encryption description.

Next: Specify a total reversible coordinate map and test all short inputs before any model coverage claim.

### 79392f3e62b1 — ADFGVX-style Polybius + columnar (untested in cipher-discovery KB)

**STRUCTURAL** · RAW-ADFG

Model: Explicit five coordinate labels ADFGX then columnar, optional single pad.

Coverage: A permutation preserves the five-symbol output set; one arbitrary pad adds at most one distinct symbol, still fewer than the observed 26. This narrower obstruction holds regardless of keyword search.

Issues: Prose says widths5..9/all orders, DSL5..7 with three length5 orders; variants unsupported. Those are secondary to the alphabet contradiction.

Next: Keep this exact raw-output model closed; a re-encoding outer would be a different model.

### 9d5362a23498 — Bifid on KA with period equal to W-segment lengths (multi-layer non-frozen)

**SPECIFICATION** · MIXED-BIFID

Model: Mechanism is direct 5x5 Bifid; test switches to 6x6, p4..10; DSL stays ordinary 5x5 p4..8.

Coverage: 5x5 arm is structurally closed. A6x6 arm intersects S42 at p9/10 and S09 at p7/9; C3 omits identity.

Issues: No single consistent grid/domain or filler bank.

Next: Split the 5x5 and6x6 assertions; define the latter fully before proof review.

### 9ee85dd88ed6 — Tri-square trigraphic cipher with KRYPTOS/PALIMPSEST/ABSCISSA squares

**SPECIFICATION** · TRISQUARE

Model: Three5x5 squares, alleged trigraph processing, one pad; six key orders and97 pad positions in prose.

Coverage: No matching completed result located. Existing5x5 restrictions cannot substitute for defining this incomplete custom transform.

Issues: Encryption formula ends in an ellipsis; 97-to-triple padding/removal direction unspecified. DSL has three key orders and only3 pad positions, unsupported tri_square.

Next: Write a complete invertible mapping and pad convention; demonstrate a round trip before retaining a research arm.

### e453b63d95df — 26-letter rectangular Polybius 5×6 + columnar transposition (fractionation, underexplored)

**SPECIFICATION** · RECT

Model: 5x6 with four duplicated letters; 194 coordinates, columnar w5/6/8/12, then truncate or fold to97.

Coverage: Rectangular Bifid invalidation is relevant; C3 uses a full square and a letter route, not coordinate transposition.

Issues: Truncate or fold is not an inverse rule; duplicate cells and missing column keys compound ambiguity.

Next: Specify injective encoding/decoding or reject the lossy branch on that basis.

### 36cfd90d030e — Morse fractionation dual-channel (dot/dash separation cipher)

**SPECIFICATION** · MORSE-DUAL

Model: Separator-stripped Morse split by even/odd, primes, dot/dash or grouping, then5-bit repacking.

Coverage: Existing Fractionated Morse uses ternary trigrams, not this binary split. No matched result located.

Issues: Removing separators loses letter boundaries; 32 binary codes versus26 outputs, remainder and interleaving unspecified.

Next: Establish uniquely decodable grammar and a complete32-code policy on short fixtures.

### fb96eb1640bc — Bifid polybius fractionation with KRYPTOS-keyed 5×5 square (J→I)

**STRUCTURAL** · B25

Model: Direct5x5 IJ Bifid with crib-local workaround, p2/3/5/7/14.

Coverage: A25-symbol output cannot equal the raw26-symbol ciphertext. A crib-only fit does not repair full-text impossibility.

Issues: The prose even places J in OBKR incorrectly. keysquare_keyword is not consumed.

Next: Keep the direct model closed; do not treat a partial crib round trip as reopening it.

### 5fc97b03833f — Bifid Polybius with KRYPTOS-keyed 5×5 square

**STRUCTURAL** · B25

Model: Direct5x5 IJ Bifid, prose1..97 and30 seeds; DSL26 listed periods and10 seeds.

Coverage: 25-symbol output obstruction applies independent of period/key.

Issues: Declared exhaustive bounds differ from DSL; no need for another target test.

Next: Keep this exact direct model closed.

### bbe94678d813 — Bifid fractionation on KRYPTOS-mixed 5x5 with no second layer

**STRUCTURAL** · B25

Model: Direct5x5 IJ Bifid, KRYPTOS, p0(full length)/7/11/13.

Coverage: 25-symbol output obstruction; full-length fractionation does not change output alphabet cardinality.

Issues: Stored DSL is broadly executable but cannot produce exact raw ciphertext. Bean is not an independent admissibility rule here.

Next: Keep this direct model closed.

### ce61cb3f6629 — Polybius bifid 6x6 on AZ + 10 padding-character cycle

**SPECIFICATION** · B6

Model: KA+digits Bifid p5/7/9/11/13, with digit positions treated as null gaps where applicable.

Coverage: Standard complete-square interpretation overlaps S09 p7/9/13 and S42 p9/13; deleting digits is a different variable-length model.

Issues: No digit deletion policy; DSL omits square size and uses wrong keyword alias.

Next: Choose full36-symbol semantics with no deletion, or specify a separate null model and position mapping.

### 705697737efd — Trifid cipher with KA-extended 27-cell cube (period sweep)

**SPECIFICATION** · T27

Model: KA Trifid p3/5/7/9/11/13/17/19/25/97; filler null/self-loop/repeat_K.

Coverage: S42b records standard direct p9/11/13. Route-inner Trifid omits identity and uses unique fixed+ filler.

Issues: Null removal and duplicated K are not the same bijective27-cell cube. Cube-layer ordering bounds unspecified.

Next: Split the unique-symbol cube from deletion/homophonic variants; define inverse and final block.

### 532bef84ec53 — Bifid (Polybius fractionation) with KRYPTOS-mixed 5x5 square, period 7

**STRUCTURAL** · B25

Model: Direct5x5 IJ Bifid; p5/7/11/13 in spec.

Coverage: Normalizing J to I before testing changes the observed ciphertext. Without an explicit reversible restoration layer, exact direct model remains impossible.

Issues: Prose period lists differ; keyword alias invalid.

Next: Keep direct model closed; normalization alone cannot supply missing encryption semantics.

### 75c3e1645ba6 — Astrolabe two-coordinate fractionation on a 26-cell extended Polybius grid

**SPECIFICATION** · RECT

Model: 13x2 grid; concatenate row/column coordinates, permute at widths7/11/13, re-pair.

Coverage: No matching valid result located; analogous mixed-radix closure problem to void rectangular Bifid.

Issues: A coordinate in0..12 can enter a slot limited to0..1; no valid remapping/inverse specified.

Next: Exhaustively test short coordinate strings after specifying a reversible mixed-radix construction.

### 4af6a6306599 — Bifid fractionation on 5×5 KA-keyed Polybius square with K-merged-into-Q

**STRUCTURAL** · B25

Model: Direct5x5 KQ-merged Bifid; p7/14/21/97.

Coverage: Changing which pair merges still leaves25 emitted symbols; raw target contains26.

Issues: Current translator ignores merge_pair and uses IJ; observed in offline probe.

Next: Keep direct model closed; separately fix fail-closed parameter validation before reusing dispatcher.

### 6d96576e5b57 — Bifid-style fractionation on KA-keyed 6x6 Polybius (alphanumeric square, length-preserving)

**QUALIFICATION** · B6

Model: Direct KA+digits36-cell Bifid; p7/9/11/13/14/21/24.

Coverage: S09 records p7/9/13; S42 p9/13/14. No located certificate for p21/24; p11 is an unrecovered S05 reference. C3 has no identity route.

Issues: square_size=6 silently translates to5x5; observed. Canonical anchor-boundary assertions are not evidence.

Next: First guard unsupported dimensions; then verify old certificates and qualify only uncovered direct cells.

### c7dcad4b24f9 — Trifid cipher with KRYPTOS-keyed 27-symbol alphabet, period sweep 5-10

**QUALIFICATION** · T27

Model: Direct unique27-cell Trifid; p5..10, filler position0..26; prose KRYPTOS, DSL adds PALIMPSEST/ABSCISSA.

Coverage: S42b records p9/10 for any unique cube in direct standard convention. Route-inner result omits identity and moves no filler.

Issues: Trifid translator unsupported; filler-position bank missing from DSL. Deduplicate one unused filler label from another at same cell.

Next: Freeze cube bank and recover direct proofs; qualify only remaining periods/positions.

### be5bbe0dce91 — Bazeries cipher with KRYPTOS-derived numeric key (cipher-discovery KB untested classical)

**SPECIFICATION** · BAZERIES

Model: Custom26-cell Bazeries-like rectangle, three spelled-year keys, two orientations, two peel orders.

Coverage: CryptoLab additive/route cells do not establish coverage of this unspecified substitution. No exact executed result located.

Issues: Grid fill, number-to-route rule, block boundaries and decrypt semantics not specified. A name is not an algorithm.

Next: Define one full model and a known-answer vector before coverage or historical-plausibility work.

### 5a98e54f71ef — Trifid cipher (3x3x3 fractionation) with KA-derived 27-cell square and KRYPTOS keyword period

**SPECIFICATION** · T27

Model: KA Trifid p3/5/7/9/11/13/17/21; fillersX/Z/+ with filler ignored on output.

Coverage: S42b p9/11/13 only covers unique cubes without deletion. Route-inner fixed+ campaign differs.

Issues: X/Z duplicate existing symbols; deleting output changes positions. Prose description risks applying forward transform as inverse.

Next: Retain only an explicitly reversible unique+ branch for qualification; define inverse using a separate reference.

### ec3c301817dc — Bifid 6x6 with KRYPTOS-keyed Polybius (26 letters + 10 digit positions)

**QUALIFICATION** · B6

Model: Direct6x6 A-Z0-9, three seeds, p7/9/13/14/17/21.

Coverage: S09 p7/9/13 and S42 p9/13/14 are recorded direct restrictions. p17/21 remain outside those certificates. C3 excludes identity.

Issues: DSL grid_size unsupported, keyword alias invalid; Bean kill invalid for whole non-additive model.

Next: Review proofs, then qualify residual p17/21 seed cells without running target.

### d3525a33b32b — Trifid (3x3x3) fractionation cipher using 26 letters plus one separator symbol

**QUALIFICATION** · T27

Model: Direct Trifid; three keyword cubes, p3..12, unique+ or unspecified null-token.

Coverage: S42b records direct p9..12. No replayable S05 source recovered for p3..8. Route-inner campaign omits identity.

Issues: No DSL; null-token must mean one unique symbol, not deletion; Bean criterion not justified.

Next: Define unique filler and LRC convention; qualify the direct primitive and review older certificates.

### 6e6d8df6c538 — Fractionated Morse (Sanborn's handwritten 'Morse Code' note as the actual mechanism)

**QUALIFICATION** · MORSE

Model: Fractionated Morse/Morbit-letter variants; group sizes2/3/4, keys KRYPTOS/MORSE/ABSCISSA.

Coverage: e_fractionated_morse_01 implements only ternary group3; padded anchored scoring does not cover a free-alignment test. No frozen exact bank receipt located. Group2 has only9 codewords; group4 needs an explicit81-to-letter rule.

Issues: Current broad proposal is three models. Bean not justified; word separators, padding and scoring frame require explicit definitions.

Next: Qualify only standard 26-trigram group3 with independent encode/decode and wrong-table control; keep2/4 blocked on maps.

### d50a182e194b — ADFGVX-style 6x6 Polybius fractionation then columnar

**STRUCTURAL** · RAW-ADFG

Model: Raw6x6 ADFGVX coordinate output plus columnar w7..9.

Coverage: A full36-cell input square still emits only six coordinate symbols. A column permutation does not turn these into26 letters.

Issues: Variant unsupported; one7-column order cannot define w8/9; DSL peel order conflicts with mechanism.

Next: Keep raw-output model closed; specify any recombination as a new model.

### 3b13ff5bcce5 — Trifid 3x3x3 fractionation (27-cell), the 26-letter-compatible cousin of the eliminated Bifid

**QUALIFICATION** · T27

Model: Direct unique+ Trifid; KRYPTOS/PALIMPSEST, p3/7/9/13.

Coverage: S42b records p9/13; S05 p3/7 reference is not recovered. Route-inner Trifid excludes identity.

Issues: No DSL; score_candidate alone is not an independent correctness or discovery test.

Next: Audit direct p3/7 certificates and qualify exact cube/period conventions.

### 63c9abfdd481 — Tomographic (multi-coordinate) fractionation with KA-keyed Polybius square

**STRUCTURAL** · B25

Model: Direct25-cell Bifid p1/3/5/7/9, three seeds and IJ alternatives.

Coverage: Either25-symbol representative alphabet cannot emit all26 target letters.

Issues: Changing IJ representative does not enlarge alphabet; keyword alias invalid.

Next: Keep exact direct model closed.

### ffabaf7b22e6 — Six-by-six Bifid fractionation (26-letter compatible, escapes 5x5 elimination)

**QUALIFICATION** · B6

Model: Direct KRYPTOS6x6, p1/3/5/7/9/11.

Coverage: p1 is identity for standard Bifid, incompatible with unequal disclosed PT/CT positions. S09 records p3/7/9. p5/11 depend on unverified S05 references. C3 excludes identity.

Issues: grid_keyword and grid_size unsupported; extended alphabet needs explicit filler ordering.

Next: Use A-Z0-9 exact square; verify remaining direct proof coverage before qualifying residual cells.

### 87a1d561868f — ADFGVX-style Polybius fractionation followed by columnar transposition

**SPECIFICATION** · COORD-AMBIGUOUS

Model: Core claim transposes coordinates then recombines; mechanism/DSL instead peel a 97-letter columnar then Bifid p7/97, widths7/12; grid size unspecified.

Coverage: The default5x5 letter-route interpretation is structurally closed, but cannot be substituted for the undefined coordinate-stream model. C3 uses a different order/domain.

Issues: Conflicting coordinate versus letter route and unspecified grid; keyword alias invalid, width/order cross-pairing not defined.

Next: Freeze domain and layer order. Do not mark the whole prose proposal excluded merely because its default DSL is5x5.

### d27f36ed0671 — ADFGVX-style 6x6 fractionation then columnar transposition

**SPECIFICATION** · COORD6

Model: 36-cell square ->194 coordinates ->columnar ->recombine97 letters.

Coverage: C3 transposes97 letters before Bifid, not194 coordinates. Neither it nor E1 covers this model.

Issues: Recombination square/digit policy and inverse missing. top-level variant=adfgvx is dropped; grid_size ignored; observed DSL becomes5x5 Bifid p0 followed by letter-columnar.

Next: Specify the194-coordinate permutation and exact inverse. Never dispatch the stored DSL as coverage of this model.

### 16a82e96a5ae — 6x6 Polybius Bifid fractionation (26-letter, keyword square)

**QUALIFICATION** · B6

Model: Direct6x6 Bifid full-length97; KRYPTOS/PALIMPSEST/ABSCISSA/LANGLEY.

Coverage: S09 ends at49, S42 at14; neither covers97. C3 covers those periods only with nonidentity routes and does not include LANGLEY.

Issues: grid and keyword aliases unsupported; period omitted defaults0/full-length only in current5x5 translator. Ten symbols/order unspecified.

Next: Freeze A-Z0-9 seed convention, then run a full-length synthetic known-answer and wrong-period control.

### 2511bfb3fc74 — ADFGVX-style fractionation then columnar transposition

**STRUCTURAL** · RAW-ADFG

Model: 5x5 coordinate-pair output then columnar w5..8.

Coverage: Coordinate-output alphabet has five symbols; IJ handling changes square input, not ciphertext output alphabet.

Issues: Unsupported adfgvx variant and reversed DSL peel order.

Next: Keep exact raw-output model closed.

### a4b583cdf109 — Bifid (5x5 Polybius fractionation) on the KRYPTOS-mixed square

**STRUCTURAL** · B25

Model: Direct5x5 IJ-normalized ciphertext, p3/5/7/9/11/13.

Coverage: An IJ preprocessing projection is many-to-one; it does not explain reversible production of both raw I and J. No restoration layer declared.

Issues: Prose says two keywords; DSL three. A crib fit under projected CT is not a solution of raw CT.

Next: Keep stated exact direct model closed; a specified restoration channel would be a different hypothesis.

### 013e3cea24f0 — Fractionated Morse / Morbit feasibility and translator gap (KB-flagged, sculpture-attested encoding)

**QUALIFICATION** · MORSE

Model: Feasibility/history review, then standard Fractionated Morse or Morbit; Oranchak bank and free alignment.

Coverage: A standalone Fractionated Morse harness already exists; absent DSL support is narrower than no way to test. It uses different keyword inputs and fixed-position padded scoring, so no free-matched-null exclusion follows. E-S-144 is Morse-derived key/route work, not this cipher.

Issues: Publication/accessibility assertions not verified offline. Morbit is a separate9-symbol branch; 97 letters encode291 trits, not a requirement that97 be divisible by3.

Next: Recover standard Morse encoder/decoder controls and exact input-bank receipts; audit free-alignment scoring before any search.

### 2c3a88957422 — Bifid fractionation inner masked by a Vigenere additive outer (26-letter-closure escape)

**QUALIFICATION** · B25+VIG

Model: PT ->5x5 Bifid ->AZ Vigenere; decrypt outer first. Four outer keywords x2 squares x7 periods=56 exact bindings.

Coverage: Direct25-symbol objection fails after additive outer; C3 and Trifid use different layers; CryptoLab E1/E3 do not include non-additive Bifid inner. No exact completed56-binding receipt located.

Issues: DSL keyword alias prevents Bifid dispatch; Bean N/A correctly stated. Key-themed plausibility is not supporting evidence.

Next: First offline test: independent97-letter IJ-compatible plant, KRYPTOS square, p7, LANGLEY outer; correct full inversion vs wrong order/key, including full ciphertext reencryption.

## Custody and verification

Static review and offline translation only. No candidate campaign, target solver, service, paid call or network access was launched. No historical artifact or ledger record was changed. Current source was tested at Kryptos base a70c3955f05e0a17a49715c7882d1c28581c9591 with preserved dirty edits; CryptoLab base3d220165110241ec09a5c78d2235e1d28ac228eb. Exact source hashes and commands are adjacent. This review has not certified old direct algebraic runs, all historical Morse experiments, or every dispatcher binding.
