# KRYPTOS PHYSICAL ANOMALY REGISTRY
## Cataloged from primary sources: Elonka Dunin visits, Gillogly photos, Wikipedia, community observations

> [!WARNING]
> Historical working document only. This file is **not authoritative** for controller prompting,
> provenance policy, or canonical anomaly facts.
>
> It contains older language, community observations, hearsay-adjacent summaries, and
> superseded interpretations that may overstate what the evidence supports.
>
> For the controller's canonical anomaly surface, use
> [kryptosbot/registries.py](/home/cpatrick/kryptos/kryptosbot/registries.py).
> For archive evidence doctrine, use
> [docs/archive_aaa_doctrine.md](/home/cpatrick/kryptos/docs/archive_aaa_doctrine.md).

Classification key:
- **ADMITTED ERROR**: Sanborn explicitly called it a mistake
- **CLAIMED INTENTIONAL**: Sanborn said it was deliberate  
- **EVASIVE/CAGEY**: Sanborn deflected, gave ambiguous answers, or refused to confirm
- **UNDISCUSSED**: No known Sanborn statement on this specific anomaly

---

## A. CIPHER SIDE (Left panel, 869 characters)

### A1. Omitted letter (X separator in K2)
- **What**: One ciphertext letter (an S, which enciphers the plaintext separator X) was
  omitted near the end of K2, causing the ending to decrypt as "ID BY ROWS" instead of
  "X LAYER TWO"
- **Sanborn's response**: ADMITTED ERROR â€” "for aesthetic reasons, to keep the sculpture
  visually balanced." He contacted the Kryptos Group in April 2006 to correct this.
  He later said he "didn't know the decryption was altered even some time after the
  solution was revealed."
- **Classification**: ADMITTED ERROR
- **Crypto significance**: "LAYER TWO" is the correct ending of K2 (Sanborn's 2006
  correction). [HYPOTHESIS] It may describe a layered method; that reading is ours, not
  Sanborn's, and is unproven.
- **Our interpretation**: "LAYER TWO" = compound encipherment instruction
- **TWO GROUND TRUTHS** (see `docs/two_ground_truths.md`):
  - **Physical (A)**: Both Kryptos AND Antipodes decrypt to IDBYROWS. Neither sculpture
    was ever physically corrected. Only 4 delimiter X exist on physical copper.
  - **Intent (B)**: Sanborn says it should be XLAYERTWO (2006 correction, never on copper).
  - IDBYROWS is the product of that error, not an intended reading (project correction
    2026-09-29, `docs/audits/kryptos_text_integrity_audit_2026_09_29.md`). Do not treat it
    as an instruction.
- **Worksheet evidence (added 2026-10-05)**: an RR Auction photograph of the K2 encoding
  chart's row 14 shows the WEST X column (plaintext X, key B, cipher S) circled, with an
  arrow to the S and the pencil note "could take out". The copper drops that S and leaves
  every later cipher letter unchanged. That turns WESTXLAYERTWO into WESTIDBYROWS. So the
  omission was a marked, considered edit, and IDBYROWS is its unintended consequence.
  Details: `docs/nyt_k1k2_chart_physical_layout_2026_09_19.md` §10.

### A2. IQLUSION misspelling (K1 plaintext)
- **What**: "ILLUSION" spelled as "IQLUSION" in the decrypted K1 plaintext
- **Sanborn's response**: CLAIMED INTENTIONAL â€” in 2020 said it was "to mix it up";
  in 2005 called it "a clue." Behind closed doors reportedly confirmed deliberate
  (per Dunin). BUT: the original coding charts show ILLUSION spelled correctly â€”
  the error is in the KEYWORD (PALIMPCEST instead of PALIMPSEST), which produces
  the same ciphertext. So Sanborn's "intentional" claim is technically about the
  keyword misspelling, not the plaintext.
- **Classification**: CLAIMED INTENTIONAL (but mechanism is in the keyword, not plaintext)
- **Crypto significance**: MEDIUM â€” The misspelled letter Q replaces the second L.
  Q is rare in English. The Qâ†’L substitution means key letter Câ†’S change in PALIMPSEST.
  Could indicate: "look at positions where the keyword is wrong"

### A3. UNDERGRUUND misspelling (K2 plaintext)  
- **What**: "UNDERGROUND" appears as "UNDERGRUUND" (a U in place of the O) in the K2 plaintext
- **Status (2026-09-29)**: an ERROR, not intentional (see
  `docs/audits/kryptos_text_integrity_audit_2026_09_29.md`). An older second-hand claim that
  Sanborn privately called it deliberate (per Dunin) is not accepted.
  In the original coding chart, UNDERGROUND is correctly spelled AND the keyword ABSCISSA
  is correctly spelled AND the ciphertext letter is E. On the sculpture, E became R.
  So the error occurred during TRANSCRIPTION onto copper, not in the encoding.
- **Classification**: ERROR (made while cutting the copper). The coding chart is correct;
  only the physical sculpture has the error.
- **Crypto significance**: LOW as a clue. It is a transcription error made during
  cutting, not a deliberate change. It does show that the carved text can differ from
  the coding charts, which matters when checking any method against the physical
  sculpture.

### A4. DESPARATLY misspelling (K3 plaintext)
- **What**: "DESPERATELY" spelled as "DESPARATLY" in decrypted K3 plaintext
- **Sanborn's response**: EVASIVE â€” reportedly DECLINED to answer whether this was
  intentional. When speaking generally about all typos he said he was "sloppy" and
  "didn't take tremendous care" then ambiguously said "if you want to say it's
  intentional, it's intentional."
- **Classification**: EVASIVE/CAGEY â€” this is the most suspicious response pattern.
  An artist who confirms some errors and denies others, but REFUSES TO ANSWER about
  this one, is signaling something.
- **Crypto significance**: MEDIUM-HIGH â€” Missing letters E, E, and substituted A for E.
  The error letters spell out changes: position shifts in the plaintext.

### A5. Superscript "YAR" (or "DYARO" misalignment)
- **What**: Three letters "Y", "A", "R" near the beginning of the bottom half of the
  left panel (line 15, in the sequence "ENDYAHROHN...") are raised several centimeters
  above the baseline. Elonka Dunin confirmed this with physical rubbings (Oct 2002).
  Some observers (solvingkryptos.com) suggest "DYARO" â€” five characters â€” may all be
  misaligned, not just three.
- **Sanborn's response**: UNDISCUSSED/EVASIVE â€” He has never explicitly addressed the
  YAR superscript in public. The community noted it; Sanborn has not confirmed or denied.
- **Classification**: EVASIVE/CAGEY (by omission) â€” For an artist who said "You could
  not make any mistake with 1,800 letters," silence about a visible physical displacement
  is itself a statement.
- **Crypto significance**: VERY HIGH â€” This is the single most physically conspicuous
  anomaly on the entire sculpture. Observations:
  
  1. YAR reversed = RAY â†’ "light ray" (Sanborn's theme: "between subtle shading and
     the absence of light")
  2. YAR appears on line 15, the SAME LINE where K3 ends and K4 begins (or is very near)
  3. The corresponding line on the TABLEAU side has the extra "L" (see B1)
  4. Combined: L + YAR = L-RAY? (community speculation)
  5. Y=24, A=0, R=17 in A=0 numbering â†’ possible position markers
  6. If DYARO: D=3, Y=24, A=0, R=17, O=14 â†’ five values, matches p=5 primer?
  
  **Speculation (not evidence)**: Various community interpretations exist (RAY reversed,
  position markers, primer values). None have produced testable predictions that survived
  evaluation. The physical anomaly is real; its cryptographic significance is unknown.

### A6. The "?" between K3 and K4
- **What**: A question mark sits between K3 and K4. Without it, the cipher side would
  be evenly divisible by 30. K3 plaintext ends "CAN YOU SEE ANYTHING Q" â€” the Q is
  debated as part of the message or a separator.
- **Sanborn's response**: EVASIVE â€” never clearly stated whether ? is part of K3, K4,
  both, or neither.
- **Classification**: EVASIVE/CAGEY
- **Crypto significance**: MEDIUM â€” affects the exact character count and whether K4
  starts at position 0 or position 1 relative to the ? mark. Also: "Q?" together
  could be "QTH" in Morse (= "What is your position?"), tying to the Morse code
  "T IS YOUR POSITION" on the entrance slabs.

### A7. Four question marks total
- **What**: The cipher side has exactly 4 question marks among 865 letters = 869 total
- **Sanborn's response**: UNDISCUSSED as a group
- **Classification**: UNDISCUSSED
- **Crypto significance**: LOW-MEDIUM â€” Could mark section boundaries. Could be
  significant that there are exactly 4 (matching 4 passages).

---

## B. TABLEAU SIDE (Right panel, 867 characters)

### B1. Extra letter "L" on the tableau
- **What**: One line of the VigenÃ¨re tableau has an extra character "L", making it one
  character too long. This is on the same line (row "N") as the superscript YAR on the
  cipher side. With the extra L, the letters H-I-L-L appear consecutively reading DOWN
  the right side of the tableau.
- **Sanborn's response**: One source says he "indicated was accidental." He OMITTED the
  extra L from the small Kryptos models he sold.
- **Classification**: CONTRADICTORY â€” Called "accidental" but it creates "HILL" (a known
  cipher type) on the same line as YAR. Omitting it from models could mean: (a) it
  really was a mistake, or (b) the models are simplified reproductions.
- **Crypto significance**: HIGH â€” Bauer, Link, and Molle suggest this may reference
  the Hill cipher as an encryption method for K4. The Hill cipher uses matrix
  multiplication â€” a fundamentally different cipher family from VigenÃ¨re.
  
  **Note**: Hill cipher is algebraically eliminated for n=2,3,4 under direct correspondence
  (see elimination_tiers.md Tier 1). The "HILL" reading is a physical observation; it has
  not led to a productive attack vector.

### B2. Tableau is intentionally flipped
- **What**: The VigenÃ¨re tableau on the right side is engraved from the BACK of the
  copper, so it reads correctly only from behind the sculpture. The CIA's own
  description confirms this was "intentionally flipped."
- **Sanborn's response**: CLAIMED INTENTIONAL
- **Classification**: CLAIMED INTENTIONAL
- **Crypto significance**: LOW for K4 directly (the tableau was used for K1-K3). But
  thematically: "things are reversed/mirrored" â€” consistent with reading counter-
  clockwise, reversed permutations, and the palindromic Morse code.

---

## C. MORSE CODE (K0, entrance slabs)

### C1. Extra "E" letters (25-26 total)
- **What**: The letter E appears as an extra/padding character approximately 25-26 times
  throughout the Morse code. "DIGETAL" misspelling adds one more E for exactly 26.
  E in Morse is a single dit (.), the shortest possible character.
- **Sanborn's response**: EVASIVE â€” Sanborn implied the DIGETAL misspelling was
  deliberate. The extra E's have never been explicitly addressed.
- **Classification**: EVASIVE/CAGEY â€” 26 extra E's = exact size of Latin alphabet.
  Community noted this. Sanborn silent.
- **Crypto significance**: MEDIUM-HIGH â€” 26 E's could be:
  (a) Spacing/padding artifacts (mundane explanation)
  (b) Markers for specific positions (each E marks a letter on the line above/below)
  (c) A count clue: 26 = alphabet size = modulus
  (d) Bacon cipher-style binary markers (E=0, others=1?)

### C2. DIGETAL misspelling
- **What**: "DIGITAL" spelled as "DIGETAL" in the Morse code
- **Sanborn's response**: EVASIVE â€” reportedly "implied" it was deliberate but never
  confirmed outright
- **Classification**: EVASIVE/CAGEY
- **Crypto significance**: MEDIUM â€” Iâ†’E substitution at position 5 of the word.
  Combined with IQLUSION (Lâ†’Q) and UNDERGRUUND (Oâ†’U), the substitution pattern is:
  positions where the "wrong" letter appears may encode something.

### C3. Trailing "RQ" (or "YA" depending on reading direction)
- **What**: At the end of one Morse code segment, the letters RQ appear (reading
  left-to-right). Reading right-to-left gives YR (or YA depending on interpretation).
  The Y/R boundary is disputed.
- **Sanborn's response**: UNDISCUSSED
- **Classification**: UNDISCUSSED
- **Crypto significance**: HIGH â€” Multiple interpretations:
  (a) RQ = Morse prosign "Request" (as in "requesting contact")
  (b) CQ (the universal "calling all stations" prosign) with truncated first dit
      â†’ this is documented behavior in real Morse transmission (slow relays truncate
      the first character, turning CQ into RQ)
  (c) Reading reversed: YA or YR â€” connects to YAR superscript?
  (d) In VigenÃ¨re with KRYPTOS key: RQ â†’ TH ("the"?) per community observation

### C4. Morse code is palindromic
- **What**: The entire Morse code (as dits and dahs without letter breaks) forms
  palindromic repeats. The words read forward and backward yield different messages
  using mirror-image Morse letters.
- **Sanborn's response**: UNDISCUSSED (but this is likely an intrinsic property of the
  phrases chosen, since Morse has many palindromic letter pairs: Aâ†”N, Dâ†”U, etc.)
- **Classification**: Likely INTENTIONAL (Sanborn would have known about Morse
  palindromes when choosing phrases)
- **Crypto significance**: MEDIUM â€” Reinforces the theme of reversal/mirror/reading
  in both directions. The phrases themselves are chosen to be meaningful both ways.

### C5. "T IS YOUR POSITION" (or "WHAT IS YOUR POSITION")
- **What**: One Morse segment reads "T IS YOUR POSITION" with possible leading T or
  context suggesting "WHAT IS YOUR POSITION." Sanborn reportedly told Dunin the
  Morse code "continues under the rock," implying there may be hidden characters.
- **Sanborn's response**: EVASIVE â€” told people the code extends into/under the rock
  but some observers think this was aspirational, not actual.
- **Classification**: EVASIVE/CAGEY
- **Crypto significance**: VERY HIGH â€” Through our tradecraft lens:
  (a) "T IS YOUR POSITION" â†’ T = position 19 (A=0) or position 20 (A=1).
      Could be: start at facet 19/20 on the Weltzeituhr, or position 19/20 in K4
  (b) "WHAT IS YOUR POSITION" â†’ QTH in Morse = standard "What is your position?"
      This is a REAL signals intelligence query. Scheidt would recognize this instantly.
  (c) An agent hearing "T is your position" on a numbers station would know:
      use the T-column of the tableau, or start your OTP at position T.

### C6. SOS in Morse code
- **What**: The SOS prosign appears in the Morse code, near what appears to be a
  "tiny breach" in the rock slab.
- **Sanborn's response**: UNDISCUSSED
- **Classification**: UNDISCUSSED  
- **Crypto significance**: LOW â€” Standard distress signal. Thematically consistent
  with the "transmission" narrative but unlikely to be cryptographically operative.

---

## D. PHYSICAL INSTALLATION

### D1. Compass rose deflected by lodestone
- **What**: A compass rose engraved on one granite slab would normally point to
  magnetic north, but a large lodestone nearby deflects the compass needle.
  The compass is "forced to point West South West" per one observer, though
  the north pointer actually points "slightly" different than expected.
  Community analysis suggests the compass needle points ~15-30Â° N of E (ENE),
  which aligns with EASTNORTHEAST in K4.
- **Sanborn's response**: CLAIMED INTENTIONAL (this is the core of the installation)
- **Classification**: CLAIMED INTENTIONAL
- **Crypto significance**: [HYPOTHESIS] It could be a calibration device pointing to
  EASTNORTHEAST, but reports of the direction it indicates disagree (see What above), and
  the link is conjecture, not established.

### D2. K2 coordinates point ~150-174 ft SE of sculpture
- **What**: 38Â°57'6.5"N 77Â°8'44"W points not to Kryptos itself but to a spot
  approximately 150-174 feet southeast, in another courtyard. Elonka saw a
  manhole cover at approximately that location.
- **Sanborn's response**: EVASIVE â€” "It's buried out there somewhere" is the
  K2 plaintext. Sanborn has never confirmed what (if anything) is at the coordinates.
- **Classification**: EVASIVE/CAGEY
- **Crypto significance**: MEDIUM â€” The coordinates provide numeric key material
  [38,57,6,5,77,8,44]. The physical location (manhole = "underground") ties to
  K2: "transmitted underground to an unknown location."

### D3. Circular pool with murky water
- **What**: A round pool at the base of the sculpture with a built-in fountain/pump
  forcing water in circular motion. Water was too murky to see into.
- **Sanborn's response**: Part of the installation design
- **Classification**: CLAIMED INTENTIONAL (as art)
- **Crypto significance**: LOW directly, but thematically: circular motion = rotation,
  murky = hidden/invisible, underground pump = "transmitted underground"

### D4. Light/shadow effects through letter cutouts
- **What**: Elonka observed that afternoon sunlight creates letter-shaped light
  patterns on the white rock nearby. More surprisingly, reflected light from the
  NHB windows created letters rippling across surfaces from BEHIND the sculpture.
- **Sanborn's response**: Part of the installation concept ("between subtle shading
  and the absence of light")
- **Classification**: CLAIMED INTENTIONAL (Sanborn's entire artistic theme)
- **Crypto significance**: LOW for cipher mechanics, but HIGH for thematic coherence.
  "Making the invisible visible" â€” the message reveals itself through physical
  interaction with the environment, just as the cipher reveals itself through
  interaction with the correct key.

---

## E. STATISTICAL ANOMALIES (Bean 2021)

Source: Bean, R. "Cryptodiagnosis of Kryptos K4", HistoCrypt 2021. `reference/03_Bean_HistoCrypt2021.pdf`

### E0a. Stehle observation (DIAWINFBN constant-difference property)
- **What**: The 9-character segment DIAWINFBN at carved positions 55–63 has the property
  that each pair of letters 4 positions apart differs by exactly 5 (mod 26):
  I−D=5, N−I=5, F−A=5, B−W=5, N−I=5. First noted by Stehle (2000).
- **Source**: Bean 2021 Section 2.3, citing Stehle (2000) on sci.crypt
- **Classification**: UNDISCUSSED by Sanborn
- **Null, recomputed 2026-08-25** (200,000 trials, uniform null, repro
  `scripts/crib_analysis/e_crib_34_stehle_null.py`): the honest search is
  "does a run of >= 5 equal lag-L differences occur anywhere, for any lag",
  because lag 4 and positions 55-63 were both found by inspection rather than
  pre-registered. P = **1/205** for lags 1-30 and 1/234 for lags 1-24. At the
  single pre-specified lag 4 it would be 1/5,714, but that conditioning is not
  available after the fact. A previously cited figure of p ~ 1/642 was
  generous by roughly 3x. Treat as a real pattern with weak evidential weight.
- **Crypto significance**: MEDIUM-HIGH — Could indicate:
  (a) A key offset of 5 operating at interval 4 in this segment
  (b) Evidence for a Gromark-like key with particular step structure
  (c) An artifact of substitution cipher with structured key
  Bean noted it but considered it "harder to measure, explain or exploit."

### E0b. Minor differences (KRYPTOS-set letters stay close)
- **What**: Among the 24 known plaintext positions, the 10 where PT is in {K,R,Y,P,T,O,S}
  (the Kryptos keyword letters), the CT letters are very close in the standard alphabet:
  distances sum to 21, mean 2.1. Monte Carlo sampling: p ≈ 1/5,520.
  | PT | S T O R T S T R O K |
  | CT | R V Q P R S S P F K |
  | Δ  | 1 2 2 2 2 0 1 2 9 0 |
- **Source**: Materna (2020) first noted; Bean 2021 Section 2.4 measured
- **Classification**: UNDISCUSSED by Sanborn
- **Crypto significance**: VERY HIGH — Implies the cipher alphabet is "near" the standard
  A-Z alphabet, perhaps based on a keyword. Consistent with a keyword-mixed cipher alphabet
  where the keyword starts with or contains KRYPTOS letters. **Bean argues this strongly
  implies one-to-one substitution with no transposition.**

### E0c. Repeated-plaintext-letter cipher distances
- **What**: For each repeated PT letter (A,C,E,L,N,O,R,S,T), the corresponding CT letters
  are measured for pairwise distance. 13 values, mean 3.6, and 10/13 are less than 5.
  Monte Carlo: p ≈ 1/240 (mean ≤ 3.6), p ≈ 1/310 (≥ 10 values < 5).
- **Source**: Bean 2021 Section 2.4, Table 3
- **Classification**: UNDISCUSSED by Sanborn
- **Crypto significance**: HIGH — Further evidence for one-to-one substitution. If a
  transposition scrambled positions, these distances would be random. Bean: "strongly suggest
  that 'one-to-one' encryption of single letters to single letters is occurring."

### E0d. Reversed-KA alphabet mod-5 pattern
- **What**: Number PT letters 0-25 (standard alphabet), CT letters 0-25 from the
  **reversed Kryptos alphabet**. Then (cipher − plain) mod 26 gives 13 of 24 values
  as multiples of 5 (direction per Bean's `external/bean_k4testing/k4-five.c`; the
  reverse direction is a different count). Monte Carlo: p ≈ 1/1,470.
  Equivalent form: (KA(C) + AZ(P)) mod 26 is a multiple of 5, a Beaufort-type sum,
  because KArev(x) = 25 − KA(x).
- **Source**: Bean 2021 Section 2.4, footnote 2
- **Classification**: UNDISCUSSED by Sanborn
- **Crypto significance**: MEDIUM-HIGH — Suggests a connection between:
  (a) The Kryptos alphabet (reversed)
  (b) Base-5 or mod-5 arithmetic (cf. Berlin Clock uses base 5)
  (c) Possibly 5×5 Polybius squares (Bean speculated "conjugated matrix bifid" but found nothing)
- **Null, recomputed 2026-10-07** (repro `scripts/audit/audit_width7_doubles_lag7_e0d.py`,
  10M shuffles, cross-checked against Bean's C code at 2×10⁸): fixed cell p = 6.8e-4. The
  alphabet, operation and modulus were chosen by inspection, so the honest figure is the
  family-wise one: 5.0e-3 over 48 alphabet/op choices at mod 5, 0.012 over moduli 2-13,
  0.031 over every residue. 12 of 4,320 cells are at least as extreme as Bean's. The 13
  hits include the Bean-equality pair (27, 65) twice; counted once, 12/23 gives p = 1.8e-3.
  **Exploratory only.** Audit: `docs/audits/width7_doubles_lag7_e0d_2026_10_07.md`.

### E0e. Width-21 repeated vertical bigrams
- **What**: Writing K4 at width 21 gives 11 repeated vertical bigrams out of 76.
  Expected for random permutations: ~1/6,750. Expected for English text at width 21: ~9.7.
  The repeated bigrams are: AZ BS IT LS LW PK QZ SN WA ZT KK.
- **Source**: Hannon (2010), LaTurner (2016), Kirchner (2003); measured by Bean 2021 Section 2.1
- **Classification**: UNDISCUSSED by Sanborn
- **Crypto significance**: VERY HIGH — This is the signature property of K4. Consistent
  with Gromark cipher (base-2, length-5 primer → period-21 key structure), where ~1 in 10
  ciphertexts show this property. The width-21 structure has been extensively studied but
  never fully explained.
- **Overlap with the width-7 doubles (2026-10-07):** two of the 11 pairs, QZ at (25, 26)
  and ZT at (46, 47), are produced by the doubles QQ (25), ZZ (46) and TT (67) lying
  exactly 21 apart. Five of K4's six doubles start at a position ≡ 4 (mod 7), and with 9
  lag-7 letter repeats this gives a joint width-7 pattern with family-wise p = 2.0e-4 over
  widths 2-48 under the shuffle null (6.5e-4 with a broader grid-feature family). That
  pattern and this one share letters and are not independent evidence. No period-7
  substitution, with any alphabets, fits the cribs at the carved positions. See
  `docs/audits/width7_doubles_lag7_e0d_2026_10_07.md`.

---

## F. CROSS-CUTTING PATTERNS

### F1. Collected misspelling substitutions
| Source    | Correct | On sculpture | Changed letter(s) | Status |
|-----------|---------|-------------|-------------------|--------|
| K1 (key)  | PALIMPSEST | PALIMPCEST | S→C (pos 7 of keyword) | DELIBERATE |
| K1 (pt)   | ILLUSION | IQLUSION | L→Q (pos 2 of word) | DELIBERATE |
| K2 (ct→pt)| UNDERGROUND | UNDERGRUUND | O→U (pos 10 of word) | **NOT a misspelling** — cipher error R→E, corrected on Antipodes |
| K3 (pt)   | DESPERATELY | DESPARATLY | E→A (pos 5), E→ø (pos 8) | UNCLEAR (Sanborn reportedly declined to answer) |
| Morse     | DIGITAL | DIGETAL | I→E (pos 4 of word) | DELIBERATE (Sanborn implied) |
| Morse     | INTERPRETATION | INTERPRETATIU | ON→U (end of word) | DELIBERATE? Logic unclear. Transcription disputed (INTERPRETATIT in some sources). Triplet-phase reading (raw-mark net −3 "re-lock" with DIGETAL) tested NULL 2026-08-26: convention-dependent (2/4 cells re-lock ≈ chance) and padding-e placement shows no triplet registration (exact p=0.93) — `results/e04_k0_markstream_relock.json` |

**Note on "EQUAL" anagram**: Community (Nina) noted wrong letters Q, U, A, E, L = "EQUAL".
However, the U comes from UNDERGRUUND which is NOT a deliberate misspelling (corrected on
Antipodes). Without it, the confirmed substituted letters are Q, A, E (from cipher-side) and
E, U (from Morse-side). The "EQUAL" anagram is therefore INVALID.

### F2. Character counts
- Cipher side: 869 (865 letters + 4 question marks)
- Tableau side: 867 (including extra L)
- Cipher - Tableau = 2 (or 1 if you exclude the extra L)
- K4 ciphertext: 97 characters
- Morse code: ~81 letters + 25 extra E's = ~106 characters
- 97 = 4 Ã— 24 + 1 (one remainder after four 24-char blocks)

### F3. The number 24 everywhere
- Weltzeituhr: 24 facets
- 24 known plaintext positions in K4 (13 from EASTNORTHEAST + 11 from BERLINCLOCK)
- K4 block structure: 4 blocks of 24 + 1 remainder
- Hours in a day: 24
- Vigenère tableau rows: 26. The KRYPTOS alphabet `KRYPTOSABCDEFGHIJLMNQUVWXZ` contains all 26 letters in non-standard order (keyword “KRYPTOS” placed first, remaining letters in alphabetical order). No letters are missing.

---

## G. ASSESSMENT: WHAT'S OPERATIVE?

### Tier 1: Almost certainly cryptographically operative
- **A1** (LAYER TWO): [HYPOTHESIS] We read it as an instruction for layered encipherment;
  Sanborn has not said so. The corrected K2 ending is confirmed; its meaning is not.
- **D1** (Compass/lodestone): Reports of the direction the compass indicates disagree;
  any link to EASTNORTHEAST is conjecture.
- **C5** (T IS YOUR POSITION): Operational instruction from Scheidt's world.
  *(A5/YAR downgraded to Tier 2 on 2026-04-03 — see below)*

### Tier 2: Probably operative (Sanborn evasive = likely intentional)
- **A5** (YAR superscript): Physical displacement confirmed (Elonka rubbings 2002). Sanborn reportedly said "important." Downgraded from Tier 1 (2026-04-03 audit): 50 scripts zero cipher signal; hand-jigsaw fabrication makes baseline displacement expected; no full-sculpture baseline survey; quote provenance weak. Likely structural signpost, not direct key material. See `reports/yar_anomaly_audit_2026_04_03.md`.
- ~~**A3** (UNDERGRUUND)~~: removed from this tier 2026-09-29. It is an error made while
  cutting the copper, not intentional, so it is not operative.
- **A4** (DESPARATLY): Sanborn's REFUSAL to answer is the loudest signal.
- **B1** (Extra L / HILL): Creates a cipher name on the tableau. Same line as YAR.
- **C1/C2** (Extra E's / DIGETAL): 26 E's = alphabet-sized set of markers.
- **C3** (RQ/YA): Connects to YAR and Morse prosigns.

### Tier 3: Possibly operative (thematic but hard to test)
- **A2** (IQLUSION): Confirmed intentional but may be K1-specific, not K4.
- **C4** (Morse palindromes): Reinforces reversal theme.
- **D2** (Coordinates): Numeric key material already tested as MFGFZIS mask.
- **E1** (EQUAL anagram): Clever observation but no clear cipher mechanism.

### Tier 4: Probably not directly operative for K4
- **B2** (Flipped tableau): Affects K1-K3 only.
- **D3** (Pool): Artistic, not cryptographic.
- **D4** (Light effects): Beautiful but atmospheric.

---

## H. IMPLICATIONS FOR OUR CIPHER SEARCH

### H1. YAR as position marker
If YAR marks the K3â†’K4 transition, and Y=24 (A=0), A=0, R=17:
- Y=24: Could this be the BLOCK SIZE? (We already use 24.)
- A=0: Starting offset?
- R=17: Rotation value? Facet number?
Test: base rotation = 17 in our progressive model.

### H2. HILL cipher component (from extra L)
If K4 uses a Hill cipher layer (matrix multiplication), this would:
- Explain why all periodic-key models plateau (Hill is not periodic)
- Be consistent with "LAYER TWO" (Layer 1 = transposition, Layer 2 = Hill)
- Require a 2Ã—2 or 3Ã—3 key matrix (4 or 9 unknown values)
- Be testable: Hill cipher + known plaintext â†’ solvable system of equations
[Status: Hill 2x2 and 3x3 with the carved letters lined up directly with the plaintext are
algebraically impossible (docs/elimination_tiers.md Tier 1). A Hill layer combined with a
transposition is not covered by that proof.]

### H3. DESPARATLY as positional clue
The letters removed/changed from DESPERATELY:
- Position 5: Eâ†’A
- Position 8: E removed (DESPARATLY has 10 chars, DESPERATELY has 11)
Could 5 and 8 be: Vimark period? Block offset? Primer values?

### H4. "You could not make any mistake with 1,800 letters"
[RETRACTED READING 2026-09-29] This section once read the quote as "nothing on the
sculpture is a mistake; every anomaly is a design choice". That reading is wrong:
UNDERGRUUND and IDBYROWS are errors, not intentional
(`docs/audits/kryptos_text_integrity_audit_2026_09_29.md`). The quote, given when Sanborn
was asked about the letter-cutting process, concerns mistakes in cutting that could not be
repaired; it is not evidence that every anomaly is deliberate.

---

## I. NARRATIVE ANOMALY ALLOCATION (confirmed 2026-02-20)

### Consumed by narrative (plaintext/keyword clues — NOT available for K4 method):
- K0 stray E's -> PALIMPSEST (conceptual recognition of sculpture form)
- K0 "cut" letters (I->E, O->T, L->Q) + missing WHA -> ABSCISSA ("cut off")
- Lodestone/compass -> EASTNORTHEAST (K4 crib, physical direction)
- K2 plaintext theme (Berlin Tunnel / Operation Gold) -> BERLIN (K4 crib)
- K2 "LAYER TWO" -> K3 method

### Remaining for K4 METHOD (unresolved):
- YAR superscript (Y=24, A=0, R=17) -- K3/K4 boundary marker or auth trigraph
- Extra L -> HILL on tableau (same line as YAR) -- Hill cipher ELIMINATED (E-S-151)
- "T IS YOUR POSITION" (T=19) -- COMSEC position indicator / DRYAD set letter (HIGH confidence)
- DESPARATLY (E->A pos 5, missing E pos 8) -- Sanborn REFUSED to answer
- RQ at Morse end (R=17, Q=16) -- radio prosign, truncated CQ (HIGH confidence)
- "?" between K3/K4 -- BT break prosign (MEDIUM-HIGH)
- 26 extra E's -- structural markers?
- **Frame 1 (Hill cipher) ELIMINATED** -> YART not Hill matrix parameters
- **Frame 2 (physical/procedural) SURVIVES** -> "not a math solution", coding charts
