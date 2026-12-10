> **Current correction — 2026-12-02:** FRAC-35/55 cannot support their old universal/gap-closure conclusions. The blanket E-FRAC-21 fractionation exclusion and unbounded autokey/columnar registry claims are retired. See [applied evidence corrections](audits/k4_evidence_corrections_20261202.md), including 34 recorded rejected proposals and the explicit campaign correction overlay. Historical rows below are preserved; read them together with these corrections. CryptoLab E1 independently reports coverage of FRAC-55’s specific scope, but remains UNATTESTED.

# Elimination Confidence Tiers

> ## ⚠ RETRACTION BANNER — 2026-08-24 — BEAN FRAME ERROR
>
> **A systemic defect invalidates a set of the transposition-bearing eliminations
> recorded in this document. Do not cite the affected rows as proof.**
>
> The frozen `BEAN_EQ` / `BEAN_INEQ` / `BEAN_LINEAR` sets are produced by
> `derive_bean_constraints(ct, crib_dict, ...)`, which reads `ct[p]` at each
> canonical crib position and pairs it with `crib_dict[p]`. They are therefore a
> property of **that pairing**. Any layer that MOVES crib coordinates
> (transposition, route, permutation, grille, renumbering mask) means the implied
> keystream comes from a different CT/PT pairing, so applying the frozen sets is a
> frame error and every resulting "Bean failure" is a **false rejection**.
>
> **21 scripts confirmed** after adversarial review; **18 were recorded as
> exhausted** and have been reopened in `exhaustion_log.json`.
>
> Specifically retracted here:
>
> | Claim | Status |
> |---|---|
> | **E-FRAC-35 universal period proof** (rows 24, 205; Weltzeituhr row 133) | **RETIRED.** Falsified by constructive counterexample. `inv_perm` is free, so period 2 admits **267** valid key pairs (e.g. key `(0,1)`). The derived `BEAN_SURVIVING = {8,13,16,19,20,23,24,26}` doctrine falls with it, along with the pruning it imposed on at least six downstream campaigns. |
> | **E-FRAC-26/27 widths 5 & 7 "ZERO Bean passes"** (rows 8, 83, 84) | **DISPUTED.** The gate rejects configurations that provably recover all 24 cribs; it admitted 0/120 and 0/5040 orderings, so nothing was tested. Survives only for inner periods dividing 38, i.e. {1, 2, 19}. |
> | **C-BEAN-01 / w4,6,8,9 columnar + additive** (rows 95, 96) | **DISPUTED.** `f_final_checklist_c1_c2` scanned **0** offsets; `f_archive_col_notation_v1` w4 gives **72/72 PASS** when Bean is re-derived, against a recorded 0/72. |
> | **AMSCO/Nihilist/Swapped w8-13** (row 92) | **REWORDED, conclusion UPHELD.** The "ZERO Bean passes / structurally Bean-incompatible" wording is vacuous (frozen Bean applied in the transposed frame) and is retired. The elimination stands on the attainable-crib ceiling instead: 16/24 at periods 8-10, 23/24 at period 24, reaching 24 only at p=25/26. Verified over 561,280 permutations; w8 exhaustive, w9-13 sampled 20k. See `scripts/audit/audit_sbp015_amsco_recheck.py`. |
> | **E-FRAC-52 three-layer** (rows 39, 108) | **DISPUTED.** Only 1.32% of its own declared model space was evaluated. |
> | **E-FRAC-53 mono inner** (rows 45, 109) | **PARTIAL.** p10-p12 retracted (943 genuine solutions recorded as zero); **the p3-p7 core survives and is strengthened**. |
> | **E-FRAC-55 Bean-surviving period gap** (row 123) | **DISPUTED.** Its Phase-1 gate discarded 95.8% of orderings. |
>
> **Transfer conditions.** `BEAN_EQ` (k[27]==k[65], gap 38 = 2x19) transfers across
> a transposition **iff the inner period divides 38**. `BEAN_INEQ` and
> `BEAN_LINEAR` **do not transfer at all**.
>
> **Unaffected and standing:** E-FRAC-46 (double columnar), E-FRAC-47 (Myszkowski),
> `f_sub_columnar_pilot` (the peel order that got the frame right), and all
> score-based results that never gate on the frozen sets.
>
> Standing guard: `scripts/audit/audit_bean_frame_static.py` (a screen, 94% recall,
> blind to the no-CT-read variant). Retraction evidence:
> `scripts/audit/audit_bean_equality_frame_transfer.py`.

> ## Correction block 2026-09-29 (prior-work audit)
>
> See `docs/audits/kryptos_text_integrity_audit_2026_09_29.md` for evidence. Affected rows are annotated inline.
>
> | Claim | Status |
> |---|---|
> | **Gromark / Vimark ELIMINATED** (Tier 2 rows "Gromark / Vimark" and "Additive mask + Vimark p=5") | **PARTIAL.** "Vimark is periodic" is false and E-FRAC-35 is retracted. What stands: ACA-standard Gromark (straight plain alphabet) is impossible under direct alignment for key values in 0..10 [DERIVED FACT: CT P encrypts PT R at 27 and PT C at 72, forcing k72 - k27 = 15 or -11]; the JTS linear-algebra result for fixed-alphabet Vimark under columnar and strip transpositions stands within its own scope. Gromark with keyed alphabets on both sides is open in the repo record. *[INTERNAL RESULT 2026-11-30, `e_crib_74`, `docs/audits/gromark_generalized_exact_2026_11_30.md`]: over 729 generalized rules (36.2M primers, direct frame) 9,884 primers fit SOME pair of free alphabets; none fits a keyword-built pair with one side from the thematic pool (which holds AZ and KA) and the other from 1.55M keyword alphabets; none fits one shared alphabet on both sides, over all 26!. Gromark remains open only with two different alphabets outside those pools.* |
> | **E-TABLEAU-20 "K3-method" keywords** (rows citing E-TABLEAU-20) | **MISLABELLED.** K3 is an unkeyed double rotation with no substitution, PT[i] = CT[(191 + 192*i) mod 337], not "Columnar(7, KRYPTOS) then Vigenere(PALIMPSEST)". E-TABLEAU-20 tested width-8/13 columnar with specific keywords at periods 8 and 13; its period choice came from the retracted E-FRAC-35 and its Bean gate is flagged by `audit_bean_frame_static.py`. |
> | **Running key from K1-K3 texts** (Tier 2 row "Running Key (K1-K3 as keystream)") | **CONCLUSION STANDS, EVIDENCE REPLACED.** 57 scripts embed invented K1-K3 texts that diverge from the real ones after 20-60 letters (guard: `scripts/audit/audit_kryptos_text_integrity.py`). The null was re-derived on verified texts on 2026-09-29 (best 8/24, matched-null level); the scripts were imported 2026-11-30 as `e_crib_75` (`docs/audits/sculpture_running_key_verified_2026_11_30.md`), which reproduces that session exactly. |

**CRITICAL FRAMING:** Every exhaustive-search elimination in this project was conducted under the assumption of **direct positional correspondence** — meaning CT position N maps to PT position N with no transposition. The primary hypothesis (H1) is that a transposition layer exists, which means **the substitution families below have NOT been tested in their correct context as one layer of a multi-layer system.** Multi-layer testing was completed across 250+ experiments (see `reports/final_synthesis.md`).

**FRAC AGENT STATUS (2026-02-21, FINAL):** The FRAC agent has completed 55 experiments (E-FRAC-01 through E-FRAC-55). Mandate COMPLETE + running key gap closure + English key detection + three-layer model + mono inner layer + mono running key underdetermination + Bean-surviving period gap closed. Key results that affect this document:
- ALL fractionation families structurally eliminated (E-FRAC-21) — proofs hold WITH OR WITHOUT transposition
- **Columnar widths 5-15 + periodic substitution: ALL ELIMINATED at discriminating periods**
  - Width-5, Width-7: Bean-ELIMINATED (ZERO orderings pass Bean equality, E-FRAC-26/27)
  - Width-6: exhaustive, best 13/24, corrected p=0.485 = NOISE (E-FRAC-29)
  - Width-8: exhaustive, best 13/24, UNDERPERFORMS random (expected ≥14, E-FRAC-29)
  - Width-9: exhaustive, best 14/24, UNDERPERFORMS random (expected ≥15, E-FRAC-12)
  - Widths 10-15: sampled (100K each), all max 14/24, all underperform random (E-FRAC-30)
- **Simple transposition families ALL ELIMINATED at discriminating periods** (E-FRAC-32):
  - Cyclic shifts (96), reverse (1), affine (9,215), block reversal (47), rail fence (19), single swaps (4,656): ALL NOISE
  - Best score 13/24 from 14,035 permutations — BELOW random baseline (14/24)
- Bean constraint NOT informative for transposition identification (E-FRAC-31)
- SA key optimization on Bean-passing orderings: underdetermination artifact at period 12-13 (E-FRAC-28)
- "Bimodal fingerprint" pre-filter is likely a statistical artifact (E-FRAC-11) — agents should NOT rely on it
- K4's IC, lag-7 autocorrelation, and DFT k=9 peak are NOT statistically significant (E-FRAC-13/14)
- Beaufort key entropy signal RETRACTED — was a selection effect (E-FRAC-16→23→24→25)
- Crib positions validated as correct (E-FRAC-18)
- Multi-objective oracle for JTS: quadgram gap of 0.93/char between false positives and English (E-FRAC-34)
- Recommended JTS thresholds: crib=24 + Bean + quadgram > -5.0 + IC > 0.055 + word ≥6 chars
- **Bean impossibility proof (E-FRAC-35):** ALL periods 2-12, 14, 15, 17, 18, 21, 22, 25 eliminated for ANY transposition + periodic key. Only 8 of 25 periods (2-26) survive: {8, 13, 16, 19, 20, 23, 24, 26}. This is a UNIVERSAL PROOF holding for all 97! permutations.
- **Bean-surviving period validation (E-FRAC-36):** Hill-climbing at periods 8 and 13 (first two Bean-surviving periods) with Bean as HARD constraint. 175 false 24/24+Bean solutions found; ALL have quadgram < -5.0/char (best: -6.171). Multi-objective oracle discriminates at Bean-surviving periods too.
- **Autokey structural elimination (E-FRAC-37) — RESCOPED 2026-08-25:** Autokey (PT/CT × Vig/Beau) + arbitrary transposition cannot reach 24/24 **for primer length ≤ 25**. [RESCOPED 2026-08-25, e_crib_35_autokey_peel_correction] The original result covered only the substitution-outer peel. In the transposition-outer peel, CT = Transpose(Autokey(PT)), PT[q] depends only on primer[q mod m] and the crib problem separates exactly. Measured: CT-autokey max 7/24 over 75 transpositions (STRONGER than the registered 21/24, elimination holds). PT-autokey max 23/24 for primer <= 25 (elimination holds) but 24/24 AT PRIMER 26, where 26 free letters face 24 cribs in 23 residue classes. So 'cannot reach 24/24' is FALSE at primer 26 and the permanent classification is rescoped to primer <= 25. The primer-26 case is UNDERDETERMINED, not a lead. The figure 'PT-autokey max=16/24' was wrong.
- **Comprehensive key model Bean analysis (E-FRAC-38):** Progressive key BEAN-ELIMINATED (δ∈{0,13} only). Quadratic key BEAN-ELIMINATED (0/676 survive full Bean). Fibonacci key BEAN-ELIMINATED (0/676 survive). Running key is the only structured model surviving Bean constraints under additive-key assumptions (Level A).
- **Running key + structured columnar: ELIMINATED for known reference texts** (E-FRAC-49)
  - Widths 6, 8, 9 exhaustive: 16,597 Bean-passing configs × 7 texts × 3 variants, 8.4B checks, ZERO matches
- **Running key + ALL structured families: ELIMINATED for known reference texts** (E-FRAC-50)
  - Identity, cyclic, affine, rail fence, block reversal, double columnar: 17,306 Bean-passing configs × 7 texts × 3 variants, 8.8B checks, ZERO matches
  - Reverse and rail fence: Bean-INCOMPATIBLE (zero passes)
  - Combined with E-FRAC-12/29/30 (periodic keys): ALL structured transposition families eliminated with BOTH periodic and running key models from known texts
- **Running key from unknown English text + columnar: ELIMINATED** (E-FRAC-51)
  - 16,597 Bean-passing columnar configs × 3 variants scored for English-like key fragments
  - Best quadgram: -4.151/char, English 5th percentile: -3.551/char, gap: 0.6/char
  - ZERO configs produce English-like key fragments (0/16,597)
  - Extends E-FRAC-49/50 from 7 specific texts to ANY unknown English running key
- **Three-layer model Sub+Trans+Sub: ELIMINATED for columnar widths 6,8,9 + periods 1-12** (E-FRAC-52)
  - Model: CT=Enc₂(σ(Enc₁(PT,K1)),K2) with effective key K_eff[j]=K1[j%p1]+K2[inv(j)%p2] (non-periodic)
  - Bypasses E-FRAC-35's Bean impossibility proof (which only covers single periodic keys)
  - 17,124 Bean-eq configs × 143 period pairs × 2 c-types = 1.53M consistency checks
  - ZERO candidates at p1*p2 ≤ 50; 74 candidates only at p1*p2 ≥ 132, all gibberish (best Q=-5.87/char)
  - p1=1 (key-after-transposition) and p2=1 (single-key): both zero candidates
- **Mono+Trans+Periodic: ELIMINATED for columnar widths 6,8,9 + periods 3-12** (E-FRAC-53)
  - Monoalphabetic inner layer auto-satisfies 9 of 21 Bean-ineq pairs (different-letter)
  - Makes periods 3-7 potentially Bean-viable (bypasses E-FRAC-35's proof!)
  - But ZERO candidates at periods 3-7: bipartite consistency (13 letters + p residues, 24 eqns) too stringent
  - 34 candidates only at period 12 (underdetermined), all gibberish (best Q=-6.33)
- **Mono+Trans+Running key: UNDERDETERMINED** (E-FRAC-54)
  - 13 mono DOF (one shift per known PT letter) provide ~2.5/char quadgram improvement
  - ALL columnar configs AND random perms produce English-range key fragments when mono-optimized
  - E-FRAC-51's elimination (no mono) does NOT extend to the mono case
  - Fragment analysis CANNOT distinguish real English running keys from gibberish when mono present
- Full meta-analysis: `reports/frac_statistical_meta_analysis.md`

Read these tiers carefully before deciding what is and isn't worth testing.

---

## Tier 1: Mathematical Proofs (Level A — proven within stated assumptions)

These are algebraic proofs, not search results. They are permanently valid unless the crib positions or ciphertext transcription are wrong. **Do not re-test these under their stated conditions.**

**Assumptions (apply to ALL Tier 1 results):**
1. The ciphertext transcription is correct (97 characters as in `constants.py`)
2. The crib positions are correct (0-indexed: ENE at 21-33, BCL at 63-73)
3. **Direct positional crib mapping**: the 24 crib letters sit at positions 21–33 and 63–73 of the *carved* CT exactly as they appear on the sculpture. Any mechanism that rearranges or remaps the carved CT *before* the analyzed cipher layers (an outer transposition, a position-dependent selector, or a physical-overlay remap) breaks the Bean inequality derivation and invalidates every Bean-based Tier 1 row below.
4. **The analyzed cipher class uses an additive key model** — i.e., CT[i] = f(PT[i], K[i]) mod 26 for some fixed function f (Vigenère, Beaufort, or Variant Beaufort). If K4 uses a non-additive cipher (lookup table, physical overlay, grid-based system, or any mechanism where Bean's keystream derivation does not apply), ALL Bean-based eliminations are invalidated.

**Scope of "source-independent" wording in the rows below.** Several rows use the phrase *"running-key-source-independent"* (previously written *"SOURCE-INDEPENDENT"* — rewritten 2026-04-09 to close AUDIT-1 in `docs/methodological_audits.md`). That phrase means exactly **"independent of the choice of running-key source text, within the analyzed cipher class"**. It does **not** mean:
- independent of the direct-positional crib mapping (assumption 3 above),
- or independent of whether an outer layer precedes the analyzed layers,
- or universal impossibility across all composed ciphers.
A claim of running-key-source-independence at widths {w} therefore eliminates *"running-key + columnar(w) + Vig/Beau/VarBeau on the carved CT under direct positional crib mapping"*, and nothing broader.

| Proof | What It Actually Eliminates | Conditions |
|-------|----------------------------|------------|
| Multi-layer proof (CT has 2 E's, PT needs 3) | All pure transposition-only ciphers (no substitution) | Requires CT and crib letters to be correct |
| Periodic polyalphabetic impossibility | All periodic substitution ciphers (period ≤26) under Vigenère, Beaufort, or Variant Beaufort with direct positional correspondence | Requires CT, cribs, AND direct correspondence |
| Hill 2×2 / 3×3 impossibility | Hill cipher with direct positional correspondence | Requires CT, cribs, AND direct correspondence |
| Vimark p=5 algebraic incompatibility | Vimark p=5 with direct positional correspondence | Requires CT, cribs, AND direct correspondence |
| Columnar width-5 Bean impossibility | Width-5 columnar transposition + any periodic substitution (all 120 orderings × all variants: ZERO Bean passes) | Requires Bean constraint (k[27]=k[65]) and CT correctness |
| Columnar width-7 Bean impossibility | Width-7 columnar transposition + any periodic substitution (all 5,040 orderings × all variants: ZERO Bean passes) | Requires Bean constraint (k[27]=k[65]) and CT correctness |
| Columnar width-6 exhaustive crib scoring | Width-6 columnar + periodic sub: exhaustive 720 orderings, max 13/24, corrected p=0.485 (NOISE) | Requires cribs and CT correctness (E-FRAC-29) |
| Columnar width-8 exhaustive crib scoring | Width-8 columnar + periodic sub: exhaustive 40,320 orderings, max 13/24, UNDERPERFORMS random (expected ≥14) | Requires cribs and CT correctness (E-FRAC-29) |
| Columnar width-9 exhaustive crib scoring | Width-9 columnar + periodic sub: exhaustive 362,880 orderings, max 14/24, UNDERPERFORMS random (expected ≥15) | Requires cribs and CT correctness (E-FRAC-12) |
| Columnar widths 10-15 sampled crib scoring | Widths 10-15 columnar + periodic sub: 100K samples each, all max 14/24, ALL underperform random (expected 15+) | Requires cribs and CT correctness (E-FRAC-30) |
| Simple transposition families | Cyclic shifts, reverse, affine, block reversal, rail fence, single swaps + periodic sub: 14,035 perms, max 13/24, BELOW random (14/24) | Requires cribs and CT correctness (E-FRAC-32) |
| **Double columnar (Bean-compatible widths)** | **9 width pairs (w6×w6, w6×w8, w8×w6, w6×w9, w9×w6, w8×w8, w8×w9, w9×w8, w9×w9) + periodic sub: 2,958,400 compositions, max 15/24, matches random. Prior test w9×w7 was flawed (w7 Bean-incompatible).** | **Requires cribs and CT correctness (E-FRAC-46)** |
| **Myszkowski transposition (widths 5-13)** | **226,390 unique permutations (exhaustive at w5-7, sampled at w8-13) + periodic sub: max 15/24, matches random. Tie structure provides no advantage over standard columnar.** | **Requires cribs and CT correctness (E-FRAC-47)** |
| **AMSCO/Nihilist/Swapped columnar (widths 8-13)** | **361,280 permutations (w8 exhaustive, w9-13 sampled 10K each × 4 variants): max 14/24, matches random. ZERO Bean passes (0.0%) — structurally Bean-incompatible. Combined with E-S-22 (widths 5-8): ALL widths 5-13 ELIMINATED.** | **Requires cribs and CT correctness (E-FRAC-48)** |
| **ANY transposition + periodic key (p=2-12,14,15,17,18,21,22,25)** | **PROOF: Bean inequalities structurally violated at these periods for ALL 97! permutations. Type 1: same-residue inequality. Type 2: Bean equality-inequality conflict.** | **Requires Bean constraint correctness (E-FRAC-35)** |
| **Columnar (w6/8/9) + periodic key at Bean-surviving periods (p=8,13,16)** | **17,124 Bean-eq configs × 3 periods × 3 variants = 154K checks. Period 8: max=14/24 = random. Periods 13/16: max=18/20 (underdetermination, random mean 13.4/16.3). ZERO 24/24 matches. Bean-surviving period gap CLOSED.** | **Requires cribs and CT correctness (E-FRAC-55)** |
| **Columnar (w6/8/9) + additive key (Vig/Beau/VarBeau) — running-key-source-independent within the analyzed class** | **Under the full 242-inequality Bean constraint, ZERO of 403,920 column orderings × {Vig, Beau, VarBeau} = 1,211,760 (ordering, variant) pairs admit a Bean-consistent keystream on the carved 97-char CT under direct positional crib mapping. 17,124 orderings pass Bean equality alone but every one violates at least one of the 242 variant-independent inequalities. Because the Bean pre-filter empties before any running-key scan occurs, the elimination holds for every running-key source text regardless of length or content — within this exact cipher class and under the assumptions stated above. Strict upgrade of E-FRAC-49 (which tested 7 specific texts under the old 21-ineq Bean). Independently re-verified 2026-04-09 from a fresh interpreter with from-scratch columnar inverse and Bean check. **Does NOT eliminate: composed ciphers where an outer layer precedes the columnar step, non-additive keystreams, or cipher classes that break the direct positional crib mapping.** See AUDIT-1 (now closed, 2026-04-09) in `docs/methodological_audits.md` for the scope history.** | **Requires cribs, CT correctness, direct positional crib mapping, and full 242-inequality BEAN_INEQ constant. Certificate: docs/exhaustion_certificate_2026_04_08.md §4-5; campaign: scripts/campaigns/f_final_checklist_c1_c2.py; result: results/f_final_checklist_c1_c2.json** |
| **Columnar (w4) + additive key (Vig/Beau/VarBeau) — running-key-source-independent within the analyzed class** | **Under the full 242-inequality Bean constraint, ZERO of 24 orderings × {Vig, Beau, VarBeau} = 72 (ordering, variant) pairs admit a Bean-consistent keystream on the carved CT under direct positional crib mapping. Closes w4 alongside w5, w6/8/9 (certificate §4-5), and w7 (Bean-eliminated). Discovered 2026-04-09 while operationalizing the archive-term "4, 8, 10, 26 = Col" under the new procedure policy (bin D3). Small enumeration: trivial fresh-process re-verification. **Does NOT eliminate composed ciphers with an outer layer preceding the columnar step, non-additive keystreams, or cipher classes that break the direct positional crib mapping.** | **Requires cribs, CT correctness, direct positional crib mapping, and full 242-inequality BEAN_INEQ constant. Campaign: scripts/campaigns/f_archive_col_notation_v1.py (if landed); ad-hoc re-verification also works (72 cases is trivially enumerable).** |
| **Progressive key (k[i]=k[0]+iδ) + ANY transposition** | **BEAN-ELIMINATED: 38δ ≡ 0 (mod 26) → δ ∈ {0,13}. δ=0 is mono (trivial). δ=13 ≈ period-2 (Bean-eliminated by E-FRAC-35).** | **Requires Bean constraint (E-FRAC-38)** |
| **Quadratic key (k[i]=ai²+bi+c) + ANY transposition** | **BEAN-ELIMINATED: 0/676 (a,b) pairs survive full Bean inequalities.** | **Requires Bean constraint (E-FRAC-38)** |
| **Fibonacci key + ANY transposition** | **BEAN-ELIMINATED: 0/676 seeds survive full Bean inequalities.** | **Requires Bean constraint (E-FRAC-38)** |
| **Autokey (PT/CT) + arbitrary transposition** | **STRUCTURAL, RESCOPED 2026-08-25: cannot reach 24/24 for primer ≤ 25. CT-autokey max 7/24 (both peels). PT-autokey max 23/24 at primer 25, but 24/24 at primer 26 in the transposition-outer peel — underdetermined, not a lead.** | **Requires cribs (E-FRAC-37 + e_crib_35)** |
| **Columnar (ANY width) + period-13 substitution** | **STRUCTURAL: P(all 11 mod-13 residues match) ≈ 2.5×10⁻¹⁶ per ordering. 61.5M configs across widths 2-48, ZERO hits. Width=period=13 proven algebraically impossible (backtracking: zero solutions).** | **Requires cribs and CT correctness (E-D13-COLUMNAR-ALL, 2026-03-11)** |
| **Null mask (any 24 positions) + periodic sub (p=1-23)** | **ALGEBRAIC PROOF: Consistency depends only on (n1,n2,n3) = null counts in 3 crib segments. All ~325 valid triples fail at periods 1-23. 550K random masks confirm. Only p=24-26 survive (underdetermined).** | **Requires cribs and CT correctness (E-NULLMASK-PERIODIC, 2026-03-11)** |
| **Null mask + periodic Beaufort (sliding crib window, p=1-8)** | **ADMISSIBILITY PROOF: All 44,400 (ene_start × bcl_start × period 1-8) CSPs formally UNSAT via `f_null_beaufort_exhaustive_v1.py` admissibility framework. Extends E-NULLMASK-PERIODIC to the sliding-crib-window framing (cribs not fixed at canonical positions). `phase2_verdict: formal_unsat`, `phase2_is_exact: true`.** | **Requires cribs and CT correctness (E-NULLMASK-BEAUFORT-ADMISSIBILITY, 2026-04-08). Certificate: `results/admissibility_elimination_v1/null_beaufort_phase2.json`** |
| **Autokey on 73-char column mask extract** | **46,170 configs (PT/CT × Vig/Beau/VBeau × AZ/KA × 9 keep-col variants), max 6/24 = NOISE. Different CT and shifted crib positions vs raw 97 — genuinely independent test.** | **Requires column mask and shifted crib positions (E-COLMASK-AUTOKEY, 2026-03-12)** |
| **MITM: columnar trans × periodic sub on 73-char extract** | **31.8M configs (w7-9 exhaustive × p1-13 × 3 variants × 2 key modes + rail fence + route ciphers). Best 18/24 at w9/p11 = NOISE (Monte Carlo: ~3.6 expected hits by chance in full search).** | **Requires column mask and shifted crib positions (E-COLMASK-MITM-TRANS-SUB, 2026-03-12)** |
| **Grid-coordinate-derived keys on 73-char extract** | **3,726 configs (150+ key functions from row/col), max 5/24. Affine fit key=a*col+b*row+c (17,576 combos): no pattern ≥20/24. Required keystream is completely irregular.** | **Requires 28×31 grid layout (E-COLMASK-GRID-COORD, 2026-03-12)** |
| **Native grid reading orders + periodic sub on 73-char extract** | **2,262 configs (10+ reading orders × p1-26 × 3 variants). Best 22/24 at p24 = underdetermined noise. All discriminating-period scores (p≤7) ≤ ~12/24.** | **Requires 28×31 grid and column mask (E-COLMASK-NATIVE-GRID-READING, 2026-03-12)** |
| **Three-layer Sub+Trans+Sub (columnar w6/8/9, periods 1-12)** | **Non-periodic effective key K_eff[j]=K1[j%p1]+K2[inv(j)%p2] bypasses E-FRAC-35 but: ZERO candidates at p1*p2≤50, 74 candidates only at p1*p2≥132 all gibberish (best Q=-5.87/char). p1=1 and p2=1 also zero candidates. Analytically extends: (a) non-columnar families have ≤448 Bean-passing configs vs 17K columnar, so FP count remains 0 at small products; (b) periods 13+ produce underdetermined gibberish (same as p1*p2≥132 result).** | **Requires cribs, Bean, CT correctness (E-FRAC-52)** |
| **Mono+Trans+Periodic (columnar w6/8/9, periods 3-12)** | **Monoalphabetic inner layer auto-satisfies 9/21 Bean-ineq pairs (different-letter pairs), making periods 3-7 potentially Bean-viable (bypasses E-FRAC-35). But ZERO candidates at periods 3-7 (bipartite consistency too stringent: 5-9 redundant constraints). 34 candidates only at period 12, all gibberish (best Q=-6.33). Analytically extends: periods 13+ have 0 redundant constraints → underdetermined, producing gibberish candidates filtered by quadgram threshold.** | **Requires cribs, Bean, CT correctness (E-FRAC-53)** |

**What could invalidate Tier 1:** Only if the 24 crib positions are wrong (off-by-one, wrong character mapping) or the CT transcription has an error. The wave1 report already caught one VKB error (position 74 was listed as K→K self-encryption; actual CT[74]=W). If one error existed, others could too. The cribs themselves come from Sanborn's public announcements and are highly trustworthy, but the exact 0-indexed position mapping has been a source of bugs.

---

## Tier 2: Exhaustive Search Under Direct Correspondence (confidence: ~95% for what they claim; ~0% for the multi-layer question)

These eliminations are solid FOR THEIR SPECIFIC MODEL: "Is K4 cipher family X applied directly to positions 0–96?" The answer is definitively no. But they tell us NOTHING about whether K4 is "transposition σ applied to cipher family X." That question is wide open.

**Do not re-test these as single-layer, direct-correspondence ciphers. DO test them as the substitution layer after candidate transpositions.**

| Family | Configs Tested | Max Score | Status as Single-Layer | Status After Transposition |
|--------|---------------|-----------|----------------------|--------------------------|
| Vigenère (periodic, all variants) | ~3 billion | 14/24 | ELIMINATED | **ELIMINATED — periodic key at ALL transpositions: p2-7 Bean-impossible (E-FRAC-35 proof), p8+ noise/underdetermined (E-FRAC-55). ALL structured transposition families exhaustively tested (FRAC/TRANS/JTS: columnar w5-15, simple families, double columnar, Myszkowski, AMSCO, strip, grid reads). OPEN only for running key model (non-periodic).** |
| Beaufort / Variant Beaufort | ~500 million | 14/24 | ELIMINATED | **ELIMINATED — same as Vigenère (E-FRAC-35 proof is variant-independent). OPEN only for running key model.** |
| Gromark / Vimark (p=4–7) | ~12 million | 14/24 | PARTIAL (see 2026-09-29 correction block) | *[2026-09-29: the reasoning below is not valid support; see the correction block.]* **ELIMINATED — Vimark is periodic/linear recurrence. E-FRAC-35 covers periods 2-7. JTS linear algebra (E-JTS-08/11) proves ZERO consistent Vimark primers for columnar AND strip transpositions at ALL periods 2-13. E-FRAC-38 eliminates Fibonacci/progressive/quadratic recurrence keys via Bean.** |
| Quagmire I/II/III/IV | ~2 million | 17/24 (artifact) | ELIMINATED | **ELIMINATED — Quagmire uses periodic keyed-alphabet lookup. E-FRAC-35 covers periodic keying at p2-7 for ANY polyalphabetic cipher. E-TABLEAU-21 tested KA/PAL/ABS keyed alphabets + columnar + running key: ZERO in English range. JTS E-JTS-13 tested Quagmire variants + structured transpositions.** |
| Bifid / Playfair / Four-Square / Two-Square | ~4.9 billion | 11/24 | ELIMINATED | **STRUCTURALLY ELIMINATED** (E-FRAC-21: parity + alphabet proofs hold with or without transposition) |
| Nihilist | ~4.9 billion | 11/24 | ELIMINATED | **ELIMINATED — Nihilist substitution is periodic polyalphabetic. E-FRAC-35 covers p2-7 for ANY transposition. Nihilist transposition tested at w8-13: 0% Bean pass rate, structurally incompatible (E-FRAC-48).** |
| Autokey (PT and CT) | ~50,000 | 6/24 | ELIMINATED (primer ≤ 25) | **STRUCTURALLY ELIMINATED for primer ≤ 25** (E-FRAC-37, rescoped by e_crib_35: CT-autokey max 7/24; PT-autokey max 23/24 at primer 25, reaching 24/24 only at primer 26 where the model is underdetermined) |
| Running Key (K1–K3 as keystream) | ~45,000 | 7/24 | ELIMINATED *[2026-09-29: several source scripts used invented K1-K3 texts; conclusion re-derived on verified texts, see correction block]* | **ELIMINATED for known texts + structured transpositions** (E-FRAC-49/50: columnar w6/8/9, affine, cyclic, double columnar × 7 reference texts × 3 variants = 0 matches out of 17B checks). **ELIMINATED for unknown English text + columnar** (E-FRAC-51: 0/16,597 in English range). **ELIMINATED for K1/K2/K3 as key** (E-JTS-12: 0 matches). **ELIMINATED for KA/PAL/ABS alphabets** (E-TABLEAU-21). **STRENGTHENED 2026-04-08 (certificate §4-5):** at columnar widths 4/6/8/9 the elimination is running-key-source-independent *within the analyzed class* (carved CT, direct positional crib mapping, additive Vig/Beau/VarBeau) — under the full 242-inequality Bean constraint, ZERO of 1,211,760 (ordering, variant) pairs at w6/8/9 (plus 72 at w4) admit a Bean-consistent keystream, so no running-key source text can produce a solution in that class. **Does NOT eliminate**: non-columnar transpositions, columnar widths outside {4,6,8,9}, non-additive keystreams, or composed ciphers where an outer layer precedes the columnar step. See AUDIT-1 (closed 2026-04-09) in `docs/methodological_audits.md`. |
| Grid Rotation (K3-style) | ~14,000 | 7/24 | ELIMINATED | N/A (is itself a transposition) |
| Columnar + Vigenère (no bimodal pre-filter) | ~4 million | 12/15 | ELIMINATED (widths 5–10) | **ELIMINATED by FRAC — widths 5-15 comprehensively tested (E-FRAC-12/29/30), ALL noise. E-FRAC-35 proof covers ALL transpositions at p2-7. Extended to double columnar (E-FRAC-46), Myszkowski (E-FRAC-47), AMSCO/Nihilist/Swapped (E-FRAC-48), simple families (E-FRAC-32), grid reading orders (E-FRAC-45), strip transpositions (E-JTS-09/10/11). Bean-surviving periods closed (E-FRAC-55). Periodic key + ANY transposition = ELIMINATED at ALL periods.** |
| Weltzeituhr permutations | ~295 million | 14/24 | ELIMINATED | **ELIMINATED as transposition source — E-FRAC-35 proof covers ALL 97! permutations (including Weltzeituhr-derived) + periodic key. Running key + Weltzeituhr: covered by E-FRAC-50 (identity + simple families) but specific Weltzeituhr permutations not individually tested with running key.** |
| Additive mask + Vimark p=5 | ~3.375 billion | 16/24 | ELIMINATED on JTS linear algebra only | *[2026-09-29: the Bean support (E-FRAC-35, "0 Bean passes") is retracted; the JTS result stands within its scope.]* **ELIMINATED — Vimark at p=5 is Bean-impossible (E-FRAC-35). JTS linear algebra (E-JTS-08/11) proves 0 consistent Vimark primers at p=5 for columnar and strip transpositions. Additive mask doesn't change periodicity.** |
| VIC-family / Chain Addition | ~2 million | noise floor | ELIMINATED | **VIC contains straddling checkerboard → STRUCTURALLY ELIMINATED** (E-FRAC-21) |

---

## Tier 3: Partial or Statistical Eliminations (confidence: 40–70%)

These were either incompletely tested or used statistical sampling of a space too large to exhaust. They warrant re-testing even under direct correspondence.

| Family | Concern | Confidence | Recommendation |
|--------|---------|------------|---------------|
| ~~ADFGVX~~ | ~~Status report acknowledges "without proper fractionation recovery"~~ | **99.9%** | **STRUCTURALLY ELIMINATED** (E-FRAC-21: parity impossible — output length always 2×N (even), K4=97 (odd). Proof holds with or without transposition.) |
| ~~Turning grille 10×10 (150K Monte Carlo)~~ | ~~Statistical sample of a space with ~2^50 possibilities; 150K samples provides negligible coverage~~ | **99.9%** | **ELIMINATED by universal proofs: E-FRAC-35 (ALL transpositions + periodic key at periods 2-7 violate Bean), E-FRAC-38 (only running key survives Bean), E-FRAC-44 (4^25 ≈ 2^50 options, expected FP = 0). Prior MC tests (E-S-18/70/72/104) superseded.** |
| ~~Straddling checkerboard~~ | ~~"Partially tested" per status report~~ | **99.9%** | **STRUCTURALLY ELIMINATED** (E-FRAC-21: produces digits 0-9, K4 has 26 letters. Proof holds with or without transposition.) |
| Foreign language keywords (~500K) | Only tested under already-eliminated cipher models, not independently | **~50%** | **Keywords themselves are not eliminated** — carry forward into TRANS/JTS searches |

---

## Tier 4: Never Properly Tested (confidence: 0%)

These hypothesis classes appear in the status report's "What We Have NOT Tested" section and remain fully open.

| Hypothesis | Why Untested | Assigned Agent |
|-----------|-------------|----------------|
| ~~Polyalphabetic consistency AFTER transposition~~ | **DONE — ALL FRAC experiments (E-FRAC-01 through E-FRAC-48) test polyalphabetic (periodic) key consistency after undoing candidate transpositions. Tested across: single columnar w5-15 (E-FRAC-12/29/30), simple families (E-FRAC-32), grid reading orders (E-FRAC-45), double columnar (E-FRAC-46), Myszkowski (E-FRAC-47), AMSCO/Nihilist/Swapped (E-FRAC-48). ALL at discriminating periods 2-7. ZERO signal above random.** | ~~TRANS/JTS~~ COMPLETE |
| ~~Double columnar transposition~~ | **DONE — 9 Bean-compatible width pairs, 2.96M compositions, max 15/24 = noise (E-FRAC-46)** | ~~TRANS~~ COMPLETE |
| ~~Myszkowski transposition~~ | **DONE — Widths 5-13, 226K unique patterns, max 15/24 = noise (E-FRAC-47)** | ~~TRANS~~ COMPLETE |
| ~~Turning grille (systematic, with constraints)~~ | **COVERED BY UNIVERSAL PROOFS — Turning grille permutations are a subset of S_97. E-FRAC-35 proves ALL 97! permutations + periodic key violate Bean at discriminating periods (2-7). E-FRAC-38 shows only running key survives Bean. E-FRAC-39 shows running key + ANY transposition is underdetermined. Prior Monte Carlo tests (E-S-18/70/72/104) with negligible coverage (10^-8 of 4^25 space) are superseded by universal proofs. Information-theoretic analysis (E-FRAC-44): 4^25 ≈ 2^50 options → expected FP = 0, so oracle is sufficient for this family, but periodic keying is already Bean-eliminated.** | ~~TRANS~~ COVERED |
| ~~Strip transposition + periodic/running key~~ | **DONE — JTS tested strip transposition at widths 7-13 + periodic Vig/Beau at periods 2-8, 13 (E-JTS-09). Also strip + running key from 7 texts (E-JTS-10): ZERO matches. Strip + Vimark linear algebra (E-JTS-11): ZERO consistent primers. ALL ELIMINATED.** | ~~JTS~~ COMPLETE |
| ~~Vimark/Gromark + transposition (linear algebra)~~ | **DONE — JTS linear algebra approach (E-JTS-08/11): Vimark recurrence is linear mod 26. 24×P system from crib constraints is overdetermined with P(consistent) ≈ 0. ZERO consistent primers for columnar w6-9 AND strip w7-13 at ALL periods 2-13. ELIMINATED.** | ~~JTS~~ COMPLETE |
| ~~K1/K2/K3 as running key for K4~~ | **DONE — JTS E-JTS-12: PALIMPSEST hypothesis. K1/K2/K3 PT, CT, concatenated, grid column order — ALL tested with 694K transpositions (columnar w6/8/9 exhaustive + strip w8-13). ZERO 24/24 matches. ELIMINATED.** | ~~JTS~~ COMPLETE |
| ~~Hill 2×2/3×3 + transposition~~ | **DONE — BESPOKE E-BESPOKE-42: Hill cipher after columnar transposition. Exhaustive at w6/8/9. ELIMINATED.** | ~~BESPOKE~~ COMPLETE |
| ~~Multi-objective SA over arbitrary permutations~~ | **DONE — BESPOKE E-BESPOKE-52: SA at periods 5, 7, 8, 13. At discriminating periods (5,7): cannot reach 24/24. At period 13: trivially reaches 24/24+Bean but all gibberish. Confirms FRAC underdetermination findings (E-FRAC-33/34/44).** | ~~BESPOKE~~ COMPLETE |
| ~~Non-standard cipher models (Polybius, affine, column/row-specific keys)~~ | **DONE — BESPOKE E-BESPOKE-50: Polybius coordinate, affine (12 multipliers), column-specific, row-specific, diagonal keys + columnar. Max 19/24 (row-specific at w6 = underdetermined). No viable candidates. ELIMINATED.** | ~~BESPOKE~~ COMPLETE |
| Bespoke physical transposition (S-curve, strip manipulation) | Cannot be enumerated without creative hypothesis | BESPOKE |
| ~~Non-standard tableau usage~~ | **DONE — 20 experiments (E-TABLEAU-01 to 20). Column reads, rotations, paths, physical keys, misspelling keywords, Hill 2×2, autokey, affine, cross-alphabet Quagmire, K3-method thematic keywords at Bean-surviving periods: ALL ELIMINATED. Tableau is for substitution, not key generation.** | ~~TABLEAU~~ COMPLETE |
| ~~Position-dependent alphabets~~ | **DONE — Equivalent to running key model. Tested via TABLEAU (non-standard key generation) and FRAC (running key + transposition underdetermined, E-FRAC-39). No structured position-dependent model survives Bean + crib constraints except running key from unknown text. K3-method keywords at Bean-surviving periods 8 and 13: ELIMINATED (E-TABLEAU-20). *[2026-09-29: E-TABLEAU-20 is mislabelled as K3's method and its period restriction came from the retracted E-FRAC-35; see the correction block.]*** | ~~TABLEAU~~ COMPLETE |
| ~~Fractionation with proper recovery (ADFGVX, straddling checkerboard)~~ | **DONE — ALL 10 fractionation families structurally eliminated** (E-FRAC-21). Proofs hold with or without transposition. | ~~FRAC~~ COMPLETE |

---

## The Meta-Risk: What If the Ceiling Is a Crib Error?

[HYPOTHESIS — not established fact]

The persistent 14–17/24 ceiling across all families has been interpreted as evidence of a transposition layer. There is an alternative explanation: if any crib positions are wrong, the true ceiling for the correct cipher would be <24/24, and every sweep would show a cap. The bimodal fingerprint (positions 22–30 match well, 64–74 don't) could reflect which cribs are correct rather than which positions are transposed.

**Mitigation:** The cribs come from Sanborn's own public announcements (2010, 2014, 2020) and are highly authoritative. But the wave1 report already caught one error in the project's "verified" knowledge base. The `constants.py` self-verification gate is our primary defense.

**FRAC agent test (E-FRAC-18):** Crib position sensitivity analysis COMPLETED. Result: no shift at any discriminating period (2-7) produces improvement above baseline. Self-encrypting positions confirmed (pos 32 S→S, pos 73 K→K). The published positions (21-33 for ENE, 63-73 for BC) are validated. The crib error hypothesis is effectively ruled out.

**FRAC agent finding (E-FRAC-11):** The bimodal fingerprint is likely a statistical artifact, NOT evidence of transposition structure. The ENE/BC asymmetry is caused by crib ordering in the scoring algorithm (ENE comes first → higher match rate). The bimodal pre-filter in AGENT_PROMPT.md is too restrictive (0/500K random permutations pass) and should not be relied upon.

**Refer to:** `docs/invariants.md` for the full elimination record with artifact pointers.

## FRAC Agent Statistical Meta-Findings (E-FRAC-13/14)

[DERIVED FACT — reproducible via scripts listed below]

**K4's statistical properties are consistent with random text of length 97.** None of the previously cited "anomalies" survive proper multiple-testing correction:

| Claimed Signal | Raw Stat | Corrected Result | Reference |
|---|---|---|---|
| Below-random IC (0.036) | z=-0.84 | 21.5th percentile of random (NOT significant) | E-FRAC-13 |
| Lag-7 autocorrelation | p=0.0077 | Fails Bonferroni (48 lags, needs p<0.001) | E-FRAC-14 |
| DFT peak at k=9 | mag=162 | Below 95th pctile of random max (192) | E-FRAC-14 |
| "English-like" pre-ENE IC | 97.6th pctile | Bonferroni p=1.0 (13 segments have IC ≥ 0.067) | E-FRAC-19 |
| Beaufort key low entropy | p=0.003 | Selection effect — Vigenère key at 16.27th pctile (unremarkable) | E-FRAC-16→25 |
| **Periodic key + ANY transposition** | periods 2-12 | **PROOF: Bean inequalities structurally violated. Only {8,13,16,19,20,23,24,26} survive.** | E-FRAC-35 |
| **Bean-surviving periods (8, 13)** | 175 false 24/24 | **ALL have quadgram < -5.0/char (best: -6.171). Multi-objective oracle discriminates.** | E-FRAC-36 |

**Implication:** There is no statistical evidence favoring any specific transposition width, periodicity, or cipher variant. Prior claims about DFT peaks, lag-7, and Beaufort preference should be retracted. The Bean impossibility proof (E-FRAC-35) eliminates periodic keying at all discriminating periods under ANY transposition. At Bean-surviving periods, hill-climbing trivially reaches 24/24+Bean but produces only false positives discriminated by quadgram score (E-FRAC-36).

**Repro:** See `reports/frac_statistical_meta_analysis.md` for full analysis with all 55 experiments.

---

---

## Post-FRAC Eliminations (2026-02-27)

### E-CFM Series (Crypto Field Manual-derived, 10 experiments)

| Experiment | What It Eliminates | Evidence |
|---|---|---|
| E-CFM-00 | DRUSILLA / Webster family names as key | Best 5/24, Bean FAILS for DRUSILLA at period 8 (pos 27→S, pos 65→R, S≠R) |
| E-CFM-01 | Foreign running keys (German: JFK Berlin, Reagan; French: Champollion, Napoleon) under identity transposition | Best 5/24, zero Bean passes |
| E-CFM-03 | Null/skip ciphers (every-Nth, row acrostics, Fibonacci/prime, self-ref chains, diagonals) | All "hits" are false positives from short strings vs 358K wordlist |
| E-CFM-04 | **Homophonic substitution (direct correspondence)** — 9/14 CT letters at crib positions map to 2+ PT letters | Structural impossibility proof. OPEN with transposition |
| E-CFM-05 | **Pure nomenclator** — EAST→FLRV vs EAST→GKSS (non-constant shift) | Identical words produce different CT. OPEN with superencipherment |
| E-CFM-06 | Running key from ~4M chars of tested corpora (under identity transposition) | EAST gap-9 diffs [1,25,1,23] + Bean-EQ combined filter: zero pass |
| E-CFM-07 | K3-style CW/CCW rotational transposition for K4 (pad 0-5, single + double, 1000+ configs) | Max 4/24 (far below the ~14/24 random baseline) — elimination stands on the SCORE alone. ~~all Bean FAIL~~ **struck 2026-08-24:** Bean was applied to keys derived after a rotation moved the crib coordinates, where the frozen sets do not hold; that half of the row was vacuous. |
| E-CFM-09 | Running key from 73 Gutenberg books (47.4M English chars, identity transposition) | 462 EAST matches, 19 Bean-EQ passes, 0 full 24-position matches |

E-CFM-02 and E-CFM-08 produced UNDERDETERMINED results (mono DOF / trans+key co-optimization) — not eliminations.

### Operation Final Vector (2026-02-27, 22 tasks, 15+ scripts)

| Category | Configs | Best Score | Status |
|---|---|---|---|
| Artifact-derived keys (dates, coords, keywords, YAR, Webster, combinations) | 4,593 | 5/24 | NOISE |
| Physical transpositions (spiral, serpentine, column-first, block reverse, diagonal, skip, rail fence) | 14,320 | 6/24 | NOISE |
| Artifact cross-product (60 keys × 112 perms × 3 variants) | 20,160 | 7/24 | NOISE |
| Book cipher extraction (every-Nth, acrostics, Fibonacci, prime, diagonal) | 5,271 | 6/24 | NOISE |
| Anomaly extraction masks (YAR, DESPARATLY, self-encrypt, HILL, letter masks, rotations) | 379 | 5/24 | NOISE |
| Cardan grille / aperture (checkerboard, diagonal, 50K random) | 50,819 | 2/24 | NOISE |
| Weltzeituhr procedural (clock face, city ordering, route ciphers) | 377 | 6/24 | NOISE |
| Sanborn 2025 clue phrases ("what's the point", "creativity", NINETYSEVEN, etc.) | 2,233 | 6/24 | NOISE |
| SA co-optimization (mono+trans+running) | 4.32M evals | 24/24 (degenerate) | FALSE POSITIVE — all mono collapse, IC=0.23-0.30 |
| Homophonic+transposition (1.6M structured perms) | 1.6M | 0 contradictions: none | P(0 contradictions) < 1e-6 — NEARLY ELIMINATED |
| Straddling checkerboard | — | — | STRUCTURALLY BLOCKED (CT uses all 26 letters, SC needs 10 digits) |
| Extended Polybius 6×5 | — | — | BLOCKED (97 CT → 48.5 PT, not integer) |

### Foreign Running Key Corpora (cumulative, identity transposition)

| Corpus | Chars | EAST Matches | Bean-EQ Passes | Full Matches |
|---|---|---|---|---|
| English Gutenberg (73 books) | 47.4M | 462 | 19 | **0** |
| German Gutenberg (18 texts) | 4.5M | 30 | 4 | **0** |
| French/Latin/Egyptian (25 texts) | 10.2M | 43 | 2 | **0** |
| Italian/Spanish (28 texts) | 11.6M | 69 | 6 | **0** |
| **Cumulative** | **73.7M** | **604** | **31** | **0** |

### Antipodes Stream Context (2026-02-28)

| Experiment | What Was Tested | Configs | Best | Status |
|---|---|---|---|---|
| E-ANTIPODES-04 | Sculpture text as running key (Antipodes/Kryptos CT, K1-K3 PT, tableau, autokey, reversed) | 17,238 | 6/24 | NOISE |
| E-ANTIPODES-08 | K4 in stream context: full-stream transposition, key continuation, block reordering, column/diagonal reading, cross-section autokey, surrounding CT as key, crib relocation | 2,727 | 6/24 | NOISE |

**Conclusion:** CT-as-running-key at any Antipodes-defined phase offset: **ELIMINATED under identity transposition.** OPEN with non-identity transposition (same underdetermined space as all running key + transposition models).

---

*Updated 2026-02-28 — 320+ experiments. FRAC (55), E-CFM (10), Operation Final Vector (15+), Antipodes (10+), plus 250+ earlier experiments. See also: `docs/invariants.md`, `docs/research_questions.md`, `MEMORY.md`.*
