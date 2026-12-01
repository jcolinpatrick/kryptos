# MEMORY.md — Live Control Document

**This file is volatile live state only.** For derived state (eliminations,
exhaustion, anomalies) run the session briefing:
```bash
PYTHONPATH=src python3 scripts/_infra/session_briefing.py
```
For structured claims see `docs/claims_registry.json`. For open epistemic
audits see `docs/methodological_audits.md`. For the canonical entry index
see `docs/README_current_state.md`. For historical strategy snapshots see
`docs/history/`. For retired research notes see `memory/retired/`.

---

## 1. Current Project State (2026-11-30)

**How this section was built.** Compiled 2026-11-30 from dated session notes
and the repo documents they cite. Nothing here was re-run for this update.
Every entry carries its own date; check the named artifact before citing it.
Entries marked **[NOT IN REPO]** have no committed artifact and are not yet
citeable as [INTERNAL RESULT].

### Bottom line

- **No credible decrypt path.** `C-STATE-01` is unchanged. Every campaign since
  May 2026 ended with zero promoted candidates.
- **The tooling is a disproof engine, not a solver** (efficacy review,
  2026-05-24). `crib_score` verifies 24 positions; it does not identify a
  mechanism, and 73 unconstrained positions let score-maximisation invent
  structure.
- **The load-bearing assumption** under nearly every elimination is direct
  positional mapping `CT[i] -> PT[i]` on a fixed 97 characters. The honest
  scope statement: the direct-mapping, public-crib classical hand-cipher space
  may be exhausted; non-direct-alignment and joint mask x mechanism models are
  closed only where a specific artifact tests that exact model.

### Corrections that change how older results are read

- **Bean sets are frame-bound** (2026-08-24). `BEAN_EQ` / `BEAN_INEQ` /
  `BEAN_LINEAR` belong to the canonical `ct[p]` / `crib[p]` pairing. Applying
  them across any crib-moving layer gives false rejections. Found in 21
  scripts. E-FRAC-35's "universal period theorem" is false and is retired with
  the `BEAN_SURVIVING` doctrine. The pre-transposition harness elimination is
  retracted; that subspace is open. Guard:
  `PYTHONPATH=src python3 scripts/audit/audit_bean_frame_static.py`.
- **Bean sets are alphabet-bound** (2026-09-28). The frozen sets and the 624
  count are AZ-index facts. Under KA, 9 or 10 `BEAN_INEQ` pairs are equal on
  the true keystream and 96/101 `BEAN_LINEAR` fail. Use
  `derive_bean_constraints(ct, crib_dict, alphabet=...)` (KA: 1 eq / 254 ineq /
  92 linear). 150 files audited; no recorded elimination was overturned.
  `C-KEYTAPE-M2M5-01` was lowered to provisional. A latent defect in
  `pipeline/experiments.py` (would suppress the alert on a true KA solution;
  no callers) was still unfixed when that note was written. See
  `docs/audits/bean_alphabet_audit_2026_09_28.md`.
- **Bean is vacuous when cribs are pasted** (2026-08-23). 24/24 plus Bean pass
  is satisfiable by gibberish.
- **The attainable-crib-ceiling filter has two dead zones** (2026-08-25). It is
  vacuous once period >= ~n_cribs (every crib in its own class), and it is
  pigeonhole-zero at high crib counts and low periods, where a random
  permutation also gives zero survivors. Never report a ceiling elimination
  without the matched random-permutation survival rate.
- **Matched nulls must replicate the search procedure**, and nulls govern
  survivors, not the whole sweep.
- **Null cache is HEAD-keyed.** Any commit stales it. Rebuild both
  `scripts/_infra/calibrate_null_baselines.py` and
  `calibrate_null_baselines_r2_4.py` after the final commit of a session.

### Evidence about the plaintext (testimony unless marked)

- **Plaintext length 97** is now supported by two independent channels:
  Sanborn first-hand (NPR 2005, 2010, 2020: "a 97-character phrase") and the
  2025 archive finders (Kobek: "exactly the right length"; NYT 2025-10-16).
  Counter-quote: CNN 2005, "whether it's 97, whether it's 100". Null-insertion
  models are disfavoured, not formally excluded. Whether to retire the
  "PT length is open" rule is pending Colin's decision (asked 2026-10-04).
- **Crib positions are concrete** (EASTNORTHEAST 22-34, BERLINCLOCK 64-74,
  1-indexed). Carved-letter-to-plaintext co-linearity is never stated in
  Sanborn's own quoted words; it rests on NYT narration and relayed remarks.
  See `docs/sanborn_crib_disclosures_2026_09_28.md`.
- **K2 anomalies** (UNDERGRUUND, IDBYROWS) are treated as errors, not signals.

### Derived facts added since May

- **No single dictionary keyword can be the key under co-linearity**, under any
  schedule (periodic, transposed, permuted). The direct-frame crib keystream
  needs 12 to 16 distinct letters depending on variant and alphabet, and 0 of
  1,018,674 dictionary words contain the required set (2026-09-28).
- **No period-7 substitution with any alphabets** fits the cribs at carved
  positions (conflicts at 24/66, 31/73, 65/72). `docs/audits/width7_doubles_lag7_e0d_2026_10_07.md`.
- **Crib parity anomaly** (13/13 same-letter crib pairs share a parity of
  cipher value + position) is formalised in Lean 4 under `formal/k4_parity/`.
  Repro: `bash formal/k4_parity/reproduce.sh`. The `realizable_iff` theorem
  shows the model identifies nothing about the mechanism. Not yet in
  `docs/claims_registry.json`.

### Campaign closures since 2026-05-16 (all zero promoted)

| Date | Campaign | Scope and result |
|---|---|---|
| 05-19 | H1 / H2 non-columnar composed TABP | 17.5M + 112k configs, 0 |
| 05-28 | Non-direct crib-forcing | 52 reorderings x crib-forced inner, clean null |
| 05-29 | Non-periodic public-tape inner | clean null under a family-matched null (`route_null.py`) |
| 06-05 | Carter tape, non-direct | 89.7M, clean null |
| 06-06 | Mono + trans + running key (efrac54 joint) | underdetermined; go/no-go = no |
| 06-10 | Route x Quagmire III post-transposition | 25,272 configs, clean null |
| 06-17 | Quagmire III over columnar | 366 keys, best 7/24 |
| 08-23 | Released-length Q3 / columnar | impossible for any key at period <= 24 |
| 08-24 | Columnar + periodic, re-derived | periods 1-24 empty; replaces retracted E-FRAC-26/27/35 |
| 08-24 | Ragged-rectangle turn | ~29.6M configs, zero survivors at period <= 20 |
| 09-28 | E-TYPO-MATRIX-01 | 0 promoted; widths 2-13 eliminated, 14-30 partial |
| 09-28 on | E-KEYDISC-01 (algebraic key discovery) | phases 1-3 complete, 0 survivors; phase 4 pending |
| 10-03 | E-KTR-01 (key read through transposition) | 0 promoted; closed at p1-20 for natural w2-10,12, reverse w2-16,20, routes, K3 rotations |
| 10-04 | E-W31RK-01, E-PADGRILLE-01 | negative; pad-removal overlay max 7/24 |
| 10-04 | K1-style key-slip overwrites on K4 | null level |
| 10-07 | DOT-STANDING standing campaigns | 46 nulls published; 23 have one-command reproductions under `reproductions/dot_standing/`, 23 pending |

**Any-alphabet closures, imported 2026-11-30** (`e_crib_73`, CP-SAT over all
26! alphabets, co-linear; reproduces the 2026-09-29 session exactly; 4,335
cells, 0 timeouts). Closed for every variant: Quagmire I except p 13, 16, 19,
23, 24, 26; Quagmire II except p 16, 19, 20, 23, 24, 26; Quagmire III except
Beaufort p 23 and 26; Quagmire IV except p 8, 13, 16, 19, 20, 23, 24, 26;
progressive key at p 1-7, 9, 14, 19, 21; CT-autokey at every lag 1-29; 45 of
91 two-key sums; every AZ/KA double tableau with both periods <= 12. Open
cells are feasible, not supported. See
`docs/audits/anyalphabet_cpsat_closures_2026_11_30.md`.

**Generalized Gromark, imported 2026-11-30** (`e_crib_74`; matches the
2026-09-29 session rule by rule and reproduces Bean 2021's 1,040 / 39). Over
729 recurrence rules and 36.2M primers, 9,884 primers fit some pair of free
alphabets. None fits a keyword-built pair with one side from the thematic pool
(which holds AZ and KA) and the other from 1.55M keyword alphabets. None fits
one shared alphabet on both sides, over all 26!. Gromark stays open only with
two different alphabets outside those pools. See
`docs/audits/gromark_generalized_exact_2026_11_30.md`.

**Sculpture-intrinsic running keys on verified texts, imported 2026-11-30**
(`e_crib_75`; identical to the 2026-09-29 session). 31 texts (K1-K3 plaintext
and ciphertext, cipher panel, tableau, K0 Morse, K2 coordinates) x 832
tableau conventions x every offset = 35.0M configurations. Best 8/24, at or
below both nulls (p 0.32 to 1.0). This replaces the evidence from the scripts
that embedded invented K1-K3 texts. See
`docs/audits/sculpture_running_key_verified_2026_11_30.md`.

**AUDIT-6 closed 2026-11-30.** All three evidence imports are done (`e_crib_73`,
`74`, `75`); the invented K1-K3 literals in legacy scripts (117 in 59 on a
clean checkout, corrected 2026-12-01; 119 in 60 on `main`) are
allowlisted one by one with reasons, and the guard now exits 0 while still
failing on any new one; 57 exhaustion-log entries carry a note withdrawing
results computed from invented text. No exhaustion status was changed: three
`exhausted` scripts lean on invented text and are flagged for an operator
decision (`e_audit_07_k3_running_key`, `blitz_grille_mask`,
`blitz_tableau_structural`).

Not imported from that session, by choice: the free-alphabet annealing runs
(Gromark, PT-autokey, periodic Quagmire IV). They are search-power limited and
are not eliminations.

### Anomalies assessed since May

- **Residual signal hunt** (2026-05-29): no unexploited signal found.
- **Width-7 doubles / lag-7 / E0d** (2026-10-07): cite family-wise figures
  (joint 2.0e-4; E0d 5.0e-3 to 0.031), not the fixed-cell ones. Exploratory.
- **Width-21 anomaly** is letter-blind; the W-as-separator reading is dead
  (2026-09-04). W-as-anchor was eliminated across 11 families (2026-04-29).
- **QQQXXX / ERLINB** is a look-elsewhere coincidence, about 17% (2026-08-27).
- **K2 coordinate 110-letter length argument** is circular (2026-10-06).
- **"AHIDDENS" skip-walk** (forum claim, checked 2026-11-30): using the K2
  coordinates as skip counts from the DESPARATLY anchor does spell AHIDDENS,
  but the same rule from the K1 and K2 misspelling anchors gives gibberish,
  and 0.46% of random walks give a 6-letter word. Treated as forking paths.
  The proposed single-letter insertion cannot make the five K4 W's symmetric
  (gaps 16, 12, 10, 16). **[NOT IN REPO]**

### Open surface

- E-KEYDISC-01 phase 4 (planted-recovery test owed first).
- Natural-order transposition widths 13-20 under the keyword models.
- The pre-transposition subspace reopened by the Bean frame retraction.
- A random-letter key of length D to 18 on columnar / K3 routes: cheap, exact,
  low prior; not pre-registered or run; awaiting Colin.
- Operator decision on three `exhausted` scripts that lean on invented text
  (AUDIT-6 residue).
- Public reproductions for the remaining 23 DOT-STANDING campaigns.

### Operations

- Site and API moved to AWS / CloudFront on 2026-08-24; read
  `docs/aws_migration.md` before `docs/operations.md`.
- Tests: 3,131 collected under `tests/` on 2026-11-30 (count only, not a run).
- Parallel work is capped at 22 workers (2026-10-04).

## Prior State (2026-05-16 snapshot; superseded wherever section 1 disagrees)

- [Yield-feedback Phase 1 landed 2026-05-16](docs/specs/2026-05-16-yield-feedback-design.md) -- New `kryptosbot/family_yield.py` shared policy; `CriticDecision.REJECT_EMPIRICALLY_DEAD` with structural-novelty bypass; controller-owned `_write_cycle_escape_summary` chokepoint with streak counter on `ControllerState`. Closes the memory-to-prompt feedback loop on the 70% noise-floor allocation pattern identified in the 2026-05-16 maturity audit. Phase 2 (cipher-discovery KB injection) and Phase 3 (few-shot library) designed for, not built.
- [Yield-feedback Phase 2 landed 2026-05-16](docs/specs/2026-05-16-yield-feedback-phase2-design.md) -- Crib-paste detector inside `_verify_against_kernel` (fail-closed) + cipher-discovery KB injection per `REJECT_EMPIRICALLY_DEAD` (fail-open via per-cycle cache). Next-cycle theorist render is conditional on `escape_status` with hard caps (8/3 full block, 3 advisory partial, 0 otherwise). Pre-registered crib-paste threshold `verified_crib == 24 AND non_crib_ngram_per_char <= -6.2` versioned `crib_paste_artifact:v1`. Phase 3 (curated few-shot library) remains deferred.

## Prior State (2026-05-02 snapshot; the "624 valid keystreams under any additive variant" line below is an AZ-only fact, see section 1)

- **Codex hardening round 2 + Stage A campaign + audit infrastructure
  landed (commit `ffaf5a0`, 2026-05-02).** Tests: 3924 green (1862 core +
  2062 kryptosbot). Codex Master Mathematical Audit verdict:
  **PARTIALLY TRUSTWORTHY** — bounded components are trustworthy
  (CT97 constants, Bean H1 crib-position constraints, recalibrated null
  caches, kernel-overruled worker scores, dispatcher known-answer
  challenges, provenance-guarded prompts); not yet a production-grade
  general classical-cryptanalysis instrument. Strongest results remain
  conditional on exact tested universe.
- **Alert path provenance hardened.** Every alert artifact carries
  `p_value_null_method`, `p_value_null_family`, `p_value_null_cache_key`,
  `p_value_null_n_samples`, `candidate_p_value_vs_null`,
  `family_wise_p_value_vs_null`, `p_value_sample_floor`, `universe_hash`.
  New `stale_cache` alert status. The "BREAKTHROUGH overfit" failure
  mode is now structurally suppressed end-to-end.
- **Null calibration unified.** All distributions in
  `null_baselines/manifest.json` recalibrated against current kernel
  commit `acfe266` (was split across `b20b100`, `e1afbff`, `8bfc62e` —
  silent drift hazard).
- **Stehle Δ5 + KRYPTOS-letter proximity promoted** from
  `BEAN_REPORTED_NOT_RERUN` to `PROJECT_REVERIFIED_STATISTICAL_ANOMALY`.
  Stehle Δ5 mechanism audit (additive leakage, simple grid, equal-delta
  scans, single-deletion null, finite-geometry predicates) found
  **no hard predicate** — use as soft ranking/prompt context only.
- **Persona prompts gain provenance guardrail.** `_PROVENANCE_GUARDRAIL`
  prepended to every persona; retired claims (null palette `{B,G,I,K,O,W,Z}`)
  cannot be revived even under prompt drift.
- **CT-perturbation Stage A clean negative.** 10,465,764 configs across
  2,425 H1 single-character substitutions × {Vig,Beau,VarBeau} × {AZ,KA}
  × 719-keyword curated list. **0 Bean passes, 0 alerts.** Under direct-
  positional additive setup with explicit-CT contract. Coverage matrix
  excludes Hamming-≥2, archive-anchored substitution (Stage B), and
  outer-transposition + crib-mapping break.
- **DSL dispatcher coverage:** 19 DSL kinds, 18 dispatcher kinds —
  `key_tape` is the explicit named gap (per
  `docs/audits/dsl_dispatcher_semantics.md`).
- **No credible decrypt path.** All positive findings are descriptive
  anomalies, not solution candidates. (registry: `C-STATE-01`)
- **Bean linear constraints added (2026-04-10):** 101 Groebner-derived
  4-position linear constraints (`BEAN_LINEAR` in `constants.py`). Combined
  with pairwise eq+ineq, exactly **624 valid keystreams** at the 24 crib
  positions under any additive cipher variant. All prior eliminations
  strictly strengthened; no new signal opened. Bean's "mod-5 test" (13/24,
  p~1/1468 under reversed-KA) demoted to structural artifact of crib
  placement, not a cipher signature.
- Single-layer and two-layer classical cipher space systematically tested
  under the direct-positional crib mapping. Three-layer space partially
  explored. (registry: `C-STATE-02`)
- Composition framework v1+v2+v3: 105K+ branches across 37 campaigns,
  max 6/24 = noise. (registry: `C-COMP-01`)
- **TABP series exhausted 2026-04-09**: five campaigns completed
  testing the encryption model `CT = substitute(transpose(PT), key)`
  across (AZ/KA alphabet) × (single/two-layer outer) × (period 1-50).
  All clean null:
  - **v1** (AZ, single-layer, period 1-26): best non-crib ngram = **-5.953**
  - **v2a** (KA, single-layer, period 1-26): best = **-5.904** (best of 5)
  - **v2b** (AZ, two-layer, 252,840 composed Ts, period 1-26): best = **-6.012**
  - **v2c** (KA, two-layer, 252,840 composed Ts, period 1-26): best = **-6.046**
  - **v3** (AZ, extended period 27-50, determined-subset scoring):
    best = **-5.581** (35-char subset), NOT significant after Bonferroni
    correction across ~2000 tests (expected 0.08 false positives at this
    level, observed 1)

  Reference: English prose ≈ -4.96, random 97-char ≈ -6.39. No variant
  rose significantly above noise floor after multiplicity correction.
  Extends `C-BEAN-01` from widths {4,6,8,9} direct-positional to:
  6 new columnar widths, Myszkowski, rail fence, spiral/serpentine
  routes, two-layer compositions thereof, and both alphabets — all
  eliminated under the TABP encryption model. **Partial resolution of
  Hard Blocker #3** (crib-mapping assumption): the outer-transposition-
  at-encryption subcase is now exhausted. Grilles, multi-layer mixed
  families, non-additive inner ciphers, and other crib-mapping-break
  mechanisms remain untested. See
  `results/f_tabp_transposition_outer_v1.md` and
  `results/tabp_series_summary.md`.
- Project is in a **final honest search window** (see
  `docs/exhaustion_audit_2026_04_08.md`), not an active breakthrough hunt.
- Running-key has been **demoted** from a leading hypothesis to a residual
  admissible family for documentation closure only. (registry: `C-RUNKEY-01`)

---

## 2. Hard Blockers

1. **Short-text underdetermination.** 97 characters; surface statistics are
   weak and frequently deceptive.
2. **Multi-layer ambiguity.** Single-layer eliminations do not eliminate
   those families as one layer of a multi-layer construction.
3. **Crib-mapping assumption.** All Tier 1 / Tier 2 eliminations assume
   direct positional correspondence `CT[i] → PT[i]` on the carved CT.
   Anything that breaks that assumption — outer transposition before the
   analyzed layers, a position-dependent selector, a physical-overlay
   remap — is **partially** explored as of 2026-04-09. TABP v1 tested the
   **outer-transposition-at-encryption** variant (one specific mechanism)
   across 6,165 transpositions × periodic Vig/Beau/VarBeau at periods 1-26
   and found clean null. Still unexplored: multi-layer transpositions,
   grille/selector mechanisms, non-periodic inner ciphers under TABP,
   KA-alphabet inner substitution under TABP. See
   `results/f_tabp_transposition_outer_v1.md`. The full assumption is
   stated in `docs/elimination_tiers.md` Tier 1 (AUDIT-1 closed 2026-04-09).
4. **External-information ceiling.** Some avenues require physical,
   chart, or archive evidence (see Bin E below).
5. **Scoring ceiling at n=97.** Quadgram-class scorers provably cannot beat
   FM-1 (Markov-3 adversarial null) at 97 characters. (registry:
   `C-EFRAC54-01`)

---

## 3. Open Methodological Audits

See `docs/methodological_audits.md` for full text. Summary:

- **AUDIT-1** — CLOSED 2026-04-09. "SOURCE-INDEPENDENT" wording in
  Tier 1 columnar rows was scope-corrected to "running-key-source-
  independent within the analyzed cipher class". Registry: `C-BEAN-01`
  (now `live`, narrower scope).
- **AUDIT-2** — CLOSED 2026-04-09. Downstream palette citations banner-
  demoted or tagged retired; session briefing tightened.
- **AUDIT-3** — CLOSED 2026-04-17. `BREAKTHROUGH` / `bean_ok` label
  semantics.
- **AUDIT-4** — CLOSED 2026-04-22. Matched-family alert gate unreachable
  under R2-4 calibration.
- **AUDIT-5** — CLOSED 2026-06-07. `post_transposition` Bean computed in the
  wrong keystream frame; bug fixed and contamination audited.
- **AUDIT-6** — CLOSED 2026-11-30. Invented K1-K3 texts in scripts,
  mislabelled K3 method, unsupported Gromark and Quagmire IV claims.
  Evidence imported as `e_crib_73/74/75`; guard passes with an allowlist.

---

## 4. Active Research Bins

### Bin C — Testable now (execute, then stop)

Red-team review (2026-04-08) downgraded C1/C2 from Opus compute to cheap
documentation closure. See `feedback_red_team_before_swings.md`.

1. **C7** — Admissibility backlog cleanup. Review 16 `ASSUMPTION_UNMET`
   running-key scripts; declare source, add license, or archive.
2. **C1/C2** — Carter Vol 1 and Kahn Codebreakers against columnar
   w6/8/9 × 3 variants. **Cheap background compute only**, not Opus budget.
3. **C6** — Non-columnar 3-layer enumeration (route / Myszkowski /
   rail-fence / block as middle layer). Scoring path audited clean
   (commit a72d2e3). Campaign script does **not yet exist** — extend
   `enumerate_stacks` in `composition/orchestrator.py:265` or write a
   custom 3-layer driver. Engineering, not compute.
4. **C3/C4/C5/C8** — Deferred; run only if C6 escalates. Any stateful
   proposal must clear `stateful_attack_requirements.md` first.

**Stop condition:** C7 complete AND C6 campaign written and run AND no
ESCALATED candidate AND C1/C2 closure docs published → publish
`exhaustion_certificate_2026_04_08.md` v2 and transition to waiting-list
phase.

### Bin D — Weakly testable (engineering, not compute)

- **D1 — Mono+Trans+Running-key search:** re-classified 2026-04-09 from
  "engineering blocked" to "structurally blocked on a scorer beating FM-1
  at n=97". See registry `C-EFRAC54-01`. The correct next move is scoring
  research, not search engineering. Do not re-propose the search build
  without (a) a scorer proven to beat FM-1 at n=97, (b) a recovery test
  from random sigma init, or (c) a gradient-above-noise-floor proof.
- Running-key from pre-declared non-English text (needs new
  `CorpusLicense`).
- Berlin Clock / Weltzeituhr time-dependent permutations (needs
  archive-derived clock-state argument).
- Pre-ENE (0–20) as separate sub-cipher (no crib/constraint available).
- Archive-term operationalization (ABSCISSA, ATBASH, "4, 8, 10, 26 = Col")
  — needs a parametric mapping from term to cipher family.

### Bin E — Untestable under current clues (waiting list)

- Bespoke chart-based cipher procedures (needs public chart reproduction
  or a `CipherProcedureLicense` schema).
- Model-free null mask search (no defined statistic; palette version
  retired — see `memory/retired/`).
- K5 ciphertext (not published).
- Circled letters IMG_1223-1235 (needs archive forensic extraction).
- Photogrammetric sculpture data (needs field measurement).
- Sanborn's private coding system (not public).

These are **prerequisites for being able to test anything new**, not
testable hypotheses.

---

## 5. Do-Not-Revive List

Do not re-propose, re-run, or re-cite these without a rehabilitation entry
in `docs/claims_registry.json` and a new audit close.

- The palette family {B,G,I,K,O,W,Z} and all derived null-mask constructs
  (mod-35, BCL enrichment, Polybius row-selection, palette null separator).
  Registry: `C-PALETTE-01` (retired).
- Autokey variants (PT / CT / Quagmire-II) on the carved CT under direct
  positional mapping. Registry: `C-AUTOKEY-01`.
- DEFECTOR / PALIMPSEST 15/24 framings (post-hoc artifacts).
- K2 numeric sequences as keystream.
- Tier C1 Chaocipher-class crib-chain attack (killed 2026-04-08 for
  failing `stateful_attack_requirements.md` conditions 4 and 8).
- E-FRAC-54 quadgram-based search engineering (killed 2026-04-09; see
  `C-EFRAC54-01`).
- E-FRAC-26/27/35 and the `BEAN_SURVIVING` period set (retracted 2026-08-24,
  Bean frame error). Use the 2026-08-24 re-derived columnar + periodic result.
- Any Bean-gated elimination across a crib-moving layer, or on a KA /
  keyword-mixed model using the frozen sets.
- `CONSENSUS_NULL_POSITIONS` (retracted; lives in `kryptos.kernel.retired`).
- W-as-anchor and W-as-separator readings of the five K4 W's.
- Period-7 campaigns on carved positions (impossible for any alphabets).
- Single dictionary keyword as the key under co-linearity (impossible).
- Re-runs of the closed campaigns in the section 1 table without a new model.

---

## 6. Discipline Rules

- Any Opus-compute swing estimated ≥$25 must be red-teamed before
  pitching. (registry: `C-RED-01`)
- Any stateful/Chaocipher-class attack must clear
  `stateful_attack_requirements.md` (8 conditions) before compute commit.
- Sanborn quotes are Tier-3 community hearsay, not [PUBLIC FACT].
  (registry: `C-SANBORN-01`)
- Positions are 0-indexed (cribs at 21–33 and 63–73). Import constants;
  never hardcode CT, cribs, or null positions.
- Null positions are model-dependent — always state the model.
- High scores at large periods are false positives. Bean-based
  "source-independent" eliminations in `docs/elimination_tiers.md` Tier 1
  are precisely scoped to running-key source choice within the analyzed
  cipher class (see AUDIT-1, closed) — they do **not** cover composed
  ciphers with an outer layer preceding the analyzed step.
- Re-derive Bean constraints per frame and per alphabet; never apply the
  frozen sets outside the direct AZ frame.
- A matched null must replicate the search that produced the candidate.
- Pre-register scoring thresholds before a campaign, split into primary and
  secondary tiers.
- A Bean pass alone never promotes a candidate; it is a ranking input.
- Prior closures are unverified until you confirm the same object was tested.
- Rebuild both null caches after the final commit of a session.

---

## 7. Pointers

- **Canonical entry index:** `docs/README_current_state.md`
- **Structured claims:** `docs/claims_registry.json`
- **Open audits:** `docs/methodological_audits.md`
- **Historical snapshots:** `docs/history/`, `reports/final_synthesis.md`
- **Retired notes:** `memory/retired/`
- **Framework maturation Round 1 (2026-04-20 / 04-21):** Phases 1-9 completed;
  see `docs/maturation/SUMMARY.md` for full handoff. `kryptosbot/ORIENT.md`
  is the one-page operator onboarding. DSL dispatcher + calibrated
  null baselines + Phase 7 self-test added.
- **Framework maturation Round 2 (2026-04-21):** R2-1 through R2-6 completed;
  see `docs/maturation/round2/SUMMARY.md` for full handoff. K3 dry-run gap
  closed (cycle 9345 with double-columnar strategy). KA alphabet + keyword_mixed
  supported in dispatcher — K1 Quagmire III reduces to one-layer Vigenère-on-KA.
  Exhaustion-overlap override mechanism + critic duplicate guard. Matched nulls
  for 4 additional cipher families. **Real-API K1 self-test: PASSED** in one call
  for $0.0282 (`results/self_test/r2_5_real_k1.json`). Pre-K4 readiness protocol
  at `docs/maturation/round2/K4_RUN_PROTOCOL.md` — operator review required before
  any K4 run.
- **Codex hardening round 2 (2026-05-02, commit `ffaf5a0`):** alert-path
  provenance (universe_hash, null identity per artifact, stale_cache status),
  null calibration unified at kernel `acfe266`, persona prompts get
  `_PROVENANCE_GUARDRAIL`, Stehle/KRYPTOS-proximity promoted to
  PROJECT_REVERIFIED, audit infrastructure (10 audit scripts under
  `scripts/audit/` + 12 dossiers under `docs/audits/` + dispatcher
  known-answer fixtures under `tests/audit/`). Codex Master Mathematical
  Audit verdict in `docs/audits/codex_master_mathematical_audit.md`:
  PARTIALLY TRUSTWORTHY.
- **CT-perturbation Stage A (2026-05-01):** Hamming-1 harness with
  explicit-CT contract. 10,465,764 configs, 0 Bean passes. See
  `docs/campaigns/ct_perturbation_stage_a_*.md`. Stage B (archive-anchored
  H2 substitution) is the natural next extension; framework already in
  place.
- **Live research notes (repo `memory/`):** `keystream_forensics_v2.md`,
  `ticom_archive_research.md`, `width10_17_deep_investigation.md`,
  `width21_bigram_73char.md`, `bruteforce_7remaining.md`,
  `keystream_ap_investigation.md`

Last updated: 2026-11-30 (section 1 rewritten from dated session notes, not re-run; audits, do-not-revive list and discipline rules extended; sections marked Prior State are the 2026-05 snapshots, kept for history).
