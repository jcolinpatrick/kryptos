# Code Room tableau cylinder: what wrapping the KRYPTOS tableau does (2026-09-27)

**Status:** exploratory spike, revised the same day after two skeptic passes. [INTERNAL RESULT] Inside the stated scope (section 5), no swept family admits an exact-crib periodic key in the direct frame. The best crib ceiling is 23/24 at any period 1-26 and 11/24 at p <= 7, and the statistical test shows no signal. This does not eliminate cylinder ideas outside that scope.

| Item | Value |
|---|---|
| Script | `scripts/geometry/e_code_room_tableau_cylinder_01.py` (commit 4cae6cab) |
| Tests | `PYTHONPATH=src pytest tests/test_code_room_tableau_cylinder.py -q` (40 passed, 3 s) |
| Self-test | `PYTHONPATH=src python3 -u scripts/geometry/e_code_room_tableau_cylinder_01.py --self-test` (exit 0, `failed_properties: []`, about 1 s) |
| Artifact | `results/e_code_room_tableau_cylinder_01.json` (gitignored, local; regenerate with the next line) |
| Full run | `PYTHONPATH=src python3 -u scripts/geometry/e_code_room_tableau_cylinder_01.py --null-shuffles 200 --seed 20260927 --workers 20 --affinity none` (37 s). Without the last two flags the script defaults to all CPUs and `--affinity auto`. The worker count changes only the `examples` strings: a rerun at 14 workers gave identical global numbers and classification counts. |
| 2,000-shuffle run | The same command with `--null-shuffles 2000` (505 s at 6 workers). Its first 201 draws equal those of the 200-shuffle run (checked with `make_draws`). Output preserved locally at `analysis_runs/code_room_tableau_cylinder_2026_09_27/full_null2000.json` (local-only); rerun to regenerate. |
| Check scripts | Photo crops, `verify_paper_cylinder.py`, and the skeptic/editor re-derivation scripts are preserved under `analysis_runs/code_room_tableau_cylinder_2026_09_27/` (`photo/`, `skeptic/`, `skeptic_narrative/`, `editor/`; local-only). |
| Environment | Python 3.12.3, numpy 2.4.3, 20 workers, affinity none, OMP/OPENBLAS/MKL/NUMEXPR threads = 1, numpy K4 engine |

Every number below was re-read from that artifact or re-derived with the command shown. Numbers from earlier in the same session (979,200 configurations, p = 0.169 / 0.179, and a 2,000-shuffle 0.305 / 0.203) came from a version without the two-half layout. They are superseded; do not cite them. They do carry one lesson: at 200 shuffles the global p moved by about 0.14 when the null grew to 2,000, so section 5 now reports both.

## 1. What the Code Room is, per the evidence

- [INTERNAL RESULT] Caption. The white margin under `reference/Pictures/coderoom.jpg` (local-only) reads "Code Room, 1990". The print border and typeset caption suggest a scan of a printed page; the publication is unknown and the file has no EXIF. Repro: view the image.
- [INTERNAL RESULT] What is on the cylinder.
  - It is a perforated metal cylinder lit from inside. The front face shows 14 rings: 13 KA-alphabet rotations (`KRYPTOSABCDEFGHIJLMNQUVWXZ` order), each starting one letter later than the ring above, over one plain A-Z ring.
  - The plain ring sits under the last KA ring in approximate tableau registration: within about one cell. Exact column registration cannot be measured at this resolution because of curvature and foreshortening.
  - The letters read correctly from outside. No K1-K4 ciphertext is visible in any readable region of the photo, meaning the front face and the legible projections. The cylinder's limbs are too foreshortened to read.
  - The plain ring shows at least 22 legible consecutive letters (E through Z) across the front face. A viewer sees at most half of a ring, so if the cells are evenly spaced the ring holds at least 44 cells. That rules out a 26-cell ring for this object and is consistent with 62, but it does not measure 62.
  - Repro: view the image; zoom crops of the bottom rings show the KA rows and the plain footer run.
- [INTERNAL RESULT] Projections.
  - Every wall projection is mirror-reversed.
  - The right wall shows row labels A-I and the header over row A, with header A over body K. The corner above the label column is blank. A pixel check on the original scan gives mean grey 79 (sd 1) in the corner box, while projected letters in the same region reach about 253. Repro: `python3 -c "from PIL import Image; import numpy as np; a=np.asarray(Image.open('reference/Pictures/coderoom.jpg').convert('L'),float); c=a[165:196,1680:1701]; print(round(c.mean()),round(c.std()),np.percentile(a[120:330,1540:1780],95))"`.
  - The back wall shows the header over rows A-I. The left wall shows labels N-W next to the first body letters G..V (KA positions 13-22).
  - Near the base, the floor shows the plain footer flipped top to bottom with left-to-right order kept. This may be a projection or a specular reflection on the glossy floor. The script's FLOOR view does not depend on which.
  - Height pairing: left-wall N sits level with the right-wall header, and left-wall W level with right-wall I.
- [HYPOTHESIS, strongly supported by the height pairing] The cylinder carries the whole tableau as two 14-ring halves side by side, [header + rows A-M] and [rows N-Z + footer], and the front face shows the N-Z half. This is inferred, not seen all the way around. Test plan:
  1. From a better scan, count the cells between the limbs on one ring. At Cc = 62 the count is at most 31; the 22-letter lower bound above already excludes 26.
  2. Find any image of the back half showing the header ring over rows A-M.
- [PUBLIC FACT; content is Tier-3 hearsay] Sanborn's manuscript in the Archives of American Art (Jim Sanborn papers; local transcription `reference/smithsonian_archive.md`, about lines 747-765 and 866-876):
  - 1991 is the year he *exhibited* code-room works: freestanding code rooms and wall reliefs made from CIA paper pulp, with coded or foreign-language texts, mostly Russian and Arabic.
  - 1991 is also the year he *developed* the "Projection Cylinder": a bronze cylinder perforated with encoded or foreign-language text, with a point light inside.
  - The Code Room installation passage is undated. It describes large pulp panels with hand-pressed letters from translated texts, built to recreate embassy communication rooms. It mentions no cylinder and no tableau.
  - He says he kept using the coding systems of the Kryptos period.
  - The manuscript was written years later; it mentions events of 2003-2004.
- Dates and versions.
  - A 1990 work exhibited in 1991 is consistent with the manuscript. The only real tension is the 1990 caption against the 1991 development year of the Projection Cylinder, and only if the pictured cylinder counts as one.
  - The manuscript's Code Room (pulp panels) and the photographed tableau cylinder are not reconciled by any source in the repo.
  - `reference/sanborn_body_of_work.md` is weakly sourced: a file-level source line (jimsanborn.net, Elonka archives, news sources) and no per-item citations. It lists "Code Room (1990/1992)", which may mean more than one version, and a "Covert Obsolescence" series of 1990-1993.
  - Its quoted description ("Bronze cylinder with Kryptos Vigenere cipher") matches the tableau shown. Its gloss "actual K4 text!" is not supported by the photographed object, though the file may describe another version. "Half CIA, half KGB" has no per-line source and may describe where the texts came from. In the photographed object both halves are tableau.
  - Record-keeping: a 2026-06-05 agent-memory note (local, not in the repo) says the "actual K4 text!" line was corrected in that file, but line 66 still carries it.
  - The manuscript says Kryptos was completed in summer 1990, so the date decides whether the cylinder is contemporary with Kryptos or a year later. That question is open.

## 2. The two-half layout, and where the extra L lands

- [INTERNAL RESULT] The script models the hypothesized photo layout as `layout=two_half`. There are 14 rings, and ring i holds tableau row 14+i (N..Z, then the footer) at strip positions 0-30 and row i (header, then A..M) at positions 31-61 (`half_offset=31`). Each half is 31 cells wide (label plus 30 letters), so a closed ring is Cc = 62. This Cc is consistent with the photos, not measured from them.
- [DERIVED FACT] Row N is tableau row 14. Its extra L is its 32nd cell (col 31), at strip position 31 of ring 0. That position holds the header's col 0, which is the blank corner. So in the model, the L fills an empty cell.
  - At Cc = 62, the as-carved sheet (labels plus the L) has 0 conflicts. Its 867 letters fill 867 of the 868 = 28 x 31 cells. The one empty cell is the footer's corner (ring 13, angle 0).
  - The L-free as-carved sheet is also conflict-free at Cc = 62. So is every Cc from 62 to 70, with or without the L. The L is therefore neutral to the fit. Where it lands depends on the 31-cell half width, not on Cc.
  - Adding the disputed extra T at the end of row V gives exactly 1 conflict: T against label H at ring 8, angle 31.
  - Cc = 61 gives 13 conflicts. Cc = 63 is conflict-free but leaves a one-cell gap on every ring.
  - Repro: `--self-test` properties `two_half_extra_L_fills_header_corner` and `two_half_cc62_as_carved_conflict_free`; `conflict_maps.two_half.*.n_conflicts_by_cc` in the artifact.
- [DERIVED FACT] Which rows can land a surplus letter on a blank. Under the 14/14 pairing with 31-cell halves, exactly two body rows have a 32nd cell that lands on a blank: row M (on the footer corner) and row N (on the header corner). These are the two rows next to the half boundary. Repro:

```bash
PYTHONPATH=src python3 -c "
import sys; sys.path.insert(0,'scripts/geometry')
import e_code_room_tableau_cylinder_01 as m
tab=m.build_carved_tableau(m.TableauOptions(include_extra_L=False))
g=m.Geometry(cc=62,layout='two_half')
occ={m.cell_angle(r,c,g)+1000*m.cell_place(r,c,g)[0] for r in range(28) for c in tab[r]}
row='@ABCDEFGHIJKLMNOPQRSTUVWXYZ@'
print('body rows whose 32nd cell lands on a blank:', [row[r] for r in range(1,27) if m.cell_angle(r,31,g)+1000*m.cell_place(r,31,g)[0] not in occ])"
```

- How much the fit says.
  - If the L's row were a uniform draw from the 26 body rows, it would land on a blank with probability 2/26, about 0.08. Read as evidence for a designed L, that is a likelihood ratio of at most 13, and only if a designed L would always land on a blank.
  - The uniform-row reference class overstates the coincidence. Row N is the tableau's line 15, the first line of the lower 14-line half [DERIVED FACT]. The repo's anomaly registry (`docs/anomaly_registry.md` A5 and B1; Tier-3, secondary) also places the YAR superscript and the start of K3 on line 15 of the cipher side. So the L sits on a line that is already special relative to a half split. On that reference class the fit is weaker still.
  - The metal cylinder's own projection counts against a designed L (below and section 6, H-C).
- What the fit does not show:
  - It does not show that the L was carved for this purpose.
  - It does not supply a key or procedure for K4.
  - Sanborn's metal cylinder does not appear to carry the L. [INTERNAL RESULT] Under the two-half model, the L would sit in the header corner above label A, and the right-wall projection shows that corner as blank wall (section 1). The cell where the extra T would fall holds label H, and the right wall shows a clean H there. This is projection evidence at scan resolution, and it depends on the two-half model.
  - Related repo evidence, all Tier-3 or secondary. `docs/anomaly_registry.md` B1 reports that Sanborn called the L accidental and left it off the small Kryptos models. `docs/archive_aaa_doctrine.md` item 11 reports that the handwritten AAA tableau does not support the extra L. Among the sources checked in the repo, the L appears only on the sculpture.
  - The user's paper model was built from the carved tableau, which includes the L, so it is not independent evidence of Sanborn's layout. On the one cell where the two could differ, they appear to differ (section 4).

## 3. What wrapping the tableau does mathematically

[INTERNAL RESULT] Views and their exact class at Cc = 26, pitch h = 0, on the idealized sheet (no label column, no anomalies). Sources: `property_checks`, and the H and ST entries of `view_algebra_cc26` (which holds h = 0 and h = 1). The V row comes from `test_helical_read_gives_affine_multiplier_1_plus_k_minus_h`; the V entries in `view_algebra_cc26` use label reference rows and are all NO_BIJECTIVE_ROWS. Repro: `--self-test` and the test file.

| View / lookup | Clerk procedure | Exact class (h = 0) |
|---|---|---|
| OUTSIDE, H (row lookup) | find PT on a reference ring, read CT on the key ring at the same angle or scan index | Quagmire III (first body row as reference) or Quagmire II (header as reference) |
| INSIDE and wall PROJECTION, same view | the same procedure, mirrored | the same family as OUTSIDE (`inside_equals_outside_same_view_angle`); a mirror does not change vertical alignment |
| FLOOR | angle order kept, ring order reversed | for H, the same family; for V, equal to PROJECTION with k replaced by -k |
| Cross view (PT outside, CT inside, index alignment) | read PT and CT in opposite directions | Beaufort over KA (Quagmire II-type Beaufort with the header as reference) |
| Reflect (CT behind PT about an axis) | the letter at 2a - t on the key ring | Beaufort over KA |
| SEE-THROUGH | the letter directly behind on the same ring | Beaufort over KA with self-inverse rows and 13 distinct rows (`see_through_n_distinct_rows = 13`) |
| VERTICAL / HELICAL (V) | PT found down a column; CT where a line advancing k per ring crosses the PT's ring | affine KA to KA with multiplier m = 1 + k - h (m = -1 is Beaufort; m = 3, 5, 23 are decimated alphabets; even m is not bijective) |

**The h = 1 degeneracy.** [INTERNAL RESULT] At h = 1 the angle lookups collapse to the identity (1 row, CT = PT), and see-through gives 1 distinct row (`view_algebra_cc26`, h = 1 entries). The table above holds for every h in -2..2 except 1.

**See-through parity, all pitches.** [DERIVED FACT] On row_per_ring at Cc = 26, see-through gives KA(P) + KA(C) = 2(1-h)k + axis + c (mod 26), where k is the ring index and c is an even constant set by the row numbering. So a fixed axis fixes the parity of every KA sum at every pitch. Repro (checks the parity and the distinct-row count for h = -2..2, both wraps, every axis; under 1 s):

```bash
PYTHONPATH=src python3 -c "
import sys; sys.path.insert(0,'scripts/geometry')
import e_code_room_tableau_cylinder_01 as m
tab=m.build_carved_tableau(m.IDEALIZED); K,A=m.KA,m.AZ
for h in range(-2,3):
  out=[]
  for w in ('col0_inner','col0_outer'):
    cyl=m.Cylinder(tab,m.Geometry(cc=26,h=h,wrap=w))
    for ax in range(26):
      rows,_=m.split_bijective(m.build_family(cyl,m.LookupSpec('ST','','OUTSIDE','INSIDE','reflect',axis2=ax)))
      par={(K.index(A[p])+K.index(A[r[p]]))%2 for r in rows for p in range(26)}
      out.append((len(set(rows)),par=={ax%2}))
  print('h',h,'distinct rows',sorted({o[0] for o in out}),'| parity = axis parity at every axis:',all(o[1] for o in out))"
```

Also verified: rotating the whole cylinder changes nothing (`seam_rotation_invariant`); rotating the key rings against the reference ring is a key offset (`relative_rotation_is_key_offset_cc26`); a helical read with advance k equals a pitch change h - k (`helical_k_equals_pitch_shift`). The expectation that "inside is Beaufort" is refuted for same-view lookups. Beaufort appears only with opposite reading directions, reflection or see-through.

**Why rigid motions only give known ciphers.** [DERIVED FACT] A body cell's KA index is (row + column) mod 26 plus a constant. At Cc = 26 and pitch h, cell (r, c) sits at angle t = c + seam + h*r (mod 26). A rigid motion (rotation, axial shift, reflection, change of pitch) maps (r, t) affinely, with coefficient +1 or -1 on t. A row lookup finds PT at angle t_P and reads CT at +/-t_P + g(k), so KA(C) = +/-KA(P) + f(k) (mod 26). That is the defining law of Vigenere or Variant Beaufort (sign +) and Beaufort (sign -) over KA. With the AZ header as the PT ring, it becomes the Quagmire II type. The only way to get a multiplier other than +/-1 is to let the PT's own ring index set the CT angle (the V lookup), which gives m = 1 + k - h. Flat-tableau affine multipliers and cross-alphabet Quagmire lookups are prior art (E-TABLEAU-01..20 and E-BESPOKE-50 in `docs/elimination_tiers.md`, cited here as repo claims).

**Where non-additive tables come from.** [INTERNAL RESULT] There are five sources.
- For row (H) and see-through (ST) lookups, non-additivity comes only from breaking the (row + column) law, in four ways:
  - the label column (AZ letters at col 0);
  - the AZ header and footer sharing rings with KA rows (two_half);
  - the anomaly cells (the extra L and the extra T);
  - circumferences other than 26 (and other than 62 on two_half). There a 30- or 31-letter ring overlaps or repeats letters, so occlusion or the first-occurrence rule defines the map.
- The fifth source is the vertical/helical (V) lookup. It is affine with multiplier 1 + k - h even on the idealized Cc = 26 sheet.
  - In the sweep, V gave 15 AFFINE_DECIMATED, 16 ROW_MIXTURE and 5 SINGLE_ROW families, all on row_per_ring (artifact `non_additive_subclass_by_kind(distinct)`). On two_half, V lookups are never bijective (14 rings < 26 letters).
  - The top row_per_ring K4 signature (z 5.23, second overall) is one of these: AFFINE_DECIMATED m = 23 at Cc = 26, h = 2, `V:first_body` with k = -2.

The sweep covered 2 layouts x Cc 20-70 x pitch h -2..2 x 2 wrap directions x 8 tableau variants x (76 + 4Cc or 88 + 5Cc) lookups, 2,321,520 configurations in all.

It produced 9,680 distinct families: 5,122 ADDITIVE and 4,558 NON_ADDITIVE (row_per_ring 612, two_half 3,991; 45 families occur in both). The NON_ADDITIVE subclasses are:

| Subclass | Families |
|---|---|
| ROW_MIXTURE | 2,987 |
| IRREGULAR | 810 |
| SINGLE_ROW | 374 |
| GENERALIZED_QUAGMIRE | 372 |
| AFFINE_DECIMATED | 15 (5 each for multipliers 3, 5 and 23) |

Most of the non-additivity is shallow:
- 3,008 of the 4,558 families have every row individually additive, either a shift or a Beaufort-type reflection between AZ and KA. Of these, 2,987 are pure row mixtures with no joint law. The other 21 are generalized Quagmires: they do have a joint additive law, but over an alphabet pair other than AZ and KA.
- Only 553 families have two or more individually non-additive rows.
- Do not quote the artifact's `n_substantive` count (3,618) as "genuinely non-additive". It counts families with two or more non-additive rows OR a best-fit agreement below 0.95, and the second clause admits pure mixtures.

**Known-answer gate.** [INTERNAL RESULT] Through the cylinder code path (not the kernel shortcut), K1 (63 letters, PALIMPSEST) and K2 (369 letters, ABSCISSA) decrypt with 0 mismatches in two setups:
- row_per_ring at Cc = 26: as-carved tableau, OUTSIDE view, first body row as reference, key row chosen by its first body letter;
- two_half at Cc = 62: index procedure on the sheet without the label column.

With the labels visible, the same two_half procedure fails, because a visible label is found first when scanning for PT. That is a consequence of the model's first-occurrence convention. The Cc = 27 control only tests key labelling: the family is still Quagmire III, and K1/K2 decrypt when the keywords are shifted by one KA position. So a Cc = 27 cylinder does not "fail" K1/K2. In plain terms: wrapped at 26, the tableau is a working Quagmire III device, the same one used for K1 and K2. [PUBLIC FACT] K3 is a transposition and does not use the tableau; the repo's own panel labels it `keyed_columnar_double` (`kryptosbot/self_test.py`).

## 4. The user's paper models

- [INTERNAL RESULT] `reference/Pictures/coderoom_model.jpg` (local-only) is a printed paper band with 14 rings, and it uses the two-half layout.
  - Right of the front seam are the label column A-M (a darker grey strip), the header above it (A over K), and rows A-M (row A = KRYPTOSA...).
  - Left of the seam are the right ends of rows N-Z (last letters J L M N Q U V W X Z K R Y) and the footer ending in D.
  - The corner cell above label A holds a faint, blurred mark consistent with an L. This is uncertain: it is a vertical stroke with a small foot, out of focus while its neighbours are sharp. It sits where row N's 32nd letter falls and looks like an underlying paper layer.
  - The metal cylinder's right-wall projection shows that same cell as blank (section 1). So the paper model and Sanborn's object appear to differ in exactly the cell the L question turns on.
  - The paper is translucent, but no mirrored show-through was detected. The band is not closed at the back.
  - Repro: view the image; the corner mark is visible in a crop of the top seam.
- [INTERNAL RESULT] `cipher cylinder_1..5.jpg` (local-only) are a paper band of 14 rings. Each ring holds one 31-cell line of a K1/K2 sheet followed by the same-numbered 31-cell line of a K3/K4 sheet, so a ring is 62 cells around and the band holds 868 cells.
  - There are two seams: a taped front seam from the K1/K2 line end to the K3/K4 line start, and a back seam from the K3/K4 end to the K1/K2 start.
  - K4 fills the K3/K4 half from ring 11 to ring 14.
  - cylinder_5 appears to be the same capture as cylinder_1 at a different size. The evidence is visual inspection plus a downsampled correlation of 0.74, against 0.48-0.53 for the other pairs. No registration artifact is saved, so treat this as likely, not shown. That leaves 4 independent views, not 5.
  - 22 segments were transcribed by eye. The 20 independent ones all match the canonical text laid out as two 14 x 31 sheets. The other 2 (rings 6-7) are circular: they are checked against a layout that already contains the variant read from the same photos. The check is a substring test, so it confirms ring assignment and text but constrains column alignment only near line ends.
  - Per the forensic pass (not re-checked), about 7 K3/K4 columns (roughly 10-16) appear in no photo. So the 62 for the paper band rests on text continuity, not a direct cell count.
  - The crops and the verifier (`verify_paper_cylinder.py`) are preserved under `analysis_runs/code_room_tableau_cylinder_2026_09_27/photo/` (local-only).
  - The uniform 31-cell lines are a re-flow, not the sculpture's variable line widths. As `docs/REAL_K4_GAP09_ACQUISITION_SPEC_2026_05_29.md` already notes, such a grid carries no carved-layout information.
- [DERIVED FACT] Why wrapping a grid at its own row width adds only seam adjacencies. Write text in rows of width W and wrap it on circumference W: cell (r, c) sits at angle c on ring r. Vertical neighbours are unchanged, and horizontal neighbours are unchanged except that (r, W-1) now touches (r, 0). So every route on the cylinder is a route on the flat grid with column indices taken mod W, and a helical read is a flat diagonal read mod W. For the paper model, W = 62: the cylinder is the flat 14 x 62 sheet [K1/K2 line i | K3/K4 line i] plus a join from the end of each K3/K4 line back to the start of its K1/K2 line. New information would need a circumference different from the row width, layered see-through, or a second object placed against the band. Repro (prints 14 added adjacencies, all seam joins):

```bash
python3 -c "
W,R=62,14
nb=lambda r,c,w: {(r+dr,(c+dc)%w if w else c+dc) for dr,dc in ((0,1),(0,-1),(1,0),(-1,0))}
flat={(r,c):{(a,b) for a,b in nb(r,c,0) if 0<=a<R and 0<=b<W} for r in range(R) for c in range(W)}
cyl={(r,c):{(a,b) for a,b in nb(r,c,W) if 0<=a<R} for r in range(R) for c in range(W)}
extra={frozenset((k,n)) for k in cyl for n in cyl[k]-flat[k]}
print(len(extra), all({x[1] for x in e}=={0,W-1} and len({x[0] for x in e})==1 for e in map(tuple,extra)))"
```

- [INTERNAL RESULT] K2 transcription discrepancy. Across rings 6-7, the paper reads `QCETBJDFHR|YIZEETK` where the repo's canonical K2 (`kryptosbot/self_test.py`) has `QCRTBJDFHRR|YIZETK`.
  - The difference is three edits (one substitution R to E, one dropped R, one added E; edit distance 3). The line length is unchanged, and 5 positions differ.
  - The reading was confirmed at zoom in two views of each ring.
  - [DERIVED FACT] Decrypting with the kernel's Quagmire III (ABSCISSA, KRYPTOS alphabets, indicator K), the canonical text gives `UNDERGRUUNDTOANUNKNOWN` and the paper gives `UNDERGROUNDTOANVSDOOWN`. The paper corrects the known UNDERGRUUND misspelling but garbles UNKNOWN, so it is not a faithful copy of the carved text. Repro:

```bash
PYTHONPATH=src python3 -c "
import ast
from kryptos.kernel.transforms.quagmire import quagmire_decrypt as q
t=ast.parse(open('kryptosbot/self_test.py').read())
k2=[ast.literal_eval(kw.value) for n in t.body if isinstance(n,ast.Assign) and getattr(n.targets[0],'id','')=='_K2' for kw in n.value.keywords if kw.arg=='ciphertext'][0]
p=k2.replace('QCRTBJDFHRRYIZETK','QCETBJDFHRYIZEETK')
for s in (k2,p): print(q(s,'ABSCISSA',indicator='K',ct_alphabet_keyword='KRYPTOS',pt_alphabet_keyword='KRYPTOS')[107:129])"
```

- Correction of the earlier note. A 2026-06-05 session note (local agent memory, not in the repo) described this paper model as wrapping K1-K4 "in 31 columns" and treated its '?' cells as the carved punctuation. Both parts need correcting.
  - [INTERNAL RESULT] The lines are 31 cells wide, but each ring carries two of them, so the band is about 62 around with 14 rings.
  - [INTERNAL RESULT] The band carries 3 of the 4 carved '?': those in EGGWHKK?D (ring 4), DUVH?DW (ring 8) and DOHW?OBKR (ring 11). The K2 '?' in TEZ?FKZ is absent; ring 10 reads GGTEZFKZ.
  - [DERIVED FACT] With that omission, each sheet is exactly 14 x 31 = 434 cells: 63 + 369 + 2 = 434 for K1/K2, and 336 + 1 + 97 = 434 for K3/K4. Repro: `PYTHONPATH=src:. python3 -c "from kryptosbot.self_test import _PANELS as P; from kryptos.kernel.constants import CT; a,b,c=(len(P[k].ciphertext) for k in ('k1','k2','k3')); print(a+b+2, c+1+len(CT), 14*31)"` (prints 434 434 434).

## 5. The K4 test for the non-additive families

**Frame.** [INTERNAL RESULT]
- Direct positional CT[i] to PT[i], using the 24 public crib letters at 0-indexed positions 21-33 and 63-73 from `kryptos.kernel.constants`. Bean sets are not used.
- Only the 4,558 NON_ADDITIVE families enter this stage. They collapse to 4,546 distinct crib signatures. Additive families are covered by a separate check (below).
- Only bijective rows enter. Rows with missing letters or repeated letters are dropped (`split_bijective`).
- For each signature and each period p = 1..26, the ceiling is the sum over residue classes of the best single row's crib matches. That is the most any periodic key-row sequence of period p can reach, so it is an upper bound.

**Deterministic result.** [INTERNAL RESULT] Across all 4,546 signatures the maximum ceiling is 23 at p = 26 and 11 at p <= 7 (artifact `k4_test.global.per_period_max_ceiling`). A true family with a true periodic key would reach 24. So every tested non-additive family is ruled out for exact-crib periodic key-row selection at every p = 1..26 in the direct frame, without using Bean.
- The p = 26 result rests on a single pair: crib positions 21 and 73 are the only two cribs that share a residue mod 26. One wrong crib letter would reopen p = 26. At p <= 7 the best ceiling is 11, far from 24.
- [DERIVED FACT] Additive families. By the script's classifier, every ADDITIVE family is a subset of the rows of one of 32 full families: PT alphabet and CT alphabet each in {AZ, KA, reversed AZ, reversed KA}, sign +/-1. A row subset cannot raise the ceiling. All 32 full families have a maximum ceiling of 23 over p = 1..26 and 10 over p <= 7. So periodic Vigenere, Beaufort and Variant Beaufort over AZ, over KA, and across them (Quagmire I and II types) are all crib-inconsistent at every period 1-26 in the direct frame. This check does not depend on the AZ-indexed Bean inequalities. Repro:

```bash
PYTHONPATH=src python3 -c "
from kryptos.kernel.constants import CT, CRIB_DICT
A='ABCDEFGHIJKLMNOPQRSTUVWXYZ'; K='KRYPTOSABCDEFGHIJLMNQUVWXZ'
al={'AZ':A,'KA':K,'rAZ':A[::-1],'rKA':K[::-1]}
P=sorted(CRIB_DICT); worst=0; w7=0
for pa in al.values():
 for ca in al.values():
  for s in (1,-1):
   k=[(ca.index(CT[i])-s*pa.index(CRIB_DICT[i]))%26 for i in P]
   ceil=[sum(max([k[j] for j in range(24) if P[j]%p==r].count(v) for v in range(26)) for r in range(p)) for p in range(1,27)]
   worst=max(worst,max(ceil)); w7=max(w7,max(ceil[:7]))
print('32 additive families: max ceiling p=1..26 =',worst,'; p=1..7 =',w7)"
```

**Null.** Draw 0 is the real CT. Draws 1-200 (and 1-2,000 in the second run) are seeded (20260927) letter-preserving shuffles of it, all run through the same signature set. The primary statistic is the maximum over (signature, p) of the exchangeable z. The p-value is the real draw's rank among all draws. With 201 draws its resolution is 1/201, about 0.005.
- Timing: the builder declared this statistic in its specification before its first run. That is a self-report in the workflow journal; there is no timestamped preregistration file. The two_half layout and the secondary family sets (per layout, non-additive rows only) were added after the first null results (p = 0.169 / 0.179) had been seen.
- Because each signature's z is standardized against the same null draws, the real draw's z also moves with the null sample. For the combined set it was 5.33 at 200 shuffles and 5.49 at 2,000. The binomial standard error (about 0.026 at p = 0.16 with 200 shuffles, under 0.01 with 2,000) therefore understates the run-to-run spread.

| Family set | Signatures | Max z, all p (200 / 2,000) | p_global, all p (200 / 2,000) | Max z, p <= 7 (200 / 2,000) | p_global, p <= 7 (200 / 2,000) |
|---|---|---|---|---|---|
| Both layouts | 4,546 | 5.33 / 5.49 | 0.164 / 0.136 | 4.89 / 4.89 | 0.154 / 0.193 |
| row_per_ring | 611 | 5.23 / 4.78 | 0.164 / 0.302 | 4.37 / 4.40 | 0.174 / 0.196 |
| two_half | 3,980 | 5.33 / 5.49 | 0.060 / 0.059 | 4.89 / 4.89 | 0.134 / 0.162 |
| Non-additive rows only | 1,010 | 5.23 / 4.89 | 0.134 / 0.254 | 4.37 / 4.89 | 0.289 / 0.106 |

Per-period results for the 200-shuffle artifact:

| Period | Ceiling (both) | Null mean of max | Null max | Per-period p | two_half ceiling | two_half per-period p |
|---|---|---|---|---|---|---|
| 1 | 5 | 4.75 | 7 | 0.62 | 5 | 0.48 |
| 2 | 8 | 5.94 | 8 | 0.030 | 8 | 0.020 |
| 3 | 8 | 6.99 | 10 | 0.20 | 8 | 0.15 |
| 4 | 8 | 8.03 | 10 | 0.79 | 8 | 0.64 |
| 5 | 9 | 8.76 | 12 | 0.57 | 9 | 0.47 |
| 6 | 10 | 9.47 | 12 | 0.45 | 10 | 0.40 |
| 7 | 11 | 10.18 | 12 | 0.31 | 11 | 0.25 |
| 19 | 18 | 16.22 | 18 | 0.020 | 17 | 0.23 |
| 26 | 23 | 23.23 | 24 | 1.00 | 23 | 0.87 |

**Reading.**
- The best ceiling at p <= 7 is 11/24 (at p = 7), within the null.
- Per-period p-values are not corrected for 26 periods. The most extreme one is in the non-additive-rows set at p = 19: ceiling 18 against a null maximum of 17, p_emp 0.005 (the floor at 200 shuffles; 0.013 at 2,000). Corrected for 26 periods that is about 0.13 (or about 0.34 at 2,000 shuffles). The values near 0.02-0.03 at p = 2 and p = 19 in the table are expected by chance.
- At large p the ceiling is underdetermined: most residue classes hold a single crib, so any family with enough rows fills them. Repo doctrine treats only p <= 7 as discriminating. Among the top signatures, the p = 19 ceiling of 18 comes from multiplier-23 affine families at Cc = 26 (26 and 25 rows).
- Multiplicity: the table reports 8 global p-values (4 family sets x 2 period ranges). The smallest is two_half, all p (0.060; 0.059 at 2,000 shuffles). Bonferroni over the 8 gives about 0.48. Treat the subset p-values as descriptive.
- The top two_half signature is a 3-row see-through mixture at Cc = 37 with h = -2. That is a circumference where the halves overlap heavily, not the photo-consistent 62. None of the 50 highest-z signatures involves a two_half family at Cc = 62.
- Verdict: no signal, and a deterministic in-scope closure for exact-crib periodic keys.

**Scope limits (precise).**
- Direct positional frame only; no transposition layer of any kind.
- Periodic key-row sequences only (p = 1..26). No running-key, autokey or other non-periodic row selection.
- Exact cribs, with no letter-error tolerance, although K1-K3 carry carved misspellings. A one-error tolerance would trivially admit p = 26 (ceiling 23), but not p <= 7 (best 11).
- NON_ADDITIVE families only in the statistical stage. Additive families are covered only by the 32-family ceiling check above.
- Only bijective rows. Header and footer are never key rows. Pitch h and helical advance k are limited to -2..2. Cc runs 20-70, with the seam fixed at 0 (proven invariant) and half_offset fixed at 31. The reflect lookup was swept only for the OUTSIDE PT / INSIDE CT pairing.
- Optics are simplified to outermost, innermost or consistent layers. Duplicate letters are resolved only by first occurrence.
- Tableau fidelity: each of the 6 sampled agent-written repo transcriptions matches one of the two modelled variants cell for cell. 2 match the default (with the L, without the T) and 4 match the variant that also carries the extra T. No primary or photo transcription was checked.

## 6. What this could mean: a default reading and four hypotheses

**H-0 (default reading). The Code Room cylinder is an artwork that reuses the Kryptos tableau and has no role in K4's method.** [HYPOTHESIS]
- On this reading, the tableau is split into its two natural 14-line halves, with the lower half starting at line 15 (row N).
- The Tier-3 manuscript line that he kept using the Kryptos-period coding systems fits H-0, since the tableau itself is one of those systems.
- What would move off H-0:
  - a primary document (a sketch, worksheet or dated note) tying the cylinder's geometry to K4's encryption; or
  - a cylinder-defined family that reaches 24/24 exact cribs under a declared key-selection rule and gives readable plaintext outside the cribs.
- Nothing in this spike does either.

**H-A. K4 = fixed-axis see-through Beaufort over KA after a transposition pi.** [HYPOTHESIS] That see-through produces Beaufort is a geometric property of the device, not evidence about K4.
- Premise [DERIVED FACT]: on row_per_ring at Cc = 26, a fixed see-through axis fixes the parity of every KA sum at every pitch (section 3).
- Direct frame, row_per_ring [INTERNAL RESULT]: this is closed, but not by evidence against chance.
  - The KA sums at the 24 cribs split 10 even and 14 odd [DERIVED FACT; command below].
  - Across the script's see-through families on row_per_ring (Cc 20-70, h -2..2, both wraps, all 8 tableau variants, every axis), no row sequence, periodic or not, matches more than 14 cribs.
  - This is a necessary-condition closure. Letter-shuffled CTs reach the same level: the search-matched null mean is 13.94 at Cc = 26, p = 0.52.
- Direct frame, two_half [INTERNAL RESULT]: see-through is not parity-bound on this layout, because it crosses halves and mixes AZ rings.
  - Reach is 18/24 at Cc = 26 and 17/24 at the photo-consistent Cc = 62. The search-matched null p is about 0.16 and 0.15 (200 shuffles, seed 12345; scratch script, session-only).
  - Reach is 24/24 at Cc = 63, but that comes from a 26-row additive Beaufort-over-KA family, which covers every letter pair and so constrains nothing. Its periodic ceiling is at most 23.
  - So Cc = 62 see-through is closed in the direct frame for any row sequence (17 < 24).
- Repro for the parity split and the reach (15 s at 8 workers):

```bash
PYTHONPATH=src python3 -c "
from kryptos.kernel.constants import CT, CRIB_DICT
from kryptos.kernel.alphabet import KA
s=KA.sequence; v=[(s.index(CT[p])+s.index(CRIB_DICT[p]))%2 for p in sorted(CRIB_DICT)]
print('even/odd KA sums at cribs:', v.count(0), v.count(1))"
PYTHONPATH=src python3 -c "
import sys; sys.path.insert(0,'scripts/geometry')
import e_code_room_tableau_cylinder_01 as m
from multiprocessing import Pool
from kryptos.kernel.constants import CT, CRIB_DICT
P=sorted(CRIB_DICT); pt=[m.AZ_IDX[CRIB_DICT[p]] for p in P]; ct=[m.AZ_IDX[CT[p]] for p in P]
def reach(a):
    lay,cc=a; best=0
    for o in m.SWEEP_VARIANTS:
        tab=m.build_carved_tableau(o)
        for w in ('col0_inner','col0_outer'):
            for h in range(-2,3):
                cyl=m.Cylinder(tab,m.Geometry(cc=cc,h=h,wrap=w,layout=lay))
                for ax in range(cc):
                    rows,_=m.split_bijective(m.build_family(cyl,m.LookupSpec('ST','','OUTSIDE','INSIDE','reflect',axis2=ax)))
                    best=max(best,sum(any(r[pt[i]]==ct[i] for r in rows) for i in range(24)))
    return a,best
if __name__=='__main__':
    with Pool(8) as pool: res=dict(pool.map(reach,[(l,c) for l in ('row_per_ring','two_half') for c in range(20,71)]))
    for l in ('row_per_ring','two_half'): print(l,'max over Cc 20-70:',max(v for (L,c),v in res.items() if L==l),'| Cc 26:',res[(l,26)],'| Cc 62:',res[(l,62)],'| Cc 63:',res[(l,63)])"
```

- What remains: see-through after a transposition. A per-letter axis is just the full Beaufort-over-KA family, and periodic keys over it are crib-inconsistent at every period 1-26 in the direct frame [DERIVED FACT; section 5, 32-family command].
- A prior repo claim, not re-verified here: repo auto-memory records an E0b variant discriminator (2026-05-15) that disfavours Beaufort. It is computed over AZ in the direct frame, so it does not bear directly on a post-transposition KA model.
- Test plan:
  1. Declare a transposition family before running. One example is columnar widths 4-9 with all 409,104 orderings, as in the 2026-08-24 columnar + periodic re-run recorded in repo memory; that note does not state its alphabet.
  2. For each pi, compute the periodic crib ceiling over the full Beaufort-over-KA family for p = 1..26. The 13-row see-through family is a subset, so this covers it.
- Deterministic falsifier: no pi reaches 24/24 at any p <= 24. Periods 25-26 are underdetermined.
- Positive outcome: a pi that reaches 24/24 at p <= 7, whose full decryption reads as language outside the cribs under a preregistered quadgram threshold. The survivor count is compared with the same pipeline run on letter-shuffled CT.
- The non-periodic version (any row per letter) is only a parity filter. It would pass about 1 random permutation in 8 million if parities were balanced, and it fixes no plaintext outside the cribs, so it cannot confirm anything on its own.
- Cost (estimate, not measured): the recorded AZ columnar run took 20 s for 31.9M configurations. One more alphabet combination is the same size, so minutes of CPU.

**H-B. The photo-consistent two-half cylinder (Cc = 62) defines K4's substitution.** [HYPOTHESIS] Here partner rows i and 14+i are read across one ring.
- Already closed for periodic keys with body key rows [INTERNAL RESULT; DERIVED FACT].
  - The executed K4 test already contained 3,116 two_half Cc = 62 NON_ADDITIVE configurations (artifact `classification.configs_by_cc`), and every non-additive signature has a ceiling of at most 23 at every p <= 26.
  - Additive Cc = 62 families are row subsets of the 32 full additive families, which also top out at 23. Examples are the 13-row Beaufort-over-KA see-through families that two_half produces at Cc = 62.
  - Re-running the Cc = 62 subset of the global test, chosen after seeing the top-50 list, would be a post-hoc re-analysis, not a new test.
- Genuinely untested: header and footer as key rows, and non-periodic key-row selection.
- Test plan (new element only):
  1. Add header and footer as selectable key rows (about 10 lines).
  2. Build the two_half Cc = 62 families at h -2..2, both additive and non-additive. There is no reason to restrict to h = 0; the cost is negligible.
  3. Compute the periodic crib ceiling for p = 1..26.
- Falsifier: ceiling < 24 at every p <= 26. The shuffle null only ranks near-misses.
- Cost: under one minute of CPU. The full two-layout run took 37 s at 20 workers.
- Prior expectation: closed. Adding two AZ rows can raise a ceiling only by the cribs those two rows match.
- Next step if it survives: a declared non-periodic selection rule (a keyword or running key choosing rows), then transposition.

**H-C. The extra L was carved so that the tableau wraps as two halves at 62.** [HYPOTHESIS, contradicted on present evidence]
- The right-wall projection shows blank wall where the two-half layout puts the L (the header corner above label A). It shows a clean label H where the T would fall (section 1).
- That meets this hypothesis's own falsifier: "the metal cylinder shows a blank header corner". The caveat is that this is projection evidence at scan resolution under the two-half model.
- A positive image could never have separated H-C from its rivals:
  - (a) a faithful copy of an accidental L;
  - (b) a cylinder made in 1990 or 1991, at or after the carving, laid out to fit an L already carved;
  - (c) a layout that simply follows the tableau's own 14/14 split.
  Only a negative outcome was informative, and that is what the photo shows.
- Functional cost [INTERNAL RESULT]: with the L in the header corner, the header-reference (Quagmire II) lookup on two_half at Cc = 62 loses keys A-M (13 non-injective rows) under the model's first-occurrence scan (self-test `known_answer_two_half.split_as_carved`). A layout designed around the L would break its own lookup, which argues further against H-C.
- No further test is planned.

**H-D (least testable). The projection geometry acts as a physical grille or mask.** [HYPOTHESIS] The lit letters on a wall select positions on a flat panel.
- No mechanism is proposed that links a gallery projection to the carved panel at CIA. A usable version must name one, for example a projection device used while K4 was designed, and the evidence that would show it existed, such as a dated sketch or device in the AAA papers.
- A central projection from a point light spreads angles as tan(t) and heights as 1/cos(t). So any mask depends on the cylinder radius, the light height and the wall distance, and none of these is measured.
- There is a second acquisition dependency: the K4 panel's carved cell grid is itself unknown. `docs/REAL_K4_GAP09_ACQUISITION_SPEC_2026_05_29.md` records that every in-repo layout is a reflow.
- Test plan (only after both parameters and the carved grid are measured):
  1. Fix the projection parameters from a measured source.
  2. Generate the finite set of masks over the measured K4 cell grid.
  3. Score the selected letters by mean quadgram log-probability per letter (`data/english_quadgrams.json`) against random masks of the same size, with alpha = 0.01 after Bonferroni correction over the mask set, declared before the run.
- Falsifier: no mask beats its matched null at that alpha.
- Cost: acquisition first. Compute is small once the parameters are fixed; without them the family is unbounded and any hit would be look-elsewhere noise.

## 7. What is NOT established

- That Sanborn's metal cylinder carries the full tableau in the two-half layout all the way around: this is inferred from the projections.
- That its circumference is 62 cells. The front face bounds it at 44 or more, and 62 is consistent with the photos, but it is not measured.
- Whether it carries the L or the T. Present evidence, the right-wall projection under the two-half model, indicates that it carries neither in those positions.
- The date. The caption says 1990. The manuscript gives 1991 as the exhibition year of code-room works and the development year of the Projection Cylinder.
- That the Code Room cylinder has any cryptographic role for K4. The manuscript's statement that he reused the Kryptos coding systems is Tier-3 hearsay.
- Any intent behind the extra L (section 2).
- That the tableau model is exact. Its fidelity rests on repo transcriptions, and the extra T is unresolved: 9 repo scripts carry it and 11 omit it, and none is a primary transcription.
- Any K4 result outside the section 5 scope.
- That the paper CT cylinder says anything about the carved layout. It is a uniform re-flow with one '?' dropped and a 3-edit K2 variant.

## 8. Relation to the 2026-04-23 closure

`results/cylinder_closure/code_room_cylinder_closure_2026_04_23.json` (local). [INTERNAL RESULT]
- The closure is a coverage audit, not a new run. Its own hypothesis text describes a K4 ciphertext wrap at W = 26 read by serpentine or similar routes. The engine it cites does something else.
- That engine is `archive/bin/cylinder_rotation_engine.py` (local-only). It places K4 on the variable-width Antipodes grid (rows of 32-36 letters). It derives an additive key from each letter's angular position: the column fraction times a scale of 26 or 33, plus row and helical offsets. It then decrypts with Vigenere, Beaufort and Variant Beaufort over AZ and KA.
- That gives 912,384 configurations, best 7/24. Phase 1 is 5 x 2 x 4 x 32 x 33 x 3 x 2 x 2 = 506,880 and phase 2 is 33 x 32 x 32 x 3 x 2 x 2 = 405,504 (`reports/cylinder_rotation.summary.json`).
- The engine has no ciphertext wrap and no route read. Serpentine appears only in the closure's list of adjacent sweeps.
- The engine does align a tableau with a cylinder, but only as an additive column index. It never models the physical tableau with labels, header and footer, occlusion or non-additive lookups, so it does not overlap this spike's NON_ADDITIVE families. It shares with this spike only additive Vigenere-family decryption, and its keys come from angular position, not from periodic key-row selection.
- The closure's statement that "the cylinder family is effectively Tier-2 eliminated" should be read as scoped to those additive angular-key models and to the adjacent route and scytale sweeps it lists.
- Its first suggested next step, a documented circumference other than 26, is not answered here. The 62 is inferred from a layout model, not documented, and it concerns the tableau, not a ciphertext wrap width.

## 9. Follow-up results: H-A and H-B (run 2026-09-27)

Both follow-ups were built, run on real K4 with a matched null, and independently re-verified by a separate implementation. Neither finds anything.

### H-B: header and footer rings as key rows. [INTERNAL RESULT] CLOSED in scope.

- Repro: `PYTHONPATH=src python3 -u scripts/geometry/e_code_room_tableau_cylinder_01.py --hf-key-rows --null-shuffles 200 --seed 20260927` (artifact `results/e_code_room_tableau_cylinder_01_hb.json`, local). The flag defaults to off, so the section 5 artifact reproduces unchanged; a test checks this.
- Scope: two_half layout; Cc = 62 (primary) and 26, 31, 63 (side); h = -2..2; 100,960 configurations; the direct frame; exact cribs; periodic key-row selection, p = 1..26.
- Result: zero families reach 24/24 at any period in any cell. At Cc = 62 the ceiling is 10/24 at p <= 7 and 23/24 over all p. That matches the flag-off result, except that p = 4 goes from 7 to 8 and p = 22 from 15 to 16. The search-matched p_global is 0.149 (all p, 200 shuffles).
- Why so little changes: the added rings are plain A-Z, so as key rows they can add only the cribs they happen to match. With angle lookups and the split reference they act as the identity row.
- Verification: an independent recomputation matched every ceiling. The two verifier rounds found wording problems only.

### H-A: see-through Beaufort over KA after a columnar transposition. [INTERNAL RESULT] CLEAN_NULL in scope.

- Script: `scripts/transposition/e_seethrough_beaufort_ka_columnar_01.py`. Repro: `PYTHONPATH=src python3 -u scripts/transposition/e_seethrough_beaufort_ka_columnar_01.py --workers 12 --affinity none`. Artifact: `results/e_seethrough_beaufort_ka_columnar_01/` (local), universe hash `a599ebd9df1a9877...`.
- Scope:
  - Widths 2-10, exhaustive over all w! column orders.
  - The 4 columnar geometries of the typo engine, both layer orders, p = 1..26, and a 20-shuffle matched null.
  - Key families:
    - F: free per-residue key.
    - ST: every constrained key value lies in one see-through offset set. The sets are derived from this spike's own families; at h != 1 each set is one parity class.
- Results:
  - ST: zero survivors at every period 1-26, for K4 and for all 20 null draws.
  - F: zero survivors at p 1-21.
  - At p >= 22 the key is underdetermined and K4 sits within the null. There is one exception: the p = 24 band has 8,854 survivors against a null max of 7,842. At most 7 of the 52 bands are non-degenerate, which gives P(at least one chance exceedance) of about 0.29.
  - The pre-registered language gate passes none of the 8,854 (best -6.01 against a -5.40 floor).
- Cross-check: at p <= 13 it reproduces the typo-transposition engine's zero exactly: 7,488 cells, 0 mismatches.
- Verification: an independent re-implementation, whose geometry and key derivation were written separately, reproduced all 3,744 ledger rows, including every per-shuffle null count.
- Post-hoc supplementary gates (not verdict inputs):
  - Every other F band: 0 of 750,898 K4 survivors pass the language gate, and 0 of 14,028,119 null survivors.
  - The 7 secondary additive cells: 0 of 5,089,647 K4 survivors, and 0 of 97,973,016 null survivors.
  - The closest null survivor scored -5.402, just below the floor. So at high periods the language margin is thin, and those bands cannot carry a positive claim.
- Not covered:
  - widths 11-30 at p 14-26;
  - non-columnar transpositions under this key model;
  - non-periodic keys;
  - typo tolerance (that belongs to E-TYPO-MATRIX-01).
- Pre-registration caveat: the pre-registration was written into the script header before the run. The evidence is a preserved pre-run copy whose file time is 10 minutes before the first run-log line. That is not a commit, so the timing is a self-report. The frozen PREREG dict is verified unchanged via the universe hash.

### Where this leaves the hypotheses

- H-A is closed for the tested widths and periods.
- H-B is closed for the tested cells.
- The remaining open items are the circumference measurement, non-periodic key-row selection, and the extra-T measurement (section 6). The default reading (H-0: artwork, no K4 role) is unchanged.
