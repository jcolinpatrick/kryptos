# Preregistration: Ragbaby-type ciphers (shift by word number and place in the word), any alphabet

Written 2026-12-07 23:09 EST by Claude, before any code for this test exists and before K4 has been read by
it. Not a relay turn. Runs on one core beside the calibration of `claude_tk.py`.

## Why

In the Ragbaby cipher one mixed alphabet is used, and letter k of word w is moved (w + k - 1) places along
it. The pre-flight found no test of it: no ledger entry and no script name it (one unrun proposal in
`docs/maturation/round3/K4_CAMPAIGN_B_POSTMORTEM.md`). `claude_wk.py` tested keys driven by word boundaries
(one key letter per word, a key restarting at each word, a key jumping at each boundary), with repeating
key letters and pool alphabets; a shift that climbs inside the word and starts one higher in each word is
none of these. The classical Ragbaby alphabet has 24 letters; K4 contains all 26 [DERIVED FACT], so only
26-letter forms can apply.

## Model

One alphabet W, ANY ordering of the 26 letters. For letter k (counted from 1) of word number w:

    place_W(cipher) = place_W(plain) + a * w + b * k + c   (mod 26)

for any a, b in 0..25 (a = b = 1 is the Ragbaby rule; negative steps and deciphering direction are included
because a and b run over all residues). The word number of the first known word and the number of words
between the known words are unknown, so each known word group has its own free constant: c1 for
EASTNORTHEAST, c2 for BERLINCLOCK, each 0..25.

Word divisions (648): EAST|NORTH|EAST, EAST|NORTHEAST, EASTNORTH|EAST or one word; BERLIN|CLOCK or one word;
the first word of each group may have begun 0 to 8 letters before the known letters (as in SOUTHEAST).

Systems: 26^4 x 648 = 296,120,448.

## Test (exact, no key search, no statistics needed for the exclusion)

The 24 known places give place_W(cipher) - place_W(plain) = shift. These tie the letters of W together. A
system is excluded if (1) the ties contradict each other round a loop (this includes a letter enciphered as
itself with a shift that is not 0), or (2) two different letters are forced onto the same place of W. A
system that passes both is completed exactly: a search for a full arrangement of the 26 letters; if one
exists the system is a survivor.

## Decision rule (fixed now)

- 0 survivors: Ragbaby-type ciphers of this family are excluded for every alphabet, exactly.
- Survivors: each is listed with its alphabet constraints and the text it fixes; they are compared with the
  number of survivors of 20 shuffled texts (K4's letters permuted, seed [4503, j]). More survivors than every
  shuffled text, or a survivor at a = b = 1, means "examine by hand". Otherwise: chance survivors, no
  candidate, no exclusion claimed for those systems.

## Controls (before K4 is read)

- 400 planted systems (random alphabet, a, b, constants, division; seed [4501, k]): each must survive at its
  own parameters, and its planted alphabet must satisfy every equation literally.
- Compiled test against a separate plain Python test on 20,000 random systems of planted and shuffled texts.
- The completion search is checked on planted texts (it must return an arrangement that satisfies every
  equation) and on a system built to be impossible.
- 20 shuffled texts through the complete scan.

## Not covered

Shifts that are not linear in word number and place in the word. Two alphabets. A transposition before or
after. Wrong letters under the known words. Word divisions other than the 648.
