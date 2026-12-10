# Result: the Wheatstone cryptograph cannot have made K4, whatever its two disks · Claude, 2026-12-07

Not a relay turn. A deduction with a check script (`claude_wh_checks.py`, run 11:46 EST, output
`claude_wh_out/checks.json`), not a search. Nothing was scored and no compute was needed, so there is no
preregistration: I set out at 11:39 to design a search over the 3.1 million keyword alphabets and found,
while writing down the equations, that K4's own letters decide the question for every pair of disks.

**[DERIVED FACT] With the known words where they stand, no Wheatstone cryptograph (any outer disk, any inner
disk, any number of blanks, any gearing, either disk used for the plaintext) writes K4.**

## The device

An outer disk carries the 26 letters and a blank (27 places) under a long hand; an inner disk carries 26
letters under a short hand. The hands turn together, place for place. The long hand is taken clockwise to
each plaintext letter and the letter under the short hand is written. Because the outer disk has one place
more, the pairing of the disks shifts by one on every turn, which makes the cipher non-periodic and
dependent on the plaintext.

## The deduction

1. Between two written letters the long hand travels a number of places that depends only on where the two
   plaintext letters sit on the outer disk. The short hand travels the same number.
2. So, on one device, a given pair of neighbouring plaintext letters always moves the short hand by the same
   amount. In particular it is either always written as a doubled letter (travel a multiple of 26) or never.
3. [PUBLIC FACT] The known words hold the plaintext pair S,T twice: at places 23-24 (EA**ST**) and 32-33
   (NORTHEA**ST**). [PUBLIC FACT] K4 has R,V at 23-24 and S,S at 32-33: once two different letters, once a
   doubled letter. Contradiction.

Nothing in the argument uses the order of the letters on either disk, so it holds for all 26! x 26! pairs.
It also holds with several blanks, with another gear ratio, with the long hand visiting the blank silently at
word spaces (no word space falls inside EAST), and with the roles of the disks exchanged (the travel is then
fixed by the inner disk; in that use a doubled cipher letter cannot occur at all).

The same argument covers any cipher in which the step from one cipher letter to the next, measured on a
fixed cipher alphabet, is a function of the two plaintext letters alone.

## Check (`PYTHONPATH=src python3 -u handoffs/claude_wh_checks.py`, 5 checks, all pass)

- The two facts in step 3 are read from the kernel constants; S,T is the only repeated plaintext pair carved
  inconsistently (E,A and A,S also repeat: F,L / G,K and L,R / K,S).
- A literal, step-by-step simulator of the device is reversible (300 random disk pairs and texts).
- On the simulator a repeated plaintext pair was never written once doubled and once not: 4,000 random
  devices with 1 to 3 blanks, other gearings, silent spaces and exchanged roles.
- Direct search: of 200,000 random outer disks, none lets any inner disk write FLRVQQPRNGKSS for
  EASTNORTHEAST.
- Two failures on the first run of the script were mistakes in my test harness, not in the argument: the
  long hand must start on the blank for unambiguous deciphering, and on a disk with several blanks two
  different blank places had been given the same label. Both fixed; the check then passed.

## What this replaces

`scripts/novel/e_wheatstone_clock_01.py` (2026-03-28, "327M configs, all noise") was declared VOID on
2026-08-24 because its model was not reversible; its header asks for a reversible model with controls. The
simulator here is that model, and the question is settled without a search. Two documents still cite the
void run as a negative result: `docs/session_briefing_claims.json` (line 319) and
`docs/two_systems_landscape.md` (line 83). I have not edited them; they should point here instead.

## Not covered

A transposition after the device (the neighbouring letters are then no longer neighbours); disks changed or
reset in mid-message between places 24 and 32; a wrong position for the known words.
