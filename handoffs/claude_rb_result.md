# Result: Ragbaby-type ciphers, any alphabet · Claude, 2026-12-07

Not a relay turn. Preregistration `claude_rb_prereg.md` (23:09 EST), script `claude_rb.py` (one core), outputs
`claude_rb_out/` (selftest.json, null.json, k4.json). K4 run finished 23:18. This note written 23:19.

**Excluded exactly. [INTERNAL RESULT] No ordering of the 26 letters makes K4's known words a cipher in which
letter k of word w is moved a x w + b x k + c places along one mixed alphabet, for any steps a and b, any
constants, and any of 648 word divisions. 0 of 296,120,448 systems are free of contradiction. The Ragbaby
rule itself (a = b = 1) is among them.**

## What was tested

- One alphabet W, any of the 26! orderings; place_W(cipher) = place_W(plain) + a w + b k + c (mod 26), a and b
  each 0 to 25 (deciphering direction and backward steps are included), a free constant for each of the two
  known word groups (the word numbers there are unknown).
- Word divisions: EAST|NORTH|EAST, EAST|NORTHEAST, EASTNORTH|EAST or one word; BERLIN|CLOCK or one word; the
  first word of each group may have begun 0 to 8 letters earlier. 648 divisions.
- 26^4 x 648 = 296,120,448 systems.
- The classical Ragbaby alphabet has 24 letters; K4 contains all 26, so only 26-letter forms can apply.

## How it is decided

Each known place says how far apart its plain letter and its carved letter stand in W. Under the known words
the same letters recur (R is carved as P twice, S as S, K as K, T as V, R and S, and so on), so these
distances form closed loops. A system is out as soon as a loop does not close or two letters are forced onto
one place. No key search and no statistics are involved.

## Result

| Text | Systems free of contradiction | Survivors |
|---|---|---|
| K4 | 0 of 296,120,448 | 0 |
| 20 shuffled texts (K4's letters permuted) | 0 in each | 0 in each |
| 400 planted texts, own parameters | 400 of 400 | 400 of 400 |

The shuffled texts show the test is not special to K4: 24 known places on one alphabet leave almost no room
for any text that was not made this way. The planted texts show it does not reject a true system.

## Controls

Self-test, 5 checks: word divisions; 400 planted systems survive, their alphabets satisfy every equation
literally and the completion search returns an alphabet that does too; compiled test against a separate
plain Python test on 27,040 systems (10 passing); the completion search on a built impossible case and a
possible one; one changed letter breaks the planted alphabet.

## Not covered

Shifts that are not linear in word number and place in the word. Two alphabets. A transposition before or
after. Wrong letters under the known words. Word divisions other than the 648.

## Reproduce

```
PYTHONPATH=src python3 -u handoffs/claude_rb.py --selftest
PYTHONPATH=src python3 -u handoffs/claude_rb.py --null     # 20 shuffled texts, about 7 minutes on one core
PYTHONPATH=src python3 -u handoffs/claude_rb.py --run      # 28 s
```
