#!/usr/bin/env python3
"""claude_fm_enc.py (turn 053): standard Fractionated Morse written on its own, as the oracle for claude_fm.py.

Plain Python, no import from the test.  American Cryptogram Association form: every letter in International Morse, one
separator (x) after each letter inside a word, two between words, nothing after the last letter, then 0 to 2 separators
to reach a multiple of three; the marks are taken three at a time and each trio is replaced by the letter written under
it in a table of the 26 trios (xxx cannot occur).

    ops/tools/handoff_runner.py handoffs/claude_fm_enc.py          (prints the worked example and a round trip)
"""
from __future__ import annotations

import sys

AZ = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
SEP = "x"
CODE = {
    "A": ".-", "B": "-...", "C": "-.-.", "D": "-..", "E": ".", "F": "..-.", "G": "--.", "H": "....", "I": "..",
    "J": ".---", "K": "-.-", "L": ".-..", "M": "--", "N": "-.", "O": "---", "P": ".--.", "Q": "--.-", "R": ".-.",
    "S": "...", "T": "-", "U": "..-", "V": "...-", "W": ".--", "X": "-..-", "Y": "-.--", "Z": "--..",
    "1": ".----", "2": "..---", "3": "...--", "4": "....-", "5": ".....", "6": "-....", "7": "--...", "8": "---..",
    "9": "----.", "0": "-----",
    ".": ".-.-.-", ",": "--..--", ":": "---...", "?": "..--..", "'": ".----.", "-": "-....-", "/": "-..-.",
    "(": "-.--.", ")": "-.--.-", '"': ".-..-.", "=": "-...-", "+": ".-.-.", "@": ".--.-.",
}


def trio_table() -> list[str]:
    """The 26 trios in the Association's order: first mark slowest, marks in the order dot, dash, separator."""
    out = []
    for a in ".-x":
        for b in ".-x":
            for c in ".-x":
                if a + b + c != SEP * 3:
                    out.append(a + b + c)
    return out


def to_marks(plain: str) -> str:
    """Words are separated by single blanks."""
    words = plain.split(" ")
    if any(w == "" for w in words):
        raise ValueError("empty word")
    return (SEP + SEP).join(SEP.join(CODE[ch] for ch in w) for w in words)


def pad(marks: str) -> str:
    return marks + SEP * (-len(marks) % 3)


def keyed(alphabet26: str) -> dict[str, str]:
    """trio -> letter for a 26-letter alphabet written under the table."""
    if sorted(alphabet26) != list(AZ):
        raise ValueError("not an alphabet")
    return dict(zip(trio_table(), alphabet26))


def encipher_marks(marks: str, table: dict[str, str]) -> str:
    if len(marks) % 3:
        raise ValueError("marks are not a multiple of three")
    return "".join(table[marks[i:i + 3]] for i in range(0, len(marks), 3))


def encipher(plain: str, alphabet26: str) -> str:
    return encipher_marks(pad(to_marks(plain)), keyed(alphabet26))


def carve(cipher: str, start: int, stride: int) -> str:
    """Put cipher letter i at carved position (start + stride*i) mod n, so that reading the carved text from `start` with
    `stride` gives the cipher back."""
    n = len(cipher)
    out: list[str | None] = [None] * n
    for i, ch in enumerate(cipher):
        q = (start + stride * i) % n
        if out[q] is not None:
            raise ValueError("reading order is not one to one")
        out[q] = ch
    return "".join(out)  # type: ignore[arg-type]


def read_order(carved: str, start: int, stride: int) -> str:
    n = len(carved)
    return "".join(carved[(start + stride * i) % n] for i in range(n))


def decipher_marks(cipher: str, table: dict[str, str]) -> str:
    """table: trio -> letter.  KeyError for a cipher letter without a trio."""
    inv = {v: k for k, v in table.items()}
    if len(inv) != len(table):
        raise ValueError("table is not one to one")
    return "".join(inv[ch] for ch in cipher)


def read_marks(marks: str) -> str:
    """Strict reading of a padded mark stream.  ValueError when it is not a standard message."""
    body = marks.rstrip(SEP)
    if len(marks) - len(body) > 2:
        raise ValueError("more than two closing separators")
    if body == "" or body[0] == SEP:
        raise ValueError("does not start with a code")
    inv = {v: k for k, v in CODE.items()}
    words = []
    for w in body.split(SEP + SEP):
        if w == "" or w[0] == SEP or w[-1] == SEP:
            raise ValueError("three separators in a row")
        letters = []
        for c in w.split(SEP):
            if c not in inv:
                raise ValueError("not a code: " + c)
            letters.append(inv[c])
        words.append("".join(letters))
    return " ".join(words)


def main() -> int:
    ct = encipher("COME AT ONCE", "ROUNDTABLECFGHIJKMPQSVWXYZ")
    print("worked example (recalled from the Association's description): COME AT ONCE ->", ct, "| expected CBIILTMHVVFL |",
          "OK" if ct == "CBIILTMHVVFL" else "DIFFERENT")
    back = read_marks(decipher_marks(ct, keyed("ROUNDTABLECFGHIJKMPQSVWXYZ")))
    print("round trip:", back, "| carve and read back:", read_order(carve(ct, 5, 7), 5, 7) == ct)
    return 0 if ct == "CBIILTMHVVFL" and back == "COME AT ONCE" else 1


if __name__ == "__main__":
    sys.exit(main())
