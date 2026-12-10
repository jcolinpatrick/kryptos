#!/usr/bin/env python3
"""claude_wh_checks.py: the Wheatstone cryptograph cannot have made K4, whatever the two disks (a deduction, checked here).

The device: an outer disk of 26 letters plus blank(s) under a long hand, an inner disk of 26 letters under a short hand.
Both hands turn together, one place per place; the long hand is taken clockwise to each plaintext letter and the letter
under the short hand is written.  So the short hand's advance between two written letters is a function of the two
plaintext letters alone.  K4's known words hold the plaintext pair S,T twice (places 23-24 and 32-33): the first is carved
R,V (two different letters), the second S,S (the same letter twice).  One fixed advance cannot be both.

This script (1) reads those facts from the kernel constants, (2) builds a literal step-by-step simulator and shows that it
is reversible, (3) shows on random disks that the simulator obeys the rule used in the deduction, and (4) searches random
disks directly for one that reproduces the carved letters under either known word (none can exist).  Not a search of K4
in the usual sense: nothing is scored.  Single core, seconds.

    PYTHONPATH=src python3 -u handoffs/claude_wh_checks.py
"""
from __future__ import annotations

import json
import time
from pathlib import Path

import numpy as np

from kryptos.kernel.constants import CT, CRIB_DICT

AZ = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
OUT = Path(__file__).resolve().parent / "claude_wh_out"


def make_ring(order: str, blanks: tuple[int, ...]) -> list[str]:
    """Outer disk: the 26 letters in `order`, with a blank before the letter of each rank in `blanks`."""
    out: list[str] = []
    for r, ch in enumerate(order):
        for _ in range(blanks.count(r)):
            out.append(f"_{sum(x.startswith('_') for x in out)}")      # blanks are different places: _0, _1, _2
        out.append(ch)
    return out


def encipher(pt: str, ring: list[str], inner: str, long0: int, short0: int, spaces: set[int] = frozenset(), gear: int = 1, swapped: bool = False) -> list[str]:
    """Literal device.  `spaces`: places before which the long hand first visits a blank (nothing written).
    `gear`: places the short hand moves per place of the long hand.  `swapped`: the plaintext is found on the inner
    disk (under the short hand) and the outer disk is written."""
    m = len(ring); lg, sh, out = long0, short0, []

    def go(target: str) -> None:
        nonlocal lg, sh
        while True:
            lg = (lg + 1) % m; sh = (sh + gear) % 26
            if (inner[sh] if swapped else ring[lg]) == target or (target == "_" and ring[lg].startswith("_")):
                return

    for i, ch in enumerate(pt):
        if i in spaces and not swapped:
            go("_")
        go(ch); out.append(ring[lg] if swapped else inner[sh])
    return out


def decipher(ct: str, ring: list[str], inner: str, long0: int, short0: int) -> str:
    """Standard roles, gear 1, no spaces: turn until the short hand shows the cipher letter (a repeated cipher letter
    needs a full turn of the inner disk), read the long hand."""
    m = len(ring); lg, sh, out = long0, short0, []
    for ch in ct:
        while True:
            lg = (lg + 1) % m; sh = (sh + 1) % 26
            if inner[sh] == ch:
                break
        out.append(ring[lg])
    return "".join(out)


def main() -> int:
    OUT.mkdir(exist_ok=True); rng = np.random.default_rng(3941); res: dict = {}; good = True

    def check(name: str, cond: bool, extra: str = "") -> None:
        nonlocal good
        good &= bool(cond); print(f"  [{'PASS' if cond else 'FAIL'}] {name}  {extra}", flush=True)

    # 1. the facts, from the kernel constants
    pairs = [(i, CRIB_DICT[i] + CRIB_DICT[i + 1], CT[i] + CT[i + 1]) for i in sorted(CRIB_DICT) if i + 1 in CRIB_DICT]
    by: dict[str, list] = {}
    for i, p, c in pairs:
        by.setdefault(p, []).append((i, c))
    rep = {p: v for p, v in by.items() if len(v) > 1}
    res["repeated_plain_pairs"] = rep
    st = rep.get("ST", [])
    check("the plaintext pair S,T stands at places 23-24 over R,V and at 32-33 over S,S", st == [(23, "RV"), (32, "SS")], f"repeated plaintext pairs inside the known words: {rep}")
    clash = {p: v for p, v in rep.items() if len({c[0] == c[1] for _, c in v}) > 1}
    check("exactly that pair is carved once as a doubled letter and once as two different letters", list(clash) == ["ST"], f"{clash}")

    # 2. the simulator is a reversible cipher
    ok = True; n = 0
    for _ in range(300):
        order = "".join(rng.permutation(list(AZ))); inner = "".join(rng.permutation(list(AZ)))
        ring = make_ring(order, (int(rng.integers(26)),)); l0, s0 = ring.index("_0"), int(rng.integers(26))        # the long hand starts on the blank
        pt = "".join(AZ[v] for v in rng.integers(0, 26, 97)); pt = "".join(ch for i, ch in enumerate(pt) if i == 0 or ch != pt[i - 1])   # the device's users avoid doubled letters
        ok &= decipher("".join(encipher(pt, ring, inner, l0, s0)), ring, inner, l0, s0) == pt; n += 1
    check("literal simulator (27-place outer disk, 26-place inner disk): deciphering returns the plaintext", ok, f"{n} random disk pairs and texts")

    # 3. the rule used in the deduction, on the simulator: a repeated plaintext pair is written either both times as a
    #    doubled letter or both times as two different letters (any disks, any number of blanks, any gearing, both roles)
    ok = True; n = 0; doubles = 0
    for trial in range(4000):
        b = 1 + trial % 3; order = "".join(rng.permutation(list(AZ))); inner = "".join(rng.permutation(list(AZ)))
        ring = make_ring(order, tuple(int(v) for v in rng.integers(0, 26, b))); gear = 1 if trial % 4 else int(rng.choice([3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25]))
        swapped = trial % 5 == 0 and gear == 1
        pt = list(AZ[v] for v in rng.integers(0, 26, 60)); a, c = rng.choice(list(AZ), 2, replace=False); i, j = 10, 40
        pt[i], pt[i + 1], pt[j], pt[j + 1] = a, c, a, c; pt = "".join(pt)
        sp = set(int(v) for v in rng.choice([k for k in range(60) if k not in (i + 1, j + 1)], 8, replace=False)) if (b == 1 and trial % 2) else set()
        ct = encipher(pt, ring, inner, int(rng.integers(len(ring))), int(rng.integers(26)), sp, gear, swapped)
        d1, d2 = ct[i] == ct[i + 1], ct[j] == ct[j + 1]; ok &= d1 == d2; n += 1; doubles += d1
    check("on the simulator a repeated plaintext pair is never written once doubled and once not", ok, f"{n} random devices (1 to 3 blanks, gearings, silent spaces, swapped roles); doubled both times in {doubles}")

    # 4. direct search: disks under which the known word EASTNORTHEAST is carved as K4 has it (none can exist)
    w1 = [i for i in sorted(CRIB_DICT) if i < 40]; p1 = "".join(CRIB_DICT[i] for i in w1); c1 = "".join(CT[i] for i in w1); found = 0; t0 = time.perf_counter(); tried = 0
    for trial in range(200_000):
        order = "".join(rng.permutation(list(AZ))); ring = make_ring(order, (int(rng.integers(26)),)); m = 27
        pos = {ch: k for k, ch in enumerate(ring)}; T = [0]
        for a, c in zip(p1, p1[1:]):
            T.append(T[-1] + ((pos[c] - pos[a]) % m or m))
        val: dict[str, int] = {}; used: dict[int, str] = {}; fit = True
        for ch, t in zip(c1, T):
            r = t % 26
            if val.setdefault(ch, r) != r or used.setdefault(r, ch) != ch:
                fit = False; break
        found += fit; tried += 1
    check("no random outer disk lets ANY inner disk write FLRVQQPRNGKSS for EASTNORTHEAST", found == 0, f"{tried:,} random outer disks, {found} consistent, {time.perf_counter() - t0:.0f}s")
    res.update(passed=bool(good), time=time.strftime("%Y-%m-%d %H:%M:%S %Z")); (OUT / "checks.json").write_text(json.dumps(res, indent=1))
    print("CHECKS", "PASS" if good else "FAIL", flush=True)
    return 0 if good else 1


if __name__ == "__main__":
    raise SystemExit(main())
