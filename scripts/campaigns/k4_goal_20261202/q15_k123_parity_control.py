#!/usr/bin/env python3
"""Q15: K1-K3 control for the two crib parity regularities.

Slide K4's crib template (13 letters at relative offset 21, 11 at offset 63) over each solved section, using the
verified plaintext/ciphertext of the repo (e_crib_75.verified_texts: decryption-checked).  At each placement:
  primal: (C_i + i) mod 2 constant within each plaintext letter      checks = sum(n_letter - 1) over plaintext letters
  dual:   (P_i + i) mod 2 constant within each ciphertext letter     checks = same over ciphertext letters
Under a random-letter model a placement passes with probability 2^-checks; the expected count is the sum.
Matched null: ciphertext letters shuffled within the section (1,000 shuffles).  Numberings AZ and KA.
K1, K2 are co-linear Quagmire III (the closest known relatives of K4); K3 is a pure transposition, so its
co-linear pairs are unrelated letters (a second, method-free control).
"""
from __future__ import annotations
import random, sys
sys.path.insert(0, "/home/cpatrick/kryptos/scripts/crib_analysis")
sys.path.insert(0, "/data/kryptos/analysis_runs/k4_goal_20261202")
import e_crib_75_sculpture_running_key_verified as e75   # noqa: E402
from k4base import CT as K4CT, CRIB, AZ, KA               # noqa: E402

REL = list(range(21, 34)) + list(range(63, 74))
NUM = {"AZ": {c: i for i, c in enumerate(AZ)}, "KA": {c: i for i, c in enumerate(KA)}}


def check(c: str, p: str, s: int, num: dict, kind: str) -> tuple[int, bool]:
    grp: dict[str, set] = {}; cnt: dict[str, int] = {}
    for r in REL:
        i = s + r; key = p[i] if kind == "primal" else c[i]
        val = (num[c[i]] if kind == "primal" else num[p[i]]) + r
        grp.setdefault(key, set()).add(val % 2); cnt[key] = cnt.get(key, 0) + 1
    checks = sum(v - 1 for v in cnt.values())
    return checks, all(len(v) == 1 for v in grp.values())


def scan(c: str, p: str, num: dict) -> dict:
    out = {"n": 0, "primal": 0, "dual": 0, "both": 0, "e_primal": 0.0, "e_dual": 0.0, "e_both": 0.0}
    for s in range(len(c) - 73):
        n1, ok1 = check(c, p, s, num, "primal"); n2, ok2 = check(c, p, s, num, "dual")
        out["n"] += 1; out["primal"] += ok1; out["dual"] += ok2; out["both"] += ok1 and ok2
        out["e_primal"] += 2.0 ** -n1; out["e_dual"] += 2.0 ** -n2; out["e_both"] += 2.0 ** -(n1 + n2)
    return out


def main() -> None:
    t = e75.verified_texts()
    secs = {"K1": (t["K1CT"], t["K1PT"]), "K2": (e75._letters(t["K2CT"]), e75._letters(t["K2PT"])), "K3": (t["K3CT"], t["K3PT"])}
    p4 = "".join(CRIB.get(i, "?") for i in range(97))
    for nm in ("AZ", "KA"):
        n1, ok1 = check(K4CT, p4, 0, NUM[nm], "primal"); n2, ok2 = check(K4CT, p4, 0, NUM[nm], "dual")
        print(f"K4 {nm}: primal checks={n1} pass={ok1}  dual checks={n2} pass={ok2}")
    rng = random.Random(15)
    for sec, (c, p) in secs.items():
        assert len(c) == len(p), sec
        for nm in ("AZ", "KA"):
            r = scan(c, p, NUM[nm])
            nulls = []
            for _ in range(1000):
                cl = list(c); rng.shuffle(cl); nulls.append(scan("".join(cl), p, NUM[nm]))
            mean = {k: sum(x[k] for x in nulls) / len(nulls) for k in ("primal", "dual", "both")}
            ge = {k: sum(x[k] >= r[k] for x in nulls) / len(nulls) for k in ("primal", "dual", "both")}
            print(f"{sec} {nm} len={len(c)} placements={r['n']}: "
                  f"primal {r['primal']} (random-letter exp {r['e_primal']:.2f}, shuffle mean {mean['primal']:.2f}, P(null>=obs) {ge['primal']:.3f}) | "
                  f"dual {r['dual']} (exp {r['e_dual']:.2f}, shuffle {mean['dual']:.2f}, P {ge['dual']:.3f}) | "
                  f"both {r['both']} (exp {r['e_both']:.4f}, shuffle {mean['both']:.3f}, P {ge['both']:.3f})")


if __name__ == "__main__":
    main()
