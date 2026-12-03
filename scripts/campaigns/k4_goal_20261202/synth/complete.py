"""complete.py - what to do with a full survivor of the key-difference filter.

A survivor is a keystream k with all 11 same-letter differences right. Under C = pi(P) + sign*k the
"intermediate text" x_i = (C_i - sign*k_i) mod 26 equals pi(P_i), so the plaintext is a SIMPLE
SUBSTITUTION of x. The 24 crib positions pin pi on 13 letters (A B C E H I K L N O R S T); the other
13 letters are found by a quadgram hill-climb over the 73 unknown positions. (The Beaufort-type form
C = k - pi(P) gives the intermediate text -x, the same substitution problem.)

A full crib match proves nothing on its own: the hill-climb score is compared with (a) ordinary English
and (b) the score the same hill-climb reaches on RANDOM intermediate text with the same pinned letters.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Sequence

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from k4base import AZ, C, CRIB, POS  # noqa: E402

QUAD_PATH = "/home/cpatrick/kryptos/data/english_quadgrams.json"   # read-only: log10 probabilities
N = 97
ENGLISH_SAMPLE = (
    "ITWASABRIGHTCOLDDAYINAPRILANDTHECLOCKSWERESTRIKINGTHIRTEENTHEWINDWASBLOWINGDOWNTHESTREETANDTHEPEOPLE"
    "HURRIEDHOMEWARDWITHTHEIRCOATSPULLEDTIGHTAGAINSTTHEWEATHERNOONENOTICEDTHEOLDMANSTANDINGBYTHEGATEWATCHING"
    "THEWINDOWSOFTHEHOUSEACROSSTHEROADWHERETHELIGHTSHADNOTBEENSEENFORMANYYEARS")
SYNTHETIC_PLAINTEXT = ("THESHADOWPOINTSSLOWLY" "EASTNORTHEAST" "FROMTHEOLDWALLTOWARDTHEHIDDEN" "BERLINCLOCK"
                       "WHEREITWAITSFORTHELIGHT")          # test fixture only, NOT a K4 claim


def load_quadgrams(path: str = QUAD_PATH) -> np.ndarray:
    """26^4 float32 table of log10 probabilities; unseen quadgrams get (min - 1)."""
    with open(path) as fh:
        d = json.load(fh)
    floor = min(d.values()) - 1.0
    tab = np.full(26 ** 4, floor, dtype=np.float32)
    for q, v in d.items():
        if len(q) == 4 and q.isalpha():
            a, b, c, e = (ord(ch) - 65 for ch in q.upper())
            tab[((a * 26 + b) * 26 + c) * 26 + e] = v
    return tab


def qscore(t: np.ndarray, quad: np.ndarray) -> float:
    idx = ((t[:-3] * 26 + t[1:-2]) * 26 + t[2:-1]) * 26 + t[3:]
    return float(quad[idx].sum())


def intermediate(vec: Sequence[int], sign: int, ct: Sequence[int] = C) -> np.ndarray:
    return np.array([(ct[i] - sign * int(vec[i])) % 26 for i in range(N)], dtype=np.int64)


def solve_pi(x: np.ndarray, crib: dict[int, str] = CRIB) -> tuple[dict[str, int], bool, bool]:
    """pi on the crib letters from x at the crib positions. Returns (pi, consistent, injective)."""
    pi: dict[str, int] = {}
    consistent = True
    for p in sorted(crib):
        if crib[p] in pi and pi[crib[p]] != int(x[p]):
            consistent = False
        pi.setdefault(crib[p], int(x[p]))
    return pi, consistent, len(set(pi.values())) == len(pi)


def hill_climb(x: np.ndarray, pi: dict[str, int], quad: np.ndarray, rng: np.random.Generator,
               restarts: int = 200) -> tuple[str, float]:
    """Best simple-substitution completion of x given the pinned crib letters."""
    sym2let = np.full(26, -1, dtype=np.int64)
    for letter, sym in pi.items():
        sym2let[sym] = AZ.index(letter)
    free_syms = [s for s in range(26) if sym2let[s] < 0]
    free_lets = [i for i in range(26) if AZ[i] not in pi]
    assert len(free_syms) == len(free_lets)
    pairs = [(a, b) for a in range(len(free_syms)) for b in range(a + 1, len(free_syms))]
    best_s, best_t = -1e18, None
    for _ in range(restarts):
        perm = rng.permutation(free_lets)
        m = sym2let.copy()
        m[free_syms] = perm
        s = qscore(m[x], quad)
        improved = True
        while improved:
            improved = False
            for k in rng.permutation(len(pairs)):
                a, b = pairs[k]
                sa, sb = free_syms[a], free_syms[b]
                m[sa], m[sb] = m[sb], m[sa]
                s2 = qscore(m[x], quad)
                if s2 > s + 1e-9:
                    s, improved = s2, True
                else:
                    m[sa], m[sb] = m[sb], m[sa]
        if s > best_s:
            best_s, best_t = s, m[x].copy()
    return "".join(AZ[i] for i in best_t), best_s


def completion_null(pi: dict[str, int], quad: np.ndarray, rng: np.random.Generator, n: int = 12,
                    restarts: int = 60) -> list[float]:
    """Scores the same hill-climb reaches when the 73 non-crib symbols are uniformly random."""
    out = []
    for _ in range(n):
        x = rng.integers(0, 26, size=N)
        for p in POS:
            x[p] = pi[CRIB[p]]
        out.append(hill_climb(x, pi, quad, rng, restarts)[1] / (N - 3))
    return out


def complete_candidate(vec: Sequence[int], sign: int, quad: np.ndarray, seed: int = 0,
                       ct: Sequence[int] = C, restarts: int = 200, null_n: int = 12) -> dict:
    rng = np.random.default_rng(seed)
    x = intermediate(vec, sign, ct)
    pi, consistent, injective = solve_pi(x)
    out: dict = {"consistent_on_cribs": consistent, "pi_injective_on_crib_letters": injective,
                 "pi_crib": {k: AZ[v] for k, v in sorted(pi.items())},
                 "intermediate_text": "".join(AZ[int(v)] for v in x)}
    if not consistent:
        out["verdict"] = "not a survivor (crib letters inconsistent)"
        return out
    if not injective:
        out["verdict"] = ("pi maps two different crib letters to the same value: such a cipher could not be "
                          "deciphered, so this survivor is not a usable encryption rule")
        return out
    text, s = hill_climb(x, pi, quad, rng, restarts)
    eng = np.array([ord(ch) - 65 for ch in ENGLISH_SAMPLE])
    nulls = completion_null(pi, quad, rng, null_n)
    per = s / (N - 3)
    known = sum(1 for i in range(N) if i not in CRIB and int(x[i]) in set(pi.values()))
    out.update({"best_text": text, "quad_log10_per_gram": round(per, 3),
                "english_reference_per_gram": round(qscore(eng, quad) / (len(eng) - 3), 3),
                "random_fit_null_per_gram": {"max": round(max(nulls), 3), "mean": round(float(np.mean(nulls)), 3),
                                              "n": len(nulls)},
                "non_crib_letters_fixed_by_crib_alphabet": known, "free_parameters": "13 free letters of pi (13! orders)",
                "verdict": ("reads no better than a random fit" if per <= max(nulls) + 0.15 else
                            "scores above the random-fit null: inspect by eye, a candidate only")})
    return out


def selftest(seed: int = 5) -> tuple[bool, str]:
    """Plant a synthetic English plaintext with the cribs in place, a random alphabet and a random key;
    recover the plaintext from the key alone."""
    pt = SYNTHETIC_PLAINTEXT
    assert len(pt) == N and all(pt[p] == CRIB[p] for p in POS)
    rng = np.random.default_rng(seed)
    quad = load_quadgrams()
    worst = 1.0
    for sign in (1, -1):
        pi = rng.permutation(26)
        key = rng.integers(0, 10 ** 6, size=N)
        ct = [int((pi[AZ.index(ch)] + sign * int(key[i])) % 26) for i, ch in enumerate(pt)]
        res = complete_candidate(key, sign, quad, seed=seed, ct=ct, restarts=120, null_n=6)
        if "best_text" not in res:
            return False, "completion did not run"
        acc = sum(a == b for a, b in zip(res["best_text"], pt)) / N
        worst = min(worst, acc)
        if res["quad_log10_per_gram"] <= res["random_fit_null_per_gram"]["max"] + 0.15:
            return False, "planted English not separated from the random-fit null"
    return worst >= 0.9, f"(letters recovered >= {worst:.0%}; planted {res['quad_log10_per_gram']} vs null max {res['random_fit_null_per_gram']['max']} per gram)"


if __name__ == "__main__":
    ok, msg = selftest()
    print("complete.py selftest", "PASS" if ok else "FAIL", msg)
