#!/usr/bin/env python3
"""Independent check of Codex's hand-checkable K4 arguments of 2026-12-15/16.

Written 2026-12-16 by a Claude Code session that did not use Codex's code.
Standard library only. Ciphertext and known letters come from the kernel.

    PYTHONPATH=src python3 scripts/audit/audit_codex_pencil_checks_2026_12_16.py

Each section states the model, checks the quoted letters against the kernel
constants, and then either decides the claim exactly or tests the lemma on
random instances of the model (labelled "property test"). Places are counted
from 1, as in Codex's notes; the kernel counts from 0.

Exit status 0 only if every check agrees with the note it tests.
"""
from __future__ import annotations

import itertools
import random
import sys

from kryptos.kernel.constants import CT, CRIB_DICT, KRYPTOS_ALPHABET

AZ = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
KA = KRYPTOS_ALPHABET
assert len(CT) == 97 and sorted(KA) == list(AZ)
KNOWN = sorted(i + 1 for i in CRIB_DICT)          # places, 1-based
assert KNOWN == list(range(22, 35)) + list(range(64, 75))


def P(n: int) -> str:
    return CRIB_DICT[n - 1]


def C(n: int) -> str:
    return CT[n - 1]


RESULTS: list[tuple[str, bool, str]] = []


def record(name: str, ok: bool, detail: str) -> None:
    RESULTS.append((name, ok, detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {detail}")


# --------------------------------------------------------------------------
# 0. The letters every note quotes
# --------------------------------------------------------------------------
def check_premises() -> None:
    facts = {22: "EF", 23: "AL", 24: "SR", 25: "TV", 26: "NQ", 27: "OQ", 28: "RP",
             29: "TR", 30: "HN", 31: "EG", 32: "AK", 33: "SS", 34: "TS",
             64: "BN", 65: "EY", 66: "RP", 67: "LV", 68: "IT", 69: "NT", 70: "CM",
             71: "LZ", 72: "OF", 73: "CP", 74: "KK"}
    bad = [n for n, pc in facts.items() if P(n) + C(n) != pc]
    record("premises", not bad and len(facts) == 24,
           "all 24 quoted plain/carved pairs match the kernel" if not bad else f"mismatch at {bad}")


# --------------------------------------------------------------------------
# 1. One fixed Latin table, repeating key (codex_any_latin SEVEN.md,
#    codex_unwritten_swaps HAND.md)
#
# A key position selects a row of one fixed 26x26 table in which every letter
# occurs once per row and once per column. Filled cells are (row, input) ->
# output. Two key positions that share a cell must be the same row. A set of
# at most 25 consistent cells always completes to a full table (Evans'
# conjecture, proved by Smetaniuk 1981), and there are never more than 24
# cells here, so consistency of the cells decides the question exactly.
# --------------------------------------------------------------------------
def latin_cells_feasible(cells: list[tuple[int, str, str]]) -> tuple[bool, int]:
    """cells: (key position, input letter, output letter).
    Returns (feasible, minimum number of distinct rows)."""
    keys = sorted({k for k, _, _ in cells})
    parent = {k: k for k in keys}

    def find(a):
        while parent[a] != a:
            parent[a] = parent[parent[a]]
            a = parent[a]
        return a

    seen: dict[tuple[str, str], int] = {}
    for k, x, y in cells:                       # same input, same output => same row
        if (x, y) in seen:
            parent[find(k)] = find(seen[(x, y)])
        else:
            seen[(x, y)] = k
    groups: dict[int, set[tuple[str, str]]] = {}
    for k, x, y in cells:
        groups.setdefault(find(k), set()).add((x, y))

    def row_ok(cs: set[tuple[str, str]]) -> bool:
        return len({x for x, _ in cs}) == len(cs) == len({y for _, y in cs})

    if not all(row_ok(cs) for cs in groups.values()):
        return False, 0
    gl = list(groups.values())
    n = len(gl)
    compat = [[row_ok(gl[a] | gl[b]) and not (gl[a] & gl[b]) or a == b for b in range(n)] for a in range(n)]
    # distinct groups never share a cell (they would have been merged), so the
    # minimum number of rows is the chromatic number of the conflict graph.
    order = sorted(range(n), key=lambda a: -sum(not compat[a][b] for b in range(n)))
    best = [n]

    def colour(idx: int, classes: list[list[int]]) -> None:
        if len(classes) >= best[0]:
            return
        if idx == n:
            best[0] = len(classes)
            return
        v = order[idx]
        for cl in classes:
            if all(compat[v][u] for u in cl):
                cl.append(v)
                colour(idx + 1, classes)
                cl.pop()
        classes.append([v])
        colour(idx + 1, classes)
        classes.pop()

    colour(0, [])
    return True, best[0]


def check_latin_stationary() -> None:
    claimed_bad = (34, 36, 42, 43, 44, 45, 50)
    wrong, rows_needed = [], {}
    for p in range(1, 201):
        # key position of place n is (n-1) mod p: "the first key letter is used at place 1"
        cells = [((n - 1) % p, P(n), C(n)) for n in KNOWN]
        ok, rows = latin_cells_feasible(cells)
        predicted = all(d % p for d in claimed_bad)
        if ok != predicted:
            wrong.append(p)
        if ok:
            rows_needed[p] = rows
    record("latin table, key lengths 1-200", not wrong,
           "a length fits exactly when it divides none of 34, 36, 42, 43, 44, 45, 50"
           if not wrong else f"disagreement at lengths {wrong}")
    admissible = sorted(rows_needed)
    others = {rows_needed[p] for p in admissible if p != 8}
    record("latin table, fewest key letters", rows_needed.get(8) == 4 and others == {3},
           f"length 8 needs {rows_needed.get(8)}; the other {len(admissible) - 1} fitting lengths up to 200 need {sorted(others)}")
    record("latin table, shortest fit", admissible[0] == 8 and [p for p in admissible if p <= 26] == [8, 13, 16, 19, 20, 23, 24, 26],
           f"fitting lengths up to 26: {[p for p in admissible if p <= 26]}")


def check_latin_exchange() -> None:
    """One exchange of two letters repeated at every repetition of the key,
    on the message side or on the carving side; any starting phase."""
    swaps = [None] + list(itertools.combinations(AZ, 2))

    def sw(t, ch, odd):
        if t is None or not odd:
            return ch
        return t[1] if ch == t[0] else t[0] if ch == t[1] else ch

    fits = {}
    tested = 0
    for p in range(1, 15):
        fits[p] = 0
        for phase in range(p):
            for side in ("message", "carving"):
                for t in swaps:
                    cells = []
                    for n in KNOWN:
                        i = n - 1 + phase
                        odd = (i // p) % 2 == 1
                        x = sw(t, P(n), odd) if side == "message" else P(n)
                        y = sw(t, C(n), odd) if side == "carving" else C(n)
                        cells.append((i % p, x, y))
                    tested += 1
                    if latin_cells_feasible(cells)[0]:
                        fits[p] += 1
    impossible = [p for p in fits if fits[p] == 0]
    ok = all(fits[p] == 0 for p in (1, 2, 3, 4, 5, 6, 7, 9))
    record("latin table with one repeated exchange", ok,
           f"{tested} settings; lengths with no fit among 1-14: {impossible} "
           f"(note claims 1-7 and 9; it makes no claim about the others)")


# --------------------------------------------------------------------------
# 2. Two strips with a numerical shift (codex_repeat_step FOUR.md)
#    Y(carved) = s*X(plain) + h(place), X and Y any orderings, s = +1 or -1.
# --------------------------------------------------------------------------
def check_two_strips(rng: random.Random, trials: int = 40000) -> None:
    facts = (P(25) == P(29) == "T" and P(67) == P(71) == "L" and C(25) == C(67) == "V"
             and C(29) != C(71) and P(24) == P(33) and P(25) == P(34) and C(33) == C(34) and C(24) != C(25))
    bad = 0
    for _ in range(trials):
        X = dict(zip(AZ, rng.sample(range(26), 26)))
        Yl = rng.sample(AZ, 26)
        Y = {ch: i for i, ch in enumerate(Yl)}
        s = rng.choice((1, -1))
        fam = rng.choice(("42", "4", "9"))
        p = rng.choice({"42": (1, 2, 3, 6, 7, 14, 21, 42), "4": (1, 2, 4), "9": (1, 3, 9)}[fam])
        key = [rng.randrange(26) for _ in range(p)]
        adv, phase = rng.randrange(26), rng.randrange(p)
        # a second schedule with a per-letter advance, which the note says cancels
        per_letter = rng.randrange(26)

        def h(n):
            i = n - 1 + phase
            return key[i % p] + adv * (i // p) + per_letter * n

        def enc(n, ch):
            return Yl[(s * X[ch] + h(n)) % 26]

        if fam in ("42", "4"):
            a, b = rng.sample(AZ, 2)
            c25, c29, c67, c71 = enc(25, a), enc(29, a), enc(67, b), enc(71, b)
            if (Y[c71] - Y[c29] - Y[c67] + Y[c25]) % 26:
                bad += 1
        else:
            a, b = rng.sample(AZ, 2)
            c24, c33, c25, c34 = enc(24, a), enc(33, a), enc(25, b), enc(34, b)
            if (Y[c33] - Y[c24] - Y[c34] + Y[c25]) % 26:
                bad += 1
    # sums of several such schedules: every term has a length dividing 42 or 4
    bad_sum = 0
    for _ in range(trials):
        Yl = rng.sample(AZ, 26)
        Y = {ch: i for i, ch in enumerate(Yl)}
        X = dict(zip(AZ, rng.sample(range(26), 26)))
        s = rng.choice((1, -1))
        terms = []
        for _t in range(rng.randrange(2, 5)):
            p = rng.choice((1, 2, 3, 4, 6, 7, 14, 21, 42))
            terms.append((p, [rng.randrange(26) for _ in range(p)], rng.randrange(26), rng.randrange(p)))

        def hs(n):
            return sum(k[(n - 1 + ph) % p] + adv * ((n - 1 + ph) // p) for p, k, adv, ph in terms)

        a, b = rng.sample(AZ, 2)
        c = {n: Yl[(s * X[ch] + hs(n)) % 26] for n, ch in ((25, a), (29, a), (67, b), (71, b))}
        if (Y[c[71]] - Y[c[29]] - Y[c[67]] + Y[c[25]]) % 26:
            bad_sum += 1
    record("two strips, sums of stepping keys", bad_sum == 0,
           f"property test, {trials} random sums of 2 to 4 keys whose lengths divide 42 or 4: identity held in all")
    record("two strips, fixed advance per repeat", facts and bad == 0,
           f"property test, {trials} random instances: the four-place identity held in all; "
           "K4 breaks it (it would need Z and R, or R and V, to share a rank)")


# --------------------------------------------------------------------------
# 3. Unrelated column alphabets plus one fixed rearrangement applied once more
#    per repeat (codex_permutation_repeats HAND.md)
# --------------------------------------------------------------------------
def check_permutation_repeats(rng: random.Random, trials: int = 400000) -> None:
    def power(perm, m):
        out = dict(zip(AZ, AZ))
        for _ in range(m):
            out = {ch: perm[out[ch]] for ch in AZ}
        return out

    hits = {"input": 0, "out4": 0, "out9": 0}
    bad = 0
    for _ in range(trials):
        kind = rng.choice(("input", "out4", "out9"))
        p = rng.choice({"input": (1, 2, 3, 6, 7, 14, 21, 42), "out4": (1, 2, 4), "out9": (1, 3, 9)}[kind])
        phase = rng.randrange(p)
        cols = [dict(zip(AZ, rng.sample(AZ, 26))) for _ in range(p)]
        perm = dict(zip(AZ, rng.sample(AZ, 26)))
        cache: dict[int, dict] = {}

        def enc(n, ch):
            i = n - 1 + phase
            m = i // p
            if m not in cache:
                cache[m] = power(perm, m)
            if kind == "input":
                return cols[i % p][cache[m][ch]]
            return cache[m][cols[i % p][ch]]

        a, b = rng.sample(AZ, 2)
        if kind == "out9":
            c24, c33, c25, c34 = enc(24, a), enc(33, a), enc(25, b), enc(34, b)
            if c33 == c34:                        # K4: both S
                hits[kind] += 1
                bad += c24 != c25                 # K4: R and V
        else:
            c25, c29, c67, c71 = enc(25, a), enc(29, a), enc(67, b), enc(71, b)
            if c25 == c67:                        # K4: both V
                hits[kind] += 1
                bad += c29 != c71                 # K4: R and Z
    record("column alphabets with a repeated rearrangement", bad == 0 and min(hits.values()) > 1000,
           f"property test, {trials} random instances, {sum(hits.values())} reproduce K4's coincidence "
           f"({hits}); every one of them forces the equality K4 lacks")


# --------------------------------------------------------------------------
# 4. The two ST endings (codex_turn_table EAST.md)
# --------------------------------------------------------------------------
def check_east(rng: random.Random, trials: int = 100000) -> None:
    facts = ("".join(P(n) for n in range(22, 26)) == "EAST" == "".join(P(n) for n in range(31, 35))
             and "".join(C(n) for n in range(22, 26)) == "FLRV" and "".join(C(n) for n in range(31, 35)) == "GKSS")
    bad = 0
    for _ in range(trials):
        sigma = dict(zip(AZ, rng.sample(AZ, 26)))          # fixed change made after an S
        pattern = []
        for _block in range(2):                             # the two blocks may start anywhere
            M = dict(zip(AZ, rng.sample(AZ, 26)))
            pattern.append(M["S"] == M[sigma["T"]])
        bad += pattern[0] != pattern[1]
    record("two ST endings", facts and bad == 0,
           f"property test, {trials} random instances: 'S and T carve alike' is the same in both blocks; "
           "K4 has RV then SS")


# --------------------------------------------------------------------------
# 5. Count the shifts (codex_shift_count HAND.md)
# --------------------------------------------------------------------------
def keyword_alphabet(word: str) -> str:
    out = []
    for ch in word + AZ:
        if ch not in out:
            out.append(ch)
    return "".join(out)


def check_shift_count() -> None:
    names = ["A-Z", "KRYPTOS", "PALIMPSEST", "ABSCISSA"]
    charts = {"A-Z": AZ, "KRYPTOS": keyword_alphabet("KRYPTOS"),
              "PALIMPSEST": keyword_alphabet("PALIMPSEST"), "ABSCISSA": keyword_alphabet("ABSCISSA")}
    assert charts["KRYPTOS"] == KA
    claimed = {"A-Z": ["14/12", "16/14", "17/14", "16/14"], "KRYPTOS": ["16/13", "16/14", "13/13", "16/14"],
               "PALIMPSEST": ["17/15", "16/15", "18/16", "17/14"], "ABSCISSA": ["16/14", "17/15", "18/15", "15/16"]}
    got, low = {}, 99
    for pn in names:
        row = []
        for cn in names:
            sub = {(charts[cn].index(C(n)) - charts[pn].index(P(n))) % 26 for n in KNOWN}
            add = {(charts[cn].index(C(n)) + charts[pn].index(P(n))) % 26 for n in KNOWN}
            row.append(f"{len(sub)}/{len(add)}")
            low = min(low, len(sub), len(add))
        got[pn] = row
    labels = "".join(AZ[(AZ.index(C(n)) + AZ.index(P(n))) % 26] for n in KNOWN)
    record("shift count, sixteen chart pairs", got == claimed and low == 12 and labels == "JLJODEGKUKKKLOCGGBGOKTRU",
           f"table reproduced cell for cell; minimum {low}; amounts spell {labels[:13]} {labels[13:]}"
           if got == claimed else f"table differs: {got}")
    row = "SLMBGQTAPDEOIJCZUNWXRVKHYF"
    diffs = {(row.index(C(n)) - row.index(P(n))) % 26 for n in KNOWN}
    record("shift count, constructed alphabet", sorted(row) == list(AZ) and len(diffs) == 4,
           f"the note's example alphabet needs {len(diffs)} amounts: {sorted(diffs)}")


# --------------------------------------------------------------------------
# 6. Twenty-two short feedback rules (codex_evidence_review FOUR.md)
#    carved rank = +-message rank +- earlier rank + constant, each of the three
#    ranks on the ordinary or the KRYPTOS strip, earlier = message or carving
#    a fixed delay back.
# --------------------------------------------------------------------------
def check_feedback() -> None:
    strips = (AZ, KA)
    claimed = {
        (33, 34): ({2, 3, 4, 6, 11}, {1, 2, 3, 4, 7, 9, 10, 11}),
        (30, 31): ({6, 7}, {2, 4, 5, 8}),
        (30, 33): ({3, 6, 8}, {1, 4, 6}),
        (32, 33): ({1, 2, 5, 9, 10}, {1, 3}),
    }

    def pair_can_fit(i, j, d, feed, as_in_note=True):
        """None = this pair is not used as a witness for this delay.
        The note restricts its witnesses in two ways, both stated in its text:
        the earlier letters lie inside EASTNORTHEAST (so a restart just before
        place 22 changes nothing), and a message-feedback witness never uses
        the key letter N (the tableau row with the extra L)."""
        if i - d < 22 or j - d < 22:
            if feed == "message" or as_in_note:
                return None
        if feed == "message":
            ei, ej = P(i - d), P(j - d)
            if as_in_note and "N" in (ei, ej):
                return None
        else:
            ei, ej = C(i - d), C(j - d)
        for sm, sc, se in itertools.product(strips, repeat=3):
            dm = sm.index(P(i)) - sm.index(P(j))
            dc = sc.index(C(i)) - sc.index(C(j))
            de = se.index(ei) - se.index(ej)
            for a, b in itertools.product((1, -1), repeat=2):
                if (dc - a * dm - b * de) % 26 == 0:
                    return True
        return False

    got = {}
    for (i, j) in claimed:
        fm = {d for d in range(1, 12) if pair_can_fit(i, j, d, "message") is False}
        fc = {d for d in range(1, 12) if pair_can_fit(i, j, d, "carving") is False}
        got[(i, j)] = (fm, fc)
    cover_m = set().union(*(v[0] for v in got.values()))
    cover_c = set().union(*(v[1] for v in got.values()))
    same = got == claimed
    wider = {k: ({d for d in range(1, 12) if pair_can_fit(*k, d, "message", False) is False},
                 {d for d in range(1, 12) if pair_can_fit(*k, d, "carving", False) is False}) for k in claimed}
    extra = {k: (sorted(wider[k][0] - got[k][0]), sorted(wider[k][1] - got[k][1])) for k in claimed}
    record("feedback, witnesses the note leaves out", all(wider[k][0] >= got[k][0] and wider[k][1] >= got[k][1] for k in claimed),
           f"without the note's two restrictions each pair fails at more delays, never fewer: {extra}")
    record("feedback, the four-pair table", same,
           "failing delays reproduced for all four pairs and both kinds of feedback" if same else
           "differs: " + "; ".join(f"{k}: mine {sorted(got[k][0])}/{sorted(got[k][1])} note "
                                    f"{sorted(claimed[k][0])}/{sorted(claimed[k][1])}" for k in claimed if got[k] != claimed[k]))
    record("feedback, delays 1-11 covered", cover_m == cover_c == set(range(1, 12)),
           f"message feedback excluded at {sorted(cover_m)}, carving feedback at {sorted(cover_c)}")

    # the same 22 rules decided directly, every convention and constant, on
    # every place of EASTNORTHEAST that has a known earlier letter
    survivors = 0
    conventions = 0
    for feed in ("message", "carving"):
        for d in range(1, 12):
            for sm, sc, se in itertools.product(strips, repeat=3):
                for a, b in itertools.product((1, -1), repeat=2):
                    conventions += 1
                    consts = set()
                    for n in range(22, 35):
                        if n - d < 22:           # stay inside the word: restart-proof
                            continue
                        e = P(n - d) if feed == "message" else C(n - d)
                        consts.add((sc.index(C(n)) - a * sm.index(P(n)) - b * se.index(e)) % 26)
                    survivors += len(consts) == 1
    record("feedback, direct count", survivors == 0,
           f"{conventions} conventions (22 rules x 8 strip choices x 4 signs), any constant, using only letters "
           f"inside EASTNORTHEAST: {survivors} fit")
    record("feedback, seven back from the last two S", C(33) == C(34) == "S" and C(26) == C(27) == "Q" and P(33) != P(34),
           "places 33 and 34 carve S with Q seven back both times, yet the message letters are S and T")


# --------------------------------------------------------------------------
# 7. The letter above as the key (codex_above42 REPORT.md)
# --------------------------------------------------------------------------
def check_above() -> None:
    c1 = (P(25) == P(29) == "T" and P(67) == P(71) == "L" and (C(67), C(71)) == ("V", "Z"))
    c2 = (C(26) == C(27) == "Q" and C(68) == C(69) == "T" and (P(68), P(69)) == ("I", "N"))
    record("letter above at width 42", c1 and c2,
           "key T with message L carves V and Z; key Q with carving T reads I and N: no fixed table does either")

    def step(key, carved):                       # the sculpture's table, read as K1 and K2 read it
        return KA[(KA.index(carved) - KA.index(key)) % 26]

    chain = []
    cur = P(22)
    for at in (36, 50, 64):
        cur = step(cur, C(at))
        chain.append(cur)
    decoded, carved_key = [], []
    for start in range(22, 33):                  # eleven columns end on BERLINCLOCK
        cur = P(start)
        for at in (start + 14, start + 28, start + 42):
            cur = step(cur, C(at))
        decoded.append(cur)
        cur = P(start)
        for at in (start + 14, start + 28, start + 42):
            cur = step(C(at - 14), C(at))
        carved_key.append(cur)
    target = "".join(P(n) for n in range(64, 75))
    d, k = "".join(decoded), "".join(carved_key)
    md = sum(x == y for x, y in zip(d, target))
    mk = sum(x == y for x, y in zip(k, target))
    record("letter above at width 14", chain == ["N", "H", "O"] and d == "OHEFKQRFWST" and k == "FXGVGCBDOSE"
           and (md, mk) == (0, 1),
           f"three lookups from E give {''.join(chain)}; predictions {d} ({md} of 11) and {k} ({mk} of 11)")


# --------------------------------------------------------------------------
# 8. A setting that fits all 24 letters and still reads as nothing
#    (codex_eight_prefixes EIGHT.md worked example)
# --------------------------------------------------------------------------
def check_eight_prefix_example() -> None:
    first, second = "ABDEFGIJKLNSUVWXYZMPQCOTHR", "FEDCBAZYWUTRONGVQPKLXSMJIH"
    key, adv = [16, 4, 18, 16, 12, 13, 9, 16], 18
    ok = sorted(first) == sorted(second) == list(AZ)
    out = "".join(second[(first.index(P(n)) + key[(n - 1) % 8] + adv * ((n - 1) // 8)) % 26] for n in KNOWN)
    record("eight-position example", ok and out == "".join(C(n) for n in KNOWN),
           f"the worked example regenerates {out[:13]} and {out[13:]}")


def main() -> int:
    rng = random.Random(20261216)
    check_premises()
    check_latin_stationary()
    check_latin_exchange()
    check_two_strips(rng)
    check_permutation_repeats(rng)
    check_east(rng)
    check_shift_count()
    check_feedback()
    check_above()
    check_eight_prefix_example()
    failed = [n for n, ok, _ in RESULTS if not ok]
    print(f"\n{len(RESULTS) - len(failed)} of {len(RESULTS)} checks agree with the notes."
          + (f" Disagreements: {failed}" if failed else ""))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
