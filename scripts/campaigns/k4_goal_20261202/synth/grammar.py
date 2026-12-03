"""Reference semantics of the synthesis grammar (pure Python ints, no numpy, no C).

This file is the SPEC. kern.c is the fast implementation; synth.py --selftest checks kern.c
against this file, and the planted controls are drawn from this file (not from the enumerator).

A function is a list of 97 Python ints f(0..96), where i is the 0-indexed K4 letter position.

Magnitude rules (the only place the enumerated space is narrower than the raw grammar):
  R1  an expression may be used as an OPERAND only if max|f(i)| <= 2**31 - 1;
  R2  cube(x) is defined only if max|x(i)| <= 2**20.
With R1/R2 every result fits in int64 exactly, so kern.c never overflows. Results larger than
2**31 - 1 are still TESTED, they are just not expanded further.
"""
from __future__ import annotations

from typing import Callable, Sequence

N = 97
CAP_OPERAND = 2**31 - 1
CAP_CUBE = 2**20

FDIV_DS = list(range(2, 14))      # floor-divide by 2..13
MOD_MS = list(range(2, 41))       # mod 2..40
DSUM_BS = list(range(2, 13))      # digit sum in bases 2..12
ADIST_CS = list(range(0, 97))     # |x - c| for centre c = 0..96
GRID_WS = list(range(2, 41))      # grid widths 2..40

UNARY_NAMES: list[str] = (
    ["neg", "sq", "cube", "tri"]
    + [f"fdiv{d}" for d in FDIV_DS]
    + [f"mod{m}" for m in MOD_MS]
    + [f"dsum{b}" for b in DSUM_BS]
    + [f"adist{c}" for c in ADIST_CS]
    + ["cumsum", "diff"]
)
NU = len(UNARY_NAMES)             # 165
OP_NEG, OP_SQ, OP_CUBE, OP_TRI = 0, 1, 2, 3
OFF_FDIV, OFF_MOD, OFF_DSUM, OFF_ADIST = 4, 16, 55, 66
OP_CUMSUM, OP_DIFF = 163, 164
assert NU == 165 and OFF_MOD == OFF_FDIV + len(FDIV_DS) and OFF_DSUM == OFF_MOD + len(MOD_MS)
assert OFF_ADIST == OFF_DSUM + len(DSUM_BS) and OP_CUMSUM == OFF_ADIST + len(ADIST_CS)

BINARY_NAMES: list[str] = ["add", "sub", "rsub", "mul", "min", "max"]   # rsub(a,b) = b - a
B_ADD, B_SUB, B_RSUB, B_MUL, B_MIN, B_MAX = range(6)
B6 = [B_ADD, B_SUB, B_RSUB, B_MUL, B_MIN, B_MAX]     # used when building operand pools
B5 = [B_ADD, B_SUB, B_MUL, B_MIN, B_MAX]             # top level: b - a is the sign-flip of a - b

Vec = list  # list[int] of length N


def _digit_sum(x: int, b: int) -> int:
    x = abs(x)
    s = 0
    while x:
        s += x % b
        x //= b
    return s


def maxabs(v: Sequence[int]) -> int:
    return max(abs(x) for x in v)


def apply_unary(code: int, v: Sequence[int]) -> Vec | None:
    """Apply unary op `code`; None if rule R1/R2 excludes it."""
    m = maxabs(v)
    if m > CAP_OPERAND:
        return None
    if code == OP_NEG:
        return [-x for x in v]
    if code == OP_SQ:
        return [x * x for x in v]
    if code == OP_CUBE:
        return None if m > CAP_CUBE else [x * x * x for x in v]
    if code == OP_TRI:
        return [x * (x + 1) // 2 for x in v]
    if OFF_FDIV <= code < OFF_MOD:
        d = FDIV_DS[code - OFF_FDIV]
        return [x // d for x in v]                    # floor (toward -inf)
    if OFF_MOD <= code < OFF_DSUM:
        mm = MOD_MS[code - OFF_MOD]
        return [x % mm for x in v]                    # result in 0..m-1
    if OFF_DSUM <= code < OFF_ADIST:
        b = DSUM_BS[code - OFF_DSUM]
        return [_digit_sum(x, b) for x in v]          # digit sum of |x|
    if OFF_ADIST <= code < OP_CUMSUM:
        c = ADIST_CS[code - OFF_ADIST]
        return [abs(x - c) for x in v]
    if code == OP_CUMSUM:
        out, s = [], 0
        for x in v:
            s += x
            out.append(s)
        return out
    if code == OP_DIFF:                               # f(i) - f(i-1), f(-1) := 0
        return [v[0]] + [v[i] - v[i - 1] for i in range(1, N)]
    raise ValueError(code)


def apply_binary(code: int, a: Sequence[int], b: Sequence[int]) -> Vec | None:
    if maxabs(a) > CAP_OPERAND or maxabs(b) > CAP_OPERAND:
        return None
    if code == B_ADD:
        return [x + y for x, y in zip(a, b)]
    if code == B_SUB:
        return [x - y for x, y in zip(a, b)]
    if code == B_RSUB:
        return [y - x for x, y in zip(a, b)]
    if code == B_MUL:
        return [x * y for x, y in zip(a, b)]
    if code == B_MIN:
        return [min(x, y) for x, y in zip(a, b)]
    if code == B_MAX:
        return [max(x, y) for x, y in zip(a, b)]
    raise ValueError(code)


def grid(w: int, s: int) -> tuple[Vec, Vec, Vec]:
    """Row, column and serpentine column of position i in a width-w grid whose first cell is offset s."""
    row = [(i + s) // w for i in range(N)]
    col = [(i + s) % w for i in range(N)]
    serp = [c if r % 2 == 0 else w - 1 - c for r, c in zip(row, col)]
    return row, col, serp


def terminals() -> tuple[list[str], list[Vec], int, int]:
    """Named terminals in the order core (K), mid (M minus K), rest. Returns (names, vecs, nK, nM).

    K: i, i+1, constants 0..26, carved row / column / serpentine column, position parity.
       Carved layout: K4 positions 0-3 end the last K3 row at columns 27-30, then three rows of 31,
       i.e. row = (i+27)//31, col = (i+27)%31.
    M: K plus row / col / serpentine col of every width 2..40 grid with start offset 0.
    T: M plus the same for every start offset 1..w-1.
    """
    names: list[str] = []
    vecs: list[Vec] = []

    def add(n: str, v: Vec) -> None:
        names.append(n)
        vecs.append(list(v))

    add("i", list(range(N)))
    add("i1", [i + 1 for i in range(N)])
    for c in range(0, 27):
        add(f"c{c}", [c] * N)
    r, c_, s_ = grid(31, 27)
    add("crow", r)
    add("ccol", c_)
    add("cserp", s_)
    add("par", [i % 2 for i in range(N)])
    n_k = len(names)
    for w in GRID_WS:
        r, c_, s_ = grid(w, 0)
        add(f"row{w}_0", r)
        add(f"col{w}_0", c_)
        add(f"serp{w}_0", s_)
    n_m = len(names)
    for w in GRID_WS:
        for s in range(1, w):
            r, c_, s_ = grid(w, s)
            add(f"row{w}_{s}", r)
            add(f"col{w}_{s}", c_)
            add(f"serp{w}_{s}", s_)
    return names, vecs, n_k, n_m


# ---------------------------------------------------------------- expressions
# ("t", terminal_index) | ("u", unary_code, expr) | ("b", binary_code, expr, expr)
Expr = tuple


def evaluate(e: Expr, tvecs: Sequence[Vec]) -> Vec | None:
    """Evaluate an expression tree; None if a magnitude rule excludes it."""
    if e[0] == "t":
        return list(tvecs[e[1]])
    if e[0] == "u":
        x = evaluate(e[2], tvecs)
        return None if x is None else apply_unary(e[1], x)
    if e[0] == "b":
        x = evaluate(e[2], tvecs)
        y = evaluate(e[3], tvecs)
        return None if x is None or y is None else apply_binary(e[1], x, y)
    raise ValueError(e)


def render(e: Expr, tnames: Sequence[str]) -> str:
    if e[0] == "t":
        return tnames[e[1]]
    if e[0] == "u":
        return f"{UNARY_NAMES[e[1]]}({render(e[2], tnames)})"
    return f"{BINARY_NAMES[e[1]]}({render(e[2], tnames)},{render(e[3], tnames)})"


def recurrence(m: int, a: int, b: int, c: int, k0: int, k1: int, slope: int = 0) -> Vec:
    """k_0 = k0, k_1 = k1, k_i = (a*k_{i-1} + b*k_{i-2} + c) mod m; optional extension + slope*i."""
    r = [k0, k1]
    for _ in range(2, N):
        r.append((a * r[-1] + b * r[-2] + c) % m)
    return [x + slope * i for i, x in enumerate(r)]


# ---------------------------------------------------------------- stage shapes (what synth.py enumerates)
STAGE_SHAPES: dict[str, str] = {
    "P0": "t,  t in T                                   (every terminal)",
    "P1": "u(t), t in T                                 (every unary op on every terminal)",
    "P2k": "b6(k1,k2), k in K                            (binary on two core terminals)",
    "P2": "b6(m1,m2), m in M                            (binary on two mid terminals)",
    "P3": "b6(t,k), t in T, k in K                      (binary on any terminal and a core terminal)",
    "P4": "u(x), x in XM = M + U(M)                     (unary chains of depth <= 2 over M)",
    "S1": "b5(t1,t2), t in T                            (binary on any two terminals)",
    "S2": "u(x), x in XT = T + U(T)                     (unary chains of depth <= 2 over T)",
    "S3": "u(x), x in D1M = M + U(M) + B6(M,M)          (unary of any depth-1 expression over M)",
    "S4": "u(x), x in B6(T,K)                           (unary of binary(any terminal, core terminal))",
    "S5": "b5(x,m), x in XT, m in M                     (unary-of-terminal combined with a mid terminal)",
    "S6": "b5(x,y), x,y in XM                           (two unary-of-mid-terminal wheels combined)",
    "S7": "b5(x,m), x in B6(M,M), m in M                (three mid terminals, left-nested)",
    "S8": "u(x), x in ZM = XM + U(XM)                   (unary chains of depth <= 3 over M)",
    "P5": "u(x), x in D1K = K + U(K) + B6(K,K)          (unary of any depth-1 expression over K)",
    "P6": "b6(x,y), x,y in D1K                          (with P5: EVERY depth-2 expression over K)",
    "S9": "u(x), x in D2K = D1K + U(D1K) + B6(D1K,D1K)  (every depth-3 expression over K with a unary root)",
    "S10": "b5(x,k), x in ZM, k in K                     (depth-2 unary chain over M combined with a core terminal)",
}


def sample_expr(stage: str, rng, n_k: int, n_m: int, n_t: int) -> Expr:
    """Random expression of the documented shape for `stage` (rng: numpy Generator).
    Terminal indices refer to the NAMED terminal list (K names first, then M, then the rest)."""

    def t(cls: str) -> Expr:
        return ("t", int(rng.integers({"K": n_k, "M": n_m, "T": n_t}[cls])))

    def u(e: Expr) -> Expr:
        return ("u", int(rng.integers(NU)), e)

    def b6(e1: Expr, e2: Expr) -> Expr:
        return ("b", B6[int(rng.integers(6))], e1, e2)

    def b5(e1: Expr, e2: Expr) -> Expr:
        return ("b", B5[int(rng.integers(5))], e1, e2)

    def xt() -> Expr:
        return t("T") if rng.random() < 0.15 else u(t("T"))

    def xm() -> Expr:
        return t("M") if rng.random() < 0.15 else u(t("M"))

    def bm() -> Expr:
        return b6(t("M"), t("M"))

    def d1m() -> Expr:
        r = rng.random()
        return t("M") if r < 0.1 else (u(t("M")) if r < 0.5 else bm())

    def d1k() -> Expr:
        r = rng.random()
        return t("K") if r < 0.1 else (u(t("K")) if r < 0.5 else b6(t("K"), t("K")))

    def wtk() -> Expr:
        return b6(t("T"), t("K"))

    def zm() -> Expr:
        return xm() if rng.random() < 0.2 else u(xm())

    def d2k() -> Expr:
        r = rng.random()
        return d1k() if r < 0.1 else (u(d1k()) if r < 0.4 else b6(d1k(), d1k()))

    shapes: dict[str, Callable[[], Expr]] = {
        "P0": lambda: t("T"),
        "P1": lambda: u(t("T")),
        "P2k": lambda: b6(t("K"), t("K")),
        "P2": bm,
        "P3": wtk,
        "P4": lambda: u(xm()),
        "S1": lambda: b5(t("T"), t("T")),
        "S2": lambda: u(xt()),
        "S3": lambda: u(d1m()),
        "S4": lambda: u(wtk()),
        "S5": lambda: b5(xt(), t("M")),
        "S6": lambda: b5(xm(), xm()),
        "S7": lambda: b5(bm(), t("M")),
        "S8": lambda: u(zm()),
        "P5": lambda: u(d1k()),
        "P6": lambda: b6(d1k(), d1k()),
        "S9": lambda: u(d2k()),
        "S10": lambda: b5(zm(), t("K")),
    }
    return shapes[stage]()


if __name__ == "__main__":
    names, vecs, nk, nm = terminals()
    print(f"terminal names: {len(names)} (K {nk}, M {nm}); distinct vectors: {len({tuple(v) for v in vecs})}")
    print(f"unary ops: {NU}; binary ops: {len(BINARY_NAMES)}")
    assert apply_unary(OFF_FDIV, [-7] + [0] * 96)[0] == -4 and apply_unary(OFF_MOD + 5, [-1] + [0] * 96)[0] == 6
    assert apply_unary(OFF_DSUM + 8, [-1234] + [0] * 96)[0] == 10 and apply_unary(OP_TRI, [-3] + [0] * 96)[0] == 3
    assert apply_unary(OP_DIFF, apply_unary(OP_CUMSUM, vecs[3 + 20])) == vecs[3 + 20]
    assert recurrence(10, 1, 1, 0, 1, 1)[:8] == [1, 1, 2, 3, 5, 8, 3, 1]
    print("grammar self-checks PASS")
