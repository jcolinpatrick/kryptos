"""Per-survivor labels (spec section 6.2) and the consistency-significance flag (spec section 6.3)."""
from __future__ import annotations

from collections import Counter
from typing import Iterable, Mapping, Sequence

from keydisc.prereg import PREREG


def espur_one(W: int, rot: int, r: int) -> float:
    return W * rot * 26.0 ** -(r - 1)


def espur_two_joint(W1: int, rot1: int, W2: int, rot2: int, n1: int, n2: int, C: int) -> float:
    return W1 * rot1 * W2 * rot2 * 26.0 ** -(n1 + n2 - C - 1)


def espur_layer(W: int, rot: int, comp_counts: Iterable[int]) -> float:
    return W * rot * 26.0 ** -sum(max(a - 1, 0) for a in comp_counts)


def identification(system: Sequence[tuple[str, int]], solved, sizes: Mapping[int, int], rotations: bool) -> dict:
    cap = PREREG["key_identified_max_espur"]
    if len(system) == 1:
        (_, p), = system
        e = espur_one(sizes.get(p, 0), p if rotations else 1, len(solved.values))
        return {"espur": e, "key_identified": e <= cap, "espur_layers": [e], "layers_identified": [e <= cap]}
    (_, p1), (_, p2) = system
    rot1, rot2 = (p1, p2) if rotations else (1, 1)
    n1, n2, C = len(solved.nodes_a), len(solved.nodes_b), solved.n_components
    joint = espur_two_joint(sizes.get(p1, 0), rot1, sizes.get(p2, 0), rot2, n1, n2, C)
    c1 = Counter(c for c, _ in solved.nodes_a.values())
    c2 = Counter(c for c, _ in solved.nodes_b.values())
    e1 = espur_layer(sizes.get(p1, 0), rot1, c1.values())
    e2 = espur_layer(sizes.get(p2, 0), rot2, c2.values())
    return {"espur": joint, "key_identified": joint <= cap, "espur_layers": [e1, e2],
            "layers_identified": [e1 <= cap, e2 <= cap]}


def tier(words: Sequence[str], motivated) -> str:
    return "PRIMARY" if all(w in motivated for w in words) else "EXPLORATORY"


def phase_label(rhos: Sequence[int]) -> str:
    return "PHASE0" if all(r == 0 for r in rhos) else "ROTATED"


def consistency_significant(n_cell: int, checks: int, flag: float) -> bool:
    return n_cell * 26.0 ** -checks <= flag
