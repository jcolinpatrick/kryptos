"""Exact Z/26 crib systems (spec section 5, item 2).

Unknowns, with the global offset T absorbed into layer 1:
- alpha_r = KA(w1 letter at residue r) - T;
- beta_r  = KA(w2 letter at residue r).

Each crib gives alpha_{r1} = d (one layer) or alpha_{r1} + beta_{r2} = d (two layers).

For two layers, set gamma = -beta. Then alpha - gamma = d is a potential difference, solved by weighted union-find.
The solver always completes the unions, so the rank is structural even for an inconsistent system.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Mapping, Sequence

from keydisc.cipher import index_maps
from keydisc.prereg import KA_IDX, MOD

System = tuple[tuple[str, int], ...]


@dataclass
class Solved:
    consistent: bool
    n_eq: int
    rank: int
    checks: int
    values: dict = field(default_factory=dict)
    nodes_a: dict = field(default_factory=dict)
    nodes_b: dict = field(default_factory=dict)
    n_components: int = 0


def build_equations(ct: str, cribs: Mapping[int, str], t, system: System) -> list[tuple]:
    """Reduce the crib set to residue-indexed equations for the given transposition and system.

    `t` is a Trans (has `.j` and optionally `.j1`). `system` is one placement/period pair
    (one layer) or two (two layers), each `(placement, period)`. `cribs[q]` is the known
    plaintext letter at plaintext position q.
    """
    L = len(ct)
    maps = index_maps(L, t.j, t.j1)
    eqs = []
    for q in sorted(cribs):
        d = (KA_IDX[ct[t.j[q]]] - KA_IDX[cribs[q]]) % MOD
        if len(system) == 1:
            (pl, p), = system
            eqs.append((maps[pl][q] % p, d))
        else:
            (pl1, p1), (pl2, p2) = system
            eqs.append((maps[pl1][q] % p1, maps[pl2][q] % p2, d))
    return eqs


def solve_one(eqs: Sequence[tuple[int, int]]) -> Solved:
    values: dict[int, int] = {}
    consistent = True
    for r, d in eqs:
        v = values.setdefault(r, d)
        if v != d:
            consistent = False
    rank = len(values)
    return Solved(consistent, len(eqs), rank, len(eqs) - rank, values=values if consistent else {})


def solve_two(eqs: Sequence[tuple[int, int, int]]) -> Solved:
    """Weighted union-find over Z/26. A-nodes carry alpha; B-nodes carry gamma = -beta.

    Invariant while building: find(x) returns (root, value(x) - value(root)) for some
    (unfixed, per-component) choice of value(root). Each edge (a, b, d) means
    value(A_a) - value(B_b) = d, i.e. alpha_a + beta_b = d.
    """
    parent: dict = {}
    pot: dict = {}

    def find(x):
        if x not in parent:
            parent[x] = x
            pot[x] = 0
            return x, 0
        path = []
        while parent[x] != x:
            path.append(x)
            x = parent[x]
        root, acc = x, 0
        for node in reversed(path):
            acc = (acc + pot[node]) % MOD
            parent[node] = root
            pot[node] = acc
        return root, (pot[path[0]] if path else 0)

    consistent = True
    for a, b, d in eqs:
        ra, pa = find(("A", a))
        rb, pb = find(("B", b))
        if ra == rb:
            if (pa - pb - d) % MOD:
                consistent = False
        else:
            parent[ra] = rb
            pot[ra] = (d - pa + pb) % MOD

    comp_ids: dict = {}
    nodes_a: dict = {}
    nodes_b: dict = {}
    for node in list(parent):
        root, acc = find(node)
        cid = comp_ids.setdefault(root, len(comp_ids))
        (nodes_a if node[0] == "A" else nodes_b)[node[1]] = (cid, acc)
    rank = len(parent) - len(comp_ids)
    if not consistent:
        nodes_a, nodes_b = {}, {}
    return Solved(consistent, len(eqs), rank, len(eqs) - rank,
                  nodes_a=nodes_a, nodes_b=nodes_b, n_components=len(comp_ids))


def solve(eqs: Sequence[tuple], n_layers: int) -> Solved:
    return solve_one(eqs) if n_layers == 1 else solve_two(eqs)
