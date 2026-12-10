import itertools, random
import tests.keydisc_util  # noqa: F401
from keydisc.solver import solve_one, solve_two

def brute_two(eqs, p1, p2):
    """Exhaustive: consistent iff some integer assignment satisfies alpha[r1]+beta[r2]=d (small p only)."""
    r1s = sorted({a for a, _, _ in eqs}); r2s = sorted({b for _, b, _ in eqs})
    for alpha in itertools.product(range(26), repeat=len(r1s)):
        am = dict(zip(r1s, alpha))
        need = {}
        ok = True
        for a, b, d in eqs:
            v = (d - am[a]) % 26
            if need.setdefault(b, v) != v:
                ok = False; break
        if ok:
            return True
    return False

def test_solve_two_matches_brute_force_small():
    rng = random.Random(7)
    for _ in range(300):
        p1, p2 = rng.choice([(2, 3), (3, 2), (2, 2), (3, 3)])
        n = rng.randint(1, 6)
        eqs = [(rng.randrange(p1), rng.randrange(p2), rng.randrange(26)) for _ in range(n)]
        assert solve_two(eqs).consistent == brute_two(eqs, p1, p2)

def test_solve_two_matches_bipartite_feasible():
    import importlib.util, os, sys
    import tests.keydisc_util as U
    path = os.path.join(U.ROOT, "scripts", "crib_analysis", "f_stacked_and_nonperiodic_ceiling.py")
    spec = importlib.util.spec_from_file_location("fstk", path); m = importlib.util.module_from_spec(spec)
    sys.modules["fstk"] = m; spec.loader.exec_module(m)
    rng = random.Random(8)
    for _ in range(400):
        eqs = [(rng.randrange(9), rng.randrange(5), rng.randrange(26)) for _ in range(24)]
        assert solve_two(eqs).consistent == m.bipartite_feasible(eqs)

def test_solution_values_satisfy_equations():
    rng = random.Random(9)
    a = [rng.randrange(26) for _ in range(9)]; b = [rng.randrange(26) for _ in range(5)]
    eqs = [(i % 9, (3 * i) % 5, (a[i % 9] + b[(3 * i) % 5]) % 26) for i in range(24)]
    s = solve_two(eqs)
    assert s.consistent and s.rank == len(s.nodes_a) + len(s.nodes_b) - s.n_components
    V = {c: rng.randrange(26) for c in range(s.n_components)}
    for r1, r2, d in eqs:
        c1, acc_a = s.nodes_a[r1]; c2, acc_b = s.nodes_b[r2]
        assert c1 == c2
        assert ((V[c1] + acc_a) + (-(V[c2] + acc_b))) % 26 == d % 26

def test_rank_is_structural_even_when_inconsistent():
    eqs = [(0, 0, 1), (0, 0, 2), (1, 1, 5)]
    s = solve_two(eqs)
    assert not s.consistent and s.rank == 4 - 2 and s.checks == 3 - 2

def test_solve_one():
    s = solve_one([(0, 4), (1, 7), (0, 4)])
    assert s.consistent and s.values == {0: 4, 1: 7} and s.rank == 2 and s.checks == 1
    assert not solve_one([(0, 4), (0, 5)]).consistent
