"""Independent Turn 012 recount, rotated-dictionary screen, and exact fallback join."""
import argparse
from collections import Counter, defaultdict
from functools import cache
from hashlib import sha256
import itertools
import json
from math import factorial
from pathlib import Path
import random
import subprocess
import sys
import tempfile

import numpy as np

HERE = Path(__file__).resolve().parent
KA = "KRYPTOSABCDEFGHIJLMNQUVWXZ"
SEED = 12012
SHAPE = (3, 2, 6, 2, 849)
ONE = 69
SYSTEMS = ([(f, p, f, 0) for f in range(3) for p in range(3, 26)]
           + [(f, p, f, q) for f in range(3)
              for p, q in itertools.combinations_with_replacement(range(3, 16), 2)]
           + [(f, p, g, q) for f, g in itertools.combinations(range(3), 2)
              for p, q in itertools.product(range(3, 16), repeat=2)])
assert len(SYSTEMS) == SHAPE[-1]


@cache
def orders(w):
    return tuple(itertools.permutations(range(w)))


@cache
def gather(w, up, rank):
    cols = (np.arange(c, 97, w) for c in orders(w)[rank])
    return np.concatenate([col[::-1] if up else col for col in cols])


@cache
def scatter(w, up, rank):
    return np.argsort(gather(w, up, rank))


def equations(ct, cribs, route, spec):
    x = np.array(sorted(cribs))
    y = scatter(*route[:3])[x]
    z = scatter(*route[3:])[y]
    f, p, g, q = spec
    frames = (x, y, z)
    return [(int(r % p), int(s % q) if q else 0, (KA.index(ct[j])-KA.index(cribs[i])) % 26)
            for r, s, i, j in zip(frames[f], frames[g], x, z)]


def transform(text, route, spec, keys, decrypt):
    """Apply physical column reads/writes and table shifts to all 97 letters."""
    f, _, g, q = spec
    wa, ra, wb, rb, indicator = keys
    a = np.array([KA.index(wa[(i+ra) % len(wa)])-indicator for i in range(97)])
    b = np.array([KA.index(wb[(i+rb) % len(wb)]) if q else 0 for i in range(97)])
    data = np.array([KA.index(c) for c in text])
    for frame in (range(2, -1, -1) if decrypt else range(3)):
        shift = (a if frame == f else 0) + (b if frame == g else 0)
        data = (data + (-shift if decrypt else shift)) % 26
        if decrypt and frame:
            data = data[scatter(*route[3*(frame-1):3*frame])]
        elif not decrypt and frame < 2:
            data = data[gather(*route[3*frame:3*frame+3])]
    return "".join(KA[i] for i in data)


class Dictionary:
    def __init__(self, words):
        self.words = defaultdict(list)
        for w in sorted(words):
            self.words[len(w)].append(w)
        self.rotations = {}

    def matrix(self, p):
        if p not in self.rotations:
            words = self.words[p]
            translate = np.array([KA.index(chr(i)) if chr(i) in KA else 255 for i in range(256)], dtype=np.uint8)
            base = translate[np.frombuffer("".join(words).encode(), dtype=np.uint8)].reshape(len(words), p)
            indices = (np.arange(p)[:, None] + np.arange(p)) % p
            self.rotations[p] = base[:, indices].reshape(-1, p)
        return self.rotations[p]

    def label(self, p, index):
        return self.words[p][index//p], int(index % p)


def narrow(matrix, pos, groups, d):
    """When the other residue repeats, its keyword letter cancels exactly."""
    ids = np.arange(len(matrix), dtype=np.int32)
    seen, tested = {}, set()
    for i, g in enumerate(groups):
        j = seen.setdefault(g, i)
        a, b, v = pos[i], pos[j], (d[i]-d[j]) % 26
        if a == b:
            if v:
                return ids[:0]
            continue
        if (a, b, v) not in tested:
            ids = ids[(matrix[ids, a].astype(np.int16)-matrix[ids, b]) % 26 == v]
            tested.add((a, b, v))
        if not ids.size:
            break
    return ids


def signatures(matrix, ids, pos, rhs=None):
    for offset in range(0, len(ids), 2048):
        batch = ids[offset:offset+2048]
        vals = matrix[batch[:, None], pos].astype(np.int16)
        diff = vals[:, 1:] - vals[:, :1]
        key = ((rhs-diff if rhs is not None else diff) % 26).astype(np.uint8)
        for i, row in zip(batch, key):
            yield row.tobytes(), int(i)


def exact_join(dictionary, p, q, edges):
    r, s, d = map(list, zip(*edges))
    A = dictionary.matrix(p)
    ia = narrow(A, r, s, d)
    if not len(ia):
        return None
    if not q:
        i = int(ia[0])
        return (*dictionary.label(p, i), "", 0, (int(A[i, r[0]])-d[0]) % 26)
    B = dictionary.matrix(q)
    ib = narrow(B, s, r, d)
    if not len(ib):
        return None
    target = np.array(d[1:])-d[0]
    left, right = signatures(A, ia, r), signatures(B, ib, s, target)
    swapped = len(ib) < len(ia)
    store, probe = (right, left) if swapped else (left, right)
    table = dict(store)
    for sig, j in probe:
        if sig in table:
            i = table[sig]
            if swapped:
                i, j = j, i
            t = (int(A[i, r[0]])+int(B[j, s[0]])-d[0]) % 26
            return (*dictionary.label(p, i), *dictionary.label(q, j), t)
    return None


def consistent_oracle(edges, p, q):
    adj = defaultdict(list)
    for r, s, d in edges:
        adj[r].append((p+s, -d))
        adj[p+s].append((r, d))
    seen = {}
    for start in adj:
        if start in seen:
            continue
        seen[start] = 0
        todo = [start]
        while todo:
            u = todo.pop()
            for v, step in adj[u]:
                want = (seen[u]+step) % 26
                if v in seen and seen[v] != want:
                    return False
                if v not in seen:
                    seen[v] = want
                    todo.append(v)
    return True


def brute(dictionary, p, q, edges):
    def words(period):
        return [(w, k) for w in dictionary.words[period] for k in range(period)]
    for (w, k), (v, l) in itertools.product(words(p), words(q) if q else [("", 0)]):
        offsets = {(KA.index(w[(a+k) % p]) + (KA.index(v[(b+l) % q]) if q else 0)-d) % 26
                   for a, b, d in edges}
        if len(offsets) == 1:
            return True
    return False


def raw_counts(tmp):
    return np.fromfile(tmp/"counts.bin", dtype=np.uint64).reshape((3,)+SHAPE)


def fixture(path, ct, cribs):
    path.write_text(ct+"\n"+"".join(cribs.get(i, ".") for i in range(97))+"\n")


def gates(exe, tmp, workers, cribs):
    rng = random.Random(SEED)
    words = {"".join(rng.choices(KA, k=p)) for p in range(3, 26) for _ in range(2)} | {"KKK", "KRKR"}
    dictionary = Dictionary(words)
    wordfile = tmp/"toy.words"
    wordfile.write_text("\n".join(sorted(words)))
    cases = []
    for i in range(180):
        p = 3+i % 13 if i % 4 else rng.randint(3, 25)
        q = (p if i % 3 == 0 else rng.randint(3, 15)) if i % 4 else 0
        n = rng.choice([1, 4, 9, 15, 24])
        wa, ra = rng.choice(dictionary.words[p]), rng.randrange(p)
        wb, rb = (rng.choice(dictionary.words[q]), rng.randrange(q)) if q else ("", 0)
        t = rng.randint(1, 25)
        edges = []
        for _ in range(n):
            r = rng.randrange(p)
            s = r if q == p and i % 3 == 0 else rng.randrange(q) if q else 0
            d = (KA.index(wa[(r+ra) % p]) + (KA.index(wb[(s+rb) % q]) if q else 0)-t) % 26
            edges.append((r, s, d if i % 5 else rng.randrange(26)))
        planted = i % 5 != 0
        cases.append((p, q, edges, planted))
        if i % 3 == 0:
            r, s, d = edges[0]
            cases.append((p, q, edges[:23]+[(r, s, (d+1) % 26)], False))
    # Each half of A is individually a legal projection, but a single
    # keyword and phase must serve both disconnected components.
    split_cases = []
    for p in range(8, 16):
        first, second = dictionary.words[p][:2]
        right = dictionary.words[7][0]
        for same in (True, False):
            edges = []
            for a in range(p):
                group = int(a >= p//2)
                w = second if group and not same else first
                d = (KA.index(w[(a+3) % p])+KA.index(right[group])-9) % 26
                edges.append((a, group, d))
            split_cases.append(len(cases))
            cases.append((p, 7, edges, same))
    path = tmp/"queries"
    path.write_text("\n".join(" ".join(map(str, [len(es), p, q, *itertools.chain.from_iterable(es)]))
                              for p, q, es, _ in cases))
    statuses = subprocess.check_output([exe, "query", wordfile, workers, path], text=True).split()
    counts = Counter()
    for (p, q, edges, planted), val in zip(cases, statuses, strict=True):
        status = int(val)
        exists = brute(dictionary, p, q, edges)
        joined = exact_join(dictionary, p, q, edges)
        assert (status > 0) == consistent_oracle(edges, p, q)
        assert not planted or exists
        assert not exists or status == 3
        assert exists == (joined is not None)
        if joined:
            w, k, v, l, t = joined
            assert all((KA.index(w[(r+k) % p]) + (KA.index(v[(s+l) % q]) if q else 0)-t) % 26 == d
                       for r, s, d in edges)
        counts[("inconsistent", "projection_reject", "whole_layer_reject", "fallback")[status]] += 1
        counts["brute_positive"] += exists
        counts["forced_plants"] += planted
    assert all(counts[k] for k in ("inconsistent", "projection_reject", "whole_layer_reject", "fallback"))
    assert all(int(statuses[i]) == (3 if cases[i][3] else 2) for i in split_cases)
    route = (4, 1, 17, 7, 0, 3137)
    spec = (0, 11, 1, 13)
    j = SYSTEMS.index(spec)
    keys = (dictionary.words[11][0], 10, dictionary.words[13][1], 12, 19)
    plain = "".join(cribs[i] if i in cribs else rng.choice(KA) for i in range(97))
    ct = transform(plain, route, spec, keys, False)
    path = tmp/"plant"
    fixture(path, ct, cribs)
    subprocess.run([exe, "plant", wordfile, workers, path, tmp, *map(str, route)], check=True)
    expected_row = " ".join(map(str, (*route, j)))
    assert expected_row in (tmp/"pending.txt").read_text().splitlines()
    assert transform(ct, route, spec, keys, True) == plain
    edges = equations(ct, cribs, route, spec)
    found = exact_join(dictionary, 11, 13, edges)
    assert found and transform(ct, route, spec, found, True) == plain
    assert sum(raw_counts(tmp)[0].flat) == sum(consistent_oracle(equations(ct, cribs, route, sp), sp[1], sp[3])
                                                for sp in SYSTEMS)
    return {"seed": SEED, "equation_cases": len(cases), **counts, "disagreements": 0,
            "physical_plant_cribs": len(cribs), "physical_plant_plaintext_letters": len(plain),
            "plant_route": route, "plant_system": j, "physical_plant_sibling_systems": len(SYSTEMS)}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--repo", type=Path, default=HERE.parent)
    ap.add_argument("--out", type=Path, required=True, help="directory for new raw output files")
    ap.add_argument("--workers", type=int, default=20, choices=range(1, 23))
    args = ap.parse_args()
    root = args.repo.resolve()
    sys.path[:0] = [str(root/"src"), str(root/"scripts/campaigns")]
    from kryptos.kernel.constants import CT, CRIB_DICT, KRYPTOS_ALPHABET, _SYNTHETIC_MODE
    from keydisc.prereg import build_dictionary, PREREG
    assert not _SYNTHETIC_MODE and KA == KRYPTOS_ALPHABET and len(CRIB_DICT) == 24
    outputs = [args.out/("codex_kd4_slice_"+s) for s in ("counts.npz", "results.json")]
    if not args.out.is_dir() or any(path.exists() for path in outputs):
        raise SystemExit("choose an existing output directory with unused output names")
    with tempfile.TemporaryDirectory(prefix="codex-kd4-slice-") as folder:
        tmp = Path(folder)
        exe = tmp/"engine"
        subprocess.run(["g++", "-O3", "-march=native", "-std=c++17", "-fopenmp", "-Wall", "-Wextra",
                        HERE/"codex_kd4_slice.cpp", "-o", exe], check=True)
        workers = str(args.workers)
        gate = gates(exe, tmp, workers, CRIB_DICT)
        print("controls", json.dumps(gate, sort_keys=True), flush=True)
        words, _ = build_dictionary(str(root))
        data = "\n".join(sorted(words)).encode()
        digest = sha256(data).hexdigest()
        assert digest == PREREG["dictionary_sha256"] and len(words) == PREREG["dictionary_size"]
        wordfile = tmp/"words"
        wordfile.write_bytes(data)
        fixture(tmp/"k4", CT, CRIB_DICT)
        subprocess.run([exe, "run", wordfile, workers, tmp/"k4", tmp], check=True)
        cons, passed, pending = raw_counts(tmp)
        with np.load(root/"handoffs/claude_kd4_out/k4.npz") as previous:
            expected = previous["cons"][:3]
        assert expected.shape == SHAPE
        discrepancies = int(np.count_nonzero(expected != cons))
        rows = sorted(tuple(map(int, line.split())) for line in (tmp/"pending.txt").read_text().splitlines())
        print("enumeration", int(cons.sum()), "fallbacks", len(rows), "mismatched cells", discrepancies, flush=True)
        counted = np.zeros_like(pending)
        witnesses = []
        dictionary = Dictionary(words)
        for w, up, k, v, rev, l, s in rows:
            counted[w-2, up, v-2, rev, s] += 1
            route = (w, up, k, v, rev, l)
            spec = SYSTEMS[s]
            edges = equations(CT, CRIB_DICT, route, spec)
            assert consistent_oracle(edges, spec[1], spec[3])
            found = exact_join(dictionary, spec[1], spec[3], edges)
            if found:
                pt = transform(CT, route, spec, found, True)
                assert all(pt[i] == c for i, c in CRIB_DICT.items())
                assert transform(pt, route, spec, found, False) == CT
                witnesses.append(dict(route=route, system=s, keys=found, plaintext=pt))
        assert len(set(rows)) == len(rows) and np.array_equal(counted, pending) and np.all(pending <= passed) and np.all(passed <= cons)
        with outputs[0].open("xb") as f:
            np.savez_compressed(f, consistent=cons, passed_projection=passed, to_join=pending, join_rows=np.array(rows, dtype=np.int32).reshape(-1, 7))
        def total(a):
            return [int(a[..., :ONE].sum()), int(a[..., ONE:].sum())]
        routes = 2*sum(map(factorial, range(2, 5))) * 2*sum(map(factorial, range(2, 8)))
        result = dict(controls=gate, workers=args.workers, dictionary_size=len(words), dictionary_sha256=digest,
                      routes=routes, systems=routes*len(SYSTEMS), shape=SHAPE, cells=cons.size,
                      consistent_sha256=sha256(cons.astype("<i8").tobytes()).hexdigest(),
                      mismatched_cells=discrepancies, one_two_consistent=total(cons),
                      one_two_projection_rejects=total(cons-passed), one_two_whole_layer_rejects=total(passed-pending),
                      one_two_exact_joins=total(pending),
                      one_two_by_first_width=[total(row) for row in cons], witnesses=witnesses)
        output = json.dumps(result, indent=2)+"\n"
        print(output, end="")
        with outputs[1].open("x") as f:
            f.write(output)
        return int(bool(discrepancies or witnesses))


if __name__ == "__main__":
    sys.exit(main())
