"""Turn 014. Full 8-class count and signed two-dictionary verification on the requested slice."""
import argparse
import ctypes
from collections import Counter
from dataclasses import dataclass
from functools import cache
from hashlib import sha256
from itertools import product
import json
from math import factorial, prod
from pathlib import Path
import random
import subprocess
import sys
import tempfile

import numpy as np

from codex_kd4_slice import (Dictionary, HERE, KA, ONE, SHAPE, SYSTEMS, consistent_oracle,
                             fixture, gather, narrow, scatter, signatures)

AZ = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
CLASSES = [(a, b, s) for a, b in ((KA, KA), (AZ, AZ), (KA, AZ), (AZ, KA)) for s in (1, -1)]
VAR = tuple(product((KA, AZ), (1, -1)))
MODES = {"V": (1, 1), "VB": (1, -1), "B": (-1, 1)}
SEED, SPOT_SEED = 14013, 14014


def conventions():
    """Derive the effective coefficients by composing the physical layers in order."""
    out = {}
    for cls, (a, b, s) in enumerate(CLASSES):
        for n in (1, 2) if a == b else (1,):
            opts = {}
            for modes in product(MODES, repeat=n):
                coeff = [1]
                for m in modes:
                    text, key = MODES[m]
                    coeff = [v*text for v in coeff]+[key]
                if coeff[0] != s:
                    continue
                for alphs in product((KA, AZ), repeat=n):
                    vv = tuple(VAR.index((alpha, sg)) for alpha, sg in zip(alphs, coeff[1:]))
                    opts.setdefault(vv, []).append(modes)
            out[cls, n] = opts
    return out


CONV = conventions()
assert sum(map(len, CONV.values())) == 80
assert sum(len(names) for opts in CONV.values() for names in opts.values()) == 96


def bit(v):
    return 1 << (v[0] if len(v) == 1 else 4*v[0]+v[1])


def physical(text, route, spec, cls, vv, modes, words, rotations, indicators, decrypt=False):
    a, b, _ = CLASSES[cls]
    frames = (spec[0], spec[2])[:len(vv)]
    for f in (range(2, -1, -1) if decrypt else range(3)):
        for i in (reversed(range(len(vv))) if decrypt else range(len(vv))):
            if frames[i] != f:
                continue
            u, v = MODES[modes[i]]
            word, alpha = words[i], VAR[vv[i]][0]
            index = [(alpha.index(word[(j+rotations[i]) % len(word)])-indicators[i]) for j in range(len(text))]
            if decrypt:
                text = "".join(b[(u*(a.index(ch)-v*k)) % 26] for ch, k in zip(text, index))
            else:
                text = "".join(a[(u*b.index(ch)+v*k) % 26] for ch, k in zip(text, index))
        if decrypt and f:
            text = "".join(text[k] for k in scatter(*route[3*(f-1):3*f]))
        elif not decrypt and f < 2:
            text = "".join(text[k] for k in gather(*route[3*f:3*f+3]))
    return text


@dataclass
class Case:
    cls: int
    route: tuple
    system: int
    ct: str
    cribs: dict

    @property
    def spec(self):
        return SYSTEMS[self.system]

    def line(self):
        pt = "".join(self.cribs.get(i, ".") for i in range(97))
        return " ".join(map(str, (self.cls, *self.route, self.system, self.ct, pt)))

    def equations(self):
        f, p, g, q = self.spec
        a, b, s = CLASSES[self.cls]
        out = []
        for x, plain in sorted(self.cribs.items()):
            y = int(scatter(*self.route[:3])[x])
            z = int(scatter(*self.route[3:])[y])
            frame = (x, y, z)
            out.append((frame[f] % p, frame[g] % q if q else 0, (a.index(self.ct[z])-s*b.index(plain)) % 26))
        return out


class SignedWords(Dictionary):
    @cache
    def signed(self, p, variant):
        base = self.matrix(p)
        if variant == 0:
            return base
        alpha, sign = VAR[variant]
        lookup = np.array([(sign*alpha.index(c)) % 26 for c in KA], dtype=np.uint8)
        return lookup[base]

    @cache
    def small_rotations(self, p, variant):
        alpha, sign = VAR[variant]
        return [tuple(sign*alpha.index(w[(j+k) % p]) for j in range(p))
                for w in self.words[p] for k in range(p)]


def join(words, spec, variants, edges):
    """Match two independently signed word lists by all crib differences modulo 26."""
    _, p, _, q = spec
    r, s, d = map(list, zip(*edges))
    A = words.signed(p, variants[0])
    ia = narrow(A, r, s, d)
    if not len(ia):
        return None
    if not q:
        i = int(ia[0])
        return (*words.label(p, i), "", 0, (int(A[i, r[0]])-d[0]) % 26)
    B = words.signed(q, variants[1])
    ib = narrow(B, s, r, d)
    if not len(ib):
        return None
    left = signatures(A, ia, r)
    right = signatures(B, ib, s, np.array(d[1:])-d[0])
    swap = len(ib) < len(ia)
    store, probe = (right, left) if swap else (left, right)
    table = dict(store)
    for sig, j in probe:
        if sig in table:
            i = table[sig]
            if swap:
                i, j = j, i
            t = (int(A[i, r[0]])+int(B[j, s[0]])-d[0]) % 26
            return (*words.label(p, i), *words.label(q, j), t)
    return None


def brute(words, spec, vv, edges):
    _, p, _, q = spec
    a, b, d0 = edges[0]
    right = words.small_rotations(q, vv[1]) if q else [(0,)]
    for wa, wb in product(words.small_rotations(p, vv[0]), right):
        t = wa[a]+wb[b]-d0
        if all((wa[r]+wb[s]-t-d) % 26 == 0 for r, s, d in edges[1:]):
            return True
    return False


def verify(case, vv, witness):
    w, r, v, z, t = witness
    n = len(vv)
    modes = CONV[case.cls, n][vv][0]
    ind = ((VAR[vv[0]][1]*t) % 26, 0)[:n]
    args = (case.route, case.spec, case.cls, vv, modes, (w, v)[:n], (r, z)[:n], ind)
    plain = physical(case.ct, *args, decrypt=True)
    assert all(plain[i] == c for i, c in case.cribs.items())
    assert physical(plain, *args) == case.ct
    return plain


def make_plant(cls, route, spec, vv, modes, words, rng, cribs):
    n = len(vv)
    periods = (spec[1], spec[3])[:n]
    keys = tuple(rng.choice(words.words[p]) for p in periods)
    rotations = tuple(rng.randrange(1, p) for p in periods)
    indicators = tuple(rng.randrange(1, 26) for _ in periods)
    pt = "".join(cribs[i] if i in cribs else rng.choice(AZ) for i in range(97))
    args = (route, spec, cls, vv, modes, keys, rotations, indicators)
    ct = physical(pt, *args)
    assert physical(ct, *args, decrypt=True) == pt
    case = Case(cls, route, SYSTEMS.index(spec), ct, cribs)
    for r, s, d in case.equations():
        residues = (r, s)
        terms = [VAR[v][1]*(VAR[v][0].index(keys[i][(residues[i]+rotations[i]) % periods[i]])-indicators[i])
                 for i, v in enumerate(vv)]
        assert (sum(terms)-d) % 26 == 0
    return case


def run_native(exe, tmp, words, cases, workers, real_fixture=None):
    data = "\n".join(sorted(words))
    d0, d1 = tmp/"dict.ka", tmp/"dict.az"
    d0.write_text(data)
    d1.write_text(data.translate(str.maketrans(AZ, KA)))
    probes = tmp/"probes"
    probes.write_text("\n".join(case.line() for case in cases))
    cmd = ["kd5_run", d0, d1, str(workers), probes, tmp/"probe.out"]
    if real_fixture:
        path = tmp/"k4"
        fixture(path, *real_fixture)
        cmd.extend([path, tmp])
    encoded = [str(arg).encode() for arg in cmd]
    argv = (ctypes.c_char_p * len(encoded))(*encoded)
    if exe(len(argv), argv):
        raise RuntimeError("native dictionary verification failed")
    results = [tuple(map(int, row.split())) for row in (tmp/"probe.out").read_text().splitlines()]
    assert len(results) == len(cases)
    return results


def toy_gates(exe, tmp, workers, cribs):
    rng = random.Random(SEED)
    vocab = {"".join(rng.choices(AZ, k=p)) for p in range(3, 26) for _ in range(2)}
    vocab.update(("KKK", "AAAA", "KRKR"))
    words = SignedWords(vocab)
    cases, tags = [], []
    plants = 0
    for (cls, n), options in CONV.items():
        for vv, names in options.items():
            for modes in names:
                w, v = rng.choice([2, 3, 4]), rng.choice([2, 5, 7])
                route = (w, rng.randrange(2), rng.randrange(factorial(w)), v, rng.randrange(2), rng.randrange(factorial(v)))
                f, g = sorted(rng.choices(range(3), k=2))
                p, q = ((3, 3), (5, 7), (11, 15), (14, 15), (15, 15))[plants % 5]
                if n == 1:
                    p, q, g = (3, 4, 15, 16, 25)[plants % 5], 0, f
                plant = make_plant(cls, route, (f,p,g,q), vv, modes, words, rng, cribs)
                cases.append(plant); tags.append(("plant", vv))
                ix = rng.choice(list(cribs))
                y = scatter(*route[:3])[ix]
                z = int(scatter(*route[3:])[y])
                ct = plant.ct
                wrong = ct[:z]+AZ[(AZ.index(ct[z])+1) % 26]+ct[z+1:]
                cases.append(Case(cls, route, plant.system, wrong, cribs)); tags.append(("perturbed", vv))
                few = rng.sample(sorted(cribs), 1+plants % 7)
                cases.append(Case(cls, route, plant.system, ct, {i:cribs[i] for i in few})); tags.append(("short", vv))
                plants += 1
    stats = Counter()
    for case, (tag, vv), (cons, pp, pending) in zip(cases,tags,run_native(exe,tmp,vocab,cases,workers),strict=True):
        edges = case.equations()
        assert bool(cons) == consistent_oracle(edges,case.spec[1],case.spec[3])
        options = CONV[case.cls, len(vv)]
        assert pending & ~pp == 0 and pp & ~sum(map(bit,options)) == 0
        for var in options:
            hit = brute(words, case.spec, var, edges)
            found = join(words,case.spec,var,edges)
            assert hit == (found is not None) and (not hit or pending & bit(var))
            stats["brute_decisions"] += 1
            stats["brute_fits"] += hit
            if found:
                verify(case,var,found)
            if var == vv and tag == "plant":
                assert hit
                stats["named_plants"] += 1
        if tag == "perturbed":
            stats["perturbed_inconsistent"] += not cons
            stats["perturbed_missing_planted_variant"] += not brute(words,case.spec,vv,edges)
    assert stats["named_plants"] == 96 and stats["perturbed_inconsistent"] > 0
    return dict(seed=SEED, fixtures=len(cases), disagreements=0, **stats)


def real_probes(words, ct, cribs):
    rng = random.Random(SPOT_SEED)
    cases, tags = [], []
    first = [(w,d,k) for w in range(2,5) for d in (0,1) for k in range(factorial(w))]
    second = [(v,d,k) for v in range(2,8) for d in (0,1) for k in range(factorial(v))]
    for cls in range(8):
        if cls < 4:
            for spec in ((0,14,0,15),(0,15,1,14),(0,15,2,14),(2,14,2,15)):
                seen = set()
                for _ in range(25000):
                    if len(seen)==2:
                        break
                    route = rng.choice(first)+rng.choice(second)
                    if route in seen:
                        continue
                    case = Case(cls,route,SYSTEMS.index(spec),ct,cribs)
                    if consistent_oracle(case.equations(),spec[1],spec[3]):
                        seen.add(route); cases.append(case); tags.append(None)
                assert len(seen)==2, (cls,spec)
        spec = (0,13,1,15) if cls<4 else (1,23,1,0)
        opts = CONV[cls,2 if cls<4 else 1]
        vv = list(opts)[(cls*3+1) % len(opts)]
        cases.append(make_plant(cls,(4,1,17,7,0,3137),spec,vv,opts[vv][-1],words,rng,cribs))
        tags.append(vv)
    return cases, tags


def crosscheck(words,cases,tags,verdicts):
    out = []
    for case, planted, (cons,proj,pending) in zip(cases,tags,verdicts,strict=True):
        assert cons
        opts = CONV[case.cls,2 if case.spec[3] else 1]
        edges = case.equations()
        fitmask = 0
        for vv in ([planted] if planted is not None else opts):
            found = join(words,case.spec,vv,edges)
            if found:
                verify(case,vv,found)
                fitmask |= bit(vv)
        assert not fitmask & ~pending and (planted is None or fitmask & bit(planted))
        out.append(dict(cls=case.cls,route=case.route,system=case.system,
                        tested=sum(map(bit,opts)) if planted is None else bit(planted),
                        planted=planted, projected=proj,pending=pending,fits=fitmask))
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--repo", type=Path, default=HERE.parent)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--workers", type=int, choices=range(1,23), default=20)
    args = ap.parse_args()
    root = args.repo.resolve()
    out = [args.out/("codex_kd5_"+name) for name in ("counts.npz","results.json")]
    if not args.out.is_dir() or any(path.exists() for path in out):
        raise SystemExit("provide an existing output directory with unused filenames")
    sys.path[:0] = [str(root/"src"),str(root/"scripts/campaigns")]
    from keydisc.prereg import PREREG, build_dictionary
    from kryptos.kernel.constants import CT, CRIB_DICT, KRYPTOS_ALPHABET, _SYNTHETIC_MODE
    assert not _SYNTHETIC_MODE and KA==KRYPTOS_ALPHABET and len(CRIB_DICT)==24
    with tempfile.TemporaryDirectory(prefix="codex-kd5-") as scratch:
        tmp = Path(scratch)
        library = tmp/"slice.so"
        subprocess.run(["g++","-O3","-std=c++17","-march=native","-fopenmp","-fPIC","-shared","-Wall","-Wextra",
                        HERE/"codex_kd5_slice.cpp","-o",library],check=True)
        native = ctypes.CDLL(str(library))
        exe = native.kd5_run
        exe.argtypes = [ctypes.c_int,ctypes.POINTER(ctypes.c_char_p)]
        exe.restype = ctypes.c_int
        gate = toy_gates(exe,tmp,args.workers,CRIB_DICT)
        print("pre-K4",json.dumps(gate),flush=True)
        vocab,_ = build_dictionary(str(root))
        digest = sha256("\n".join(sorted(vocab)).encode()).hexdigest()
        assert digest==PREREG["dictionary_sha256"] and len(vocab)==PREREG["dictionary_size"]
        words = SignedWords(vocab)
        cases,tags = real_probes(words,CT,CRIB_DICT)
        verdicts = run_native(exe,tmp,vocab,cases,args.workers,(CT,CRIB_DICT))
        print("sweep finished",flush=True)
        spot = crosscheck(words,cases,tags,verdicts)
        with (tmp/"counts.bin").open("rb") as stream:
            def read(shape):
                return np.fromfile(stream,np.uint64,count=prod(shape)).reshape(shape)
            counts,routes,projected,pending = map(read,[(8,)+SHAPE,SHAPE[:-1],(8,16),(8,16)])
            assert not stream.read(1)
        for w,d,v,e in np.ndindex(routes.shape):
            assert routes[w,d,v,e]==factorial(w+2)*factorial(v+2)
        assert routes.sum()==756736 and not counts[4:,...,ONE:].any()
        rows = sorted(tuple(map(int,row.split())) for row in (tmp/"rows.txt").read_text().splitlines())
        assert len(rows)==len({r[:-1] for r in rows})
        with np.load(root/"handoffs/claude_kd5_out/k4.npz",allow_pickle=False) as z:
            expected = z["cons"][:,:3]
        assert expected.shape==counts.shape
        actual_one = np.zeros_like(counts[...,:ONE])
        joins = np.zeros((8,2),dtype=int)
        pending_hist = np.zeros_like(pending)
        witnesses = []
        for cls,w,d,k,v,e,l,j,mask in rows:
            case = Case(cls,(w,d,k,v,e,l),j,CT,CRIB_DICT)
            opts = CONV[cls,2 if case.spec[3] else 1]
            assert mask and not mask & ~sum(map(bit,opts))
            if j<ONE:
                actual_one[cls,w-2,d,v-2,e,j] += 1
                assert mask==sum(map(bit,opts))
            edges = case.equations()
            assert consistent_oracle(edges,case.spec[1],case.spec[3])
            for vv in opts:
                if not mask & bit(vv):
                    continue
                joins[cls,int(j>=ONE)] += 1
                if j>=ONE:
                    pending_hist[cls,4*vv[0]+vv[1]] += 1
                found = join(words,case.spec,vv,edges)
                if found:
                    pt=verify(case,vv,found)
                    witnesses.append(dict(row=case.route,cls=cls,system=j,variants=vv,keys=found,plaintext=pt))
        assert np.array_equal(actual_one,counts[...,:ONE]) and np.array_equal(pending_hist,pending)
        details = []
        for cls in range(8):
            ns = len(SYSTEMS) if cls<4 else ONE
            sl = counts[cls,...,:ns]
            one,two = int(sl[...,:ONE].sum()),int(sl[...,ONE:].sum())
            opts = CONV.get((cls,2),{})
            npairs = len(opts)
            for i in range(16):
                assert int(pending[cls,i])<=int(projected[cls,i])<=(two if divmod(i,4) in opts else 0)
            details.append(dict(cls=cls,cells=sl.size,mismatches=int(np.count_nonzero(sl!=expected[cls,...,:ns])),
                                digest=sha256(sl.astype("<i8").tobytes()).hexdigest(),
                                consistent_one=one,consistent_two=two,allowed_pairs=npairs,
                                two_pair_decisions=two*npairs,passed_projection=int(projected[cls].sum()),
                                passed_whole_word=int(pending[cls].sum()),exact_joins=joins[cls].tolist()))
        result = dict(workers=args.workers,dictionary_size=len(vocab),dictionary_sha256=digest,
                      routes=int(routes.sum()),class_systems=int(routes.sum())*(4*849+4*69),
                      equation_convention_decisions=int(routes.sum())*(ONE*24+(849-ONE)*56),
                      controls=gate,classes=details,witnesses=witnesses,spot_seed=SPOT_SEED,spots=spot)
        with out[0].open("xb") as f:
            np.savez_compressed(f,counts=counts,routes=routes,two_pairs_passed_projection=projected,
                                two_pairs_passed_whole_word=pending,
                                join_rows=np.array(rows,dtype=np.int32).reshape(-1,9))
        with out[1].open("x") as f:
            json.dump(result,f,indent=1)
            f.write("\n")
        print(json.dumps({k:v for k,v in result.items() if k!="spots"},indent=1))
        return int(bool(witnesses) or any(r["mismatches"] for r in details))


if __name__=="__main__":
    sys.exit(main())
