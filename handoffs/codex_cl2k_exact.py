"""Turn 016 independent slope-projected joins and exact permutation maxima."""
import argparse
from bisect import bisect_right
from collections import Counter
from decimal import Decimal
from hashlib import sha256
from itertools import combinations_with_replacement, permutations
import json
from math import factorial
from pathlib import Path
import random
import subprocess
import sys
import tempfile

import numpy as np

HERE = Path(__file__).resolve().parent
AZ = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
KA = "KRYPTOSABCDEFGHIJLMNQUVWXZ"
ALPH = {"AZ": AZ, "KA": KA}
PLAN = "8c2b5a0845bb5a82364dc9e6a50ad423ca485dca06a1a483ff78fb9cae09a4ee"
TABLE = "fcd82bc26db56042fa1f69899030d99431f33509892f166f37f11d0061ed5372"
CUT = Decimal("-4.969936957446809")


def line(slope, layers):
    return "|".join([str(slope), *sorted(f"{c}{'+' if s==1 else '-'}{w}@{r}" for c,s,w,r in layers)])


def pairs(frame, text, cribs):
    # Consecutive occurrences suffice, including the middle-to-last edge of a triple.
    last = {}
    result = []
    for i, p in sorted(cribs.items()):
        label = p if frame=="M" else text[i]
        if label in last:
            j = last[label]
            def rhs(alpha):
                if frame=="M":
                    return (alpha.index(text[i])-alpha.index(text[j])) % 26
                return (alpha.index(cribs[j])-alpha.index(p)) % 26
            result.append((j,i,rhs(AZ),rhs(KA)))
        last[label] = i
    return result


def keys_at(layers, n, slope):
    return [(slope*i+sum(s*ALPH[c].index(w[(i+r)%len(w)]) for c,s,w,r in layers))%26 for i in range(n)]


def partial(frame, alpha, text, cribs, key):
    known = {}
    for i, p in cribs.items():
        if frame=="M":
            src, val = AZ.index(p), (alpha.index(text[i])-key[i])%26
        else:
            src, val = AZ.index(text[i]), (alpha.index(p)+key[i])%26
        if known.setdefault(src,val)!=val:
            raise ValueError("join produced a nonfunctional mapping")
    if len(set(known.values()))!=len(known):
        return None
    return {v:k for k,v in known.items()} if frame=="M" else known


def compiled_join(exe,tmp,words,starts,frame,text,cribs,workers):
    eq = pairs(frame,text,cribs)
    inp = tmp/"equations"
    inp.write_text(str(len(eq))+"\n"+"".join(" ".join(map(str,r))+"\n" for r in eq))
    log = subprocess.check_output([exe,tmp/"words",inp,tmp/"hits",str(workers)],text=True).strip()
    def decode(i,sign):
        wi=bisect_right(starts,i)-1
        phase,alphabet=divmod(i-starts[wi],2)
        assert 0<=wi<len(words) and 0<=phase<len(words[wi])
        return (("AZ","KA")[alphabet],sign,words[wi],phase)
    cells={k:{} for k in ALPH}
    for row in (tmp/"hits").read_text().splitlines():
        c,a,i,s,j,t=map(int,row.split())
        numbering=("AZ","KA")[c]
        layers=[decode(i,s)]+([decode(j,t)] if j>=0 else [])
        fixed=partial(frame,ALPH[numbering],text,cribs,keys_at(layers,len(text),a))
        label=line(a,layers)
        assert label not in cells[numbering]
        cells[numbering][label]=(a,layers,fixed)
    return cells,log


def wordfile(tmp,words):
    (tmp/"words").write_text("\n".join(words))
    starts=[];off=0
    for word in words:
        starts.append(off);off+=2*len(word)
    return starts


def toy_brute(words,frame,text,cribs):
    layers=[(c,s,w,r) for w in words for r in range(len(w)) for c in ALPH for s in (-1,1)]
    candidates=list((i,) for i in range(len(layers)))+list(combinations_with_replacement(range(len(layers)),2))
    vals=np.array([keys_at([layer],len(text),0) for layer in layers])
    streams=np.array([sum(vals[i] for i in ids) for ids in candidates],dtype=np.int16)
    output={c:set() for c in ALPH}
    # Use original letter mappings, all 26 slopes and a full comparison to the first
    # occurrence of each label. No quotient vectors, hash table or invertibility premise.
    pos=np.array(sorted(cribs))
    groups=[cribs[i] if frame=="M" else text[i] for i in pos]
    ref=[groups.index(v) for v in groups]
    for c,alpha in ALPH.items():
        src=np.array([alpha.index(text[i] if frame=="M" else cribs[i]) for i in pos])
        for a in range(26):
            k=streams[:,pos]+a*pos
            mapped=(src-k if frame=="M" else src+k)%26
            hits=np.flatnonzero((mapped==mapped[:,ref]).all(axis=1))
            for h in hits:
                output[c].add(line(a,[layers[i] for i in candidates[h]]))
    return output


def join_controls(exe,tmp):
    words=["AAA","ABC","CAB","FROG"]
    starts=wordfile(tmp,words)
    outcomes=[]
    for frame in ("M","D"):
        for scenario,layers in enumerate([
            [("KA",1,"FROG",3)],
            [("AZ",-1,"ABC",2),("AZ",-1,"ABC",2)],
            [("KA",1,"CAB",1),("KA",-1,"CAB",1)],
            [("AZ",1,"AAA",0),("KA",-1,"FROG",1)]]):
            pattern="AABBCCDDEEFF"
            slope=(7,2,0,13)[scenario]
            k=keys_at(layers,len(pattern),slope)
            if frame=="M":
                plain=pattern;text="".join(AZ[(3*AZ.index(p)+4+v)%26] for p,v in zip(plain,k))
            else:
                text=pattern;plain="".join(AZ[(3*AZ.index(ch)+4-v)%26] for ch,v in zip(text,k))
            cribs=dict(enumerate(plain))
            cells,_=compiled_join(exe,tmp,words,starts,frame,text,cribs,2)
            expected=toy_brute(words,frame,text,cribs)
            assert all(set(cells[c])==expected[c] for c in ALPH)
            assert cells["AZ"][line(slope,layers)][2] is not None
            outcomes.append([len(expected[c]) for c in ALPH])
    return dict(cells=2*len(outcomes),counts=outcomes,disagreements=0)


def load_table(root):
    src=root/"data/english_quadgrams.json"
    assert sha256(src.read_bytes()).hexdigest()==TABLE
    grams=json.loads(src.read_text(),parse_float=Decimal)
    scaled={k:v*1000000 for k,v in grams.items()}
    assert all(v==int(v) for v in scaled.values())
    table=np.full(26**4,int(min(scaled.values())),dtype=np.int32)
    for g,value in scaled.items():
        idx=0
        for ch in g:
            idx=idx*26+AZ.index(ch)
        table[idx]=int(value)
    return table


def sum_score(text,quad):
    codes=[AZ.index(c) for c in text]
    return sum(int(quad[((a*26+b)*26+c)*26+d]) for a,b,c,d in zip(codes,codes[1:],codes[2:],codes[3:]))


def run_reader(exe,tmp,f,rows):
    inp=tmp/"read";inp.write_text(f"{len(rows)} {f}\n"+"".join(" ".join(map(str,[s,*az]))+"\n" for s,az in rows))
    out=subprocess.check_output([exe,tmp/"quad.i32",inp],text=True).splitlines()
    best,upper,total,leaves=map(int,out[0].split())
    key=list(map(int,out[1].split()));pruned=list(map(int,out[2].split()))
    assert sorted(key)==list(range(f)) and best<=upper and len(pruned)==f+1
    assert leaves+sum(n*factorial(f-i) for i,n in enumerate(pruned))==total==factorial(f)
    return dict(best_sum_millionths=best,root_upper_millionths=upper,permutations=total,
                improved_leaves=leaves,pruned_subtrees_by_depth=pruned),key


def readout(rows,assign):
    return "".join(AZ[vals[assign[slot] if slot>=0 else 0]] for slot,vals in rows)


def reader_controls(exe,tmp,table):
    rng=random.Random(16016);counts=[]
    for f in (0,1,3,5,6,7,6):
        rows=[]
        for i in range(17):
            s=rng.randrange(-1,f) if f else -1
            data=[rng.randrange(26) for _ in range(max(1,f))]
            if s<0: data=[data[0]]*max(1,f)
            rows.append((s,data))
        if f==3: rows=[(0,[25,25,25])]*8
        result,key=run_reader(exe,tmp,f,rows)
        best=max(sum_score(readout(rows,k),table) for k in permutations(range(f)))
        assert best==result["best_sum_millionths"]==sum_score(readout(rows,key),table)
        counts.append(result["permutations"])
    return dict(instances=len(counts),literal_permutations=sum(counts),disagreements=0)


def optimize(exe,tmp,table,frame,c,text,cribs,slope,layers,fixed):
    alpha=ALPH[c];k=keys_at(layers,len(text),slope)
    slots=[(alpha.index(ch)-v)%26 if frame=="M" else AZ.index(ch) for ch,v in zip(text,k)]
    freq=Counter(slots)
    missing=sorted(set(range(26))-set(fixed),key=lambda s:(-freq[s],s))
    values=sorted(set(range(26))-set(fixed.values()))
    f=len(values);rows=[]
    for i,s in enumerate(slots):
        choices=values if s not in fixed else [fixed[s]]*max(1,f)
        az=[v if frame=="M" else AZ.index(alpha[(v-k[i])%26]) for v in choices]
        rows.append((missing.index(s) if s not in fixed else -1,az))
    result,best=run_reader(exe,tmp,f,rows)
    full=dict(fixed);full.update({s:values[d] for s,d in zip(missing,best,strict=True)})
    plain=readout(rows,best)
    assert len(set(full.values()))==26 and all(plain[q]==v for q,v in cribs.items())
    inv={v:s for s,v in full.items()}
    if frame=="M":
        enc="".join(alpha[(inv[AZ.index(ch)]+v)%26] for ch,v in zip(plain,k))
    else:
        enc="".join(AZ[inv[(alpha.index(ch)+v)%26]] for ch,v in zip(plain,k))
    assert enc==text and sum_score(plain,table)==result["best_sum_millionths"]
    mean=Decimal(result["best_sum_millionths"])/(1000000*(len(plain)-3))
    return dict(**result,key=line(slope,layers),free_slots=f,exact_Z=str(mean),promoted=mean>=CUT,
                maximizing_plaintext=plain,slot_to_value=[full[i] for i in range(26)],re_encrypted=len(enc))


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--repo",type=Path,default=HERE.parent)
    ap.add_argument("--out",type=Path,required=True)
    ap.add_argument("--workers",type=int,default=16,choices=range(1,23))
    args=ap.parse_args();root=args.repo.resolve()
    names=[args.out/n for n in ("codex_cl2k_lists.json","codex_cl2k_exact_results.json")]
    if any(p.exists() for p in names) or not args.out.is_dir():
        raise SystemExit("choose an existing output directory with unused filenames")
    assert sha256((HERE/"codex_cl2k_exact_plan.md").read_bytes()).hexdigest()==PLAN
    sys.path[:0]=[str(root/"src"),str(root/"scripts/campaigns")]
    from kryptos.kernel.constants import CT,CRIB_DICT,KRYPTOS_ALPHABET,_SYNTHETIC_MODE
    from keydisc.prereg import build_dictionary,PREREG
    assert not _SYNTHETIC_MODE and KRYPTOS_ALPHABET==KA and len(CRIB_DICT)==24
    with tempfile.TemporaryDirectory(prefix="codex-cl2k-") as scratch:
        tmp=Path(scratch);join=tmp/"join";reader=tmp/"reader"
        for exe,source in ((join,"codex_cl2k_join.cpp"),(reader,"codex_cl2k_reader.cpp")):
            subprocess.run(["g++","-std=c++17","-O3","-march=native","-fopenmp","-Wall","-Wextra",HERE/source,"-o",exe],check=True)
        table=load_table(root);table.tofile(tmp/"quad.i32")
        gates={"join":join_controls(join,tmp),"reader":reader_controls(reader,tmp,table)}
        print("controls",json.dumps(gates),flush=True)
        vocab,_=build_dictionary(str(root));words=sorted(vocab)
        starts=wordfile(tmp,words)
        digest=sha256((tmp/"words").read_bytes()).hexdigest()
        assert digest==PREREG["dictionary_sha256"] and len(words)==1018674
        lists={};stats={};logs={};witnesses={}
        for frame in ("M","D"):
            cells,logs[frame]=compiled_join(join,tmp,words,starts,frame,CT,CRIB_DICT,args.workers)
            print(frame,logs[frame],flush=True)
            for c,cell in cells.items():
                name=frame+"_"+c
                ls=sorted(cell)
                lists[name]=ls
                stats[name]=dict(equations=len(pairs(frame,CT,CRIB_DICT)),solutions=len(ls),
                                 one_keyword=sum(len(v[1])==1 for v in cell.values()),
                                 sha256=sha256("\n".join(ls).encode()).hexdigest(),
                                 injective=sum(x[2] is not None for x in cell.values()))
                witnesses[name]=[optimize(reader,tmp,table,frame,c,CT,CRIB_DICT,*cell[label]) for label in ls if cell[label][2] is not None]
        with names[0].open("x") as dest:
            json.dump(lists,dest,indent=1);dest.write("\n")
        # Partner output enters only after the searches and writing the new lists.
        partner=json.loads((root/"handoffs/claude_cl2k_out/cells.json").read_text())
        for name,ls in lists.items():
            frame,c=name.split("_")
            recorded=partner["cells"][frame][c]["solutions"]
            known={line(v["a"],v["layers"]):v for v in recorded}
            stats[name].update(missing=sorted(set(known)-set(ls)),extra=sorted(set(ls)-set(known)),
                               injectivity_disagreements=sorted({v["key"] for v in witnesses[name]} ^
                                                               {k for k,v in known.items() if v["one_to_one"]}))
            for v in witnesses[name]:
                if v["key"] in known and known[v["key"]].get("completed"):
                    old=sum_score(known[v["key"]]["completed"],table)
                    assert old<=v["best_sum_millionths"]
                    v["climb_sum_millionths"]=old
        out=dict(prereg_sha256=PLAN,dictionary_sha256=digest,quadgram_sha256=TABLE,cutoff=str(CUT),
                 signed_descriptors=2*(starts[-1]+2*len(words[-1])),controls=gates,logs=logs,cells=stats,maxima=witnesses)
        with names[1].open("x") as dest:
            json.dump(out,dest,indent=1);dest.write("\n")
        print(json.dumps(stats),flush=True)
        print([(k,v["exact_Z"],v["promoted"]) for k,values in witnesses.items() for v in values])


if __name__=="__main__":
    main()
