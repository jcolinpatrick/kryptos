"""Two-sided parity scan. Model: pos_beta(C_i) = pos_alpha(P_i) + k_i (mod 26) with par(k_i) = par(i) + const
(Quagmire-type with an alternating-parity key). Then par(pos_alpha(P_i)) + par(pos_beta(C_i)) + par(i)
is constant over all 24 crib positions: 21 non-automatic binary checks, chance 2^-21 per (alpha, beta).
alpha, beta range over keyword-mixed alphabets (4 constructions per keyword) plus AZ and KA."""
import sys
from collections import defaultdict
from k4base import CT, CRIB, POS, AZ, KA

PL = sorted(set(CRIB.values())); CL = sorted({CT[p] for p in POS})

def constructions(word: str) -> dict[str, str]:
    kw = []
    for ch in word.upper():
        if "A" <= ch <= "Z" and ch not in kw: kw.append(ch)
    if len(kw) < 2: return {}
    rest = [c for c in AZ if c not in kw]
    base = "".join(kw + rest)
    out = {"keyed": base, "keyed_rev": base[::-1], "keyed_restrev": "".join(kw + rest[::-1])}
    w = len(kw); rows = [base[i:i + w] for i in range(0, 26, w)]
    order = sorted(range(w), key=lambda c: kw[c])
    out["transposed"] = "".join(r[c] for c in order for r in rows if c < len(r))
    return out

def sigs(alpha: str) -> tuple[tuple, tuple]:
    pos = {ch: i for i, ch in enumerate(alpha)}
    return tuple(pos[x] % 2 for x in PL), tuple(pos[y] % 2 for y in CL)

def required_c(a_sig: tuple) -> list[tuple]:
    """cipher-side signatures compatible with plaintext-side signature a_sig (0, 1 or 2 of them)."""
    a = dict(zip(PL, a_sig)); out = []
    for c0 in (0, 1):
        c = {}; ok = True
        for p in POS:
            need = (p + c0 + a[CRIB[p]]) % 2
            if c.setdefault(CT[p], need) != need: ok = False; break
        if ok: out.append(tuple(c[y] for y in CL))
    return out

def scan(words: list[str], label: str, show: int = 40):
    alph = {"AZ": AZ, "KA": KA, "AZ_rev": AZ[::-1], "KA_rev": KA[::-1]}
    for w in words:
        for cn, a in constructions(w).items():
            if len(a) == 26: alph[f"{w}/{cn}"] = a
    by_c = defaultdict(list); sig = {}
    for name, a in alph.items():
        s = sigs(a); sig[name] = s; by_c[s[1]].append(name)
    hits = []
    for name, (sa, _) in sig.items():
        for need in required_c(sa):
            for other in by_c.get(need, []):
                hits.append((name, other))
    n = len(alph)
    print(f"{label}: {n} alphabets, {n*n} ordered pairs, expected by chance {n*n*2**-21:.2f}, hits {len(hits)}")
    for h in hits[:show]: print("    plaintext-side", h[0], "| cipher-side", h[1])
    return hits

SHORT = ["KRYPTOS", "PALIMPSEST", "ABSCISSA", "BERLINCLOCK", "BERLIN", "CLOCK", "EASTNORTHEAST", "NORTHEAST", "SHADOW",
         "LUCID", "MEMORY", "ILLUSION", "IQLUSION", "DIGETAL", "DIGITAL", "INTERPRETATION", "VIRTUALLY", "INVISIBLE",
         "UNDERGRUUND", "UNDERGROUND", "DESPARATLY", "DESPERATELY", "SANBORN", "SCHEIDT", "WEBSTER", "LANGLEY", "CIA",
         "HIRSHHORN", "WELTZEITUHR", "MENGENLEHREUHR", "ALEXANDERPLATZ", "TUTANKHAMUN", "CARTER", "COMPASS", "LODESTONE",
         "MAGNETIC", "FIELD", "SLOWLY", "POSITION", "LAYERTWO", "IDBYROWS", "XLAYERTWO", "NYPVTT", "MZFPK"]
if __name__ == "__main__":
    scan(SHORT, "a-priori shortlist")
    for f in ("thematic_keywords.txt", "thematic_keywords_v2.txt"):
        ws = [l.strip() for l in open("/home/cpatrick/kryptos/wordlists/" + f) if l.strip()]
        scan(ws, f)
