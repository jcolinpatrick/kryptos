#!/usr/bin/env python3
"""
Cipher: cipher cylinder / strip device (M-94, M-138, Bazeries, Jefferson wheel)
Family: polyalphabetic
Status: exhausted
Keyspace: every alphabet set by deduction; real M-94 disks x 25 alignments x 25 lines per block x any disk order
Last run: 2026-12-09
Best score: 0 fits (0 with the two self-standing letters ignored; 0 of 1,000 shuffles; 200 of 200 plants found)
"""
USAGE = """K4 at carved positions against the M-94 cipher cylinder and every device of that kind.

Model: the text is set up in blocks; each slot of a block uses one fixed mixed alphabet (a disk or strip); the
cipher text of a block is read from another line of the device, r lines from the plain line, r != 0, one r per
block. Plan, written before any K4 fit: analysis_runs/m94_cylinder_2026_12_09/prereg.md (local only).

Tier 1 [DERIVED FACT]: on such a device no letter stands for itself. K4's known letters do at 0-indexed 32 (S)
and 73 (K), so the model is impossible for every alphabet set. Reading the plain line (r = 0) fails too, because
places 31 and 33 change. Tier 2 [INTERNAL RESULT]: the real M-94 disks with those two letters ignored as errors.

    PYTHONPATH=src python3 -u scripts/polyalphabetic/e_m94_01_cylinder_strip_devices.py --selftest
    PYTHONPATH=src python3 -u scripts/polyalphabetic/e_m94_01_cylinder_strip_devices.py --run [--workers N]

Hot path: bit-mask lookups in pure Python, about 10^6 per text and 1,201 texts in all: seconds of work, so
--workers defaults to 1 (the cores are shared, hard cap 22); batches are whole texts, results are counts.

Disk alphabets: the 25 M-94 disks as tabulated at jproc.ca (Crypto Museum's table has misprints in rows F and
Z, which repeat letters). Not covered: a line that changes letter by letter, a device plus a transposition,
other wrong letters, other disk sets in tier 2.
"""
import argparse
import itertools
import json
import platform
import random
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from kryptos.kernel.constants import CRIB_DICT, CT

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "analysis_runs" / "m94_cylinder_2026_12_09"
DISKS = (
    "ABCEIGDJFVUYMHTQKZOLRXSPWN ACDEHFIJKTLMOUVYGZNPQXRWSB ADKOMJUBGEPHSCZINXFYQRTVWL AEDCBIFGJHLKMRUOQVPTNWYXZS "
    "AFNQUKDOPITJBRHCYSLWEMZVXG AGPOCIXLURNDYZHWBJSQFKVMET AHXJEZBNIKPVROGSYDULCFMQTW AIHPJOBWKCVFZLQERYNSUMGTDX "
    "AJDSKQOIVTZEFHGYUNLPMBXWCR AKELBDFJGHONMTPRQSVZUXYWIC ALTMSXVQPNOHUWDIZYCGKRFBEJ AMNFLHQGCUJTBYPZKXISRDVEWO "
    "ANCJILDHBMKGXUZTSWQYVORPFE AODWPKJVIUQHZCTXBLEGNYRSMF APBVHIYKSGUENTCXOWFQDRLJZM AQJNUBTGIMWZRVLXCSHDEOKFPY "
    "ARMYOFTHEUSZJXDPCWGQIBKLNV ASDMCNEQBOZPLGVJRKYTFUIWXH ATOJYLFXNGWHVCMIRBSEKUPDZQ AUTRZXQLYIOVBPESNHJWMDGFCK "
    "AVNKHRGOXEYBFSJMUDQCLZWTIP AWVSFDLIEBHKNRJQZGMXPUCOTY AXKWREVDTUFOYHMLSIQNJCPGBZ AYJPXMVKBQWUGLOSTECHNZFRID "
    "AZDNBUHYFWJLVGRCQMPSOEXTKI "
).split()
A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
B = 25
assert len(DISKS) == 25 and all(sorted(d) == list(A) for d in DISKS) and len({d[1] for d in DISKS}) == 25
POS = [{ch: d.index(ch) for ch in A} for d in DISKS]
# MASK[p][c][r]: bit d set when disk d shows c exactly r lines after p.
MASK = {p: {c: [0] * 26 for c in A} for p in A}
for d, pos in enumerate(POS):
    for p in A:
        for c in A:
            MASK[p][c][(pos[c] - pos[p]) % 26] |= 1 << d


def encipher(plain: str, order: list[int], phase: int, lines: dict[int, int]) -> str:
    """Reference encipherment: slot s of each block uses disk order[s]; block b is read lines[b] lines on."""
    out = []
    for i, p in enumerate(plain):
        disk = DISKS[order[(i - phase) % B]]
        out.append(disk[(disk.index(p) + lines[(i - phase) // B]) % 26])
    return "".join(out)


def distinct_disks(masks: list[int]) -> bool:
    """True when each slot can take a different disk (Kuhn's augmenting paths on 25 disks)."""
    owner: dict[int, int] = {}

    def place(slot: int, seen: set[int]) -> bool:
        m = masks[slot]
        while m:
            d = (m & -m).bit_length() - 1
            m &= m - 1
            if d not in seen:
                seen.add(d)
                if d not in owner or place(owner[d], seen):
                    owner[d] = slot
                    return True
        return False

    return all(place(s, set()) for s in sorted(range(len(masks)), key=lambda s: bin(masks[s]).count("1")))


def fits(text: str, known: dict[int, str], *, ignore_self: bool, lines=range(1, 26), phases=range(B)):
    """Every (phase, line per touched block) for which distinct disks satisfy all known letters."""
    pairs = [(i, p, text[i]) for i, p in sorted(known.items()) if not (ignore_self and p == text[i])]
    found = []
    for a in phases:
        blocks: dict[int, list[tuple[int, str, str]]] = {}
        for i, p, c in pairs:
            blocks.setdefault((i - a) // B, []).append(((i - a) % B, p, c))
        options = []
        for b in sorted(blocks):
            good = []
            for r in lines:
                slot_masks = {s: MASK[p][c][r] for s, p, c in blocks[b]}
                if all(slot_masks.values()):
                    good.append((r, slot_masks))
            options.append(good)
        for combo in itertools.product(*options):
            merged: dict[int, int] = {}
            for _, slot_masks in combo:
                for s, m in slot_masks.items():
                    merged[s] = merged.get(s, (1 << 25) - 1) & m
            if all(merged.values()) and distinct_disks(list(merged.values())):
                found.append((a, tuple(zip(sorted(blocks), (r for r, _ in combo)))))
    return found


def plant(seed: int):
    rng = random.Random(seed)
    order = rng.sample(range(25), 25)
    phase = rng.randrange(B)
    lines = {b: rng.randrange(1, 26) for b in range(-1, 5)}
    plain = "".join(CRIB_DICT.get(i) or rng.choice(A) for i in range(len(CT)))
    text = encipher(plain, order, phase, lines)
    touched = sorted({(i - phase) // B for i in CRIB_DICT})
    truth = (phase, tuple((b, lines[b]) for b in touched))
    got = fits(text, CRIB_DICT, ignore_self=True)
    return truth in got, len(got)


def shuffled(seed: int):
    rng = random.Random(seed)
    letters = list(CT)
    rng.shuffle(letters)
    text = "".join(letters)
    got = fits(text, CRIB_DICT, ignore_self=True)
    return len(got), sum(1 for a, _ in got if a == 0), sum(CRIB_DICT[i] == text[i] for i in CRIB_DICT)


def many(function, seeds, workers: int):
    if workers <= 1:
        return [function(s) for s in seeds]
    with ProcessPoolExecutor(workers) as pool:
        return list(pool.map(function, seeds, chunksize=25))


def selftest(workers: int) -> dict:
    rng = random.Random(1)
    plain = "".join(rng.choice(A) for _ in range(97))
    text = encipher(plain, list(range(25)), 0, {b: 3 for b in range(4)})
    assert all(DISKS[i % 25][(DISKS[i % 25].index(p) + 3) % 26] == c for i, (p, c) in enumerate(zip(plain, text)))
    assert all(p != c for p, c in zip(plain, text)), "a cylinder line other than the plain line never repeats a letter"
    results = many(plant, range(1000, 1200), workers)
    return {"plants": len(results), "recovered": sum(ok for ok, _ in results),
            "fits_per_plant_max": max(n for _, n in results)}


def attack(ciphertext: str, **params) -> list[tuple[float, str, str]]:
    """Standard contract: one row per setting of the real M-94 disks that fits the known letters (none for K4)."""
    found = fits(ciphertext, CRIB_DICT, ignore_self=params.get("ignore_self", True))
    return [(0.0, "", f"M-94 alignment {a}, lines per block {dict(blocks)}") for a, blocks in found]


def main() -> None:
    parser = argparse.ArgumentParser(description=USAGE, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--selftest", action="store_true")
    parser.add_argument("--run", action="store_true")
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--out", type=Path, default=OUT, help="directory for result.json or selftest.json")
    args = parser.parse_args()
    assert 1 <= args.workers <= 22, "at most 22 workers"
    start = time.perf_counter()
    report: dict = {"python": platform.python_version(), "workers": args.workers, "disks": len(DISKS)}
    report["selftest"] = selftest(args.workers)
    print("selftest", report["selftest"], flush=True)
    assert report["selftest"]["recovered"] == report["selftest"]["plants"], "positive control failed: no K4 result"
    if args.run:
        self_standing = sorted(i for i, p in CRIB_DICT.items() if CT[i] == p)
        report["tier1"] = {
            "self_standing_positions": self_standing,
            "neighbours_of_32_differ": CRIB_DICT[31] != CT[31] and CRIB_DICT[33] != CT[33],
            "fits_real_disks_other_line": len(fits(CT, CRIB_DICT, ignore_self=False)),
            "fits_real_disks_any_line_incl_plain": len(fits(CT, CRIB_DICT, ignore_self=False, lines=range(26))),
        }
        print("tier1", report["tier1"], flush=True)
        k4 = fits(CT, CRIB_DICT, ignore_self=True)
        nulls = many(shuffled, range(5000, 6000), args.workers)
        counts = [n for n, _, _ in nulls]
        report["tier2"] = {
            "k4_fits": len(k4), "k4_fits_natural_alignment": sum(1 for a, _ in k4 if a == 0), "k4_fit_list": k4,
            "shuffles": len(nulls), "shuffles_with_a_fit": sum(n > 0 for n in counts), "shuffle_fit_max": max(counts),
            "shuffle_fit_total": sum(counts), "shuffles_with_a_fit_natural": sum(z > 0 for _, z, _ in nulls),
            "shuffle_ignored_letters_mean": sum(k for _, _, k in nulls) / len(nulls),
        }
        print("tier2", {k: v for k, v in report["tier2"].items() if k != "k4_fit_list"}, flush=True)
    report["seconds"] = round(time.perf_counter() - start, 1)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / ("result.json" if args.run else "selftest.json")).write_text(json.dumps(report, indent=1))
    print("seconds", report["seconds"])


if __name__ == "__main__":
    main()
