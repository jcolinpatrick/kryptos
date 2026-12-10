#!/usr/bin/env python3
"""Reconstruct & adjudicate the solvekryptos.com 'Quagmire III + tableau
keystream + one-bit rose-East gate' K4 claim, in our kernel.

Source of claim: solvekryptos.com  (/, /solution, /method, /appendix), read 2026-06-13.

What the claim asserts (paraphrase of their worked examples):
    P[i] = (stdpos(C[i]) - R[i]) mod 26          # plain additive (Vigenere) decrypt
    R[i] = r[i] + gate[i]                          # total shift
    r[i] = (f(C[i]) + g_state(helper[i])) mod 26   # 'helper' shift via two lookup cards
    gate[i] in {0,1}                               # 'rose-East' one-bit gate

This script does NOT try to bless or fabricate a keystream. It tests the only
thing that makes an additive-cipher claim falsifiable: whether the keystream is
fixed INDEPENDENTLY of the plaintext. It demonstrates:

  (A) The claimed plaintext is consistent with ALL public constraints
      (cribs + self-encrypting positions) -> score_candidate == 24/24, Bean PASS.
      Per project doctrine this is the OVERFIT SIGNATURE, not validation
      (BREAKTHROUGH is an input to validation, not an output).

  (B) The 'keystream' R[i] = (C[i]-PT[i]) mod 26 is pure arithmetic: it exists for
      ANY 97-char target. So 'K4 decrypts to this text under some keystream' is
      vacuously true and carries zero evidence.

  (C) Parameter accounting: the claim's r[i] is built from lookup cards whose
      entries are, by the authors' own admission, 'back-solved from the plaintext'.
      Free, plaintext-fitted knobs >> the 73 non-crib letters they must explain,
      so the fit is guaranteed and the mechanism has no predictive content.

[INTERNAL RESULT] Repro:
    PYTHONPATH=src python3 -u scripts/analysis/e_solvekryptos_qiii_claim_reconstruction.py
"""
from __future__ import annotations

from kryptos.kernel.constants import CT
from kryptos.kernel.constraints.bean import verify_bean
from kryptos.kernel.scoring.aggregate import score_candidate

AZ = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def stdpos(ch: str) -> int:
    return AZ.index(ch)


# --- The claimed plaintext (continuous, from solvekryptos.com/solution) ---------
PT_CLAIM = (
    "THECOMPASSROSEISHEREX"      # 0..20
    "EASTNORTHEAST"             # 21..33  (public crib)
    "THISISYOURPOSITIONX"       # 34..52
    "COMMISSION"                # 53..62
    "BERLINCLOCK"               # 63..73  (public crib)
    "WHICHISNORTHEASTOFHEREX"   # 74..96
)

# Public constraints (0-indexed), from kernel briefing.
CRIBS = {(21, 34): "EASTNORTHEAST", (63, 74): "BERLINCLOCK"}
SELF_ENC = {32: "S", 73: "K"}


def bget(b, key, default=None):
    if isinstance(b, dict):
        return b.get(key, default)
    return getattr(b, key, default)


def main() -> None:
    print("=" * 78)
    print("solvekryptos.com QIII claim -- kernel reconstruction & adjudication")
    print("=" * 78)

    print(f"\nCT      ({len(CT)}): {CT}")
    print(f"PT_CLAIM({len(PT_CLAIM)}): {PT_CLAIM}")
    assert len(CT) == 97, "kernel CT not 97"

    # (A) Public-constraint consistency -------------------------------------------
    print("\n--- (A) Consistency with PUBLIC constraints (expected of ANY claim) ---")
    ok_len = len(PT_CLAIM) == 97
    print(f"length == 97                     : {ok_len}")
    for (a, b), word in CRIBS.items():
        got = PT_CLAIM[a:b]
        print(f"crib {a:>2}-{b-1:<2} == {word:<13}: {got == word}  (got {got!r})")
    for i, ch in SELF_ENC.items():
        se = (PT_CLAIM[i] == ch) and (CT[i] == ch)
        print(f"self-encrypt pos {i:<2} == {ch}        : {se}  (PT={PT_CLAIM[i]} CT={CT[i]})")

    # Bean is not auto-computed inside score_candidate (it defaults False unless a
    # precomputed BeanResult is passed). Derive the Vigenere keystream and verify.
    k_vig = [(stdpos(CT[i]) - stdpos(PT_CLAIM[i])) % 26 for i in range(97)]
    bean_result = verify_bean(k_vig)
    bd = score_candidate(PT_CLAIM, bean_result=bean_result)
    crib_score = bget(bd, "crib_score")
    bean = bget(bd, "bean_passed")
    ic = bget(bd, "ic_value")
    ngram = bget(bd, "ngram_score")
    cls = bget(bd, "crib_classification")
    print("\n  kernel score_candidate(PT_CLAIM):")
    print(f"    crib_score          : {crib_score} / 24")
    print(f"    bean_passed         : {bean}")
    print(f"    ic_value            : {ic}")
    print(f"    ngram_score         : {ngram}")
    print(f"    crib_classification : {cls}")
    print("  >> 24/24 + Bean PASS here is the OVERFIT SIGNATURE, not validation:")
    print("     the cribs & self-encrypt positions are PUBLIC, so any serious")
    print("     claim is built to satisfy them. This says nothing about mechanism.")

    # (B) The 'keystream' is forced arithmetic -----------------------------------
    print("\n--- (B) The 'keystream' R[i]=(C[i]-PT[i]) mod 26 exists for ANY target ---")
    R = [(stdpos(CT[i]) - stdpos(PT_CLAIM[i])) % 26 for i in range(97)]
    print(f"  forced total-shift R (97 vals): {R}")
    # sanity: re-decrypt and confirm we recover the claimed PT (tautology check)
    redec = "".join(AZ[(stdpos(CT[i]) - R[i]) % 26] for i in range(97))
    print(f"  re-decrypt with R reproduces PT_CLAIM : {redec == PT_CLAIM}")
    print("  >> This is a tautology: R is DEFINED as C-PT. 'It decrypts to the")
    print("     answer under some keystream' is true for every conceivable answer.")
    print("     Evidence requires R be derived WITHOUT the plaintext. It is not.")

    # (C) Parameter accounting ----------------------------------------------------
    print("\n--- (C) Free, plaintext-fitted parameters vs. letters to explain ---")
    n_crib = sum(b - a for (a, b) in CRIBS.keys())          # 13 + 11 = 24
    n_noncrib = 97 - n_crib
    f_free = 16          # f-card: 26 entries, 10 'forward-derived' -> 16 back-solved
    gY_free = 18         # g_Y card: '18 of 31 positions authored worksheet values'
    gate_bits = 97       # one free bit per position ('rose-East' rule unverified)
    print(f"  non-crib letters to explain         : {n_noncrib}")
    print(f"  f-card entries back-solved (free)   : {f_free}")
    print(f"  g_Y card entries back-solved (free) : {gY_free}")
    print(f"  + g_Z / Z2 footer cards             : (unpublished; further free)")
    print(f"  + one-bit gate                      : {gate_bits} bits, rule 'awaits on-site audit'")
    print(f"  free knobs (excl. gate) >= {f_free + gY_free} vs {n_noncrib} letters to fit"
          f"  -> {'UNDERDETERMINED' if (f_free + gY_free) >= n_noncrib*0.4 else 'ok'}")
    print("  Authors' own words: 'The remaining entries are back-solved from the")
    print("  plaintext' ; 'independent verification without the plaintext impossible.'")

    print("\n" + "=" * 78)
    print("VERDICT")
    print("=" * 78)
    print("MECHANISM: NON-REPRODUCIBLE / OVERFIT. The keystream cards are fitted to a")
    print("  plaintext already in hand, so the decryption is circular. It is NOT an")
    print("  independent derivation of K4 and fails validation gates #2 and #4")
    print("  (reference reproduction; clean-process reproduction).")
    print("PLAINTEXT: a SEPARATE question. The text is consistent with all public")
    print("  constraints and is claimed to be archive-sourced. Its correctness is")
    print("  testable ONLY via the Paradigm $1 oracle, not via this mechanism.")


if __name__ == "__main__":
    main()
