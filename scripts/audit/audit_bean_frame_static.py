#!/usr/bin/env python3
"""Static guard against the Bean frame error.

ID:     audit_bean_frame_static
Family: audit
Origin: 2026-08-24 Bean-frame sweep

THE DEFECT

The frozen canonical Bean sets (BEAN_EQ / BEAN_INEQ / BEAN_LINEAR) are produced
by ``derive_bean_constraints(ct, crib_dict, ...)``, which reads ``ct[p]`` at each
canonical crib position and pairs it with ``crib_dict[p]``. They are therefore a
property of THAT pairing.

If a cipher model puts a layer that MOVES crib coordinates (transposition, route,
permutation, grille, renumbering mask) between the carved CT and the additive
step, the implied keystream comes from a different CT/PT pairing. Applying the
frozen sets across that moved frame is a frame error: every resulting "Bean
failure" is a FALSE REJECTION, and any elimination built on it is false.

Two confirmed instances, both of which had been promoted into the elimination
record:
  * scripts/hypothesis_tests/h_pretransposition_layer_harness.py (fixed 2026-08-24)
  * scripts/fractionation/e_frac_27_bean_width_profile.py, with its co-source
    e_frac_26_w9_quadgram.py -- together the basis of SBP-009, a claim recorded
    as a permanent structural proof. See audit_bean_equality_frame_transfer.py.

WHY A STATIC GUARD, AND WHY IT IS NOT TRIVIAL

The naive form is easy to spot:
    CT[inv_perm[i]]
The real cases are not, because the permuted index goes through a temporary:
    ct_pos = inv_perm[eq_a]
    if CT_NUM[ct_pos] != ...
A purely syntactic matcher misses exactly the files that matter. This detector
therefore propagates taint through simple assignments to a fixpoint.

HOW TO READ A RUN

This is a SCREEN, not a verdict. Measured against the 21 review-confirmed
instances from the 2026-08-24 sweep: recall 18/21 (86%); the 3 misses are all
variant B. It also flags 9 of the 12 files careful review CLEARED, because it
cannot tell whether a Bean failure is used ELIMINATIVELY -- the third leg of the
rubric and the one that needs a human. Repo-wide it flags ~95 of 1472 files.

So: high recall, high false-positive rate, by design. Use it to triage, then READ
the flagged files. Never promote a flag to a finding on its own, and never read a
clean run as 'no frame errors'.

KNOWN BLIND SPOT (variant B)

This detector finds the frame error only where a ciphertext value is READ
through a permuted index. There is a second variant it cannot see: reusing the
frozen BEAN_* pair/quad LISTS as constraints under a model whose pairing
changed, with no ciphertext subscript at all, e.g.

    for a, b in BEAN_INEQ:
        if a % p == b % p:      # treats a frozen-frame pair as binding
            return "IMPOSSIBLE"

Deciding that requires knowing whether the model moves crib coordinates, which
is semantic, not syntactic. scripts/campaigns/e_solve_16b_period5_deep.py is a
confirmed instance that this detector clears. Treat a clean run as "no variant-A
findings", never as "no frame errors".

CLEARING CONDITIONS (the sanctioned correct paths)

  * rederive_bean_for_transposition(pt_to_ct)
  * derive_bean_constraints(ct, crib_dict, alphabet)
  * job_dispatcher._keystream_frame_ct(ct, steps)
  * an explicit ``bean_applicable`` identity-at-cribs guard

Run:
    PYTHONPATH=src python3 scripts/audit/audit_bean_frame_static.py            # whole repo
    PYTHONPATH=src python3 scripts/audit/audit_bean_frame_static.py FILE...
"""
from __future__ import annotations

import ast
import os
import re
import sys

# Names that hold ciphertext values.
# Any CT / ct name followed by an underscore-word or digits: CT, CT_NUM,
# CT_IDX, CT_INT, ct_ints, ct_int_list, CT97. Deliberately NOT "ctx"/"ctrl".
_CT_RE = re.compile(r"^(CT|ct)([_0-9][A-Za-z0-9_]*)?$")
_CIPHER_RE = re.compile(r"cipher_?text", re.I)

# Names suggesting a position permutation / reordering.
_PERM_HINT = (
    "perm", "inv_", "invperm", "sigma", "col_start", "colstart", "order",
    "mapping", "idx_map", "posmap", "pos_map", "route", "transpos", "shuffle",
    "layout", "reorder", "rearrange",
)

_FROZEN = frozenset({
    "BEAN_EQ", "BEAN_INEQ", "BEAN_LINEAR",
    "verify_bean", "verify_bean_simple", "verify_bean_from_implied",
})

# Files that exhibit the pattern deliberately, to demonstrate or test it.
# Listed by repo-relative path. Keep this list short and justified.
_INTENTIONAL = frozenset({
    # builds a counterexample proving the frozen gate rejects a true config
    "scripts/audit/audit_bean_equality_frame_transfer.py",
})

_CLEARING = frozenset({
    "rederive_bean_for_transposition", "derive_bean_constraints",
    "_keystream_frame_ct", "bean_applicable",
})


def _is_ct_name(name: str) -> bool:
    """True for names holding ciphertext.

    Must catch three shapes seen in the real corpus:
      CT, CT97            -> prefix form (regex)
      CT_NUM, ct_int_list -> prefix-with-suffix (regex)
      padded_ct, k4_ct    -> 'ct' as a trailing WORD, which the prefix-anchored
                             regex missed and which hid e_cfm_07 entirely.
    Deliberately NOT ctx / ctrl / counter.
    """
    if _CT_RE.match(name) or _CIPHER_RE.search(name):
        return True
    return "ct" in [tok.lower() for tok in name.split("_") if tok]


def _is_perm_name(name: str) -> bool:
    low = name.lower()
    return any(h in low for h in _PERM_HINT)


def _names_in(node: ast.AST) -> set[str]:
    out: set[str] = set()
    for n in ast.walk(node):
        if isinstance(n, ast.Name):
            out.add(n.id)
        elif isinstance(n, ast.Attribute):
            out.add(n.attr)
    return out


def scan_source(src: str, filename: str = "<string>") -> dict:
    """Analyse one module. Returns a verdict dict with `suspect`."""
    try:
        tree = ast.parse(src)
    except SyntaxError as exc:
        return {"file": filename, "error": f"syntax: {exc}", "suspect": False,
                "frozen": [], "clearing": [], "permuted_ct_reads": []}

    frozen = sorted(n for n in _names_in(tree) if n in _FROZEN)
    clearing = sorted(n for n in _names_in(tree) if n in _CLEARING)

    # Taint: a name is tainted if it was assigned from anything mentioning a
    # permutation-like name, or from another tainted name. Iterate to fixpoint
    # so multi-hop temporaries are caught.
    # taint_origin maps a tainted temporary back to the permutation name it came
    # from, so the report names the actual cause rather than an opaque temp.
    taint_origin: dict[str, str] = {}
    assigns: list[tuple[list[str], set[str]]] = []
    for n in ast.walk(tree):
        if isinstance(n, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            targets = n.targets if isinstance(n, ast.Assign) else [n.target]
            names = [t.id for t in targets if isinstance(t, ast.Name)]
            if names and n.value is not None:
                assigns.append((names, _names_in(n.value)))
    for _ in range(8):
        changed = False
        for names, rhs in assigns:
            origin = next((r for r in sorted(rhs) if _is_perm_name(r)), None)
            if origin is None:
                carrier = next((r for r in sorted(rhs) if r in taint_origin), None)
                origin = taint_origin.get(carrier) if carrier else None
            if origin is None:
                continue
            for nm in names:
                if nm not in taint_origin:
                    taint_origin[nm] = origin
                    changed = True
        if not changed:
            break
    tainted = set(taint_origin)

    # A ciphertext read whose index routes through a permutation or a tainted temp.
    permuted: list[tuple[int, str, str]] = []
    # Ciphertext moved through a CALL rather than a subscript, e.g.
    #     pt_candidate = apply_perm(padded_ct, inv_combined)
    # scripts/k3_continuity/e_cfm_07_k3_rotational.py does this and the
    # subscript matcher alone missed it entirely.
    MOVERS = ("apply_perm", "transpose", "route_undo", "rotate", "permute",
              "unshuffle", "reorder")
    for n in ast.walk(tree):
        if isinstance(n, ast.Call):
            fname = (n.func.id if isinstance(n.func, ast.Name)
                     else n.func.attr if isinstance(n.func, ast.Attribute) else "")
            if any(mv in fname.lower() for mv in MOVERS):
                argnames = set()
                for a in n.args:
                    argnames |= _names_in(a)
                if any(_is_ct_name(x) for x in argnames):
                    via = next((x for x in sorted(argnames)
                                if _is_perm_name(x) or x in tainted), fname)
                    permuted.append((getattr(n, "lineno", 0),
                                     next(x for x in sorted(argnames) if _is_ct_name(x)),
                                     f"{fname}(...) <- {via}"))

    for n in ast.walk(tree):
        if not isinstance(n, ast.Subscript):
            continue
        base = n.value
        if not (isinstance(base, ast.Name) and _is_ct_name(base.id)):
            continue
        for nm in sorted(_names_in(n.slice)):
            if _is_perm_name(nm):
                permuted.append((getattr(n, "lineno", 0), base.id, nm))
                break
            if nm in tainted:
                # name the originating permutation, not the opaque temporary
                permuted.append((getattr(n, "lineno", 0), base.id,
                                 f"{nm} <- {taint_origin[nm]}"))
                break

    intentional = any(filename.replace(os.sep, "/").endswith(x) for x in _INTENTIONAL)
    return {
        "file": filename,
        "intentional_demonstrator": intentional,
        "frozen": frozen,
        "clearing": clearing,
        "tainted_temporaries": sorted(tainted),
        "permuted_ct_reads": permuted,
        "suspect": (bool(frozen) and bool(permuted)
                    and not clearing and not intentional),
    }


def scan_file(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as fh:
            return scan_source(fh.read(), path)
    except OSError as exc:
        return {"file": path, "error": str(exc), "suspect": False,
                "frozen": [], "clearing": [], "permuted_ct_reads": []}


def _default_targets(root: str) -> list[str]:
    out: list[str] = []
    for sub in ("scripts", "kryptosbot", "src"):
        for dirpath, dirnames, filenames in os.walk(os.path.join(root, sub)):
            dirnames[:] = [d for d in dirnames
                           if d not in {"__pycache__", "venv", ".git", "_archive"}]
            out.extend(os.path.join(dirpath, f)
                       for f in filenames if f.endswith(".py"))
    return sorted(out)


def main(argv: list[str]) -> int:
    root = os.path.dirname(os.path.abspath(__file__))
    while not os.path.exists(os.path.join(root, "src")):
        root = os.path.dirname(root)
    targets = argv[1:] or _default_targets(root)
    results = [scan_file(p) for p in targets]
    suspects = [r for r in results if r.get("suspect")]
    rel = lambda p: os.path.relpath(p, root)  # noqa: E731
    print(f"scanned {len(results)} files -> {len(suspects)} SUSPECT")
    for r in sorted(suspects, key=lambda r: -len(r["permuted_ct_reads"])):
        ln, ctn, via = r["permuted_ct_reads"][0]
        print(f"\n  {rel(r['file'])}")
        print(f"      frozen: {', '.join(r['frozen'])}")
        print(f"      permuted CT reads: {len(r['permuted_ct_reads'])}"
              f"  first at line {ln}: {ctn}[... {via} ...]")
    if not suspects:
        print("  clean")
    return 1 if suspects else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
