#!/usr/bin/env python3
"""
Cipher: Quagmire III (KA/KA) keyword layers x K3-style / keyed-columnar transpositions; keys solved from cribs, dictionary-screened
Family: campaigns
Status: active
Keyspace: F0; F1s 380 maps; F1u 144,400; F1k 139,806,976; F2A 4,037,912 per geometry (w2-10); F2D dictionary orders w11-20; periods 3-25, pairs 3-15
Last run: never
Best score: n/a
"""
# E-KEYDISC-01. Spec + pre-registration: docs/campaigns/key_discovery_algebraic_design_2026_09_27.md
# Plan: docs/campaigns/key_discovery_algebraic_plan_2026_09_27.md
from __future__ import annotations

import argparse
import cProfile
import json
import math
import os
import pstats
import random
import sys
import time

_ROOT = os.path.dirname(os.path.abspath(__file__))
while not os.path.exists(os.path.join(_ROOT, "src")):
    _ROOT = os.path.dirname(_ROOT)
for _p in (os.path.join(_ROOT, "src"), os.path.join(_ROOT, "scripts", "campaigns")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from kryptos.kernel.constants import CRIB_DICT  # noqa: E402

from keydisc import runner as R  # noqa: E402
from keydisc import transpo as T  # noqa: E402
from keydisc.prereg import PREREG, build_dictionary, prereg_hash  # noqa: E402
from keydisc.screen import DictIndex  # noqa: E402
from keydisc.sweep import Universe, run_sweep  # noqa: E402


def _panel():
    import importlib.util
    spec = importlib.util.spec_from_file_location("panel_cribs", os.path.join(_ROOT, "kryptosbot", "panel_cribs.py"))
    m = importlib.util.module_from_spec(spec)
    sys.modules["panel_cribs"] = m
    spec.loader.exec_module(m)
    return m


def self_test(quiet: bool = False) -> bool:
    """G1, G2, G3 and G8 known-answer checks through the production code paths. Runs before every run or benchmark.

    `quiet` prints only failing checks."""
    def report(ok: bool, what: str) -> None:
        if not ok or not quiet:
            print(f"  [{'PASS' if ok else 'FAIL'}] {what}")

    pc = _panel()
    D, M = build_dictionary()
    ok = True
    for ct, pt, pos, p, key in ((pc._K1_CT, pc._K1_PT, PREREG["k1_gate_positions"], 10, "PALIMPSEST"),
                                (pc._K2_CT, pc._K2_PT, PREREG["k2_gate_positions"], 8, "ABSCISSA")):
        idx = DictIndex(D, lengths=(p,))
        res = run_sweep(ct, {q: pt[q] for q in pos}, Universe((p,), ()), idx, M, T.iter_f0(len(ct)))
        hit = [s for s in res["survivors"] if s["words"] == [key] and s["phase"] == "PHASE0"
               and s["key_identified"] and s["verified"]]
        report(bool(hit), f"{key} recovered through run_sweep")
        ok &= bool(hit)
    L = 336
    j = T.compose(T.stage_map(42, "identity", "up", L), T.stage_map(14, "identity", "up", L))
    ct = [""] * L
    for q in range(L):
        ct[j[q]] = pc._K3_PT[q]
    g3 = "".join(ct) == pc._K3_CT
    report(g3, "K3 route")
    from keydisc.verify_path import indep_geometry
    g8 = all(indep_geometry(list(range(w))[::-1], w, 97, g) == tuple(T.typo_engine().columnar_gather(list(range(w))[::-1], w, 97, g))
             for w in (2, 7, 14, 42, 96) for g in T.F2_GEOMETRIES)
    report(g8, "independent path == columnar_gather")
    return bool(ok and g3 and g8)


def attack(ciphertext: str, **params) -> list[tuple[float, str, str]]:
    """Standard contract: F0 one-layer screen (cheap). Score = -log10(E_spur)."""
    D, M = build_dictionary()
    periods = tuple(params.get("periods", PREREG["one_layer_periods"]))
    idx = DictIndex(D, lengths=periods)
    res = run_sweep(ciphertext, CRIB_DICT, Universe(periods, ()), idx, M, T.iter_f0(len(ciphertext)))
    out = [(-math.log10(max(s["espur"], 1e-300)), s.get("plaintext", ""), f"F0 {s['system']} {s['words']} T={s['T']}")
           for s in res["survivors"]]
    return sorted(out, key=lambda x: -x[0])


def _usable_cpu_count() -> int:
    """Usable logical CPUs: sched_getaffinity where the platform has it, else process_cpu_count/cpu_count."""
    if hasattr(os, "sched_getaffinity"):
        return len(os.sched_getaffinity(0))
    return (getattr(os, "process_cpu_count", None) or os.cpu_count)() or 1


def _enumeration_seconds(sample, dict_words, index, M, universe) -> float:
    """Serial time to enumerate and group the sample blocks with every system filtered out: the fixed
    per-task cost a filtered null task pays before solving its selected systems (FR-2/FR-9)."""
    ct = R.variant_ct(f"bench:{PREREG['bench_seed']}")
    t0 = time.perf_counter()
    for b in sample:
        run_sweep(ct, CRIB_DICT, universe, index, M, R.iter_block(b, dict_words), verify_survivors=False,
                  cell_filter=frozenset())
    return time.perf_counter() - t0


def _null_projection(phase: int, res: dict, n_cells_phase: int, overhead_frac: float) -> dict:
    """Null cost as a multiple of the main-phase cost (FR-2): x21 for a full null (phase 1); for the heavy
    families 1 + 20 x (enumeration overhead + selected share of the solve work)."""
    shuffles = PREREG["null_shuffles"]
    if all(f in R.FULL_NULL_FAMILIES for f in R.PHASE_FAMILIES[phase]):
        return {"null_multiplier": 1 + shuffles, "basis": f"full null: {shuffles} shuffles x every system"}
    n_canary = math.ceil(PREREG["canary_fraction"] * n_cells_phase)
    flagged_cells = set(res["consistency_excess_cells"]) | {s["cell"] for s in res["survivors"]}
    flagged_share = len(flagged_cells) / max(1, res["n_cells"])
    sel_frac = min(1.0, n_canary / max(1, n_cells_phase) + flagged_share)
    mult = 1 + shuffles * (overhead_frac + (1 - overhead_frac) * sel_frac)
    return {"null_multiplier": mult, "selected_fraction_est": sel_frac, "n_cells_phase": n_cells_phase,
            "n_canary": n_canary, "excess_or_survivor_share_in_sample": flagged_share,
            "enumeration_overhead_fraction": overhead_frac,
            "basis": f"1 + {shuffles} x (overhead + (1 - overhead) x selected fraction); the canary is "
                     f"{PREREG['canary_fraction']:.0%} of cells, plus survivor/CONSISTENCY_EXCESS cells as seen on the bench shuffle"}


def _checkpoint_bytes(out: str, n_records: int) -> float:
    path = os.path.join(out, "checkpoint.jsonl")
    if not os.path.exists(path) or not n_records:
        return 0.0
    with open(path) as fh:
        header = fh.readline()
    return (os.path.getsize(path) - len(header.encode())) / n_records


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="E-KEYDISC-01 crib-algebraic key discovery")
    ap.add_argument("--phase", type=int, choices=(1, 2, 3, 4))
    ap.add_argument("--workers", type=int, default=max(1, _usable_cpu_count() - 2))
    ap.add_argument("--batch-size", type=int, default=1)
    ap.add_argument("--affinity", choices=("auto", "none", "pin"), default="auto",
                    help="auto is resolved, logged and recorded by run_phase (currently to none)")
    ap.add_argument("--benchmark", action="store_true", help="time a block sample on a SHUFFLED CT (never K4)")
    ap.add_argument("--bench-blocks", type=int, default=40)
    ap.add_argument("--profile", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--plan", action="store_true")
    ap.add_argument("--resume", action="store_true")
    ap.add_argument("--restart", action="store_true",
                    help="discard an existing checkpoint/results.json in --out-dir and start over (FR-6)")
    ap.add_argument("--out-dir")
    ap.add_argument("--allow-prereg-deviation", action="store_true")
    ap.add_argument("-q", "--quiet", action="store_true", help="print only failures and the final result")
    a = ap.parse_args(argv)
    if a.self_test:
        return 0 if self_test(quiet=a.quiet) else 1
    if a.phase is None:
        ap.error("--phase is required")
    if a.resume and a.restart:
        ap.error("--resume and --restart are mutually exclusive")
    # F3 fix (fix round 1): the default --out-dir is a fresh timestamped
    # `phase{N}_%Y%m%dT%H%M%S` directory, so a --resume with no --out-dir would find no
    # checkpoint there and silently start over from block 0 instead of resuming -- and a second
    # output directory now exists for the same phase, muddying which one is the registered
    # record. Fail fast instead.
    if a.resume and not a.out_dir:
        ap.error("--resume requires --out-dir (the default --out-dir is a fresh timestamped "
                 "directory every run, so a bare --resume would silently start a new run instead "
                 "of resuming one)")
    D, M = build_dictionary()
    words = {}
    for w in D:
        words.setdefault(len(w), []).append(w)
    blocks = R.blocks_for_phase(a.phase, words)
    if a.plan:
        print(json.dumps({"phase": a.phase, "families": R.PHASE_FAMILIES[a.phase], "blocks": len(blocks),
                          "prereg_hash": prereg_hash()}, indent=1))
        return 0
    if not self_test(quiet=a.quiet):
        print("self-test FAILED; refusing to run", file=sys.stderr)
        return 2
    if a.benchmark or a.profile:
        sample = random.Random(PREREG["bench_seed"]).sample(blocks, min(a.bench_blocks, len(blocks)))
        # F2c fix (fix round 1): --bench-blocks 0, or a phase with no blocks, must not reach the
        # division below (ZeroDivisionError). Fail fast with a clear message instead.
        if not sample:
            ap.error("--bench-blocks sample is empty (0 blocks); increase --bench-blocks or "
                     "check that this phase actually has blocks")
        out = a.out_dir or os.path.join(_ROOT, "results", "e_keydisc_01", "benchmarks", f"phase{a.phase}_{int(time.time())}")
        # F2a fix (fix round 1): --profile forces run_phase's own workers=1 below (cProfile
        # cannot see into forked pool workers), so every projection must scale by the worker
        # count ACTUALLY used (eff_workers), never by a.workers unconditionally -- else
        # --profile's default a.workers (26 on this VM) inflated cpu_s_per_block_est and
        # projected_k4_cpu_h by ~26x. projected_k4_wall_h_at_workers still divides by a.workers:
        # it projects wall time for a real (non-profiled) run at that worker count.
        eff_workers = 1 if a.profile else a.workers
        # F2b fix (fix round 1): run_phase's fixed per-call setup -- build_dictionary() (~2.7s)
        # and, when no index is supplied, DictIndex(D).build_all() (~4.0s, measured) -- previously
        # ran INSIDE the timed window below and got multiplied by eff_workers*len(blocks)/
        # len(sample) as if it were per-block work, biasing every projection upward. Pre-build
        # the index here and hand it to run_phase via index=/dict_words= so its internal
        # `if index is None: ...build_all()` is skipped inside the timed call; time that
        # pre-build as setup_s. run_phase still calls build_dictionary() unconditionally itself
        # (it takes no pre-built D/M), so time a standalone call to it here too and subtract that
        # estimate from the measured wall below, rather than let it be multiplied per block.
        t_setup0 = time.time()
        index = DictIndex(D)
        index.build_all()
        dict_words = {p: index.words[p] for p in index.words}
        setup_s = time.time() - t_setup0
        t_bd0 = time.time()
        build_dictionary()
        build_dictionary_s = time.time() - t_bd0
        if a.profile:
            prof = cProfile.Profile()
            prof.enable()
        t0 = time.time()
        res = R.run_phase(a.phase, out, workers=eff_workers, batch_size=a.batch_size,
                          affinity=a.affinity, variants_null=False, block_limit=None,
                          bench_variant=f"bench:{PREREG['bench_seed']}", blocks_override=sample,
                          index=index, dict_words=dict_words, deviation=a.allow_prereg_deviation,
                          restart=a.restart, quiet=a.quiet, correctness="self-test PASS")
        wall_raw = time.time() - t0
        if a.profile:
            prof.disable()
            pstats.Stats(prof).sort_stats("cumulative").print_stats(25)
        wall = max(0.0, wall_raw - build_dictionary_s)
        per_block = wall * eff_workers / len(sample)
        scale = len(blocks) / len(sample)
        # FR-9 (spec section 9): solves and screen calls separately, rank-24 cells, the phase E_total,
        # the null multiplier (FR-2) and the checkpoint size (FR-1), plus the org-policy environment.
        universe = Universe(tuple(PREREG["one_layer_periods"]), tuple(PREREG["two_layer_periods"]), PREREG["rotations"])
        phase_sizes = R.cell_sizes_for(blocks, universe, dict_words)
        heavy = not all(f in R.FULL_NULL_FAMILIES for f in R.PHASE_FAMILIES[a.phase])
        enum_s = _enumeration_seconds(sample, dict_words, index, M, universe) if heavy else 0.0
        overhead_frac = min(1.0, enum_s / max(1e-9, per_block * len(sample))) if heavy else 0.0
        null = _null_projection(a.phase, res, len(phase_sizes), overhead_frac)
        rec_bytes = _checkpoint_bytes(out, len(sample))
        null_tasks = PREREG["null_shuffles"] * len(blocks)
        wall_h = per_block * len(blocks) / 3600 / max(1, a.workers)
        print(json.dumps({"sample_blocks": len(sample), "wall_s": wall, "wall_s_raw": wall_raw,
                          "setup_s_index_prebuilt": setup_s, "setup_s_build_dictionary_est": build_dictionary_s,
                          "eff_workers": eff_workers, "cpu_s_per_block_est": per_block,
                          "projected_k4_cpu_h": per_block * len(blocks) / 3600,
                          "projected_k4_wall_h_at_workers": wall_h,
                          "null": null, "projected_k4_wall_h_with_null": wall_h * null["null_multiplier"],
                          "sample_solves": res["n_solves"], "sample_screen_calls": res["n_screen_calls"],
                          "projected_k4_solves": res["n_solves"] * scale,
                          "projected_k4_screen_calls": res["n_screen_calls"] * scale,
                          "rank24_cells_sample": res["rank24_cells"],
                          "e_total_sample": res["e_total"],
                          "e_total_phase_upper_bound": R.e_total_upper_bound(phase_sizes, universe),
                          "checkpoint_bytes_per_main_record": rec_bytes,
                          "projected_checkpoint_bytes": rec_bytes * len(blocks) + null_tasks * R.CKPT_NULL_RECORD_BYTES,
                          "preflight_projection": R.project_checkpoint_bytes(blocks, universe, True),
                          "env": res["env"]}, indent=1, default=str))
        return 0
    out = a.out_dir or os.path.join(_ROOT, "results", "e_keydisc_01", f"phase{a.phase}_{time.strftime('%Y%m%dT%H%M%S')}")
    res = R.run_phase(a.phase, out, workers=a.workers, batch_size=a.batch_size, affinity=a.affinity,
                      resume=a.resume, restart=a.restart, deviation=a.allow_prereg_deviation, quiet=a.quiet,
                      correctness="self-test PASS")
    print(json.dumps({k: res[k] for k in ("status", "n_cells", "e_total", "null_status_counts")}, indent=1))
    print(f"promoted to red-team: {len(res['promoted_to_red_team'])}; pending audit: {len(res['pending_audit'])};"
          f" outputs: {out}")
    return 0 if res["status"] == "COMPLETE" else 3


if __name__ == "__main__":
    sys.exit(main())
