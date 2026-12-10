import itertools
import json
import math
import os
import random

import pytest
import tests.keydisc_util as U
from keydisc import runner as R
from keydisc import stats as St
from keydisc import transpo as T
from keydisc.screen import DictIndex
from kryptos.kernel.constants import CT

SMALL = U.small_words((3, 4, 5), 30)
# Fields that legitimately differ between otherwise identical runs: timing, location, the worker
# count/environment (serial vs pooled) and the disk pre-flight (free space, existing checkpoint bytes).
NONDET = ("run_utc", "wall_s", "out_dir", "env", "disk_preflight")

# F6/N5 (Task 18): filter the xdist fork() DeprecationWarning for every pool test in this module;
# see U.FORK_DEPRECATION_FILTER for why the start method must stay fork.
pytestmark = pytest.mark.filterwarnings(U.FORK_DEPRECATION_FILTER)


def strip(r, extra=()):
    return {k: v for k, v in r.items() if k not in NONDET + tuple(extra)}


def _small_phase(tmp, **kw):
    idx = DictIndex(SMALL)
    dw = {p: idx.words[p] for p in idx.words}
    defaults = dict(workers=2, block_limit=3, index=idx, dict_words=dw, universe_override=((3, 4), (3,)))
    defaults.update(kw)
    return R.run_phase(1, str(tmp), **defaults)


@pytest.fixture(autouse=True)
def _shuffled_k4(monkeypatch):
    """Controller ruling T11-1: EVERY run_phase call in this file must run against a letter-
    shuffled CT for the 'k4' variant, never the real K4 ciphertext -- the pre-registration
    (Task 13) is not yet committed. Other variants ('shuf:N', 'bench:N') pass through to the
    real `variant_ct` unchanged. Forked pool workers inherit this patch because `_run_block_local`
    resolves `variant_ct` as a module global at call time, and forking (inside `_execute`, per
    `run_phase` call) always happens after this fixture has already patched it for the test."""
    letters = list(CT)
    random.Random(0).shuffle(letters)
    shuffled = "".join(letters)
    real = R.variant_ct

    def fake(variant):
        if variant == "k4":
            return shuffled
        return real(variant)

    monkeypatch.setattr(R, "variant_ct", fake)
    return shuffled


def test_phase_writes_outputs_and_is_deterministic(tmp_path):
    a = _small_phase(tmp_path / "a")
    b = _small_phase(tmp_path / "b")
    for d in ("a", "b"):
        for f in ("results.json", "coverage_ledger.csv", "summary.md", "checkpoint.jsonl"):
            assert os.path.exists(tmp_path / d / f)
    assert strip(a) == strip(b)


def test_resume_repairs_torn_checkpoint(tmp_path):
    full = _small_phase(tmp_path / "full")
    part = tmp_path / "part"
    _small_phase(part)
    ck = part / "checkpoint.jsonl"
    lines = ck.read_text().splitlines(keepends=True)
    ck.write_text("".join(lines[:-2]) + lines[-2][: len(lines[-2]) // 2])
    assert R.repair_checkpoint_tail(str(ck)) > 0
    resumed = _small_phase(part, resume=True)
    assert strip(resumed) == strip(full)


def test_null_survivor_halts_phase(tmp_path, monkeypatch):
    real = R._run_block_local
    def fake(args):
        out = real(args)
        if args[1].startswith("shuf:"):
            out["n_survivors"] = 1
        return out
    monkeypatch.setattr(R, "_run_block_local", fake)
    res = _small_phase(tmp_path / "h")
    assert res["status"] == "HALTED_FOR_AUDIT"
    assert os.path.exists(tmp_path / "h" / "results.json")


def test_incomplete_null_is_not_clean():
    """Spec 7.1 via null_statuses (FR-1/FR-2): a selected cell is NULL_CLEAN only when EVERY block of its
    descriptor has all 20 shuffles; unselected cells are NULL_NOT_RUN; a null survivor wins over coverage."""
    desc_blocks = {"F1u|a": {"b1"}, "F1u|b": {"b1", "b2"}}
    seen = {"b1": set(range(20)), "b2": set(range(19))}
    cells = ["F1u|a|before:3", "F1u|b|before:3", "F1u|a|after:3"]
    st = R.null_statuses(cells, {"F1u|a|before:3", "F1u|b|before:3"}, desc_blocks, seen, set(), 20)
    assert st == {"F1u|a|before:3": "NULL_CLEAN", "F1u|b|before:3": "NULL_NOT_RUN", "F1u|a|after:3": "NULL_NOT_RUN"}
    st = R.null_statuses(cells[:1], set(cells[:1]), desc_blocks, seen, {"F1u|a|before:3"}, 20)
    assert st == {"F1u|a|before:3": "NULL_SURVIVOR"}
    assert R.null_statuses(cells[:1], set(cells[:1]), desc_blocks, {}, set(), 20) == {"F1u|a|before:3": "NULL_NOT_RUN"}


def test_blocks_override_marks_exploratory(tmp_path):
    idx = DictIndex(SMALL)
    dw = {p: idx.words[p] for p in idx.words}
    res = R.run_phase(1, str(tmp_path / "o"), workers=1, index=idx, dict_words=dw, variants_null=False,
                      blocks_override=[R.Block("F0", ())], universe_override=((3,), ()))
    assert res["exploratory"] is True and res["n_blocks"] == 1


def test_blocks_for_phase_counts():
    dw = {11: ["LODESTONEXY", "ABCDEFGHIJK"]}
    assert len(R.blocks_for_phase(1, dw)) == 2 + 95
    assert len(R.blocks_for_phase(2, dw)) == 4 * (1 + 1 + sum(w * (w - 1) for w in range(4, 11)))
    assert len(R.blocks_for_phase(4, dw)) == sum(__import__("math").factorial(w1) for w1 in range(2, 8)) * 2 * 6 * 2


def test_variant_ct_k4_is_shuffled_under_the_fixture():
    """T11-1 (controller ruling): guards that the autouse `_shuffled_k4` fixture above is
    actually in effect for this file -- variant_ct('k4') must be a real letter permutation of
    CT, and must never be CT itself, while the fixture is active. No test in this file may run
    anything on the real K4 ciphertext."""
    shuffled = R.variant_ct("k4")
    assert shuffled != CT
    assert sorted(shuffled) == sorted(CT)


def test_interrupt_during_merge_is_deferred_and_resume_completes(tmp_path, monkeypatch):
    """T11-3 under FR-1's merge-on-arrival: a SIGINT that lands while a record is being merged is
    deferred until that record is fully merged, so an INTERRUPTED result holds whole records only --
    here exactly the first two blocks (F0, F1s), cell for cell equal to a clean two-block run. The
    checkpoint then resumes to the full-run result, and the ledger marks the unreached F1u cells
    complete=False under a status=INTERRUPTED header (FR-7)."""
    import csv
    import signal
    import threading
    if threading.current_thread() is not threading.main_thread():
        pytest.skip("signals are only delivered to the main thread")
    full = _small_phase(tmp_path / "full", workers=1, variants_null=False)
    blocks = R.blocks_for_phase(1, {p: DictIndex(SMALL).words[p] for p in DictIndex(SMALL).words})[:2]
    two = _small_phase(tmp_path / "two", workers=1, variants_null=False, block_limit=None, blocks_override=blocks)
    calls = {"n": 0}
    real = R.decode_cells

    def interrupting(blob):
        calls["n"] += 1
        if calls["n"] == 2:
            os.kill(os.getpid(), signal.SIGINT)
        return real(blob)

    monkeypatch.setattr(R, "decode_cells", interrupting)
    res = _small_phase(tmp_path / "int", workers=1, variants_null=False)
    assert res["status"] == "INTERRUPTED"
    assert calls["n"] == 2  # the third block never ran
    for k in ("e_total", "e_cons_total", "n_solves", "n_screen_calls", "survivors", "flagged"):
        assert res[k] == two[k], k

    def rows(d):
        with open(tmp_path / d / "coverage_ledger.csv") as fh:
            head = fh.readline()
            return head, {r["cell"]: r for r in csv.DictReader(fh)}

    head_i, rows_i = rows("int")
    _, rows_two = rows("two")
    assert "status=INTERRUPTED" in head_i
    for cid, r in rows_two.items():
        assert rows_i[cid] == r
    assert any(r["complete"] == "False" for cid, r in rows_i.items() if cid.startswith("F1u"))
    monkeypatch.setattr(R, "decode_cells", real)
    resumed = _small_phase(tmp_path / "int", workers=1, variants_null=False, resume=True)
    assert strip(resumed) == strip(full)


def test_workers_1_and_2_give_identical_results(tmp_path):
    """R-P4 (ruling T11-5): the pool-order-independent merge must make a serial (workers=1) and
    a pooled (workers=2) run of the same small phase agree exactly, not just approximately."""
    a = _small_phase(tmp_path / "w1", workers=1)
    b = _small_phase(tmp_path / "w2", workers=2)
    assert strip(a) == strip(b)


def test_resume_into_different_universe_raises(tmp_path):
    """T11-6: a checkpoint's first line records the universe_hash of the run that created it.
    Resuming into the same out_dir with a DIFFERENT universe must raise rather than silently
    replaying records from an incompatible run configuration."""
    out = tmp_path / "prov"
    _small_phase(out)
    with pytest.raises(RuntimeError):
        _small_phase(out, resume=True, universe_override=((3, 5), (3,)))


def test_resume_with_matching_universe_gives_identical_results(tmp_path):
    """T11-6: resuming a COMPLETE run (no torn checkpoint, same universe/blocks) must reproduce
    the exact same result -- the new provenance header/checkpoint validation must not itself
    perturb an ordinary resume. (Complements test_resume_repairs_torn_checkpoint, which covers
    resuming from a torn checkpoint; this isolates the provenance check on a clean one.)"""
    full = _small_phase(tmp_path / "full4")
    again = _small_phase(tmp_path / "full4", resume=True)
    assert strip(again) == strip(full)


def test_affinity_auto_resolves_to_none_and_is_recorded(tmp_path, capsys):
    """T11-7 / org CPU Affinity Policy: 'auto' must resolve explicitly to 'none' (no benchmark
    on this VM shows pinning beats unpinned), and that resolution must be both logged from the
    parent process and recorded in the result under 'affinity'."""
    res = _small_phase(tmp_path / "aff_auto", affinity="auto")
    assert res["affinity"]["requested"] == "auto"
    assert res["affinity"]["mode"] == "none"
    assert "resolution" in res["affinity"]
    out = capsys.readouterr().out
    assert "affinity" in out and "auto" in out and "none" in out


def test_affinity_pin_logs_and_records_topology_and_mapping(tmp_path, capsys):
    """T11-7 / org CPU Affinity Policy: when affinity='pin', the detected topology and the final
    worker-to-CPU mapping must be logged from the parent and recorded in the result under
    'affinity'. Only the shape is asserted (not exact CPU ids), since topology is host-specific;
    `_init_worker` already degrades gracefully if `os.sched_setaffinity` is unavailable in the
    sandbox, so this exercises the parent-side detection/logging/recording contract regardless."""
    res = _small_phase(tmp_path / "aff_pin", workers=2, block_limit=1, variants_null=False,
                       affinity="pin")
    aff = res["affinity"]
    assert aff["requested"] == "pin" and aff["mode"] == "pin"
    assert "usable_cpus" in aff["topology"]
    assert len(aff["worker_cpu_map"]) == 2
    out = capsys.readouterr().out
    assert "detected topology" in out and "worker-to-CPU mapping" in out


def test_cell_sizes_for_matches_enumerated_two_layer_families(monkeypatch):
    """Controller ruling T11-4: extend the R-P5 analytic-size equality check beyond phase-1
    families to F2A (widths 2-5, all 4 geometries), F1k (w1, w2 in {2, 3}, both directions) and
    F2D (w=11, a small word list split into >=2 chunks with a partial last chunk), under a
    universe that includes a two-layer period -- so the two-layer `systems_for` branches for
    these families are exercised too, not just the one-layer branch the original R-P5 test used."""
    monkeypatch.setitem(R.PREREG, "f2d_chunk", 5)

    f2a_blocks = []
    for w in range(2, 6):
        for g in T.F2_GEOMETRIES:
            prefixes = [()] if w <= 3 else [(a, b) for a in range(w) for b in range(w) if a != b]
            f2a_blocks += [R.Block("F2A", (w, g) + pre) for pre in prefixes]

    f1k_blocks = []
    for w1 in (2, 3):
        for d1 in T.DIRECTIONS:
            for o1 in range(math.factorial(w1)):
                for w2 in (2, 3):
                    for d2 in T.DIRECTIONS:
                        f1k_blocks.append(R.Block("F1k", (w1, d1, o1, w2, d2)))

    words11 = ["".join(p) for p in itertools.islice(itertools.permutations("ABCDEFGHIJK"), 12)]
    dw = {11: words11}
    n_total = len(T.f2d_unique_orders(words11, 11))
    chunks = math.ceil(n_total / R.PREREG["f2d_chunk"])
    assert chunks >= 2 and n_total % R.PREREG["f2d_chunk"] != 0  # a genuinely partial last chunk
    f2d_blocks = [R.Block("F2D", (11, g, c)) for g in T.F2_GEOMETRIES for c in range(chunks)]

    blocks = f2a_blocks + f1k_blocks + f2d_blocks
    universe = R.Universe((3, 4), (3,), True)  # non-empty two_layer_periods (T11-4 requirement)

    sizes = R.cell_sizes_for(blocks, universe, dw)

    enumerated: dict[str, int] = {}
    for b in blocks:
        for t in R.iter_block(b, dw):
            for system in R.systems_for(t.family, universe):
                cid = R.cell_id(t, system)
                enumerated[cid] = enumerated.get(cid, 0) + 1

    assert sizes == enumerated


def test_cell_sizes_for_matches_enumerated_n_raw():
    """Ruling R-P5: analytic cell_sizes_for must equal the true n_raw per cell, for the
    exact blocks given -- checked here by brute-force enumeration on a phase-1 slice
    (F0, F1s, and several F1u blocks so the cross-block accumulation for F1u is exercised,
    not just the single-block case) against a small universe."""
    idx = DictIndex(SMALL)
    dw = {p: idx.words[p] for p in idx.words}
    universe = R.Universe((3, 4), (), True)
    blocks = R.blocks_for_phase(1, dw)[:6]
    families = {b.family for b in blocks}
    assert families == {"F0", "F1s", "F1u"}
    assert sum(1 for b in blocks if b.family == "F1u") >= 2

    sizes = R.cell_sizes_for(blocks, universe, dw)

    enumerated: dict[str, int] = {}
    for b in blocks:
        for t in R.iter_block(b, dw):
            for system in R.systems_for(t.family, universe):
                cid = R.cell_id(t, system)
                enumerated[cid] = enumerated.get(cid, 0) + 1

    assert sizes == enumerated


# ---------------------------------------------------------------------------------------------
# Final-review fix wave (FR-1 .. FR-8)
# ---------------------------------------------------------------------------------------------

def _records(out_dir):
    with open(os.path.join(out_dir, "checkpoint.jsonl")) as fh:
        lines = [json.loads(x) for x in fh if x.strip()]
    return lines[0], lines[1:]


def test_null_records_hold_no_cells_and_main_records_are_compact(tmp_path):
    """FR-1: null records carry block-level counts and the selection hash only; main records carry
    their cells in the compact encoding, never as per-cell dicts."""
    _small_phase(tmp_path / "c")
    header, recs = _records(tmp_path / "c")
    assert header["header"]["format"] == R.CHECKPOINT_FORMAT and header["header"]["code_hash"]
    main = [r for r in recs if not r["variant"].startswith("shuf:")]
    null = [r for r in recs if r["variant"].startswith("shuf:")]
    assert len(main) == 3 and len(null) == 20 * 3
    assert all("cells" not in r and "cz" not in r and r["sel"] == "ALL" for r in null)
    assert all("cells" not in r and isinstance(r["cz"], str) for r in main)
    assert all(isinstance(v, list) for r in main for v in R.decode_cells(r["cz"]).values())


def test_null_records_carry_only_the_n_consistent_map_per_cell(tmp_path):
    """(b)/FR-12b (task 18): every null record carries a compact {cid: n_consistent} map ('ncz'),
    for every cell it evaluated, and no other per-cell field -- only n_consistent."""
    res = _small_phase(tmp_path / "ncz")
    _, recs = _records(tmp_path / "ncz")
    null = [r for r in recs if r["variant"].startswith("shuf:")]
    assert null and all(isinstance(r.get("ncz"), str) and "cells" not in r for r in null)
    seen_any_cell = False
    for r in null:
        decoded = R.decode_cells(r["ncz"])
        for cid, v in decoded.items():
            assert isinstance(cid, str) and isinstance(v, int)  # n_consistent only, nothing else
            seen_any_cell = True
    assert seen_any_cell
    # every K4 excess cell got calibrated against every one of its shuffles.
    ec = res["excess_null_calibration"]
    assert ec["available"] is True


def test_excess_null_calibration_reports_one_count_per_shuffle(tmp_path):
    """(b)/FR-12b (task 18): excess_null_calibration reports one count per null shuffle (over the
    cells that shuffle evaluated, not just K4's excess cells) and a k4_rank_p in (0, 1]. Reporting
    only -- it must not appear anywhere near status/promotion/halt logic."""
    res = _small_phase(tmp_path / "ecal")
    ec = res["excess_null_calibration"]
    assert ec["available"] is True
    assert ec["k4_excess_cells"] == len(res["consistency_excess_cells"])
    assert len(ec["null_excess_cells_per_shuffle"]) == R.PREREG["null_shuffles"]
    assert all(isinstance(c, int) and c >= 0 for c in ec["null_excess_cells_per_shuffle"])
    assert ec["null_mean"] == sum(ec["null_excess_cells_per_shuffle"]) / R.PREREG["null_shuffles"]
    assert ec["null_max"] == max(ec["null_excess_cells_per_shuffle"])
    assert 0 < ec["k4_rank_p"] <= 1
    for row in ec["excess_cell_detail"]:
        assert set(row) == {"cell", "k4_n_consistent", "exp_consistent", "null_n_consistent_max",
                            "null_n_consistent_mean"}
    assert "excess null calibration" in open(tmp_path / "ecal" / "summary.md").read()


def test_excess_null_calibration_unavailable_when_null_did_not_run(tmp_path):
    """(b)/FR-12b (task 18): no null phase (variants_null=False) -> reported unavailable, not crashed."""
    res = _small_phase(tmp_path / "no_null", variants_null=False)
    assert res["excess_null_calibration"] == {"available": False, "reason": "null did not run"}


def test_resume_with_null_records_missing_the_map_reports_calibration_unavailable(tmp_path):
    """(b)(3) (task 18): a resumed checkpoint whose null records predate FR-12b (no 'ncz' field --
    an old checkpoint) must not crash; excess_null_calibration is reported unavailable instead."""
    out = tmp_path / "old_ckpt"
    _small_phase(out)
    ck = out / "checkpoint.jsonl"
    stripped_lines = []
    for line in ck.read_text().splitlines():
        rec = json.loads(line)
        if rec.get("variant", "").startswith("shuf:"):
            rec.pop("ncz", None)
        stripped_lines.append(json.dumps(rec, sort_keys=True))
    ck.write_text("\n".join(stripped_lines) + "\n")
    res = _small_phase(out, resume=True)
    assert res["excess_null_calibration"]["available"] is False
    assert "lack the per-cell n_consistent map" in res["excess_null_calibration"]["reason"]


def _null_rec(block, seed, ncz_map):
    cells = {cid: {"n_consistent": n} for cid, n in ncz_map.items()}
    return {"block": block, "variant": f"shuf:{seed}", "n_survivors": 0, "n_verify_fail": 0,
            "survivors": [], "n_solves": 1, "n_screens": 1, "ncz": R.encode_null_consistent(cells)}


def test_excess_null_calibration_unit(monkeypatch):
    """(F2, F3, F4) (task 18 fix round 1): a hand-built `excess_null_calibration` case, independent
    of `_small_phase`, pinning exact numbers by hand so every piece of the fixed logic is checked
    directly: cross-block summation per seed, the strict `n > bound` comparison (an exact-equal-
    to-bound value must NOT count), the defensive `cid in bound` filter (a stale/foreign cid in
    scope must be skipped, not KeyError), the `>=` in `k4_rank_p`, the detail rows, both values of
    the new outcome-blind `null_scope` (ALL and outcome_blind_subset), and the F3 incomplete-null
    path.

    exp_consistent -> poisson_upper(_, 0.999) bounds used below (computed once, pinned so the test
    doesn't silently drift if the Poisson bound implementation ever changes):
    A: exp_consistent=1.0 -> bound=5; B: exp_consistent=2.0 -> bound=8; C: exp_consistent=3.0 -> bound=10.
    """
    q = R.PREREG["poisson_quantile"]
    assert (St.poisson_upper(1.0, q), St.poisson_upper(2.0, q), St.poisson_upper(3.0, q)) == (5, 8, 10)

    cells = {"A": {"exp_consistent": 1.0, "n_consistent": 2},
             "B": {"exp_consistent": 2.0, "n_consistent": 9},   # K4 excess: 9 > bound(8)
             "C": {"exp_consistent": 3.0, "n_consistent": 11}}  # K4 excess: 11 > bound(10)
    excess = {"B", "C"}

    # Two blocks x two seeds; every cell's n_consistent is split non-trivially across both
    # blocks, so a bug that used only one block's contribution (instead of the cross-block sum
    # NullAccumulator.add performs) would be caught. seed 0 totals: A=5 (==bound), B=9 (>bound),
    # C=10 (==bound). seed 1 totals: A=6 (>bound), B=8 (==bound), C=11 (>bound). "Z" (seed 0,
    # block1 only) is a phantom cid never present in `cells` -- present only to exercise the
    # `cid in bound` defensive filter when it is placed into a canary set below.
    nacc = R.NullAccumulator()
    nacc.add(_null_rec("blk1", 0, {"A": 3, "B": 4, "C": 6, "Z": 100}))
    nacc.add(_null_rec("blk2", 0, {"A": 2, "B": 5, "C": 4}))
    nacc.add(_null_rec("blk1", 1, {"A": 4, "B": 3, "C": 7}))
    nacc.add(_null_rec("blk2", 1, {"A": 2, "B": 5, "C": 4}))
    assert nacc.consistent == {0: {"A": 5, "B": 9, "C": 10, "Z": 100}, 1: {"A": 6, "B": 8, "C": 11}}
    assert nacc.missing_ncz is False
    assert nacc.seen == {"blk1": {0, 1}, "blk2": {0, 1}}

    sel_all = {"filter": None, "block_ids": {"blk1", "blk2"}, "full": set(), "canary": set()}
    ec_all = R.excess_null_calibration(cells, excess, nacc, sel_all, n_shuffles=2)
    assert ec_all["available"] is True
    assert ec_all["null_scope"] == "ALL" and ec_all["n_cells_in_scope"] == 3
    assert ec_all["k4_excess_cells"] == 2 and ec_all["k4_excess_cells_in_scope"] == 2
    # seed 0: only B exceeds (A, C sit exactly ON the bound -- strict '>' excludes them) -> 1.
    # seed 1: A and C exceed (B sits exactly on the bound) -> 2.
    assert ec_all["null_excess_cells_per_shuffle"] == [1, 2]
    assert ec_all["null_mean"] == 1.5 and ec_all["null_max"] == 2
    # k4_rank_p = (1 + #shuffles with count >= 2) / (1 + 2): only seed 1 (count=2) qualifies,
    # exercising the boundary of '>=' (seed 0's count=1 must NOT be included).
    assert math.isclose(ec_all["k4_rank_p"], (1 + 1) / 3)

    # "Z" is fed to the null (seed 0) but is a stale cid the K4 side never had -- placed in the
    # canary set here to prove the outcome-blind scope's cid lookup tolerates it (`cid in bound`)
    # rather than KeyError-ing.
    sel_subset = {"filter": frozenset({"A", "B"}), "block_ids": {"blk1", "blk2"},
                  "full": {"A"}, "canary": {"B", "Z"}}
    ec_sub = R.excess_null_calibration(cells, excess, nacc, sel_subset, n_shuffles=2)
    assert ec_sub["available"] is True
    assert ec_sub["null_scope"] == "outcome_blind_subset" and ec_sub["n_cells_in_scope"] == 3  # {A, B, Z}
    assert ec_sub["k4_excess_cells"] == 2  # informational total is scope-independent
    assert ec_sub["k4_excess_cells_in_scope"] == 1  # only B of {B, C} lies in {A, B, Z}
    # seed 0: A==bound (no), B>bound (yes) -> 1. seed 1: A>bound (yes), B==bound (no) -> 1.
    # (Z is never in `bound`, so it can never contribute regardless of its null value.)
    assert ec_sub["null_excess_cells_per_shuffle"] == [1, 1]
    assert ec_sub["null_mean"] == 1.0 and ec_sub["null_max"] == 1
    assert math.isclose(ec_sub["k4_rank_p"], (1 + 2) / 3)  # both shuffles reach count >= 1

    # excess_cell_detail keeps every K4 excess cell regardless of scope (both calls agree).
    for ec in (ec_all, ec_sub):
        detail = {row["cell"]: row for row in ec["excess_cell_detail"]}
        assert set(detail) == {"B", "C"}
        assert detail["B"] == {"cell": "B", "k4_n_consistent": 9, "exp_consistent": 2.0,
                               "null_n_consistent_max": 9, "null_n_consistent_mean": 8.5}
        assert detail["C"] == {"cell": "C", "k4_n_consistent": 11, "exp_consistent": 3.0,
                               "null_n_consistent_max": 11, "null_n_consistent_mean": 10.5}

    # F3: blk2 is missing seed 1 -> the null never finished covering its own selection.
    incomplete = R.NullAccumulator()
    incomplete.add(_null_rec("blk1", 0, {"A": 5, "B": 9, "C": 10}))
    incomplete.add(_null_rec("blk2", 0, {"A": 5, "B": 9, "C": 10}))
    incomplete.add(_null_rec("blk1", 1, {"A": 6, "B": 8, "C": 11}))
    ec_incomplete = R.excess_null_calibration(cells, excess, incomplete, sel_all, n_shuffles=2)
    assert ec_incomplete == {"available": False, "reason": "null incomplete (3 of 4 tasks)"}

    # sel is None (no null phase ran at all) and missing_ncz (an old checkpoint) still short-
    # circuit before the completeness check -- unchanged from before this fix round.
    assert R.excess_null_calibration(cells, excess, nacc, None, n_shuffles=2) == \
        {"available": False, "reason": "null did not run"}
    stale = R.NullAccumulator()
    stale.missing_ncz = True
    ec_stale = R.excess_null_calibration(cells, excess, stale, sel_all, n_shuffles=2)
    assert ec_stale["available"] is False and "n_consistent map" in ec_stale["reason"]


def test_main_accumulator_is_order_independent():
    """FR-1: merging on arrival is exact in any order -- counters, histograms, and the examples kept
    (the smallest `cap` by (block_id, index))."""
    def cell(n, checks, ex):
        return {"n_raw": n, "n_systems": n, "n_consistent": 1, "n_consistent_raw": 1, "n_survivors": len(ex),
                "n_tuples": len(ex), "n_cons_significant": 0, "n_verify_fail": 0,
                "hist_checks": {checks: n, 0: 1}, "hist_cons_sig": {checks: 1}, "examples": ex}

    recs = [{"block": f"F1u|{w}", "survivors": [], "flagged": [], "n_solves": w, "n_screens": 1,
             "cz": R.encode_cells({"F1u|identity,up|identity,up|before:3": cell(w, w % 4, [{"w": w, "i": i} for i in range(2)]),
                                   f"F1u|reversed,up|identity,up|after:{w}": cell(1, 2, [])})}
            for w in (2, 3, 10, 11)]
    finals = []
    for order in itertools.permutations(recs):
        acc = R.MainAccumulator(examples_cap=3)
        for r in order:
            acc.add(r)
        acc.add(order[0])  # a duplicate record is merged once
        finals.append((R.finalize_cells(acc), acc.n_solves, {k: sorted(v) for k, v in acc.desc_blocks.items()}))
    assert all(f == finals[0] for f in finals)
    ex = finals[0][0]["F1u|identity,up|identity,up|before:3"]["examples"]
    assert ex == [{"w": 10, "i": 0}, {"w": 10, "i": 1}, {"w": 11, "i": 0}]  # smallest by (block_id, index)


def test_preflight_refuses_when_checkpoint_would_not_fit(tmp_path, monkeypatch):
    """FR-1: the projected checkpoint is checked against free space before any work."""
    from collections import namedtuple
    Usage = namedtuple("Usage", "total used free")
    monkeypatch.setattr(R.shutil, "disk_usage", lambda p: Usage(10, 0, 10))
    with pytest.raises(R.InsufficientDisk):
        _small_phase(tmp_path / "full_disk")
    assert not os.path.exists(tmp_path / "full_disk" / "checkpoint.jsonl")
    proj = R.project_checkpoint_bytes(R.blocks_for_phase(4, {}), R.Universe(tuple(range(3, 26)), tuple(range(3, 16))), True)
    assert proj["n_main_records"] == 141888 and proj["n_null_tasks_upper"] == 20 * 141888


def test_heavy_null_evaluates_only_selected_cells(tmp_path):
    """FR-2: for a heavy family the null runs the canary/survivor/excess cells only -- per cell, via
    run_sweep(cell_filter) -- so each null task solves the selected systems, not the whole block."""
    blocks = [R.Block("F2A", (3, "read_cols_down")), R.Block("F2A", (4, "read_cols_down", 0, 1)),
              R.Block("F2A", (4, "read_cols_down", 1, 0))]
    res = _small_phase(tmp_path / "heavy", workers=2, block_limit=None, blocks_override=blocks)
    sel = res["null_selection"]
    assert res["status"] == "COMPLETE" and sel["n_cells"] == 14 and sel["n_canary"] == 1
    assert sel["selection_hash"] != "ALL" and sel["n_selected"] < sel["n_cells"]
    assert res["null_status_counts"] == {"NULL_CLEAN": sel["n_selected"], "NULL_SURVIVOR": 0,
                                         "NULL_NOT_RUN": 14 - sel["n_selected"]}
    _, recs = _records(tmp_path / "heavy")
    main = {r["block"]: r for r in recs if not r["variant"].startswith("shuf:")}
    null = [r for r in recs if r["variant"].startswith("shuf:")]
    assert len(null) == 20 * sel["n_null_blocks"] and all(r["sel"] == sel["selection_hash"] for r in null)
    n_sys = len(R.systems_for("F2A", R.Universe((3, 4), (3,))))
    for r in null:  # every group solves only the selected systems of its descriptor
        assert r["n_solves"] * n_sys == main[r["block"]]["n_solves"] * sel["n_selected"]


def test_promotion_requires_complete_status_and_passing_g6():
    """FR-3: candidates are promoted only from a COMPLETE run whose G6 passed; otherwise pending_audit."""
    cells = {"c": {"null_status": "NULL_CLEAN"}, "d": {"null_status": "NULL_NOT_RUN"}}
    surv = [{"cell": "c", "verified": True, "language_pass": True}, {"cell": "d", "verified": True, "language_pass": True},
            {"cell": "c", "verified": True, "language_pass": False}]
    ok = {"status": "COMPLETE", "survivors": surv, "g6": {"ok": True}}
    assert R.promotion(ok, cells, exploratory=False) == ([surv[0]], [])
    assert R.promotion(ok, cells, exploratory=True) == ([], [])
    for bad in ({**ok, "status": "HALTED_FOR_AUDIT"}, {**ok, "status": "INTERRUPTED"}, {**ok, "g6": {"ok": False}}):
        assert R.promotion(bad, cells, exploratory=False) == ([], [surv[0]])
    assert R.promotion({**ok, "g6": None}, cells, exploratory=False) == ([surv[0]], [])


def test_results_record_code_identity_and_environment(tmp_path):
    """FR-4 / org policy: results.json carries the code hash, git HEAD and dirty flag, the Python and
    numpy versions, workers, batch size, native-thread settings and the field units (T8-5)."""
    res = _small_phase(tmp_path / "id", batch_size=2)
    on_disk = json.load(open(tmp_path / "id" / "results.json"))
    for r in (res, on_disk):
        assert len(r["code_hash"]) == 64 and r["git_head"] and r["git_dirty"] in (True, False)
        assert "scripts/campaigns/keydisc/runner.py" in r["code_files"]
        env = r["env"]
        assert env["python"] and env["numpy"] and env["workers"] == 2 and env["batch_size"] == 2
        assert set(env["native_threads"]["parent"]) == set(R.THREAD_VARS)
        assert "n_cons_significant" in r["field_units"] and "e_cons_total" in r["field_units"]
    header, _ = _records(tmp_path / "id")
    assert header["header"]["code_hash"] == res["code_hash"]
    assert "Units:" in open(tmp_path / "id" / "summary.md").read()


def test_resume_refused_when_code_changed(tmp_path, monkeypatch):
    """FR-4: a resume under different engine code must not merge two code versions."""
    out = tmp_path / "code"
    _small_phase(out, variants_null=False)
    real = R.code_identity
    monkeypatch.setattr(R, "code_identity", lambda: {**real(), "code_hash": "0" * 64})
    with pytest.raises(RuntimeError, match="code_hash"):
        _small_phase(out, variants_null=False, resume=True)


def test_resume_refused_for_headerless_checkpoint_and_torn_header_is_rewritten(tmp_path):
    """FR-4 / R1-M1: records without a header are refused; a torn header (repaired to an empty file)
    gets a fresh header, so provenance is never skipped."""
    out = tmp_path / "hdr"
    _small_phase(out, variants_null=False)
    ck = out / "checkpoint.jsonl"
    lines = ck.read_text().splitlines(keepends=True)
    ck.write_text("".join(lines[1:]))
    with pytest.raises(RuntimeError, match="no provenance header"):
        _small_phase(out, variants_null=False, resume=True)
    torn = tmp_path / "torn"
    torn.mkdir()
    (torn / "checkpoint.jsonl").write_text(lines[0][: len(lines[0]) // 2])
    res = _small_phase(torn, variants_null=False, resume=True)
    header, recs = _records(torn)
    assert "header" in header and header["header"]["universe_hash"] == res["universe_hash"] and len(recs) == 3


def test_prereg_mismatch_refuses_unless_deviation(tmp_path, monkeypatch):
    """FR-5 (spec section 11, and deferred T1-F4): a PREREG that no longer hashes to the committed value
    is refused; an explicit deviation runs, stamped exploratory, with the mismatch recorded."""
    import keydisc.prereg as P
    monkeypatch.setattr(P, "prereg_hash", lambda: "0" * 64)
    with pytest.raises(P.PreregMismatch, match="prereg_hash"):
        _small_phase(tmp_path / "refused", variants_null=False)
    assert not os.path.exists(tmp_path / "refused" / "checkpoint.jsonl")
    res = _small_phase(tmp_path / "dev", variants_null=False, deviation=True)
    assert res["exploratory"] is True and any("prereg_hash" in d for d in res["prereg_deviations"])
    assert res["promoted_to_red_team"] == []


def test_frozen_input_checks_detect_each_mismatch(tmp_path, monkeypatch):
    """FR-5: the quadgram table, the language floor actually applied, and the G6 ledger are checked."""
    import keydisc.prereg as P
    assert P.verify_frozen_inputs(P.PREREG["language_floor"]) == []
    assert any("language gate" in m for m in P.verify_frozen_inputs(-5.0))
    missing = P.verify_frozen_inputs(P.PREREG["language_floor"], root=str(tmp_path))
    assert any("quadgram" in m for m in missing) and any("G6 ledger" in m for m in missing)
    monkeypatch.setitem(P.PREREG, "quadgram_sha256", "0" * 64)
    bad = P.verify_frozen_inputs(P.PREREG["language_floor"])
    assert any("quadgram" in m for m in bad) and any("prereg_hash" in m for m in bad)


def test_existing_out_dir_is_refused_without_resume_or_restart(tmp_path):
    """FR-6: a second run into the same out_dir neither deletes the checkpoint nor overwrites results."""
    out = tmp_path / "keep"
    first = _small_phase(out, variants_null=False)
    before = (out / "results.json").read_text()
    with pytest.raises(R.OutDirInUse):
        _small_phase(out, variants_null=False)
    assert (out / "results.json").read_text() == before
    (out / "checkpoint.jsonl").unlink()  # results.json alone also blocks a fresh run
    with pytest.raises(R.OutDirInUse):
        _small_phase(out, variants_null=False)
    again = _small_phase(out, variants_null=False, restart=True)
    assert strip(again) == strip(first)


def test_complete_run_ledger_is_complete_and_stamped(tmp_path):
    """FR-7: every ledger row of a COMPLETE run is complete (n_raw == n_expected) and the ledger
    header carries the status and universe hash."""
    import csv
    res = _small_phase(tmp_path / "led", variants_null=False)
    assert res["status"] == "COMPLETE" and res["coverage_check"]["ok"]
    with open(tmp_path / "led" / "coverage_ledger.csv") as fh:
        head = fh.readline()
        rows = list(csv.DictReader(fh))
    assert "status=COMPLETE" in head and res["universe_hash"] in head
    assert rows and all(r["complete"] == "True" and r["n_raw"] == r["n_expected"] for r in rows)


def test_coverage_gap_in_a_complete_run_halts(tmp_path, monkeypatch):
    """FR-7: a cell whose n_raw falls short of its analytic size halts a COMPLETE run for audit."""
    real = R.cell_sizes_for

    def inflated(blocks, universe, dict_words):
        sizes = real(blocks, universe, dict_words)
        sizes["F0|before:3"] += 1
        return sizes

    monkeypatch.setattr(R, "cell_sizes_for", inflated)
    res = _small_phase(tmp_path / "gap", variants_null=False)
    assert res["status"] == "HALTED_FOR_AUDIT" and "coverage" in res["halt_reason"]
    assert res["coverage_check"]["incomplete"] == ["F0|before:3"]


def test_coverage_check_family_totals():
    """FR-7: per-system family totals must equal the spec keyspace (F1s 380 per system)."""
    u = R.Universe((3,), ())
    cells = {"F1s|identity,up|before:3": {"n_raw": 95}, "F1s|identity,down|before:3": {"n_raw": 95},
             "F1s|reversed,up|before:3": {"n_raw": 95}, "F1s|reversed,down|before:3": {"n_raw": 95},
             "F1s|identity,up|after:3": {"n_raw": 95}, "F1s|identity,down|after:3": {"n_raw": 95},
             "F1s|reversed,up|after:3": {"n_raw": 95}, "F1s|reversed,down|after:3": {"n_raw": 94}}
    sizes = {cid: c["n_raw"] for cid, c in cells.items()}
    chk = R.coverage_check(cells, sizes, u, ("F1s",))
    assert not chk["ok"] and chk["family_errors"] == [("F1s", "after:3", 379, 380)]
    cells["F1s|reversed,down|after:3"]["n_raw"] = 95
    sizes["F1s|reversed,down|after:3"] = 95
    assert R.coverage_check(cells, sizes, u, ("F1s",))["ok"]


def test_f0_cross_check():
    """FR-8 (spec G6): phase 1 halts unless every F0 one-layer cell is inconsistent."""
    u = R.Universe(tuple(range(3, 26)), ())
    cells = {f"F0|before:{p}": {"n_consistent": 0} for p in range(3, 26)}
    assert R.f0_check(cells, u)["ok"] and R.f0_check(cells, u)["n_compared"] == 23
    cells["F0|before:25"]["n_consistent"] = 1
    assert not R.f0_check(cells, u)["ok"]
    del cells["F0|before:25"]
    assert R.f0_check(cells, u)["missing"] == ["F0|before:25"]


def test_typo_modeb_cross_check(tmp_path):
    """FR-8 (spec G6): phase-3 F2D one-layer counts at w 11-13, p 3-13 must not exceed the typo engine's
    exact Mode B count over every column order (zero on K4). A missing or altered ledger fails closed."""
    fail = R.typo_modeb_check({}, root=str(tmp_path))
    assert not fail["ok"] and "sha256" in fail["error"]
    if not all(os.path.exists(os.path.join(U.ROOT, p)) for p in R.TYPO_MODEB_LEDGERS):
        pytest.skip("typo Mode B ledgers are local-only results")
    bounds = R.typo_modeb_bounds()
    assert len(bounds) == 3 * 4 * 2 * 11 and set(bounds.values()) == {0}
    cells = {f"F2D|w={w}|{g}|{pl}:{p}": {"n_consistent_raw": 0} for (w, g, pl, p) in bounds}
    assert R.typo_modeb_check(cells)["ok"]
    cells["F2D|w=12|fill_cols_up|after:7"]["n_consistent_raw"] = 1
    chk = R.typo_modeb_check(cells)
    assert not chk["ok"] and chk["mismatches"] == [("F2D|w=12|fill_cols_up|after:7", 0, 1)]


def test_typo_modeb_equations_match_build_equations():
    """FR-8: confirms the typo engine's Mode B KA/KA/+ cell is our model -- for F2 maps at w=11 in all four
    geometries, both layer orders and several periods, its no-typo fit agrees with our one-layer
    consistency, on planted (consistent) and letter-shuffled (inconsistent) ciphertexts."""
    from kryptos.kernel.constants import CRIB_DICT
    from keydisc.cipher import Layer, encrypt_model
    from keydisc.prereg import KA
    from keydisc.solver import build_equations, solve_one
    E = T.typo_engine()
    arith = next(a for a in E.ARITH_CELLS if a == ("KA", "KA", 1))
    crib_q = sorted(CRIB_DICT)
    rng = random.Random(7)
    letters = list(CT)
    rng.shuffle(letters)
    shuffled = "".join(letters)
    for g in T.F2_GEOMETRIES:
        seq = list(range(11))
        rng.shuffle(seq)
        t = next(T.iter_f2d_block(97, 11, g, [(tuple(seq), "X")]))
        for pl, layer in (("before", "key_then_trans"), ("after", "trans_then_key")):
            for p in (3, 7, 13):
                key = "".join(rng.choice(KA) for _ in range(p))
                pt = "".join(CRIB_DICT.get(q, rng.choice(KA)) for q in range(97))
                planted = encrypt_model(pt, t.j, None, [Layer(key, pl, 0, "K")])
                for ct, want in ((planted, True), (shuffled, None)):
                    ours = solve_one(build_equations(ct, CRIB_DICT, t, ((pl, p),))).consistent
                    fit = E.carved_fit_fn(ct, "B", crib_q, [CRIB_DICT[q] for q in crib_q], arith=arith,
                                          layer=layer, period=p)
                    theirs = fit([(qi, t.j[q]) for qi, q in enumerate(crib_q)])
                    assert ours == theirs, (g, pl, p)
                    if want is not None:
                        assert ours is want


def test_cross_check_failure_halts_and_blocks_promotion(tmp_path, monkeypatch):
    """FR-8 + FR-3: a failing phase cross-check halts for audit and promotes nothing."""
    monkeypatch.setattr(R, "cross_check", lambda phase, cells, universe, exploratory: {"check": "stub G6", "ok": False})
    res = _small_phase(tmp_path / "g6", variants_null=False)
    assert res["status"] == "HALTED_FOR_AUDIT" and "stub G6" in res["halt_reason"]
    assert res["promoted_to_red_team"] == []
