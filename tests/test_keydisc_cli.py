import importlib.util
import json
import os
import random
import sys
import time

import pytest

import tests.keydisc_util as U

# N5 (Task 18): see U.FORK_DEPRECATION_FILTER.
pytestmark = pytest.mark.filterwarnings(U.FORK_DEPRECATION_FILTER)

from keydisc.cipher import Layer, encrypt_model  # noqa: E402
from keydisc.prereg import KA  # noqa: E402
from kryptos.kernel.constants import CRIB_DICT  # noqa: E402


def _cli():
    path = os.path.join(U.ROOT, "scripts", "campaigns", "f_key_discovery_algebraic_v1.py")
    spec = importlib.util.spec_from_file_location("kd_cli", path)
    m = importlib.util.module_from_spec(spec)
    sys.modules["kd_cli"] = m
    spec.loader.exec_module(m)
    return m


def test_header_parseable():
    text = open(os.path.join(U.ROOT, "scripts", "campaigns", "f_key_discovery_algebraic_v1.py")).read()
    assert text.split('"""')[1].strip().startswith("Cipher:")


def test_self_test_passes():
    assert _cli().self_test() is True


def test_plan_runs(capsys):
    assert _cli().main(["--phase", "1", "--plan"]) == 0
    assert "blocks" in capsys.readouterr().out


def test_attack_contract():
    """Ruling R-P6: never call attack() on the real K4 CT before the Task 13 pre-registration
    commit. Use a letter-shuffled CT instead (random.Random(0).shuffle(list(CT))).

    F1 (fix round 1): the shuffled-CT call alone is vacuous -- attack(shuffled, periods=(5,))
    returns [], so `all(len(x) == 3 for x in [])` is trivially True and the row-building
    expression inside attack() (s['espur'], s['system'], s['T'], s.get('plaintext')) never
    executes; a KeyError, a wrong tuple arity, or a wrong score sign would all still pass. Add a
    planted synthetic case that DOES produce a survivor: a CT built by Quagmire III (KA/KA)
    encryption (`keydisc.cipher.encrypt_model`, a single "before"-placement F0 layer -- no
    transposition) of filler text that carries the real K4 crib letters (from `CRIB_DICT`, never
    the real CT) at positions 21-33 and 63-73, keyed by a dictionary word at a period within
    `PREREG['one_layer_periods']`. This never touches the real K4 ciphertext, so it does not
    conflict with R-P6."""
    from kryptos.kernel.constants import CT
    letters = list(CT)
    random.Random(0).shuffle(letters)
    shuffled = "".join(letters)
    out = _cli().attack(shuffled, periods=(5,))
    assert isinstance(out, list) and all(len(x) == 3 for x in out)

    word = "SHADOW"  # in LORE_WORDS (keydisc.prereg), so it is guaranteed present in D
    rng = random.Random(12345)
    pt = [rng.choice(KA) for _ in range(97)]
    for q, c in CRIB_DICT.items():
        pt[q] = c
    pt = "".join(pt)
    ct = encrypt_model(pt, tuple(range(97)), None, [Layer(word, "before", phase=0, indicator="K")])

    planted = _cli().attack(ct, periods=(len(word),))
    assert len(planted) >= 1
    assert all(isinstance(row, tuple) and len(row) == 3
               and isinstance(row[0], float) and isinstance(row[1], str) and isinstance(row[2], str)
               for row in planted)
    assert any(word in row[2] for row in planted)


def test_resume_without_out_dir_errors():
    """F3 (fix round 1): --resume with no --out-dir must fail fast rather than silently start a
    fresh run in a new timestamped directory (runner.run_phase finds no checkpoint there)."""
    with pytest.raises(SystemExit):
        _cli().main(["--phase", "1", "--resume"])


def _last_json_object(text: str) -> dict:
    """Pull the final JSON object out of stdout that may also carry pstats text ahead of it
    (the --profile path prints cProfile stats before the summary JSON)."""
    lines = text.splitlines()
    start = max(i for i, line in enumerate(lines) if line == "{")  # indent=1: only a top-level object opens alone
    return json.loads("\n".join(lines[start:]))


def test_bench_blocks_zero_errors():
    """F2c (fix round 1): --bench-blocks 0 must fail fast, not raise ZeroDivisionError."""
    with pytest.raises(SystemExit):
        _cli().main(["--phase", "1", "--benchmark", "--bench-blocks", "0", "--workers", "2"])


def _fake_result(**over):
    """The run_phase result fields the benchmark reads (FR-9)."""
    r = {"e_total": 1.23e-10, "n_solves": 1000, "n_screen_calls": 40, "n_cells": 100,
         "rank24_cells": {"n": 2, "cells": ["a", "b"]}, "consistency_excess_cells": [], "survivors": [],
         "env": {"python": "3.x", "numpy": "x", "workers": 2}}
    r.update(over)
    return r


def test_benchmark_and_profile_use_correct_eff_workers(capsys, tmp_path, monkeypatch):
    """F2a/F2b (fix round 1): the per-block projection must scale by the workers ACTUALLY used
    by run_phase (eff_workers), not by --workers unconditionally -- --profile forces run_phase's
    own workers=1, so the old code's `wall * max(1, a.workers)` inflated cpu_s_per_block_est and
    projected_k4_cpu_h by ~a.workers (26 by default on this VM) for a --profile run. Also checks
    that the fixed per-call setup (build_dictionary(), DictIndex.build_all()) is pre-built and
    handed to run_phase via index=/dict_words=, and that its measured build_dictionary() cost is
    subtracted out of wall_s rather than folded into the per-block estimate.

    `R.run_phase` (the block-execution/solver call, potentially minutes for a real F1u block) is
    monkeypatched to a short, fixed-duration stub so this test exercises the CLI's own timing and
    projection arithmetic -- the actual bug -- cheaply and deterministically. self_test() and the
    real build_dictionary()/DictIndex.build_all() calls (whose cost this fix measures) still run
    for real, which is why the sleep stub must safely exceed the real build_dictionary() cost
    (~2.5s measured) so the wall_s = max(0, wall_s_raw - setup_s_build_dictionary_est) subtraction
    is not clamped to 0 and stays checkable."""
    cli = _cli()
    calls = []
    # The stub must outlast the real build_dictionary() the CLI subtracts, or wall_s clamps to 0.
    # A fixed 3.0 s failed under load (build_dictionary took 3.006 s with the typo campaign running
    # and pytest -n 4), so scale the sleep to a measured cost with a 3x margin.
    t = time.time()
    cli.build_dictionary()
    stub_sleep = max(3.0, 3 * (time.time() - t))

    def fake_run_phase(phase, out_dir, **kw):
        calls.append(kw)
        time.sleep(stub_sleep)
        return _fake_result()

    monkeypatch.setattr(cli.R, "run_phase", fake_run_phase)

    rc = cli.main(["--phase", "1", "--benchmark", "--bench-blocks", "3", "--workers", "2",
                   "--out-dir", str(tmp_path / "bench")])
    assert rc == 0
    bench = _last_json_object(capsys.readouterr().out)
    assert calls[-1]["workers"] == 2  # not forced to 1: this was a --benchmark call, not --profile
    assert calls[-1]["index"] is not None and calls[-1]["dict_words"] is not None
    assert bench["eff_workers"] == 2
    assert bench["sample_blocks"] == 3
    assert bench["wall_s"] == pytest.approx(bench["wall_s_raw"] - bench["setup_s_build_dictionary_est"], abs=1e-6)
    assert bench["cpu_s_per_block_est"] == pytest.approx(bench["wall_s"] * 2 / 3, rel=1e-9)

    rc = cli.main(["--phase", "1", "--profile", "--bench-blocks", "3", "--workers", "2",
                   "--out-dir", str(tmp_path / "profile")])
    assert rc == 0
    prof = _last_json_object(capsys.readouterr().out)
    assert calls[-1]["workers"] == 1  # --profile forces run_phase's own workers down to 1
    assert prof["eff_workers"] == 1
    assert prof["sample_blocks"] == 3
    assert prof["wall_s"] == pytest.approx(prof["wall_s_raw"] - prof["setup_s_build_dictionary_est"], abs=1e-6)
    # The bug: this used to be computed as wall * a.workers (2 here, 26 by default), not
    # wall * eff_workers (1, since run_phase actually ran at workers=1 under --profile).
    assert prof["cpu_s_per_block_est"] == pytest.approx(prof["wall_s"] * 1 / 3, rel=1e-9)


def test_benchmark_reports_solves_screens_etotal_null_and_checkpoint(capsys, tmp_path, monkeypatch):
    """FR-9 / FR-2 (spec section 9): the benchmark reports projected solves and screen calls separately,
    the rank-24 cells, the phase's analytic E_total bound, the null multiplier (x21 for phase 1's
    full null), the checkpoint bytes and the environment."""
    cli = _cli()
    monkeypatch.setattr(cli.R, "run_phase", lambda phase, out_dir, **kw: (time.sleep(3.0), _fake_result())[1])
    assert cli.main(["--phase", "1", "--benchmark", "--bench-blocks", "4", "--workers", "2",
                     "--out-dir", str(tmp_path / "b1")]) == 0
    b = _last_json_object(capsys.readouterr().out)
    assert b["sample_solves"] == 1000 and b["sample_screen_calls"] == 40
    assert b["projected_k4_solves"] == pytest.approx(1000 * 97 / 4)
    assert b["projected_k4_screen_calls"] == pytest.approx(40 * 97 / 4)
    assert b["rank24_cells_sample"]["n"] == 2 and b["e_total_phase_upper_bound"] > 0
    assert b["null"]["null_multiplier"] == 21
    assert b["projected_k4_wall_h_with_null"] == pytest.approx(21 * b["projected_k4_wall_h_at_workers"])
    assert b["preflight_projection"]["n_main_records"] == 97 and "env" in b


def test_benchmark_null_multiplier_for_a_heavy_phase(capsys, tmp_path, monkeypatch):
    """FR-2: a heavy phase's null multiplier is 1 + 20 x (overhead + (1 - overhead) x selected fraction),
    with the 5% canary counted over the phase's cells -- about x2, never the plan's old x1.05."""
    cli = _cli()
    monkeypatch.setattr(cli.R, "run_phase", lambda phase, out_dir, **kw: (time.sleep(3.0), _fake_result())[1])
    assert cli.main(["--phase", "2", "--benchmark", "--bench-blocks", "2", "--workers", "2",
                     "--out-dir", str(tmp_path / "b2")]) == 0
    n = _last_json_object(capsys.readouterr().out)["null"]
    assert n["n_cells_phase"] == 36 * 397 and n["n_canary"] == 715
    assert n["selected_fraction_est"] == pytest.approx(715 / (36 * 397))
    o = n["enumeration_overhead_fraction"]
    assert 0 < o <= 1
    assert n["null_multiplier"] == pytest.approx(1 + 20 * (o + (1 - o) * n["selected_fraction_est"]))
    assert n["null_multiplier"] >= 2.0


def test_affinity_auto_reaches_run_phase_and_restart_passes_through(tmp_path, monkeypatch):
    """Deferred OOS1/F7: --affinity auto is passed to run_phase unchanged (which resolves, logs and
    records it); --restart and --quiet reach run_phase; --resume with --restart is rejected."""
    cli = _cli()
    calls = []
    monkeypatch.setattr(cli.R, "run_phase", lambda phase, out_dir, **kw: (calls.append(kw), {
        "status": "COMPLETE", "n_cells": 0, "e_total": 0.0, "null_status_counts": {},
        "promoted_to_red_team": [], "pending_audit": []})[1])
    assert cli.main(["--phase", "1", "--workers", "2", "--restart", "-q", "--out-dir", str(tmp_path / "r")]) == 0
    assert calls[-1]["affinity"] == "auto" and calls[-1]["restart"] is True and calls[-1]["quiet"] is True
    with pytest.raises(SystemExit):
        cli.main(["--phase", "1", "--resume", "--restart", "--out-dir", str(tmp_path / "r")])


def test_quiet_self_test_prints_only_failures(capsys):
    """Deferred F7: -q is implemented -- a passing self-test prints nothing under quiet."""
    assert _cli().self_test(quiet=True) is True
    assert capsys.readouterr().out == ""


def test_cpu_count_falls_back_without_sched_getaffinity(monkeypatch):
    """Deferred F7: worker default degrades gracefully where sched_getaffinity is unavailable."""
    cli = _cli()
    assert cli._usable_cpu_count() >= 1
    monkeypatch.delattr(os, "sched_getaffinity")
    assert cli._usable_cpu_count() == (getattr(os, "process_cpu_count", None) or os.cpu_count)()
