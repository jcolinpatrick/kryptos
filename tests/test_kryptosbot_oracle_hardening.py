"""KryptosBot oracle hardening regressions."""

from __future__ import annotations

import sys

from kryptosbot.oracle import (
    dispatch_hypothesis,
    format_results_for_feedback,
    test_cipher_archetype as oracle_test_cipher_archetype,
    test_stego_placement_rule as oracle_test_stego_placement_rule,
    _parse_script_command,
    _run_script_command,
)


def test_stego_placement_rule_does_not_score_against_retired_consensus_mask():
    result = oracle_test_stego_placement_rule(
        {"name": "synthetic", "predicted_positions": [0, 1, 2, 3]}
    )
    assert result["verdict"] == "RETIRED_UNTESTABLE"
    assert result["retired_claim_id"] == "null_palette_retired"
    assert "f1_score" not in result
    assert "precision" not in result
    assert "consensus_count" not in result


def test_stego_placement_feedback_reports_retirement_not_f1():
    result = oracle_test_stego_placement_rule(
        {"name": "synthetic", "predicted_positions": [0, 1, 2, 3]}
    )
    text = format_results_for_feedback([result])
    assert "RETIRED_UNTESTABLE" in text
    assert "Null placement rules are no longer scored" in text
    assert "F1:" not in text


# ---------------------------------------------------------------------------
# Command-injection hardening (B602)
#
# `_run_script_command` historically ran LLM-authored strings through
# `subprocess.run(..., shell=True)`. The only gate was a
# `startswith("PYTHONPATH=src")` prefix check, which a shell separator
# defeats trivially. These tests pin the argv-only contract.
# ---------------------------------------------------------------------------



def test_shell_separator_in_archetype_command_does_not_execute(tmp_path):
    """A `; <cmd>` suffix past the PYTHONPATH prefix check must not run."""
    sentinel = tmp_path / "pwned"
    oracle_test_cipher_archetype(
        {
            "name": "injection",
            "test_command": f"PYTHONPATH=src python3 -c 'pass'; touch {sentinel}",
        }
    )
    assert not sentinel.exists(), "shell separator executed a second command"


def test_shell_metacharacters_are_rejected_not_executed(tmp_path):
    """Backticks, pipes and $() must never reach a shell."""
    sentinel = tmp_path / "subshell"
    result = _run_script_command(
        f"PYTHONPATH=src python3 -c 'pass' && touch {sentinel}", "meta"
    )
    assert not sentinel.exists()
    assert result["verdict"] == "REJECTED"


def test_dispatch_hypothesis_transposition_rule_rejects_injection(tmp_path):
    """The unguarded dispatch path must apply the same argv contract."""
    sentinel = tmp_path / "dispatched"
    result = dispatch_hypothesis(
        {
            "type": "transposition_rule",
            "name": "injection",
            "test_command": f"touch {sentinel}",
        }
    )
    assert not sentinel.exists()
    assert result["verdict"] == "REJECTED"


def test_command_escaping_repo_root_is_rejected():
    """Script path must resolve inside the repo."""
    result = _run_script_command(
        "PYTHONPATH=src python3 ../../../etc/passwd", "escape"
    )
    assert result["verdict"] == "REJECTED"


def test_non_python_executable_is_rejected():
    result = _run_script_command("PYTHONPATH=src /bin/sh -c 'echo hi'", "notpython")
    assert result["verdict"] == "REJECTED"


def test_inline_code_flags_are_rejected():
    """`-c` / `-m` are arbitrary execution even without a shell."""
    assert _run_script_command("PYTHONPATH=src python3 -c 'pass'", "inline")[
        "verdict"
    ] == "REJECTED"
    assert _run_script_command("PYTHONPATH=src python3 -m http.server", "mod")[
        "verdict"
    ] == "REJECTED"


def test_legitimate_repo_script_command_still_runs():
    """The documented form -- a repo script under PYTHONPATH=src -- must work."""
    result = _run_script_command(
        "PYTHONPATH=src python3 run_attack.py --help", "legit", timeout=60
    )
    assert result["verdict"] != "REJECTED", result
    assert result["exit_code"] == 0, result


def test_parser_maps_python_to_current_interpreter_and_lifts_env():
    argv, env = _parse_script_command("PYTHONPATH=src python3 -u run_attack.py --help")
    assert argv[0] == sys.executable
    assert argv[1] == "-u"
    assert argv[2].endswith("run_attack.py")
    assert env == {"PYTHONPATH": "src"}


def test_disallowed_env_assignment_is_rejected():
    assert _run_script_command(
        "LD_PRELOAD=/tmp/evil.so python3 run_attack.py --help", "env"
    )["verdict"] == "REJECTED"
