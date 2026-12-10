from __future__ import annotations

import json
from pathlib import Path

import pytest


def test_bean_constraint_counts_and_624_vectors_are_independently_derived():
    from scripts.audit import audit_bean_constraints as audit

    derived = audit.derive_constraints()
    valid = audit.count_valid_vectors(
        derived["positions"],
        derived["eq"],
        derived["ineq"],
        derived["linear"],
    )

    assert derived["eq"] == ((27, 65),)
    assert len(derived["ineq"]) == 242
    assert len(derived["linear"]) == 101
    assert valid["valid_vectors_after_inequalities"] == 624
    assert valid["explicitly_not_done"] == "No enumeration over 26^24 was performed."


def test_bean_equality_count_is_not_self_consistent_under_index_mutation():
    from scripts.audit import audit_bean_constraints as audit

    derived = audit.derive_constraints()
    mutated_eq = ((27, 64),)

    valid = audit.count_valid_vectors(
        derived["positions"],
        mutated_eq,
        derived["ineq"],
        derived["linear"],
    )

    assert mutated_eq != derived["eq"]
    assert valid["valid_vectors_after_inequalities"] == 0


@pytest.mark.parametrize("claim_id", ["stehle_delta5", "bean_minor_diffs", "bean_repeated_pt_distances"])
def test_bean_reported_statistics_are_not_hard_constraints_or_elimination_bases(claim_id):
    from kryptosbot.claim_policy import can_use_as_elimination_basis, can_use_as_hard_constraint
    from kryptosbot.claims_registry import get_canonical_claim

    claim = get_canonical_claim(claim_id)
    assert claim is not None

    hard, hard_reason = can_use_as_hard_constraint(claim, h1_context=True)
    elim, elim_reason = can_use_as_elimination_basis(claim, h1_context=True)

    assert not hard, hard_reason
    assert not elim, elim_reason


@pytest.mark.parametrize("claim_id", ["width21_bigrams", "stehle_delta5", "bean_minor_diffs"])
def test_project_statistical_anomaly_cannot_be_promoted_to_must_explain(claim_id):
    from kryptosbot.claim_policy import can_promote_to_must_explain
    from kryptosbot.claims_registry import get_canonical_claim
    from kryptosbot.provenance import EpistemicClass

    claim = get_canonical_claim(claim_id)
    assert claim is not None
    assert claim.epistemic_class is EpistemicClass.PROJECT_REVERIFIED_STATISTICAL_ANOMALY

    allowed, reason = can_promote_to_must_explain(claim)
    assert not allowed, reason


def test_retired_null_palette_claim_is_blocked_from_live_prompt_use():
    from kryptosbot.claim_policy import can_use_in_prompt
    from kryptosbot.claims_registry import get_canonical_claim
    from kryptosbot.provenance import EpistemicClass

    claim = get_canonical_claim("null_palette_retired")
    assert claim is not None
    assert claim.epistemic_class is EpistemicClass.RETIRED_CLAIM

    allowed, reason = can_use_in_prompt(claim)
    assert not allowed, reason


def test_worker_contract_fabricated_scores_are_overruled_by_kernel():
    from kryptosbot.contracts import validate_worker_contract

    raw = "```json\n" + json.dumps(
        {
            "hypothesis_id": "audit-fabricated",
            "worker_role": "unit-test",
            "status": "success",
            "score": 99,
            "crib_score": 24,
            "bean_passed": True,
            "best_plaintext": "A" * 97,
        }
    ) + "\n```"

    result = validate_worker_contract(raw, "audit-fabricated")

    assert result.is_valid
    assert result.value is not None
    assert result.value.fields_overwritten is True
    assert result.value.worker_self_report["crib_score"] == 24
    assert result.value.crib_score != 24
    assert result.value.bean_passed is False


def test_stale_null_baseline_cache_warns_and_is_not_consumed(monkeypatch, caplog):
    from kryptosbot import null_baselines
    from kryptosbot.null_baselines import NullDistribution

    stale = NullDistribution(
        scorer_name="crib_score",
        method="random_text",
        n_chars=97,
        alphabet="AZ",
        n_samples=100,
        seed=1,
        kernel_commit="definitely-not-current",
        sorted_scores=[0.0, 1.0, 2.0],
    )

    monkeypatch.setattr(null_baselines, "get_cached", lambda *args, **kwargs: stale)

    with caplog.at_level("WARNING", logger="kryptosbot.null_baselines"):
        p_value, status = null_baselines.p_value_for_alert("A" * 97, 18)

    assert p_value is None
    assert status == "stale_cache"
    assert "refusing to consume stale calibration" in caplog.text


def test_alert_event_persists_full_calibration_metadata(tmp_path, monkeypatch):
    from kryptosbot.alerts import AlertLevel, process_alerts
    from kryptosbot.models import WorkerContract, WorkerStatus

    monkeypatch.setenv("KRYPTOSBOT_DISABLE_NTFY", "1")
    contract = WorkerContract(
        hypothesis_id="audit-alert-metadata",
        worker_role="unit-test",
        status=WorkerStatus.SUCCESS,
        crib_score=18,
        bean_passed=False,
        score=18.0,
        best_plaintext="A" * 97,
        raw_artifacts={
            "universe_hash": "audituniverse123",
            "total_tested": 37,
        },
    )

    events = process_alerts(
        [contract],
        AlertLevel.SIGNAL,
        cycle_number=1,
        results_dir=tmp_path,
    )

    assert len(events) == 1
    event = events[0]
    assert event.p_value_status == "ok_gated"
    assert event.p_value_null_method == "random_text"
    assert event.p_value_null_cache_key
    assert event.p_value_null_n_samples > 0
    assert event.p_value_sample_floor == 0.0
    assert event.candidate_p_value_vs_null is not None
    assert event.family_wise_p_value_vs_null["n_tests"] == 37
    assert event.family_wise_p_value_vs_null["universe_hash"] == "audituniverse123"
    assert event.universe_hash == "audituniverse123"

    persisted = json.loads(next(tmp_path.glob("alert_*.json")).read_text())
    assert persisted["p_value_null_method"] == "random_text"
    assert persisted["family_wise_p_value_vs_null"]["n_tests"] == 37
    assert persisted["universe_hash"] == "audituniverse123"


def test_family_wise_p_value_reports_search_universe_corrections():
    from kryptosbot.null_baselines import family_wise_p_value

    got = family_wise_p_value(0.001, n_tests=25, universe_hash="abc123")

    assert got["candidate_p_value"] == 0.001
    assert got["n_tests"] == 25
    assert got["universe_hash"] == "abc123"
    assert got["bonferroni_p_value"] == pytest.approx(0.025)
    assert got["sidak_p_value"] == pytest.approx(1 - (1 - 0.001) ** 25)
    assert "post-hoc" in got["caveat"]


def test_every_dsl_cipher_kind_has_dispatcher_translation():
    # 2026-05-03 (key_tape DSL build Task 12): key_tape gained its dispatcher
    # translation in Task 9. All DSL kinds now have translations; the
    # previous assertion that key_tape was the one missing kind is obsolete.
    from kryptosbot.hypothesis_dsl import _VALID_CIPHER_KINDS
    from kryptosbot.job_dispatcher import _SUPPORTED_KINDS

    assert not (set(_VALID_CIPHER_KINDS) - set(_SUPPORTED_KINDS)), (
        "Every DSL cipher kind must have a dispatcher translation; "
        f"missing: {sorted(set(_VALID_CIPHER_KINDS) - set(_SUPPORTED_KINDS))}"
    )
    assert not (set(_SUPPORTED_KINDS) - set(_VALID_CIPHER_KINDS))


def test_dispatcher_caesar_translation_preserves_tiny_known_answer_semantics():
    from kryptos.kernel.transforms.compose import (
        PipelineConfig,
        TransformConfig,
        TransformType,
        build_pipeline,
    )
    from kryptosbot.hypothesis_dsl import CipherLayer, HypothesisSpec, ParamRange
    from kryptosbot.job_dispatcher import _build_pipeline_config, _enumerate_bindings

    spec = HypothesisSpec(
        hypothesis_id="audit-caesar",
        pipeline=[CipherLayer(kind="caesar", params=[ParamRange(name="shift", values=[3])])],
        compute_budget_cpu_minutes=1,
    )
    pipe = _build_pipeline_config(spec, next(_enumerate_bindings(spec)))
    steps = tuple(
        TransformConfig(
            transform_type=TransformType(step["type"]),
            params=dict(step["params"]),
            description=step.get("description", ""),
        )
        for step in pipe["steps"]
    )
    decrypt = build_pipeline(
        PipelineConfig(name=pipe["name"], steps=steps, direction=pipe["direction"])
    )

    assert decrypt("DEFABC") == "ABCXYZ"


def test_spiral_route_top_right_corner_matches_external_oracle():
    from kryptos.kernel.transforms.transposition import apply_perm, spiral_perm

    plaintext = "BRIGHTONANDHOVE"
    top_right = spiral_perm(
        5,
        3,
        len(plaintext),
        clockwise=True,
        start_corner="top_right",
    )
    top_left = spiral_perm(
        5,
        3,
        len(plaintext),
        clockwise=True,
        start_corner="top_left",
    )

    assert apply_perm(plaintext, top_right) == "ITAHEVONOGBRHND"
    assert apply_perm(plaintext, top_left) != "ITAHEVONOGBRHND"


def test_synthetic_vigenere_fixture_is_not_solved_by_wrong_variant():
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    idx = {ch: i for i, ch in enumerate(alphabet)}

    def clean(text: str) -> str:
        return "".join(ch for ch in text.upper() if ch in idx)

    def vig_encrypt(pt: str, key: str) -> str:
        nums = [idx[ch] for ch in clean(key)]
        return "".join(
            alphabet[(idx[ch] + nums[i % len(nums)]) % 26]
            for i, ch in enumerate(clean(pt))
        )

    def beaufort_decrypt(ct: str, key: str) -> str:
        nums = [idx[ch] for ch in clean(key)]
        return "".join(
            alphabet[(nums[i % len(nums)] - idx[ch]) % 26]
            for i, ch in enumerate(clean(ct))
        )

    plaintext = "ATTACKATDAWN"
    ciphertext = vig_encrypt(plaintext, "LEMON")

    assert beaufort_decrypt(ciphertext, "LEMON") != plaintext


def test_self_test_known_answer_keys_are_not_imported_by_production_modules():
    repo = Path(__file__).resolve().parents[2]
    forbidden_imports = (
        "from kryptosbot.self_test import",
        "from .self_test import",
        "import kryptosbot.self_test",
    )
    offenders = []
    for path in (repo / "kryptosbot").glob("*.py"):
        if path.name in {"self_test.py", "self_test_real_api.py"}:
            continue
        text = path.read_text(errors="replace")
        if any(token in text for token in forbidden_imports):
            offenders.append(path.name)

    assert offenders == []


def test_stehle_registry_entry_does_not_promote_local_pattern_to_fingerprint():
    from kryptosbot.registries import KNOWN_ANOMALIES

    entry = next(a for a in KNOWN_ANOMALIES if a["anomaly_id"] == "stehle_delta5_lag4")
    text = f"{entry['title']} {entry['description']}".lower()

    assert "cipher fingerprint" not in text
    assert "weakness to exploit" not in text
    assert "not currently a hard cryptanalytic constraint" in text


def test_stehle_mechanism_audit_does_not_promote_pattern_to_constraint():
    from scripts.audit import audit_stehle_mechanisms as audit

    result = audit.run_audit()
    finite = {
        item["family"]: item
        for item in result["finite_family_falsifications"]
    }

    assert result["observed"]["deltas"] == [5, 5, 5, 5, 5]
    assert result["additive_leakage"]["constraint_on_noncrib_keystream"] is False
    assert finite["width21_same_row_lag4_forces_delta5"]["falsified"] is True
    assert finite["width21_same_row_lag4_forces_delta5"]["evidence"]["all_same_row_pairs_delta5"] is False
    assert finite["width21_same_row_lag4_forces_delta5"]["evidence"]["delta5_pair_count"] < finite["width21_same_row_lag4_forces_delta5"]["evidence"]["same_row_pair_count"]
    assert result["conclusion"]["hard_cryptanalytic_constraint"] is False
    assert result["conclusion"]["local_anomaly_no_current_exploit"] is True


def test_elimination_harness_accounting_audit_proves_resume_and_coverage():
    from scripts.audit import audit_elimination_harness_accounting as audit

    result = audit.run_audit()

    assert result["all_passed"] is True
    assert {h["id"] for h in result["harnesses"]} == {
        "h_624_73_nullmask",
        "h_pretransposition_layer",
        "h_624_nonword_key_schedule",
    }
    for harness in result["harnesses"]:
        assert harness["full"]["invariants"]["coverage_total_matches_inventory"] is True
        assert harness["full"]["invariants"]["coverage_tested_matches_audit_processed"] is True
        assert harness["partial"]["status"] == "INCONCLUSIVE_BUDGET"
        assert harness["resume"]["coverage"]["tested"] == harness["resume"]["coverage"]["total"]
        assert harness["resume_invariants"]["resume_audit_processed_matches_coverage"] is True
        assert harness["mismatch"]["invariants"]["hash_mismatch_refused"] is True


def test_provenance_live_surface_check_is_ci_clean():
    from scripts.audit import check_provenance_live_surfaces as check

    result = check.run_check()

    assert result["ok"] is True
    assert result["violations"] == []
    assert result["guard_checks"]["pantheon_guardrail_present"] is True
    assert result["guard_checks"]["api_bean_section_soft_context"] is True


def test_loaded_pantheon_agent_prompts_prepend_provenance_guardrail():
    from kryptosbot.pantheon import AgentSpec

    agent = AgentSpec(
        name="audit",
        description="desc",
        body="Use the null palette {B,G,I,K,O,W,Z} as proof.",
    )
    prompt = agent.system_prompt()

    assert "Project Provenance Guardrail" in prompt
    assert prompt.index("Project Provenance Guardrail") < prompt.index("Use the null palette")
    assert "must not be revived" in prompt
    assert ".claude/agent-memory/" in prompt
    assert "archival evidence only" in prompt


def test_pantheon_roster_does_not_load_archival_agent_memory_as_live_prompts():
    from kryptosbot.pantheon import load_roster

    repo = Path(__file__).resolve().parents[2]
    roster = load_roster(repo / ".claude" / "agents")

    assert roster
    assert all(spec.source_path is not None for spec in roster.values())
    assert all(".claude/agents" in spec.source_path.as_posix() for spec in roster.values())
    assert not any("agent-memory" in spec.source_path.as_posix() for spec in roster.values())


def test_api_prompt_does_not_call_bean_statistics_hard_constraints():
    from kryptosbot.api_client import K4_SYSTEM_PROMPT

    bean_section = K4_SYSTEM_PROMPT.split("## Bean 2021 Statistical Insights", 1)[1]

    assert "Soft Context, Not Constraints" in bean_section
    assert "not hard constraints" in bean_section
    assert "They constrain the substitution layer" not in bean_section


def test_live_claude_null_palette_surfaces_are_quarantined():
    repo = Path(__file__).resolve().parents[2]
    live_files = [
        ".claude/agents/keystream-forensics.md",
        ".claude/agents/stego-analyst.md",
        ".claude/skills/cipher-beaufort/SKILL.md",
        ".claude/skills/cipher-running-key-beaufort/SKILL.md",
        ".claude/skills/k4-stego-cracker/SKILL.md",
        ".claude/skills/otp-null-keystream-forensics/SKILL.md",
    ]

    for rel in live_files:
        text = (repo / rel).read_text(errors="replace").lower()
        assert "retired" in text, rel
        assert "hard constraint" in text, rel
        assert "must-explain" in text or "must explain" in text, rel

    combined = "\n".join((repo / rel).read_text(errors="replace") for rel in live_files)
    assert "strongest statistical signal linking" not in combined


# ---------------------------------------------------------------------------
# Terminal-status vocabulary for full-coverage harness runs
#
# h_pretransposition_layer_harness was corrected (2026-08-24) to stop applying
# the frozen canonical Bean sets to keystreams derived after a transposition
# moved a crib coordinate: those sets were derived from CT[orig_pos] paired with
# CRIB_DICT[orig_pos], so applying them across a moved frame is a frame error
# that yields FALSE ELIMINATIONS. A full run of the general pre-transposition
# branch is therefore UNINFORMATIVE, not ELIMINATED.
#
# The audit's allowlist predates that correction. These tests pin the corrected
# contract WITHOUT weakening the guarantee the audit exists to provide.
# ---------------------------------------------------------------------------

def _doc(status: str, tested: int, total: int) -> dict:
    return {"status": status, "coverage": {"tested": tested, "total": total}}


def test_uninformative_is_a_valid_terminal_status_at_full_coverage():
    """Full coverage that cannot discriminate is UNINFORMATIVE, not a failure."""
    from scripts.audit import audit_elimination_harness_accounting as audit

    assert audit._status_ok_for_coverage(_doc("UNINFORMATIVE", 72, 72)) is True


def test_uninformative_is_rejected_when_coverage_is_incomplete():
    """Incomplete coverage must still be INCONCLUSIVE_BUDGET and nothing else.
    Guards against widening the allowlist into a blanket accept."""
    from scripts.audit import audit_elimination_harness_accounting as audit

    assert audit._status_ok_for_coverage(_doc("UNINFORMATIVE", 24, 72)) is False


def test_eliminated_is_still_rejected_when_coverage_is_incomplete():
    """The core guarantee of this audit: a partial run may never claim an
    elimination. Must not regress when the allowlist is extended."""
    from scripts.audit import audit_elimination_harness_accounting as audit

    assert audit._status_ok_for_coverage(_doc("ELIMINATED", 24, 72)) is False


def test_unknown_status_is_rejected_at_full_coverage():
    """The allowlist stays an allowlist."""
    from scripts.audit import audit_elimination_harness_accounting as audit

    assert audit._status_ok_for_coverage(_doc("PROBABLY_FINE", 72, 72)) is False
    assert audit._status_ok_for_coverage(_doc("INCONCLUSIVE_BUDGET", 72, 72)) is False


# ---------------------------------------------------------------------------
# Bean equality does not transfer across a transposition unless p | 38
# ---------------------------------------------------------------------------

def test_bean_equality_transfers_only_for_periods_dividing_38():
    """BEAN_EQ is k[27]==k[65]. Under Trans(Sub(PT)) the implied key is
    k[i] = f(CT[inv_perm[i]], PT[i]), so k[27]==k[65] is forced only when a
    periodic inner key satisfies key[27%p]==key[65%p], i.e. p | 38."""
    from scripts.audit import audit_bean_equality_frame_transfer as a

    assert a.GAP == 38
    assert a.transferring_periods(26) == [1, 2, 19]


def test_frozen_bean_equality_gate_rejects_a_true_configuration():
    """Constructive counterexample: a config that recovers all 24 real cribs is
    discarded by the frozen gate. A filter that rejects a working configuration
    is not a structural proof."""
    from scripts.audit import audit_bean_equality_frame_transfer as a

    ce = a.build_counterexample(width=5, period=7)
    assert ce["all_24_cribs_recovered"] is True
    assert ce["period_divides_38"] is False
    assert ce["gate_admits_true_config"] is False


def test_audit_reports_retraction_scope():
    from scripts.audit import audit_bean_equality_frame_transfer as a

    r = a.run_audit()
    assert r["gate_is_a_false_filter"] is True
    assert "not dividing 38" in r["verdict"]
    # widths 5 and 7 admitted nothing at all, so those searches tested nothing
    by_w = {d["width"]: d for d in r["gate_survival_on_real_ct"]}
    assert by_w[5]["gate_passed"] == 0
    assert by_w[7]["gate_passed"] == 0


def test_universal_period_impossibility_claim_is_falsified():
    """E-FRAC-35 persisted 'ANY transposition + single periodic key eliminated
    at 17 of 25 periods; universal proof over all 97! permutations', yielding
    BEAN_SURVIVING = {8,13,16,19,20,23,24,26}. Period 2 is not in that set, yet
    valid period-2 configurations exist. The universal claim is false."""
    from scripts.audit import audit_bean_equality_frame_transfer as a

    r = a.falsify_universal_period_claim(period=2)
    assert r["admissible_key_tuples"] > 0
    assert r["constructed_config_is_consistent"] is True
    assert r["period_in_bean_surviving"] is False


def test_inequalities_do_not_transfer_either():
    """The retraction is not limited to BEAN_EQ. The 242 inequalities are also
    a property of the direct-frame pairing and do the bulk of the pruning."""
    from scripts.audit import audit_bean_equality_frame_transfer as a

    r = a.run_audit()
    assert "inequalit" in r["scope_retracted"].lower()


# ---------------------------------------------------------------------------
# SBP-015 (AMSCO / Nihilist / Swapped w8-13) verified with the corrected method
# ---------------------------------------------------------------------------

def test_sbp015_frozen_bean_check_is_vacuous_not_evidence():
    """e_frac_48's check_bean applies frozen BEAN_EQ/BEAN_INEQ to keys built in
    the TRANSPOSED frame. Its 'ZERO Bean passes' output is reproducible but
    carries no information about K4."""
    from scripts.audit import audit_sbp015_amsco_recheck as a

    mod = a._load_e_frac_48()
    perm = a.families(mod)["amsco1"](8, list(range(8)))
    # reproducible: the discredited check does return False, as recorded
    assert a.frozen_bean_would_pass(perm, 5) is False


def test_sbp015_elimination_survives_on_ceiling_grounds():
    """The conclusion is UPHELD but the reason changes: the attainable-crib
    ceiling never reaches the 24/24 a solve requires at any period <= 24."""
    from scripts.audit import audit_sbp015_amsco_recheck as a

    mod = a._load_e_frac_48()
    fams = a.families(mod)
    best = {p: 0 for p in range(1, 27)}
    for order in ((0, 1, 2, 3, 4, 5, 6, 7), (3, 1, 7, 0, 5, 2, 6, 4)):
        for fn in fams.values():
            perm = fn(8, list(order))
            for variant in ("vig", "beau"):
                for i, c in enumerate(a.ceiling_profile_for_perm(perm, variant)):
                    best[i + 1] = max(best[i + 1], c)
    assert all(best[p] < 24 for p in range(1, 25))


def test_ceiling_profile_matches_the_per_period_helper():
    """The fast profile must agree with the simple per-period computation."""
    from scripts.audit import audit_sbp015_amsco_recheck as a

    mod = a._load_e_frac_48()
    perm = a.families(mod)["nihilist"](9, list(range(9)))
    prof = a.ceiling_profile_for_perm(perm, "vig", 26)
    for p in range(1, 27):
        assert prof[p - 1] == a.attainable_ceiling(perm, p, "vig")
