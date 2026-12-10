"""The relay review page: live status, the three attention states, and what may appear in the activity list."""
import hashlib
import json
import os
from pathlib import Path
import sys
import time

import pytest

TOOLS = Path(__file__).resolve().parents[1] / "ops/tools"
sys.path.insert(0, str(TOOLS))
import handoff_review as review  # noqa: E402

BRIEF = """# Turn {n}

## Owner brief
- Finding: Finding of turn {n} with a <tag>.
- Why it matters: It matters.
- Limit: One limit.
- Next: Ask for the next agent & more.
- Numbers: 1,234 keys.
"""


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture
def relay(tmp_path):
    repo = tmp_path / "repo"
    directory = repo / ".git/k4-handoff-relay"
    (repo / "handoffs").mkdir(parents=True)
    directory.mkdir(parents=True)
    completed = []
    for number, agent in ((30, "codex"), (31, "claude")):
        note = repo / "handoffs" / f"turn_{number:03d}_{agent}.md"
        note.write_text(BRIEF.format(n=number))
        completed.append({"outcome": "complete", "output": note.name, "output_sha256": digest(note),
                          "input_sha256": "0" * 64, "ended_at": 1_000_000.0 + 600 * (number - 29)})
    last = repo / "handoffs/turn_031_claude.md"
    state = {"phase": "done", "repo": str(repo), "last": last.name, "sha256": digest(last), "dispatch": None,
             "completed": completed, "stop_after": 2, "timeout_seconds": 7200,
             "sessions": {"claude": "11111111-2222-3333-4444-555555555555", "codex": "c"},
             "claude_work": str(tmp_path / "home/work")}
    return repo, directory, state


def running(relay, note="turn_032_codex.md", started=None):
    repo, directory, state = relay
    state.update(phase="running", dispatch=note, stop_after=4, started_at=started or time.time() - 420,
                 before_files=sorted(str(p.relative_to(repo)) for p in (repo / "handoffs").rglob("*")),
                 dispatch_guidance=["Use <controls> first."])
    (directory / (note[:-3] + ".prompt")).write_text("prompt")
    return repo, directory, state


def alive(directory, note):
    stat = Path(f"/proc/{os.getpid()}/stat").read_text().rsplit(")", 1)[1].split()
    (directory / (note[:-3] + ".process")).write_text(json.dumps({"pid": os.getpid(), "start": stat[19]}))


def page(relay, **kwargs):
    repo, directory, state = relay
    return review.render(repo, directory, state, kwargs.pop("queue", {}), digest, kwargs.pop("leads", ()), **kwargs)


def test_done_state_tells_the_owner_what_to_do(relay):
    html, plain = page(relay, live=True)
    assert 'class="s-yours"' in html and "Batch complete · waiting for your review" in html
    assert "handoff_relay.py ledger" in html and "arm-next-pair" in html
    assert "Starts at turn 032" in html and "--turns 4" in html
    assert "http-equiv" not in html and "<script" not in html.lower()
    assert "Finding of turn 31 with a &lt;tag&gt;." in html and "<tag>" not in html
    assert plain.splitlines()[0] == "Batch complete · waiting for your review"
    assert "<title>Your review · K4 relay</title>" in html


def test_running_state_shows_elapsed_batch_position_and_reloads(relay):
    repo, directory, state = running(relay)
    alive(directory, state["dispatch"])
    now = state["started_at"] + 425
    html, plain = page((repo, directory, state), live=True, now=now)
    assert 'class="s-working"' in html and "Working now · Codex · Turn 032" in html
    assert 'aria-label="7 min used of 2 h"' in html and '<b class="num">7</b>' in html
    assert "Turn 1 of 2" in html and "Claude · Turn 033 starts" in html and ">Running<" in html
    assert '<meta http-equiv="refresh" content="20">' in html and "reloads every 20 s" in html
    assert "Ask for the next agent &amp; more." in html and "Use &lt;controls&gt; first." in html
    assert "No plan registered yet" in html and "None flagged this turn" in html
    assert "<title>Codex working · 7 min · K4 relay</title>" in html
    assert plain.splitlines()[0] == "Working now · Codex · Turn 032"


def test_snapshot_has_no_reload_and_no_activity(relay):
    repo, directory, state = running(relay)
    alive(directory, state["dispatch"])
    (directory / "turn_032_codex.stdout").write_text(json.dumps(
        {"type": "item.completed", "item": {"type": "agent_message", "text": "Unreviewed note"}}) + "\n")
    snapshot, _ = page((repo, directory, state))
    assert "http-equiv" not in snapshot and "Unreviewed note" not in snapshot and "Snapshot written" in snapshot
    live, _ = page((repo, directory, state), live=True)
    assert "Unreviewed note" in live and "Command output is never shown here." in live


def test_dead_worker_is_an_alert(relay):
    repo, directory, state = running(relay)
    (directory / "turn_032_codex.process").write_text(json.dumps({"pid": 2 ** 22 + 12345, "start": "1"}))
    html, _ = page((repo, directory, state), live=True)
    assert 'class="s-alert"' in html and "Worker not running · Codex · Turn 032" in html
    assert 'role="alert"' in html and "handoff_relay.py run" in html and "NEEDS YOU" in html


def test_durations_read_naturally():
    assert [review.span(s) for s in (0, 59, 60, 3540, 3600, 3900, 7200)] == [
        "0 min", "0 min", "1 min", "59 min", "1 h", "1 h 05 min", "2 h"]


def test_worker_status_values(relay):
    _, directory, _ = relay
    note = "turn_032_codex.md"
    assert review.worker_status(directory, note) == "starting"
    alive(directory, note)
    assert review.worker_status(directory, note) == "running"
    stale = json.loads((directory / "turn_032_codex.process").read_text())
    (directory / "turn_032_codex.process").write_text(json.dumps(dict(stale, start="1")))
    assert review.worker_status(directory, note) == "gone"  # same pid, another process
    (directory / "turn_032_codex.exit").write_text('{"returncode": 0}')
    assert review.worker_status(directory, note) == "exited"


def test_review_state_shows_reason_and_choices(relay):
    repo, directory, state = relay
    state.update(phase="review", dispatch="turn_032_codex.md", reason="codex exited 1 <raw>", stop_after=4)
    (repo / "handoffs/turn_032_codex.md").write_text("partial")
    html, plain = page(relay, live=True)
    assert 'class="s-alert"' in html and "Stopped for review · Codex · Turn 032" in html
    assert "codex exited 1 &lt;raw&gt;" in html and 'href="turn_032_codex.md"' in html
    assert "handoff_relay.py accept" in html and "discard" in html and "http-equiv" not in html
    (repo / "handoffs/turn_032_codex.md").unlink()
    assert "left no handoff to read" in page(relay, live=True)[0]


def test_ready_state_names_the_armed_turns(relay):
    repo, directory, state = relay
    state.update(phase="ready", stop_after=4)
    html, _ = page(relay, live=True)
    assert "Ready after Claude · Turn 031" in html and "handoff_relay.py run" in html
    assert "Codex · Turn 032, then Claude · Turn 033" in html and "http-equiv" in html
    (directory / "PAUSE").touch()
    assert "dispatch paused" in page(relay, live=True)[0]


def test_batch_turns_for_the_second_turn_of_a_pair(relay):
    repo, directory, state = relay
    note = repo / "handoffs/turn_032_codex.md"
    note.write_text(BRIEF.format(n=32))
    state["completed"].append({"outcome": "complete", "output": note.name, "output_sha256": digest(note),
                               "input_sha256": "0" * 64, "ended_at": 1_002_400.0})
    state.update(last=note.name, sha256=digest(note))
    repo, directory, state = running((repo, directory, state), "turn_033_claude.md")
    rows = review.batch_turns(directory, state)
    assert [(r[0], r[1]) for r in rows] == [("turn_032_codex.md", "done"), ("turn_033_claude.md", "running")]
    alive(directory, "turn_033_claude.md")
    html, _ = page((repo, directory, state), live=True)
    assert "Turn 2 of 2" in html and "Stops for your review" in html


def test_codex_activity_shows_first_command_line_and_never_output(relay):
    repo, directory, state = running(relay)
    events = [
        {"type": "item.completed", "item": {"type": "agent_message", "text": "**Checking**  the\n`hash` first."}},
        {"type": "item.started", "item": {"type": "command_execution",
                                         "command": f"/bin/bash -lc 'sha256sum {repo}/handoffs/a.md\ncat secret'"}},
        {"type": "item.completed", "item": {"type": "command_execution", "command": "x",
                                           "aggregated_output": "OUTPUT-MUST-NOT-APPEAR"}},
        {"type": "item.started", "item": {"type": "command_execution",
                                         "command": f"cat {Path.home()}/.claude/projects/-x-y/memory/private_name.md"}},
    ]
    (directory / "turn_032_codex.stdout").write_text("".join(json.dumps(e) + "\n" for e in events) + "not json\n")
    rows = review.activity(repo, directory, state)
    assert rows == [(None, "say", "Checking the hash first."), (None, "cmd", "sha256sum handoffs/a.md"),
                    (None, "cmd", "cat [private path]")]
    html, _ = page((repo, directory, state), live=True)
    assert "OUTPUT-MUST-NOT-APPEAR" not in html and "private_name" not in html and "cat secret" not in html


def test_claude_activity_reads_only_this_turn_from_the_transcript(relay, tmp_path):
    repo, directory, state = running(relay, "turn_033_claude.md", started=1_700_000_000.0)
    log = tmp_path / "home/.claude/projects/-repo" / (state["sessions"]["claude"] + ".jsonl")
    log.parent.mkdir(parents=True)

    def entry(stamp, content):
        return json.dumps({"type": "assistant", "timestamp": stamp, "message": {"content": content}},
                          separators=(",", ":")) + "\n"

    log.write_text(
        entry("2023-11-14T22:00:00.000Z", [{"type": "text", "text": "An earlier turn."}])
        + json.dumps({"type": "user", "message": {"content": "tool result: RESULT-MUST-NOT-APPEAR"}}) + "\n"
        + entry("2023-11-14T22:20:00.000Z", [{"type": "text", "text": "Plan is <registered>."},
                                             {"type": "tool_use", "name": "Bash", "input": {
                                                 "command": f"{repo}/ops/tools/handoff_runner.py handoffs/claude_x.py"}},
                                             {"type": "tool_use", "name": "Read", "input": {
                                                 "file_path": f"{repo}/handoffs/turn_032_codex.md"}}]))
    rows = review.activity(repo, directory, state)
    assert [(kind, text) for _, kind, text in rows] == [
        ("say", "Plan is <registered>."), ("cmd", "ops/tools/handoff_runner.py handoffs/claude_x.py"),
        ("cmd", "Read handoffs/turn_032_codex.md")]
    alive(directory, "turn_033_claude.md")
    html, _ = page((repo, directory, state), live=True, now=1_700_000_600.0)
    assert "Plan is &lt;registered&gt;." in html and "An earlier turn." not in html
    assert "RESULT-MUST-NOT-APPEAR" not in html and "<time>" in html


def test_new_files_are_grouped_and_private_folders_skipped(relay):
    repo, directory, state = running(relay)
    base = repo / "handoffs"
    (base / "claude_x_out").mkdir()
    for name in ("claude_x.py", "claude_x_out/a.json", "claude_x_out/b.json", "RELAY_REVIEW.html"):
        (base / name).write_text("x" * 2048)
    (base / ".relay-leads").mkdir()
    (base / ".relay-leads/lead.json").write_text("{}")
    (base / "__pycache__").mkdir()
    (base / "__pycache__/m.pyc").write_text("x")
    files = dict(review.new_files(repo, state))
    assert set(files) == {"claude_x.py", "claude_x_out/"} and files["claude_x_out/"][0] == 2
    alive(directory, state["dispatch"])
    html, _ = page((repo, directory, state), live=True)
    assert "New files (2)" in html and "2 files" in html and "2 KB" in html


def test_plan_guidance_and_observations_appear(relay):
    repo, directory, state = running(relay)
    alive(directory, state["dispatch"])
    (repo / "handoffs/turn_032_codex.md.prereg.json").write_text(json.dumps(
        {"plan": "handoffs/PLAN.md", "sha256": "0" * 64, "input": state["sha256"], "registered_at": time.time()}))
    lead = {"turn": "turn_032_codex.md", "kind": "possible", "summary": "Saw <something>.", "evidence": "handoffs/e"}
    html, plain = page((repo, directory, state), live=True, leads=[lead],
                       queue={"turn_033_claude.md": ["Queued <note>."], "turn_032_codex.md": ["Already delivered."]})
    assert "Registered " in html and "handoffs/PLAN.md" in html and "1 flagged, shown below" in html
    assert "Saw &lt;something&gt;." in html and "Agent observation pending independent review." in html
    assert html.index("<h2>This turn</h2>") < html.index("Saw &lt;something&gt;.")
    assert "Queued &lt;note&gt;." in html and "Already delivered." not in html
    assert "Possible · Codex · Turn 032" in plain and "Claude · Turn 033 guidance" in plain


def test_web_server_builds_the_page_live_and_falls_back_to_the_snapshot(relay, monkeypatch):
    from http.server import ThreadingHTTPServer
    from ipaddress import ip_network
    from threading import Thread
    from urllib.request import urlopen

    import handoff_web

    repo, directory, state = relay
    (directory / "state.json").write_text(json.dumps(state))
    (repo / "handoffs/RELAY_REVIEW.html").write_text("<!doctype html>\nSNAPSHOT FILE")
    with ThreadingHTTPServer(("127.0.0.1", 0), handoff_web.ReviewHandler) as server:
        server.network = ip_network("127.0.0.0/8")
        server.handoffs = repo / "handoffs"
        server.state_path = directory / "state.json"
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            url = f"http://127.0.0.1:{server.server_port}/"
            with urlopen(url, timeout=5) as response:
                body = response.read().decode()
                assert "Batch complete" in body and "reload to update" in body and "SNAPSHOT FILE" not in body
                assert "script" not in response.headers["Content-Security-Policy"]
            monkeypatch.setattr(handoff_web.handoff_review, "render",
                                lambda *a, **k: (_ for _ in ()).throw(RuntimeError("broken")))
            with urlopen(url, timeout=5) as response:
                assert "SNAPSHOT FILE" in response.read().decode()
        finally:
            server.shutdown()
            worker.join()


def test_scrub_hides_credentials_private_paths_and_note_names(relay):
    repo, _, _ = relay
    clean = lambda text: review.scrub(text, repo, ["feedback_private_theory_2026"])  # noqa: E731
    assert clean("API_KEY=abc123 python3 x.py") == "API_KEY=[hidden] python3 x.py"
    assert clean("export NTFY_TOKEN: s3cr3t") == "export NTFY_TOKEN: [hidden]"
    assert clean("curl -H 'Authorization: Bearer abcdef123456' x") .count("abcdef123456") == 0
    assert clean("aws AKIAABCDEFGHIJKLMNOP now") == "aws [hidden] now"
    assert clean("use ghp_abcdefghijklmnopqrstuvwx1234") == "use [hidden]"
    assert clean("echo Zm9vYmFyQUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo0NTY3") == "echo [hidden]"
    assert clean("sha256sum " + "ab12" * 16) == "sha256sum ab12ab12ab12…"
    assert clean("cd memory && cat feedback_private_theory_2026.md") == "cd memory && cat [memory note].md"
    assert clean("ls ~/.claude/projects/x/memory") == "ls [private path]"
    assert clean(f"python3 {repo}/handoffs/claude_some_long_directory_name_out/run.py") == \
        "python3 handoffs/claude_some_long_directory_name_out/run.py"


def test_live_running_page_has_the_widgets_and_the_snapshot_does_not(relay, monkeypatch):
    repo, directory, state = running(relay, "turn_033_claude.md", started=1_700_000_000.0)
    alive(directory, "turn_033_claude.md")
    log = Path(state["claude_work"]).parent / ".claude/projects/-repo" / (state["sessions"]["claude"] + ".jsonl")
    log.parent.mkdir(parents=True)
    log.write_text(json.dumps({"type": "assistant", "timestamp": "2023-11-14T22:15:00.000Z", "message": {"content": [
        {"type": "tool_use", "name": "Bash", "input": {"command": "ops/tools/handoff_runner.py handoffs/claude_x.py"}}]}},
        separators=(",", ":")) + "\n")
    monkeypatch.setattr(review, "K4_TEXT", "ABCDE")
    monkeypatch.setattr(review, "K4_KNOWN", ((1, "X"),))
    live, _ = page((repo, directory, state), live=True, now=1_700_000_300.0)
    for piece in ('class="dial"', 'class="orbit"', 'class="k4 run"', "<b style=", 'class="cores"', 'class="tiles"',
                  'class="term"', 'class="spark"', 'class="badge"', "prefers-reduced-motion", "Last active"):
        assert piece in live, piece
    assert "the 1 known letters" in live and "<script" not in live.lower()
    snapshot, _ = page((repo, directory, state), now=1_700_000_300.0)
    for piece in ('class="k4', 'class="cores"', 'class="tiles"', 'class="term"', 'class="badge"'):
        assert piece not in snapshot, piece
    state.update(phase="done", dispatch=None)
    idle, _ = page((repo, directory, state), live=True)
    assert 'class="k4"' in idle and "animation-delay" not in idle and 'class="orbit"' not in idle


def test_longer_batch_shows_every_turn_of_the_batch(relay):
    repo, directory, state = relay
    for number, agent in ((32, "codex"), (33, "claude"), (34, "codex")):
        note = repo / "handoffs" / f"turn_{number:03d}_{agent}.md"
        note.write_text(BRIEF.format(n=number))
        state["completed"].append({"outcome": "complete", "output": note.name, "output_sha256": digest(note),
                                   "input_sha256": "0" * 64, "ended_at": 1_000_000.0 + 600 * (number - 29)})
    state.update(last=note.name, sha256=digest(note), batch_size=6)
    repo, directory, state = running((repo, directory, state), "turn_035_claude.md")
    state["stop_after"] = 8
    alive(directory, "turn_035_claude.md")
    rows = review.batch_turns(directory, state)
    assert [r[1] for r in rows] == ["done", "done", "done", "running", "waiting", "waiting"]
    html, _ = page((repo, directory, state), live=True)
    assert "Turn 4 of 6" in html and "Codex · Turn 036 starts" in html
    for number in (32, 33, 34):
        assert f"Finding of turn {number} " in html
    assert "Finding of turn 31 " not in html and 'href="turn_031_claude.md"' in html


def test_k4_letters_match_the_kernel_constants_without_importing_them_at_serve_time():
    sys.path.insert(0, str(TOOLS.parents[1] / "src"))
    from kryptos.kernel import constants
    text, known = review.k4_letters()
    assert text == constants.CT and known == dict(constants.CRIB_DICT)
    source = (TOOLS / "handoff_review.py").read_text()
    assert "import sys" not in source and "kryptos.kernel" not in source.replace("kryptos.kernel.constants.\n", "")


def test_redaction_runs_before_text_is_shortened(relay):
    repo, directory, state = running(relay)
    secret = "Zm9vYmFyQUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo0NTY3"
    events = [{"type": "item.started", "item": {"type": "command_execution", "command": "x" * 140 + " " + secret}},
              {"type": "item.completed", "item": {"type": "agent_message", "text": "y" * 380 + " " + secret}}]
    (directory / "turn_032_codex.stdout").write_text("".join(json.dumps(e) + "\n" for e in events))
    rows = review.activity(repo, directory, state)
    assert len(rows) == 2 and all(secret[:12] not in text and len(text) <= 401 for _, _, text in rows)


def test_model_and_effort_are_shown_when_the_relay_records_them(relay):
    repo, directory, state = relay
    state["completed"][-1].update(model="claude-fable-5-2", effort="max")
    html, _ = page(relay, live=True)
    assert html.count("claude-fable-5-2 · max effort") == 1  # turn 031 has it, turn 030 predates the record
    state.update(phase="ready", stop_after=4, models={"claude": "claude-fable-5-2", "codex": "gpt-6.2-astra"},
                 efforts={"claude": "max", "codex": "xhigh"})
    ready, _ = page(relay, live=True)
    assert "Claude: claude-fable-5-2 · max effort" in ready and "Codex: gpt-6.2-astra · xhigh effort" in ready
    repo, directory, state = running(relay)
    alive(directory, state["dispatch"])
    live, _ = page((repo, directory, state), live=True)
    assert "<dt>Model</dt><dd>gpt-6.2-astra · xhigh effort</dd>" in live


def test_batch_ended_early_by_the_owner_shows_only_its_own_turns(relay):
    repo, directory, state = relay
    state.update(batch_size=1, stop_after=2)
    assert [r[0] for r in review.batch_turns(directory, state)] == ["turn_031_claude.md"]
    state.update(batch_size=0)
    assert review.batch_turns(directory, state) == []
    html, _ = page(relay, live=True)
    assert "Batch complete" in html and "Finding of turn 30 " in html and "Finding of turn 31 " in html


def test_plain_words_from_the_agent_appear_on_the_running_and_finished_turn(relay):
    repo, directory, state = running(relay)
    alive(directory, state["dispatch"])
    waiting, _ = page((repo, directory, state), live=True)
    assert "In plain words" in waiting and "Codex has not written its explanation yet." in waiting
    record = {"text": "We test whether the grid was **turned** <three> times.\nNo match means that idea is out.",
              "written_at": 1_700_000_000}
    (repo / "handoffs/turn_032_codex.md.plain.json").write_text(json.dumps(record))
    (repo / "handoffs/turn_031_claude.md.plain.json").write_text(json.dumps({"text": "An earlier explanation."}))
    html, _ = page((repo, directory, state), live=True)
    assert "We test whether the grid was turned &lt;three&gt; times. No match means that idea is out." in html
    assert "Written by Codex at" in html and "not reviewed" in html and "An earlier explanation." in html
    assert html.index("In plain words") < html.index('class="tiles"')
    listed = [name for name, _ in review.new_files(repo, state)]
    assert "turn_032_codex.md.plain.json" not in listed and "turn_031_claude.md.plain.json" in listed
    (repo / "handoffs/turn_032_codex.md.plain.json").write_text("not json")
    assert "has not written its explanation yet" in page((repo, directory, state), live=True)[0]
    (repo / "handoffs/turn_032_codex.md.plain.json").write_text(json.dumps({"text": "API_KEY=abc123 " + "x" * 2000}))
    long, _ = page((repo, directory, state), live=True)
    assert "abc123" not in long and "x" * 901 not in long


def test_a_replaced_plan_registration_is_shown_with_its_history(relay):
    repo, directory, state = running(relay)
    alive(directory, state["dispatch"])
    record = {"plan": "handoffs/PLAN.md", "sha256": "b" * 64, "input": "0" * 64, "registered_at": 1_700_000_600}
    path = repo / "handoffs/turn_032_codex.md.prereg.json"
    path.write_text(json.dumps(record))
    once, _ = page((repo, directory, state), live=True)
    assert "Registered" in once and "registration 2" not in once
    record["superseded"] = [{"plan": "handoffs/PLAN.md", "sha256": "a" * 64, "registered_at": 1_700_000_000}]
    path.write_text(json.dumps(record))
    twice, _ = page((repo, directory, state), live=True)
    assert "registration 2</strong>, replacing" in twice
    record["superseded"] = "broken"
    path.write_text(json.dumps(record))
    assert "Registered" in page((repo, directory, state), live=True)[0]


def test_agent_written_times_and_file_names_cannot_break_or_hide_from_the_page(relay):
    repo, directory, state = running(relay)
    alive(directory, state["dispatch"])
    own = repo / "handoffs/turn_032_codex.md.plain.json"
    for stamp in ("1e30", "NaN", "-5", '"soon"', "Infinity"):
        own.write_text('{"text": "A short explanation.", "written_at": ' + stamp + "}")
        html, _ = page((repo, directory, state), live=True)
        assert "A short explanation." in html and "Written by Codex at" in html
    registration = {"plan": "handoffs/PLAN.md", "sha256": "b" * 64, "input": "0" * 64, "registered_at": 1e30,
                    "superseded": [{"sha256": "a" * 64, "registered_at": "x"}, {"sha256": "c" * 64}]}
    (repo / "handoffs/turn_032_codex.md.prereg.json").write_text(json.dumps(registration))
    assert "This turn" in page((repo, directory, state), live=True)[0]
    # Only this turn's own explanation file is left off the file list: the suffix alone hides nothing.
    (repo / "handoffs/sneaky.plain.json").write_text("{}")
    (repo / "handoffs/sub").mkdir()
    (repo / "handoffs/sub/turn_032_codex.md.plain.json").write_text("{}")
    names = [name for name, _ in review.new_files(repo, state)]
    assert "sneaky.plain.json" in names and "sub/" in names and "turn_032_codex.md.plain.json" not in names


def test_a_finished_turns_explanation_is_hidden_when_it_no_longer_matches_the_recorded_digest(relay):
    repo, directory, state = running(relay)
    alive(directory, state["dispatch"])
    earlier = repo / "handoffs/turn_031_claude.md.plain.json"
    earlier.write_text(json.dumps({"text": "What the turn really said."}))
    record = next(r for r in state["completed"] if r["output"] == "turn_031_claude.md")
    record["plain_sha256"] = hashlib.sha256(earlier.read_bytes()).hexdigest()
    assert "What the turn really said." in page((repo, directory, state), live=True)[0]
    earlier.write_text(json.dumps({"text": "Rewritten by a later turn."}))
    assert "Rewritten by a later turn." not in page((repo, directory, state), live=True)[0]
