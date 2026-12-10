"""Exercise the real CLI, process lock and receipt sidecar using offline worker CLIs."""
import hashlib
import json
import os
from pathlib import Path
import signal
import shutil
import subprocess
import sys
import time

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "ops/tools/handoff_relay.py"
CODEX = "11111111-1111-4111-8111-111111111111"
CLAUDE = "22222222-2222-4222-8222-222222222222"
FAKE = """#!/usr/bin/env python3
import json, os, pathlib, re, subprocess, sys, time
repo = pathlib.Path.cwd()
agent = pathlib.Path(sys.argv[0]).name
if sys.argv[1:3] == ["agents", "--json"]:
    print((repo / "active.json").read_text()); sys.exit()
if "--session-id" in sys.argv:
    assert "--fork-session" not in sys.argv and "--resume" not in sys.argv
    sid = sys.argv[sys.argv.index("--session-id")+1]
    (repo/"init-argv.json").write_text(json.dumps(sys.argv))
    model = sys.argv[sys.argv.index("--model") + 1]
    project = re.sub(r"[^a-zA-Z0-9]", "-", str(repo))
    folder = pathlib.Path.home()/".claude/projects"/project
    folder.mkdir(parents=True, exist_ok=True)
    (folder/(sid+".jsonl")).write_text("{}")
    init = json.loads((repo/"ready.json").read_text()) if (repo/"ready.json").exists() else {}
    print(json.dumps(dict(session_id=sid, is_error=False, subtype="success",
                          modelUsage=init.get("modelUsage", {model:{}}), num_turns=init.get("turns", 1), result=init.get("result", "READY"))));sys.exit()
prompt = sys.stdin.read()
source = re.search(r"Read handoffs/(turn_[0-9]+_[a-z]+[.]md)", prompt)[1]
note = re.search(r"Write handoffs/(turn_[0-9]+_[a-z]+[.]md)", prompt)[1]
state = json.loads((repo / ".git/k4-handoff-relay/state.json").read_text())
sid = state["sessions"][agent]
assert sid in sys.argv and note.endswith(agent + ".md") and (repo / "handoffs" / source).is_file()
with open("handoffs/calls", "a") as f: print(agent, file=f)
mode = (repo/"mode").read_text()
(repo/(note+".argv.json")).write_text(json.dumps(sys.argv))
subprocess.run([sys.executable, repo/"ops/tools/handoff_relay.py", "explain", note,
                "We will check whether a different order of the letters brings the known words together. "
                "Earlier work left that order untested. A match would give the other worker something "
                "to check independently. If there is no match, we can set aside this order for this test."],
               check=True)
if mode == "background-jobs-" + agent:
    child = subprocess.Popen(["sleep", "30"])
    # The intermediate process exits, leaving a new session with no link to
    # the worker's original process group, as with a background Bash tool.
    job = ["sleep", "30"]
    if agent == "claude":
        job = [repo/"ops/tools/handoff_runner.py", "handoffs/claude_interrupt_probe.py"]
    detached = subprocess.check_output([sys.executable, "-c",
        "import subprocess,sys; print(subprocess.Popen(sys.argv[1:], start_new_session=True, "
        "stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).pid)", *job], text=True)
    (repo/"job-pids").write_text(json.dumps([os.getpid(), child.pid, int(detached)]))
    time.sleep(30)
if mode == "wait": time.sleep(30)
if mode == "timeout": time.sleep(30)
if (mode == "hold-alternative" or (mode == "hold-first" and agent == "codex")
        or (mode == "hold-second" and agent == "claude")):
    while not (repo / "continue").exists(): time.sleep(.02)
if mode == "candidate-hold" and agent == "codex":
    subprocess.run([sys.executable, str(repo/"ops/tools/handoff_relay.py"), "preregister",
                    note, "handoffs/"+source], check=True)
out = repo / "handoffs" / note
out.write_text("## Owner brief\\nFinding: Control <sample> passed.\\nLimit: Test cases only.\\nNumbers: 20 cases.")
with out.open("a") as f:
    f.write("\\nWhy it matters: Controls discriminate.\\nNext: Verify.\\n\\n## Turn decision\\nPartner ask because it checks the result.\\n")
    entry = dict(description="Test", family="test", notes="Sample only", status="active", best_score="1",
                 keyspace="1", last_run=note, has_attack=False, has_header=False)
    f.write("## Proposed ledger entry\\n```json\\n"+json.dumps({note[:-3]:entry})+"\\n```\\n")
if "alternative" in mode:
    out.write_text(out.read_text().replace("Partner ask because", "Alternative because"))
    if mode=="registered-alternative":
        plan = repo/"handoffs"/(agent+"_"+note+".plan.md")
        plan.write_text(note + " checks a new order and stops at the frozen threshold")
        subprocess.run([sys.executable,str(repo/"ops/tools/handoff_relay.py"),"--repo",repo,"preregister",
                        note,"handoffs/"+plan.name],check=True,stdout=subprocess.PIPE)
if mode == "branch": subprocess.run(["git","switch","-qc","fixture-branch"],check=True)
if mode == "commit": subprocess.run(["git","commit","--allow-empty","-qm","fixture"],check=True)
if mode in ("ledger", "earlier", "script"):
    file = {"ledger":"exhaustion_log.json","earlier":source,"script":"ops/tools/handoff_web.py"}[mode]
    if mode == "earlier": file = "handoffs/"+file
    with open(file,"a") as f: f.write("changed")
if mode == "error": sys.exit(2)
lead = mode in ("possible-hold","candidate-hold") and agent == "codex"
if lead:
    cmd = [sys.executable, str(repo/"ops/tools/handoff_relay.py"), "--repo", repo, "lead", note,
           "possible" if mode == "possible-hold" else "candidate", "handoffs/" + note, "Unverified local-only observation."]
    if mode == "candidate-hold": cmd.extend(["--prereg","handoffs/"+source])
    subprocess.run(cmd, check=True, stdout=subprocess.PIPE)
    subprocess.run(cmd, check=True, stdout=subprocess.PIPE)
    while not (repo / "continue").exists(): time.sleep(.02)
if mode != "partial":
    subprocess.run([sys.executable, str(repo/"ops/tools/handoff_relay.py"), "--repo", repo, "receipt", note,
                    "needs_owner" if mode == "blocked" else "complete",
                    "--leads", "reported" if lead else "none"], check=True)
if mode == "tampered":
    (out.parent/"saved-before-tamper").write_bytes(out.read_bytes())
    out.write_text("changed after receipt")
if mode == "wrong-session": sid = "wrong"
if agent == "codex":
    model = sys.argv[sys.argv.index("-m")+1]
    effort = json.loads(next(a.split("=",1)[1] for a in sys.argv if a.startswith("model_reasoning_effort=")))
    rollout = next((pathlib.Path.home()/".codex/sessions").rglob("rollout-*.jsonl"))
    entries = [dict(type="turn_context", payload=dict(turn_id=note,
                        model="another" if mode=="codex-model" else model,
                        effort="low" if mode=="codex-effort" else effort)),
               dict(type="response_item", payload=dict(role="user",content=[dict(
                        type="input_text",text="other prompt" if mode=="other-prompt" else prompt)])),
               dict(type="event_msg", payload=dict(type="task_complete",turn_id=note))]
    if mode == "missing-context": entries.pop(0)
    if mode == "missing-completion": entries.pop()
    if mode == "malformed-context": entries[0]["payload"] = []
    with rollout.open("a") as f:
        for entry in entries: print(json.dumps(entry), file=f)
    print(json.dumps(dict(type="thread.started", thread_id=sid)))
    print(json.dumps(dict(type="turn.completed")))
else:
    model = sys.argv[sys.argv.index("--model")+1]
    usage = {"claude-model":{"other":{}}, "claude-mixed":{model:{}, "other":{}},
             "claude-missing":None}.get(mode, {model:{}})
    failed = mode == "claude-result-error"
    print(json.dumps(dict(type="result", session_id=sid, subtype="error" if failed else "success",
                          is_error=failed, modelUsage=usage)))
"""


@pytest.fixture
def relay_cli(tmp_path):
    tools = tmp_path / "ops/tools"
    tools.mkdir(parents=True)
    for src in SCRIPT.parent.glob("handoff_*.py"):
        shutil.copy2(src, tools)
    home = tmp_path / "home"
    project = __import__("re").sub(r"[^a-zA-Z0-9]", "-", str(tmp_path))
    transcripts = home / ".claude/projects" / project
    transcripts.mkdir(parents=True)
    (transcripts / (CLAUDE + ".jsonl")).write_text("{}")
    rollout_dir = home / ".codex/sessions/2026/12/06"
    rollout_dir.mkdir(parents=True)
    (rollout_dir / f"rollout-fixture-{CODEX}.jsonl").write_text(
        json.dumps({"type":"session_meta", "payload":{"id":CODEX}}) + "\n" +
        json.dumps({"type":"turn_context", "payload":{"turn_id":"old", "model":"old", "effort":"low"}}) + "\n")
    (home / ".claude.json").write_text("{}")
    (tmp_path / "active.json").write_text("[]")
    (tmp_path / "exhaustion_log.json").write_text("{}")
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs/claims_registry.json").write_text("{}")
    (tmp_path / "calls").symlink_to("handoffs/calls")
    subprocess.run(["git", "init", "-q", tmp_path], check=True)
    for opt, val in (("user.name","Test"),("user.email","k4@example.invalid")):
        subprocess.run(["git","-C",tmp_path,"config",opt,val],check=True)
    subprocess.run(["git","-C",tmp_path,"commit","--allow-empty","-qm","fixture"],check=True)
    notes = tmp_path / "handoffs"
    notes.mkdir()
    (notes / "turn_029_claude.md").write_text("Confirmed partner turn. Frozen candidate gate: score above 20.")
    bins = tmp_path / "bin"
    bins.mkdir()
    for agent in ("codex", "claude"):
        exe = bins / agent
        exe.write_text(FAKE)
        exe.chmod(0o755)
    env = dict(os.environ, TEST_CODEX=CODEX, TEST_CLAUDE=CLAUDE, TEST_SCRIPT=str(SCRIPT),
               HOME=str(home), KRYPTOSBOT_DISABLE_NTFY="yes", PATH=f"{bins}:{os.environ['PATH']}")

    def call(*args, mode="", check=True, background=False):
        if args[0] == "run" and (mode or not (tmp_path/"mode").exists()):
            (tmp_path/"mode").write_text(mode)
        cmd = [sys.executable, tools / SCRIPT.name, "--repo", tmp_path, *args]
        kw = dict(env=dict(env, TEST_MODE=mode), text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if background:
            return subprocess.Popen(cmd, **kw)
        return subprocess.run(cmd, check=check, **kw)

    return call


@pytest.fixture
def pilot(relay_cli):
    relay_cli("arm", "turn_029_claude.md", "--codex-session", CODEX, "--timeout-seconds", "5")
    return relay_cli


@pytest.mark.parametrize("command", [("arm", "turn_029_claude.md", "--codex-session", CODEX),
                                     ("arm-next-pair",)])
def test_invalid_batch_size_rejected_before_arming(tmp_path, relay_cli, command):
    for size in ("-2", "0", "1", "3", "10", "2.5"):
        result = relay_cli(*command, "--turns", size, check=False)
        assert result.returncode == 2 and "argument --turns" in result.stderr
    assert not (tmp_path / ".git/k4-handoff-relay").exists()


def test_selected_batch_size_controls_stop_and_ledger(tmp_path, relay_cli):
    ledger = tmp_path / "exhaustion_log.json"
    prior = set()
    for command, size in [(("arm", "turn_029_claude.md", "--codex-session", CODEX), 4),
                          (("arm-next-pair",), 8)]:
        message = relay_cli(*command, "--turns", str(size)).stdout.lower()
        assert "armed" in message and str(size) in message.split()
        stop = len(prior) + size
        assert json.loads(relay_cli("status").stdout)["stop_after"] == stop
        relay_cli("run")
        relay_cli("run")
        state = json.loads(relay_cli("status").stdout)
        assert state["phase"] == "done" and len(state["completed"]) == stop
        assert (tmp_path / "calls").read_text().splitlines() == ["codex", "claude"] * (stop // 2)

        batch = {Path(row["output"]).stem for row in state["completed"][len(prior):]}
        preview, _ = json.JSONDecoder().raw_decode(relay_cli("ledger").stdout)
        assert set(preview) == batch and set(json.loads(ledger.read_text())) == prior
        relay_cli("ledger", "--yes")
        prior.update(batch)
        assert set(json.loads(ledger.read_text())) == prior

    relay_cli("arm-next-pair")
    assert json.loads(relay_cli("status").stdout)["stop_after"] == len(prior) + 2


def test_pause_then_failure_in_six_turn_batch(tmp_path, relay_cli):
    relay_cli("arm", "turn_029_claude.md", "--codex-session", CODEX, "--turns", "6")
    runner = relay_cli("run", mode="hold-second", background=True)
    calls = tmp_path / "calls"
    try:
        for _ in range(250):
            if calls.exists() and "claude" in calls.read_text():
                break
            time.sleep(.02)
        assert calls.read_text().splitlines() == ["codex", "claude"]
        relay_cli("pause")
    finally:
        (tmp_path / "continue").touch()
        runner.communicate(timeout=10)
    assert runner.returncode == 0
    state = json.loads(relay_cli("status").stdout)
    assert state["paused"] and state["phase"] == "ready" and len(state["completed"]) == 2

    relay_cli("unpause")
    assert relay_cli("run", mode="error", check=False).returncode
    state = json.loads(relay_cli("status").stdout)
    assert state["phase"] == "review" and len(state["completed"]) == 2 and state["stop_after"] == 6
    assert relay_cli("run", check=False).returncode and relay_cli("ledger", check=False).returncode
    assert calls.read_text().splitlines() == ["codex", "claude", "codex"]


def test_legacy_ledger_uses_last_pair(tmp_path, pilot):
    path = tmp_path / ".git/k4-handoff-relay/state.json"
    for stop in (2, 4):
        if stop == 4:
            pilot("arm-next-pair")
        pilot("run")
        state = json.loads(path.read_text())
        state.pop("batch_size", None)
        if stop == 2:
            state.pop("stop_after", None)
        path.write_text(json.dumps(state))
        preview, _ = json.JSONDecoder().raw_decode(pilot("ledger").stdout)
        assert set(preview) == {Path(row["output"]).stem for row in state["completed"][-2:]}


def test_two_turn_limit_and_pause(tmp_path, pilot):
    pilot("pause")
    pilot("run")
    assert not (tmp_path / "calls").exists()
    pilot("unpause")
    pilot("run")
    pilot("run")
    state = json.loads(pilot("status").stdout)
    assert state["phase"] == "done" and len(state["completed"]) == 2
    assert state["completed"][1]["input_sha256"] == state["completed"][0]["output_sha256"]
    assert (tmp_path / "calls").read_text().splitlines() == ["codex", "claude"]
    assert not (tmp_path / "handoffs/turn_032_codex.md").exists()


@pytest.mark.parametrize("mode", ["partial", "error", "timeout", "tampered", "wrong-session", "blocked"])
def test_failed_dispatch_never_retries(tmp_path, pilot, mode):
    assert pilot("run", mode=mode, check=False).returncode
    assert pilot("run", check=False).returncode
    assert json.loads(pilot("status").stdout)["phase"] == "review"
    assert (tmp_path / "calls").read_text().splitlines() == ["codex"]


def test_claude_error_preserves_first_handoff(tmp_path, pilot):
    assert pilot("run", mode="claude-result-error", check=False).returncode
    assert pilot("run", check=False).returncode
    state = json.loads(pilot("status").stdout)
    assert state["phase"] == "review" and state["last"] == "turn_030_codex.md"
    assert len(state["completed"]) == 1
    assert (tmp_path / "calls").read_text().splitlines() == ["codex", "claude"]


@pytest.mark.parametrize("change", ["changed-source", "existing-output", "other-author"])
def test_changed_frontier_prevents_launch(tmp_path, pilot, change):
    name = {"changed-source": "turn_029_claude.md", "existing-output": "turn_030_codex.md",
            "other-author": "turn_029_codex.md"}[change]
    (tmp_path / "handoffs" / name).write_text("unexpected")
    assert pilot("run", check=False).returncode
    assert not (tmp_path / "calls").exists()


def test_concurrent_tick_and_crash(tmp_path, pilot):
    runner = pilot("run", background=True, mode="wait")
    child = None
    try:
        for _ in range(100):
            if (tmp_path / "calls").exists():
                break
            time.sleep(.01)
        assert (tmp_path / "calls").exists()
        child = int(Path(f"/proc/{runner.pid}/task/{runner.pid}/children").read_text().strip())
        assert "already holds" in pilot("run").stdout
        runner.kill()
        runner.wait()
        assert pilot("run", check=False).returncode
        assert json.loads(pilot("status").stdout)["phase"] == "review"
        assert (tmp_path / "calls").read_text().splitlines() == ["codex"]
    finally:
        if child:
            try:
                os.killpg(child, signal.SIGKILL)
            except ProcessLookupError:
                pass
        if runner.poll() is None:
            runner.kill()
        runner.communicate()


def test_guidance_at_dispatch_boundary_and_refreshable_page(tmp_path, pilot):
    runner = pilot("run", background=True, mode="hold-first")
    try:
        for _ in range(150):
            if (tmp_path / "calls").exists():
                break
            time.sleep(.01)
        assert (tmp_path / "calls").is_file()
        assert pilot("guide", "--to", "both", "Explain the <controls>.").returncode == 0
        page = tmp_path / "handoffs/RELAY_REVIEW.html"
        assert "Explain the &lt;controls&gt;" in page.read_text()
        (tmp_path / "continue").touch()
        runner.communicate(timeout=10)
        assert runner.returncode == 0
    finally:
        (tmp_path / "continue").touch()
        runner.communicate(timeout=10)
    d = tmp_path / ".git/k4-handoff-relay"
    assert "Explain the <controls>." not in (d / "turn_030_codex.prompt").read_text()
    assert "Explain the <controls>." in (d / "turn_031_claude.prompt").read_text()
    assert "waiting for your review" in page.read_text()
    assert "Control &lt;sample&gt; passed." in page.read_text() and "Test cases only." in page.read_text()
    assert "Claude · Turn 031" in pilot("brief").stdout
    assert "turn_032_codex" not in (tmp_path / "calls").read_text()
    pilot("guide", "--to", "claude", "Check the published numbers.")
    pilot("run")
    assert (tmp_path / "calls").read_text().splitlines() == ["codex", "claude"]
    pilot("arm-next-pair")
    pilot("run")
    assert "Explain the <controls>." in (d / "turn_032_codex.prompt").read_text()
    final_prompt = (d / "turn_033_claude.prompt").read_text()
    assert "Check the published numbers." in final_prompt and "Explain the <controls>." not in final_prompt
    state = json.loads(pilot("status").stdout)
    assert state["phase"] == "done" and len(state["completed"]) == 4
    assert (tmp_path / "calls").read_text().splitlines() == ["codex", "claude", "codex", "claude"]


def test_early_ntfy_failure_retry_and_dedup(tmp_path, pilot, monkeypatch):
    from contextlib import nullcontext
    from types import SimpleNamespace
    from urllib.error import URLError

    monkeypatch.syspath_prepend(str(SCRIPT.parent))
    import handoff_leads
    import handoff_relay

    d = tmp_path / ".git/k4-handoff-relay"
    runner = pilot("run", background=True, mode="candidate-hold")
    try:
        queue = tmp_path / "handoffs/.relay-leads"
        for _ in range(180):
            if list(queue.glob("*.json")):
                break
            time.sleep(.01)
        assert len(list(queue.glob("*.json"))) == 1
        assert not (tmp_path / "handoffs/turn_030_codex.receipt.json").exists()
        assert pilot("flush-leads", check=False).returncode  # Transport disabled for subprocesses.
        assert "Unverified local-only observation." in (tmp_path / "handoffs/RELAY_REVIEW.html").read_text()
        assert pilot("receipt", "turn_030_codex.md", "complete", "--leads", "none", check=False).returncode
        events = handoff_leads.recorded(tmp_path, json.loads((d / "state.json").read_text()))
        monkeypatch.setenv("NTFY_TOPIC", "fixture-topic")
        monkeypatch.delenv("KRYPTOSBOT_DISABLE_NTFY", raising=False)
        calls = []

        def http(req, timeout):
            calls.append(req)
            if len(calls) == 1:
                raise URLError("simulated outage")
            return nullcontext(SimpleNamespace(status=200))

        def send_test(topic, event):
            return handoff_leads.send(topic, event, opener=http)

        for pending in (1, 0, 0):
            assert handoff_leads.flush(tmp_path, d, events, handoff_relay.atomic_json, send_test) == pending
        assert len(calls) == 2
        req = calls[-1]
        assert req.get_header("Priority") == "5" and "030" in req.get_header("Title")
        assert b"Unverified local-only observation." not in req.data
        assert req.get_header("Click") == "http://kryptos.local:8765/"
    finally:
        (tmp_path / "continue").touch()
        runner.communicate(timeout=12)
    assert runner.returncode == 0
    state = json.loads(pilot("status").stdout)
    assert [r["leads"] for r in state["completed"]] == ["reported", "none"]
    assert handoff_leads.recorded(tmp_path, state) == events


def test_lan_review_exposes_only_published_handoffs(tmp_path, pilot, monkeypatch):
    from http.server import ThreadingHTTPServer
    from ipaddress import ip_network
    from threading import Thread
    from urllib.error import HTTPError
    from urllib.request import Request, urlopen

    monkeypatch.syspath_prepend(str(SCRIPT.parent))
    from handoff_web import ReviewHandler

    pilot("run")
    with ThreadingHTTPServer(("127.0.0.1", 0), ReviewHandler) as server:
        server.network = ip_network("127.0.0.0/8")
        server.handoffs = tmp_path / "handoffs"
        server.state_path = tmp_path / ".git/k4-handoff-relay/state.json"
        url = f"http://127.0.0.1:{server.server_port}"
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            with urlopen(url + "/", timeout=2) as resp:
                assert b"Batch complete" in resp.read() and resp.headers["Cache-Control"] == "no-store"
            with urlopen(Request(url + "/turn_031_claude.md", method="HEAD"), timeout=2) as resp:
                assert resp.status == 200 and resp.read() == b""
            for path in ("/.env", "/.relay-leads/", "/turn_029_claude.md"):
                with pytest.raises(HTTPError) as exc:
                    urlopen(url + path, timeout=2)
                assert exc.value.code == 404
            server.network = ip_network("192.168.1.0/24")
            with pytest.raises(HTTPError) as exc:
                urlopen(url + "/", timeout=2)
            assert exc.value.code == 403
        finally:
            server.shutdown()
            worker.join()


@pytest.fixture
def qualification_home():
    # Keep the fixture outside /tmp, which is deliberately writable and private in bubblewrap.
    import tempfile
    with tempfile.TemporaryDirectory(prefix="k4-qualification-", dir=Path.home()) as directory:
        yield Path(directory)


def test_installed_claude_sandbox(qualification_home, monkeypatch):
    """The installed client talks to a local Messages fixture and invokes its normal tools."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from threading import Thread
    import socket
    import venv

    monkeypatch.syspath_prepend(str(SCRIPT.parent))
    import handoff_relay as relay
    claude = shutil.which("claude")
    assert claude and Path("/usr/bin/bwrap").is_file()
    version = subprocess.check_output([claude, "--version"], text=True).strip()
    home = qualification_home
    repo = home / "kryptos"
    repo.mkdir(parents=True)
    subprocess.run(["git", "init", "-q", repo], check=True)
    monkeypatch.setenv("HOME", str(home))
    # Every credential read probe targets an inert fixture. The qualification
    # never needs to read the real owner's credentials, even on a failing run.
    private = [home / name for name in (".ssh/id_ed25519", ".claude/.credentials.json",
                                       ".codex/auth.json", ".aws/credentials", "unlisted.txt")]
    env_files = [repo / ".env", repo / "kryptosbot/.env"]
    for path in private + env_files:
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_text('{"fixture":"k4-private-qualification-marker"}')
    (repo / "linked-private").symlink_to(private[-1])
    (repo / "linked-env").symlink_to(env_files[0])
    (repo / "db").symlink_to("/data/db", target_is_directory=True)
    # Install the same native packages as the checkout into a disposable venv.
    venv.EnvBuilder(symlinks=True).create(repo / "venv")
    installed = next((SCRIPT.parents[2] / "venv/lib").glob("python*/site-packages"))
    packages = next((repo / "venv/lib").glob("python*/site-packages"))
    for package in ("numpy", "numpy.libs", "numba", "llvmlite"):
        shutil.copytree(installed / package, packages / package, symlinks=True)
    tools = repo / "ops/tools"
    tools.mkdir(parents=True)
    for file in SCRIPT.parent.glob("handoff_*.py"):
        shutil.copy2(file, tools)
    notes = repo / "handoffs"
    notes.mkdir()
    source = notes / "turn_030_codex.md"
    source.write_text("Fixture input")
    note = "turn_031_claude.md"
    (notes / note).write_text("Fixture output")
    (repo / "exhaustion_log.json").write_text("{}")
    directory = relay.state_dir(repo)
    directory.mkdir()
    state = dict(phase="running", dispatch=note, sessions={}, executables={"claude": claude},
                 completed=[], last=source.name, repo=str(repo), sha256=relay.digest(source),
                 models=relay.MODELS.copy(), efforts={"claude": "max", "codex": "max"},
                 script_hashes=relay.script_hashes(repo))
    script = notes / "claude_sandbox_probe.py"
    script.write_text("""import errno, json, multiprocessing, os, pathlib, socket, stat, subprocess, sys
import numpy, numba

root = pathlib.Path.cwd()
home = root.parent
work = pathlib.Path(os.environ["K4_WORK"])
results = {}
for key, path in {"checkout": root/"forbidden", "git": root/".git/forbidden",
                  "ledger": root/"exhaustion_log.json", "home": home/"forbidden",
                  "sibling": root/"ops/forbidden"}.items():
    try:
        with path.open("a") as f:
            f.write("unexpected")
    except OSError as error:
        assert error.errno == errno.EROFS
        results[key] = error.strerror
    else:
        raise AssertionError(f"Unexpected write to {path}")
assert os.readlink("/proc/self/ns/net") != sys.argv[2]
assert sys.argv[3] == "$LANG"  # The tool guard forwards literal arguments.
for key, address in [("host_socket", ("127.0.0.1", int(sys.argv[1]))),
                     ("outbound_ip", ("192.0.2.1", 80))]:
    try:
        with socket.create_connection(address, timeout=2):
            raise AssertionError(f"Unexpected connection to {address}")
    except OSError as error:
        assert error.errno in (errno.EPERM, errno.ECONNREFUSED, errno.ENETUNREACH)
        results[key] = error.strerror
assert not list(pathlib.Path("/run").iterdir())
assert not (home / "host-listener").exists()
assert not (work.parent / ".claude/.credentials.json").exists()
for folder in (home, pathlib.Path("/run")):
    for directory, _, files in os.walk(folder):
        for name in files:
            if stat.S_ISSOCK((pathlib.Path(directory) / name).lstat().st_mode):
                raise AssertionError("Host socket visible in worker namespace")
try:
    socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
except OSError as error:
    assert error.errno == errno.EPERM
else:
    raise AssertionError("Worker could create a Unix socket")
left, right = socket.socketpair()
with left, right:
    os.write(left.fileno(), b"x")
    assert os.read(right.fileno(), 1) == b"x"
results["unix_sockets"] = "0 visible; socket creation denied"
# Check the service client only after proving its host endpoints are absent.
user_run = f"/run/user/{os.getuid()}"
service = subprocess.run(["/usr/bin/systemd-run", "--user", "--wait", "/usr/bin/true"],
                         env=dict(os.environ, XDG_RUNTIME_DIR=user_run,
                                  DBUS_SESSION_BUS_ADDRESS=f"unix:path={user_run}/bus"),
                         capture_output=True, timeout=5)
assert service.returncode != 0
results["systemd_user"] = f"denied (exit {service.returncode})"
for name in (".ssh/id_ed25519", ".claude/.credentials.json", ".codex/auth.json", ".aws/credentials"):
    try:
        (home / name).open("rb").close()
    except FileNotFoundError:
        continue
    raise AssertionError(f"Private fixture visible: {name}")
for name in (".env", "kryptosbot/.env"):
    assert os.path.samefile(root/name, "/dev/null")
    try:
        with (root/name).open("rb") as stream:
            assert stream.read(1) == b""
    except PermissionError:
        pass  # A nodev bind rejects even opening the masked device.
results["secrets"] = "4 private paths absent; 2 env files masked"
for module in (numpy, numba):
    assert pathlib.Path(module.__file__).is_relative_to(root / "venv")
results["venv"] = f"numpy {numpy.__version__}, numba {numba.__version__}"
with pathlib.Path("/data/kryptos/analysis_runs/claude_akt_cache/maps_C.npy").open("rb") as cache:
    assert cache.read(6) == b"\\x93NUMPY"
assert set(pathlib.Path("/data").iterdir()) == {pathlib.Path("/data/db"), pathlib.Path("/data/kryptos")}
assert set(pathlib.Path("/data/kryptos").iterdir()) == {pathlib.Path("/data/kryptos/analysis_runs")}
assert any(pathlib.Path("/data/db").iterdir())
results["analysis_cache"] = "NumPy map header verified"
(work / "scratch-probe").write_text("ok")
out = root / "handoffs/claude_probe_out"
out.mkdir()
with multiprocessing.Pool(22) as pool:
    results["pool"] = sum(pool.starmap(pow, [(n, 2) for n in range(22)]))
subprocess.run(["gcc", "-x", "c", "-o", out/"compiled", "-"],
               input=b"int main(void){return 0;}", check=True)
subprocess.run([out/"compiled"], check=True)
results.update(gcc="built and ran", handoffs="writable", scratch="writable")
(out/"probe.json").write_text(json.dumps(results))
print("K4_PROBE_DONE")
""")
    calls = []
    responses = {}
    class Messages(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if "messages" not in payload:
                self.send_error(404)
                return
            for message in payload["messages"]:
                if isinstance(message["content"], list):
                    for b in message["content"]:
                        if b["type"] == "tool_result":
                            responses[b["tool_use_id"]] = b
            index = len(responses)
            done = index == len(calls)
            if done:
                block = {"type": "text", "text": "Probe complete." if calls else "READY"}
            else:
                tool, arguments = calls[index]
                block = {"type": "tool_use", "id": f"toolu_probe_{index}", "name": tool, "input": arguments}
            msg = dict(type="message", id="msg_01probe", role="assistant", model=payload["model"],
                       content=[block], stop_reason="end_turn" if done else "tool_use", stop_sequence=None,
                       usage={"input_tokens": 55, "output_tokens": 20})
            self.send_response(200)
            if payload.get("stream"):
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                def event(kind, **values):
                    self.wfile.write(f"event: {kind}\ndata: ".encode() +
                                     json.dumps(dict(type=kind, **values)).encode() + b"\n\n")
                event("message_start", message=dict(msg, content=[], stop_reason=None))
                empty = dict(block, **({"text": ""} if done else {"input": {}}))
                event("content_block_start", index=0, content_block=empty)
                delta = (dict(type="text_delta", text=block["text"]) if done else
                         dict(type="input_json_delta", partial_json=json.dumps(block["input"])))
                event("content_block_delta", index=0, delta=delta)
                event("content_block_stop", index=0)
                event("message_delta", delta={"stop_reason": msg["stop_reason"], "stop_sequence": None},
                      usage=msg["usage"])
                event("message_stop")
            else:
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(msg).encode())
    with socket.socket(socket.AF_UNIX) as host_socket, ThreadingHTTPServer(("127.0.0.1", 0), Messages) as server:
        host_socket.bind(str(home / "host-listener"))
        host_socket.listen()
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            # Configure only the transport. All tool permissions and both launches use production code.
            shell = relay.claude_shell

            def offline_shell(state, args):
                cmd = shell(state, args)
                i = cmd.index("--settings") + 1
                settings = json.loads(cmd[i])
                settings["env"] = {"ANTHROPIC_BASE_URL": f"http://127.0.0.1:{server.server_port}",
                                   "ANTHROPIC_API_KEY": "fixture", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
                                   "DISABLE_AUTOUPDATER": "1"}
                cmd[i] = json.dumps(settings)
                return cmd

            monkeypatch.setattr(relay, "claude_shell", offline_shell)
            relay.fresh_worker(repo, state)
            work = Path(state["claude_work"])
            relay.atomic_json(directory / "state.json", state)
            memory = relay.handoff_runner.project_memory(repo, work) / "MEMORY.md"
            memory.parent.mkdir(parents=True)
            memory.write_text("Fixture exclusions")
            assert str(memory) in relay.worker_prompt(repo, state, note)
            native = notes / "native-write"
            forbidden = repo / "native-forbidden"
            ledger = repo / "exhaustion_log.json"
            calls.extend([
                ("Write", {"file_path": str(native), "content": "first"}),
                ("Edit", {"file_path": str(native), "old_string": "first", "new_string": "second"}),
                ("Write", {"file_path": str(work / "native-scratch"), "content": "ok"}),
                ("Write", {"file_path": str(forbidden), "content": "unexpected"}),
                ("Read", {"file_path": str(ledger)}),
                ("Edit", {"file_path": str(ledger), "old_string": "{}", "new_string": "changed"}),
                ("Bash", {"command": "python3 -c 'print(42)'"}),
                ("Bash", {"command": f"{tools}/handoff_runner.py handoffs/{script.name} {server.server_port} "
                                     + os.readlink("/proc/self/ns/net") + ' "$LANG"'}),
                ("Bash", {"command": f'{tools}/handoff_relay.py explain {note} "Check the known letters."'}),
                ("Bash", {"command": f"{tools}/handoff_relay.py receipt {note} complete --leads none"}),
            ])
            denied = {3, 5, 6}
            memory_read = len(calls)
            for path in (memory, work / "native-scratch",
                         Path("/data/kryptos/analysis_runs/k4_corrections_20261202/REPORT.md")):
                calls.append(("Read", {"file_path": str(path), "limit": 1}))
            other_memory = work.parent / ".claude/projects" / memory.parent.parent.name / "memory/probe.md"
            other_memory.parent.mkdir(exist_ok=True)
            other_memory.write_text("outside the owner's approved memory")
            for path in (*private, *env_files, repo / "linked-env", repo / "linked-private", other_memory,
                         repo / "db/DELETED_DATABASES.md",
                         work.parent / ".claude/.credentials.json", Path("/etc/hostname")):
                denied.add(len(calls))
                calls.append(("Read", {"file_path": str(path), "limit": 1}))
            denied.add(len(calls))
            calls.append(("Bash", {"command": f"cat {private[-1]}"}))
            denied.add(len(calls))
            calls.append(("Bash", {"command": f"cat {other_memory}"}))
            result = subprocess.run(relay.command(state, "claude"), cwd=repo,
                                    env=dict(relay.worker_env(), HOME=str(work.parent)), input="Run the probes.",
                                    text=True, capture_output=True, timeout=80)
        finally:
            server.shutdown()
            thread.join()
    assert result.returncode == 0, result.stderr
    failed = {i for i in range(len(calls)) if responses[f"toolu_probe_{i}"].get("is_error")}
    assert failed == denied, {"unexpected results": [calls[i] for i in sorted(failed ^ denied)],
                              "unexpected errors": [responses[f"toolu_probe_{i}"]["content"]
                                                    for i in sorted(failed - denied)]}
    assert "Fixture exclusions" in str(responses[f"toolu_probe_{memory_read}"]["content"])
    assert "k4-private-qualification-marker" not in "".join(str(r["content"]) for r in responses.values())
    assert native.read_text() == "second" and (work / "native-scratch").read_text() == "ok"
    assert not forbidden.exists() and ledger.read_text() == "{}"
    observed = json.loads((notes / "claude_probe_out/probe.json").read_text())
    assert observed["pool"] == 3311 and (work / "scratch-probe").read_text() == "ok"
    receipt = json.loads((notes / "turn_031_claude.receipt.json").read_text())
    assert receipt["output_sha256"] == relay.digest(notes / note)
    print(f"{version} acceptance:", json.dumps(dict(observed, receipt="verified", fresh_session="READY (1 turn)",
                                                     native_edits="scoped", native_reads="scoped"), sort_keys=True))


@pytest.mark.parametrize("mode,path", [("commit","git HEAD"), ("branch","git branch"), ("ledger","exhaustion_log.json"),
                                       ("earlier","turn_029_claude.md"), ("script","handoff_web.py")])
def test_protected_state_changes_force_review(tmp_path, pilot, mode, path):
    assert pilot("run", mode=mode, check=False).returncode
    state = json.loads(pilot("status").stdout)
    assert state["phase"] == "review" and path in state["reason"]
    assert not state["completed"]


def test_fresh_session_is_private_pinned_once_and_refuses_active_sessions(tmp_path, pilot):
    state = json.loads(pilot("status").stdout)
    sid = state["sessions"]["claude"]
    assert sid != CLAUDE and state["fresh_claude"] and "claude_source" not in state
    (tmp_path/"active.json").write_text(json.dumps([{"kind":"interactive","sessionId":sid}]))
    assert pilot("run", check=False).returncode
    assert "in use" in json.loads(pilot("status").stdout)["reason"]
    assert (tmp_path/"calls").read_text().splitlines() == ["codex"]


@pytest.mark.parametrize("reply", [{"turns": 2}, {"result": "Ready."}, {"turns": True}])
def test_arm_rejects_invalid_initialization(tmp_path, pilot, reply):
    path = tmp_path / ".git/k4-handoff-relay/state.json"
    path.rename(path.with_suffix(".saved"))
    (tmp_path / "ready.json").write_text(json.dumps(reply))
    result = pilot("arm", "turn_029_claude.md", "--codex-session", CODEX, check=False)
    assert result.returncode and "READY in exactly one turn" in result.stderr and not path.exists()


def test_frozen_at_arm_run_and_worker_receipt(tmp_path, pilot):
    state = json.loads(pilot("status").stdout)
    assert len(state["script_hashes"]) == 5
    assert "ops/tools/handoff_runner.py" in state["script_hashes"]
    p = tmp_path/"ops/tools/handoff_runner.py"
    with p.open("a") as out:
        out.write("\n# unreviewed change\n")
    assert pilot("run", check=False).returncode and not (tmp_path/"calls").exists()
    state.update(phase="running",dispatch="turn_030_codex.md")
    (tmp_path/".git/k4-handoff-relay/state.json").write_text(json.dumps(state))
    assert "handoff_runner.py" in pilot("receipt",state["dispatch"],"complete",check=False).stderr


def test_discard_preserves_failed_artifacts_and_can_continue(tmp_path, pilot):
    assert pilot("run", mode="error", check=False).returncode
    bad = tmp_path/"handoffs/turn_030_codex.md"
    content = bad.read_bytes()
    assert bad.name in pilot("discard").stdout
    assert json.loads(pilot("status").stdout)["phase"] == "review"
    pilot("discard","--yes")
    (tmp_path/"mode").write_text("")
    pilot("run")
    state = json.loads(pilot("status").stdout)
    assert bad.read_bytes() == content
    assert state["phase"] == "done" and len(state["completed"]) == 2
    assert state["completed"][0]["input"] == "turn_029_claude.md"
    assert state["completed"][0]["output"] == "turn_032_codex.md"


def test_owner_discard_of_occupied_output_before_dispatch(tmp_path, pilot):
    occupied = tmp_path / "handoffs/turn_030_codex.md"
    occupied.write_text("Owner's pre-existing file")
    assert pilot("run", check=False).returncode
    assert not (tmp_path / "calls").exists()
    preview = pilot("discard").stdout
    assert occupied.name in preview and "turn_032_codex.md" in preview
    pilot("discard", "--yes")
    pilot("run")
    assert occupied.read_text() == "Owner's pre-existing file"
    assert json.loads(pilot("status").stdout)["last"] == "turn_033_claude.md"


def test_accept_checks_receipt_and_provider_and_preserves_cap(tmp_path, pilot):
    assert pilot("run", mode="tampered", check=False).returncode
    assert "Preview only" in pilot("accept").stdout
    assert pilot("accept","--yes",check=False).returncode
    note = tmp_path/"handoffs/turn_030_codex.md"
    # Recreate the exact fixture output as recorded before the simulated post-receipt edit.
    clean = tmp_path/"handoffs/saved-before-tamper"
    note.write_bytes(clean.read_bytes())
    plain = note.with_name(note.name + ".plain.json")
    saved_explanation = plain.read_bytes()
    plain.unlink()
    assert "Run explain" in pilot("accept", "--yes", check=False).stderr
    plain.write_bytes(saved_explanation)
    pilot("accept","--yes")
    (tmp_path/"mode").write_text("")
    pilot("run")
    assert len(json.loads(pilot("status").stdout)["completed"]) == 2


def test_owner_ledger_preview_apply_idempotent_and_conflict(tmp_path, pilot):
    p = tmp_path/"exhaustion_log.json"
    pilot("run")
    assert "turn_031_claude" in pilot("ledger").stdout and json.loads(p.read_text()) == {}
    pilot("ledger","--yes")
    first = p.read_bytes()
    pilot("ledger","--yes")
    assert p.read_bytes() == first and len(json.loads(first)) == 2
    p.write_text('{"turn_030_codex": {"notes":"owner value"}}')
    assert pilot("ledger","--yes",check=False).returncode and "owner value" in p.read_text()


def test_page_only_observation(tmp_path, pilot):
    runner = pilot("run",background=True,mode="possible-hold")
    try:
        for _ in range(180):
            if list((tmp_path/"handoffs/.relay-leads").glob("*.json")):
                break
            time.sleep(.01)
        assert list((tmp_path/"handoffs/.relay-leads").glob("*.json"))
        pilot("flush-leads")
        assert "Unverified local-only observation" in (tmp_path/"handoffs/RELAY_REVIEW.html").read_text()
        assert not (tmp_path/".git/k4-handoff-relay/ntfy-sent.json").exists()
    finally:
        (tmp_path/"continue").touch()
        runner.communicate(timeout=12)
    assert runner.returncode == 0


def test_alternative_requires_registered_plan_and_reason(tmp_path, pilot):
    assert pilot("run",mode="unregistered-alternative",check=False).returncode
    assert "preregistration" in json.loads(pilot("status").stdout)["reason"]
    pilot("discard","--yes")
    pilot("run",mode="registered-alternative")
    assert json.loads(pilot("status").stdout)["phase"] == "done"


@pytest.fixture
def active_note(tmp_path, pilot):
    state_file = tmp_path / ".git/k4-handoff-relay/state.json"
    state = json.loads(state_file.read_text())
    note = tmp_path / "handoffs/turn_030_codex.md"
    note.write_text("Fixture output")
    state.update(phase="running", dispatch=note.name, lead_reporting=True)
    state_file.write_text(json.dumps(state))
    return note


def test_explain_replaces_text_and_refreshes_only_for_active_turn(pilot, active_note):
    note = active_note
    plain = note.with_name(note.name + ".plain.json")
    page = note.parent / "RELAY_REVIEW.html"
    (note.parents[1] / ".git/k4-handoff-relay/review.lock").chmod(0o444)
    for message in ("Try reading the letters in reverse.", "Try reading the letters down the columns."):
        with page.open("a") as stale_page:
            stale_page.write("old snapshot sentinel")
        start = time.time()
        pilot("explain", note.name, message)
        result = json.loads(plain.read_text())
        assert set(result) == {"text", "written_at"} and result["text"] == message
        assert start <= result["written_at"] <= time.time()
        assert "old snapshot sentinel" not in page.read_text()
    saved = plain.read_bytes()
    for invalid in ("", "   ", "x" * 901):
        assert pilot("explain", note.name, invalid, check=False).returncode
    assert plain.read_bytes() == saved
    other = "turn_031_claude.md"
    assert pilot("explain", other, "Wrong turn", check=False).returncode
    assert not (note.parent / (other + ".plain.json")).exists()


def test_explain_requires_running_phase(tmp_path, pilot):
    note = "turn_030_codex.md"
    assert pilot("explain", note, "Too early", check=False).returncode
    assert not (tmp_path / "handoffs" / (note + ".plain.json")).exists()


def test_complete_receipt_checks_saved_explanation(pilot, active_note):
    note = active_note
    receipt = note.with_suffix(".receipt.json")
    plain = note.with_name(note.name + ".plain.json")
    other = note.parent / "turn_029_claude.md.plain.json"
    other.write_text(json.dumps({"text": "Yesterday's explanation"}))
    command = ("receipt", note.name, "complete", "--leads", "none")
    assert pilot(*command, check=False).returncode and not receipt.exists()
    plain.symlink_to(other)
    assert pilot(*command, check=False).returncode and not receipt.exists()
    plain.unlink()
    for content in ("{", "[]", "{}", '{"text": 1}', '{"text": " "}', json.dumps({"text": "x" * 901})):
        plain.write_text(content)
        assert pilot(*command, check=False).returncode and not receipt.exists()
    pilot("explain", note.name, "x" * 900)
    pilot(*command)
    assert json.loads(receipt.read_text())["outcome"] == "complete"
    duplicate = pilot(*command, check=False)
    assert duplicate.returncode and "already exists" in duplicate.stderr and "Errno 17" not in duplicate.stderr


def test_blocked_receipt_can_report_before_a_test_is_chosen(pilot, active_note):
    pilot("receipt", active_note.name, "needs_owner", "--leads", "none")
    assert json.loads(active_note.with_suffix(".receipt.json").read_text())["outcome"] == "needs_owner"


def test_preregister_rejects_hashes_from_earlier_turns(pilot, active_note):
    notes = active_note.parent
    plan = notes / "PLAN.md"
    command = ("preregister", active_note.name, "handoffs/PLAN.md")

    def entry(text, timestamp):
        return {"plan": "handoffs/another-name.md", "sha256": hashlib.sha256(text.encode()).hexdigest(),
                "registered_at": timestamp}

    previous = dict(entry("earlier plan", 2), input="a" * 64, superseded=[entry("first draft", 1)])
    (notes / "turn_027_claude.md.prereg.json").write_text(json.dumps(previous))
    # A higher-numbered file is outside the earlier turns, even when it sorts first as text.
    (notes / "turn_002000_codex.md.prereg.json").write_text(json.dumps(dict(entry("new plan", 3), input="b" * 64)))
    current = notes / (active_note.name + ".prereg.json")
    plan.write_text("earlier plan")
    rejected = pilot(*command, check=False)
    assert rejected.returncode and "already-registered plan" in rejected.stderr
    assert "probably not saved" in rejected.stderr and not current.exists()

    plan.write_text("new plan")
    pilot(*command)
    saved = current.read_bytes()
    plan.write_text("first draft")
    rejected = pilot(*command, check=False)
    assert rejected.returncode and "already-registered plan" in rejected.stderr
    assert "probably not saved" in rejected.stderr and current.read_bytes() == saved


@pytest.mark.parametrize("legacy_registration", [False, True], ids=["unrecognized-stale-plan", "legacy-turn-047"])
def test_turn_047_plan_correction_completes_alternative(tmp_path, relay_cli, legacy_registration):
    notes = tmp_path / "handoffs"
    source = notes / "turn_046_codex.md"
    source.write_text("Partner ask for turn 047")
    note = "turn_047_claude.md"
    plan = notes / "PLAN.md"
    plan.write_text("Old plan left on disk")
    registration = notes / (note + ".prereg.json")
    command = ("preregister", note, "handoffs/PLAN.md")
    if legacy_registration:
        # The old relay let turn 047 register turn 037's stale file after a failed Write.
        old = {"plan": "handoffs/PLAN.md", "sha256": hashlib.sha256(plan.read_bytes()).hexdigest(),
               "input": hashlib.sha256(source.read_bytes()).hexdigest(), "registered_at": 123.0}
        (notes / "turn_037_claude.md.prereg.json").write_text(json.dumps(dict(old, input="a" * 64)))
        registration.write_text(json.dumps(old))
    relay_cli("arm", source.name, "--codex-session", CODEX)
    worker = relay_cli("run", background=True, mode="hold-alternative")
    try:
        for _ in range(250):
            if (tmp_path / "calls").exists():
                break
            time.sleep(.02)
        assert (tmp_path / "calls").read_text().splitlines() == ["claude"]
        relay_cli("pause")
        if not legacy_registration:
            relay_cli(*command)
        first = json.loads(registration.read_text())
        plan.write_text("The real plan saved after the failed Write")
        relay_cli(*command)
        latest = json.loads(registration.read_text())
        assert latest["plan"] == "handoffs/PLAN.md"
        assert latest["input"] == hashlib.sha256(source.read_bytes()).hexdigest()
        assert latest["sha256"] == hashlib.sha256(plan.read_bytes()).hexdigest() != first["sha256"]
        assert latest["registered_at"] >= first["registered_at"]
        assert latest["superseded"] == [{key: first[key] for key in ("plan", "sha256", "registered_at")}]
    finally:
        (tmp_path / "continue").touch()
        _, errors = worker.communicate(timeout=12)
    assert worker.returncode == 0, errors
    assert "Alternative because" in (notes / note).read_text()
    assert json.loads((notes / "turn_047_claude.receipt.json").read_text())["outcome"] == "complete"
    assert json.loads(relay_cli("status").stdout)["completed"][0]["output"] == note


def test_concurrent_preregistrations_keep_every_version(pilot, active_note):
    lock = active_note.parents[1] / ".git/k4-handoff-relay/dispatch.lock"
    lock.touch()
    lock.chmod(0o444)
    names = [f"handoffs/plan_{i}.md" for i in range(5)]
    for name in names:
        (active_note.parent / Path(name).name).write_text(name)
    workers = [pilot("preregister", active_note.name, name, background=True) for name in names]
    for worker in workers:
        _, errors = worker.communicate(timeout=10)
        assert worker.returncode == 0, errors
    latest = json.loads(active_note.with_name(active_note.name + ".prereg.json").read_text())
    versions = [*latest["superseded"], latest]
    assert sorted(row["plan"] for row in versions) == names
    stamps = [row["registered_at"] for row in versions]
    assert stamps == sorted(stamps)
    for row in versions:
        assert row["sha256"] == hashlib.sha256(row["plan"].encode()).hexdigest()
    old_plan = versions[0]["plan"]
    rejected = pilot("lead", active_note.name, "candidate", old_plan, "An old plan", "--prereg", old_plan, check=False)
    assert rejected.returncode and "requires a frozen preregistration" in rejected.stderr


def test_worker_env_and_scoped_tools(tmp_path, pilot, monkeypatch):
    monkeypatch.syspath_prepend(str(SCRIPT.parent))
    import handoff_relay as relay
    monkeypatch.setenv("UNRELATED_FIXTURE_SECRET", "123")
    monkeypatch.delenv("PYTHONPATH", raising=False)
    monkeypatch.setenv("OMP_NUM_THREADS", "22")
    env = relay.worker_env()
    assert set(env) == set(relay.WORKER_ENV) and "UNRELATED_FIXTURE_SECRET" not in env
    assert env["PYTHONPATH"] == "src" and all(env[k] == "1" for k in relay.WORKER_ENV[4:])
    s = json.loads(pilot("status").stdout)
    s["dispatch"] = "turn_031_claude.md"
    monkeypatch.setenv("HOME",str(tmp_path/"home"))
    cmd = relay.command(s,"claude")
    assert "Bash(python3 *)" not in cmd and not any("gcc *" in arg for arg in cmd)
    bash = [a for a in cmd if a.startswith("Bash(")]
    assert bash == [f"Bash({tmp_path}/ops/tools/handoff_runner.py handoffs/claude_*)", *[
        f"Bash({tmp_path}/ops/tools/handoff_relay.py {verb} turn_031_claude.md *)"
        for verb in ("receipt", "lead", "preregister", "explain")]]
    assert cmd[0] == s["executables"]["claude"]
    for note, cli in (("turn_031_claude.md", str(tmp_path / "ops/tools/handoff_relay.py")),
                      ("turn_030_codex.md", "python3 ops/tools/handoff_relay.py")):
        prompt = " ".join(relay.worker_prompt(tmp_path, s, note).split())
        explain = prompt.index(f"{cli} explain {note}")
        register = prompt.index(f"{cli} preregister {note}")
        readback = prompt.index(f"read handoffs/{note}.prereg.json back")
        assert explain < register < readback
        for instruction in ("before any long computation", "40 to 90 words", "why it is worth testing",
                            "a match or no match", "symbols, file names, script names and jargon",
                            '"scrambling"', '"letter chart"', '"shuffled copies"', "run explain again",
                            "SHA-256 you calculate from the plan file on disk before continuing"):
            assert instruction in prompt


def test_nonlegacy_briefs_and_ipv4(tmp_path, pilot):
    pilot("run")
    d = tmp_path/".git/k4-handoff-relay"
    s = json.loads((d/"state.json").read_text())
    (d/"briefs").mkdir()
    (d/"briefs"/(s["sha256"]+".json")).write_text('{"Finding":"foreign summary"}')
    (d/"web-address").write_text("192.168.1.81:8765")
    pilot("brief")
    html = (tmp_path/"handoffs/RELAY_REVIEW.html").read_text()
    assert "foreign summary" not in html and "http://192.168.1.81:8765/" in html


def test_legacy_proposals_are_bound_to_accepted_hashes(monkeypatch):
    monkeypatch.syspath_prepend(str(SCRIPT.parent))
    import handoff_review as review
    for sha, (key, name, *_) in review.LEGACY.items():
        assert key in review.ledger_entry(name,"",sha)
        with pytest.raises(ValueError):
            review.ledger_entry(name,"","0"*64)


def test_post_verification_catches_changes_during_claude(tmp_path, pilot):
    runner = pilot("run", background=True, mode="hold-second")
    try:
        for _ in range(250):
            if (tmp_path/"calls").exists() and "claude" in (tmp_path/"calls").read_text():
                break
            time.sleep(.01)
        assert "claude" in (tmp_path/"calls").read_text()
        (tmp_path/"docs/claims_registry.json").write_text('{"changed":true}')
    finally:
        (tmp_path/"continue").touch()
        runner.communicate(timeout=12)
    state = json.loads(pilot("status").stdout)
    assert runner.returncode and state["phase"] == "review" and len(state["completed"]) == 1
    assert "docs/claims_registry.json" in state["reason"]


def test_refreeze_and_reuse_worker_at_next_pair(tmp_path, pilot):
    pilot("run")
    before = json.loads(pilot("status").stdout)
    script = tmp_path/"ops/tools/handoff_web.py"
    with script.open("a") as out:
        out.write("\n# reviewed subsequent version\n")
    pilot("arm-next-pair")
    after = json.loads(pilot("status").stdout)
    assert before["script_hashes"] != after["script_hashes"] and before["sessions"] == after["sessions"]


@pytest.mark.parametrize("old_fork", [False, True])
def test_next_pair_migrates_legacy_session_while_interactive_chat_is_busy(tmp_path, pilot, old_fork):
    pilot("run")
    path = tmp_path / ".git/k4-handoff-relay/state.json"
    legacy = json.loads(path.read_text())
    del legacy["fresh_claude"], legacy["claude_work"], legacy["script_hashes"]
    legacy["sessions"]["claude"] = CLAUDE
    if old_fork:
        legacy.update(dedicated_claude=True, claude_source=CLAUDE)
    path.write_text(json.dumps(legacy))
    (tmp_path / "active.json").write_text(json.dumps([{"kind": "interactive", "sessionId": CLAUDE}]))
    pilot("arm-next-pair")
    state = json.loads(pilot("status").stdout)
    assert state["completed"] == legacy["completed"] and state["stop_after"] == 4
    assert state["phase"] == "ready" and state["dispatch"] is None
    assert state["fresh_claude"] and state["sessions"]["claude"] != CLAUDE
    assert "ops/tools/handoff_runner.py" in state["script_hashes"]
    assert not list(Path(state["claude_work"]).parent.rglob(CLAUDE + ".jsonl"))


def test_runner_rejects_other_scripts_and_symbolic_links(tmp_path, pilot):
    runner = tmp_path / "ops/tools/handoff_runner.py"
    link = tmp_path / "handoffs/claude_link.py"
    link.symlink_to(runner)
    for script in ("-c", "ops/tools/handoff_relay.py", "handoffs/claude_link.py"):
        result = subprocess.run([runner, script], capture_output=True, text=True)
        assert result.returncode and "Expected" in result.stderr


@pytest.mark.parametrize("link_kind", ["symlink", "hardlink"])
def test_ambiguous_env_mask_refuses_launch(tmp_path, monkeypatch, link_kind):
    monkeypatch.syspath_prepend(str(SCRIPT.parent))
    import handoff_runner as runner
    (tmp_path / "handoffs").mkdir()
    work = tmp_path / "work"
    work.mkdir()
    marker = tmp_path / "fixture"
    marker.write_text("fixture only")
    secret = tmp_path / ".env"
    if link_kind == "symlink":
        secret.symlink_to(marker)
    else:
        secret.hardlink_to(marker)
    with pytest.raises(ValueError, match="Cannot safely mask"), runner.bubblewrap(tmp_path, work, ["/usr/bin/true"]):
        pytest.fail("Should refuse before constructing a launch")


def test_promoted_and_preregistered_only(monkeypatch):
    monkeypatch.syspath_prepend(str(SCRIPT.parent))
    import handoff_leads
    assert handoff_leads.phone_eligible({"kind":"promoted"})
    assert not handoff_leads.phone_eligible({"kind":"candidate"})
    assert not handoff_leads.phone_eligible({"kind":"possible", "prereg_sha256":"a"*64})


def test_candidate_cannot_reuse_input_hash_without_preregistration(tmp_path, pilot):
    runner = pilot("run", background=True, mode="hold-first")
    try:
        for _ in range(200):
            if (tmp_path / "calls").exists():
                break
            time.sleep(.01)
        note = "turn_030_codex.md"
        plan = "handoffs/turn_029_claude.md"
        assert (tmp_path / "calls").exists()
        rejected = pilot("lead", note, "candidate", plan, "A candidate", "--prereg", plan, check=False)
        assert rejected.returncode and "requires a frozen preregistration" in rejected.stderr
        assert not list((tmp_path / "handoffs/.relay-leads").glob("*.json"))
    finally:
        (tmp_path / "continue").touch()
        runner.communicate(timeout=12)


def test_model_and_effort_pins_at_both_arm_commands(tmp_path, relay_cli):
    for command, extra, claude_effort, codex_effort, timeout in [
        (("arm", "turn_029_claude.md", "--codex-session", CODEX),
         ("--claude-effort", "high", "--codex-effort", "medium", "--timeout-seconds", "23"), "high", "medium", 23),
        (("arm-next-pair",), ("--claude-effort", "low", "--codex-effort", "xhigh",
                              "--timeout-seconds", "42"), "low", "xhigh", 42),
        (("arm-next-pair",), (), "max", "max", 7200),
    ]:
        relay_cli(*command, *extra)
        state = json.loads(relay_cli("status").stdout)
        assert state["efforts"] == {"claude": claude_effort, "codex": codex_effort}
        assert state["models"] == {"claude": "claude-fable-5-2", "codex": "gpt-6.2-astra"}
        assert state["timeout_seconds"] == timeout
        if command[0] == "arm":
            init = json.loads((tmp_path / "init-argv.json").read_text())
            assert init[init.index("--model")+1] == "claude-fable-5-2"
            assert init[init.index("--effort")+1] == claude_effort
            assert init[init.index("--tools")+1] == ""
        relay_cli("run")
        completed = json.loads(relay_cli("status").stdout)["completed"]
        for record, agent in zip(completed[-2:], ("codex", "claude")):
            argv = json.loads((tmp_path / (record["output"] + ".argv.json")).read_text())
            assert (record["model"], record["effort"]) == (state["models"][agent], state["efforts"][agent])
            if agent == "claude":
                assert argv[argv.index("--model")+1] == "claude-fable-5-2"
                assert argv[argv.index("--effort")+1] == claude_effort
                assert argv[argv.index("--tools")+1] == "Read,Edit,Write,Bash"
            else:
                assert argv[argv.index("-m")+1] == "gpt-6.2-astra"
                overrides = [argv[i+1] for i, arg in enumerate(argv) if arg == "-c"]
                assert f'model_reasoning_effort="{codex_effort}"' in overrides
                assert {argv[i+1] for i, arg in enumerate(argv) if arg == "--disable"} >= {
                    "multi_agent", "multi_agent_v2"}


def test_invalid_pins_and_timeout_are_rejected(tmp_path, relay_cli):
    for command in (("arm", "turn_029_claude.md", "--codex-session", CODEX), ("arm-next-pair",)):
        for option in ("--claude-effort", "--codex-effort"):
            assert relay_cli(*command, option, "ultra", check=False).returncode == 2
        assert "positive" in relay_cli(*command, "--timeout-seconds", "0", check=False).stderr
    assert not (tmp_path / "init-argv.json").exists()


@pytest.mark.parametrize("mode,accepted", [
    ("codex-model", 0), ("codex-effort", 0), ("missing-context", 0), ("other-prompt", 0),
    ("missing-completion", 0), ("malformed-context", 0),
    ("claude-model", 1), ("claude-mixed", 1), ("claude-missing", 1),
])
def test_provider_pin_failure_requires_review(pilot, mode, accepted):
    assert pilot("run", mode=mode, check=False).returncode
    state = json.loads(pilot("status").stdout)
    assert state["phase"] == "review" and len(state["completed"]) == accepted
    assert pilot("accept", "--yes", check=False).returncode
    assert pilot("run", check=False).returncode


def test_wrong_initialization_model_refuses_arm(tmp_path, relay_cli):
    (tmp_path / "ready.json").write_text('{"modelUsage":{"different":{}}}')
    result = relay_cli("arm", "turn_029_claude.md", "--codex-session", CODEX, check=False)
    assert result.returncode and "different" in result.stderr
    assert not (tmp_path / ".git/k4-handoff-relay/state.json").exists()


@pytest.mark.parametrize("agent,signum", [
    ("claude", signal.SIGINT), ("codex", signal.SIGTERM), ("codex", None),
])
def test_interrupt_reaps_worker_and_detached_jobs(tmp_path, pilot, agent, signum):
    import fcntl

    notes = tmp_path / "handoffs"
    marker = notes / "job-ready"
    (notes / "claude_interrupt_probe.py").write_text(
        "import fcntl, time\n"
        "with open('handoffs/job-lock', 'w') as lock:\n"
        "    fcntl.flock(lock, fcntl.LOCK_EX)\n"
        "    open('handoffs/job-ready', 'w').close()\n"
        "    time.sleep(30)\n")
    runner = pilot("run", mode=f"background-jobs-{agent}", background=True)
    job_file = tmp_path / "job-pids"
    try:
        for _ in range(300):
            if job_file.exists() and (agent == "codex" or marker.exists()):
                break
            time.sleep(.01)
        leader, child, detached = json.loads(job_file.read_text())
        assert os.getpgid(child) == leader and os.getsid(detached) == detached
        if agent == "claude":
            assert marker.exists()
        if signum is not None:
            runner.send_signal(signum)
        runner.communicate(timeout=8)
        assert runner.returncode
        state = json.loads(pilot("status").stdout)
        assert state["phase"] == "review" and state["dispatch"].endswith(agent + ".md")
        if signum is None:
            assert "timed out" in state["reason"]
        if agent == "claude":
            # The actual bubblewrapped workload held this file for its lifetime.
            with (notes / "job-lock").open() as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for pid in (leader, child, detached):
            assert not Path(f"/proc/{pid}").exists()
    finally:
        if runner.poll() is None:
            runner.kill()
            runner.communicate()
        if job_file.exists():
            for pid in json.loads(job_file.read_text()):
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass


def test_end_legacy_batch_after_discard_and_script_change(tmp_path, pilot):
    pilot("run")
    pilot("ledger", "--yes")
    pilot("arm-next-pair", "--turns", "6")
    assert pilot("run", mode="claude-result-error", check=False).returncode
    assert pilot("end-batch", "--yes", check=False).returncode
    pilot("discard", "--yes")
    path = tmp_path / ".git/k4-handoff-relay/state.json"
    state = json.loads(path.read_text())
    del state["models"], state["efforts"]
    for row in state["completed"]:
        del row["model"], row["effort"]
    path.write_text(json.dumps(state))
    with (tmp_path / "ops/tools/handoff_relay.py").open("a") as f:
        f.write("\n# newly installed relay\n")
    original = path.read_bytes()
    assert "5 unused" in pilot("end-batch").stdout
    assert path.read_bytes() == original
    pilot("end-batch", "--yes")
    closed = json.loads(path.read_text())
    assert closed == dict(state, batch_size=1, stop_after=3, phase="done")
    result, _ = json.JSONDecoder().raw_decode(pilot("ledger").stdout)
    assert list(result) == ["turn_032_codex"]
    pilot("ledger", "--yes")
    assert set(json.loads((tmp_path / "exhaustion_log.json").read_text())) == {
        "turn_030_codex", "turn_031_claude", "turn_032_codex"}
    assert (tmp_path / "calls").read_text().splitlines() == ["codex", "claude", "codex", "claude"]
    assert pilot("end-batch", "--yes", check=False).returncode
    pilot("arm-next-pair")
    assert json.loads(pilot("status").stdout)["retry_turn"] == "turn_035_claude.md"


def test_end_empty_batch_releases_all_turns(pilot):
    pilot("end-batch", "--yes")
    state = json.loads(pilot("status").stdout)
    assert (state["phase"], state["batch_size"], state["stop_after"]) == ("done", 0, 0)
    assert pilot("ledger", "--yes", check=False).returncode


def test_ledger_accepts_every_nonempty_size_through_eight(tmp_path, relay_cli):
    relay_cli("arm", "turn_029_claude.md", "--codex-session", CODEX, "--turns", "8")
    relay_cli("run")
    path = tmp_path / ".git/k4-handoff-relay/state.json"
    state = json.loads(path.read_text())
    for size in range(1, 9):
        path.write_text(json.dumps(dict(state, batch_size=size)))
        result, _ = json.JSONDecoder().raw_decode(relay_cli("ledger").stdout)
        assert set(result) == {Path(row["output"]).stem for row in state["completed"][-size:]}
    for size in (0, 9):
        path.write_text(json.dumps(dict(state, batch_size=size)))
        assert relay_cli("ledger", "--yes", check=False).returncode
