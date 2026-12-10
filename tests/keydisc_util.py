import importlib.util, os, sys

# The fork() DeprecationWarning `multiprocessing.popen_fork` raises under pytest-xdist (the test
# process is multi-threaded by xdist's own machinery). Test modules that fork a pool filter it
# module-wide. Never switch the start method to silence it: the runner tests' autouse
# `_shuffled_k4` fixture relies on fork inheriting its monkeypatch, and a spawn/forkserver worker
# would see the real K4 CT (Task 18 rulings F6, N5).
FORK_DEPRECATION_FILTER = ("ignore:This process \\(pid=\\d+\\) is multi-threaded, use of fork\\(\\)"
                           " may lead to deadlocks in the child\\.:DeprecationWarning")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for p in (os.path.join(ROOT, "src"), os.path.join(ROOT, "scripts", "campaigns")):
    if p not in sys.path:
        sys.path.insert(0, p)

def load_panel():
    name = "panel_cribs"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, "kryptosbot", "panel_cribs.py"))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod

def small_words(lengths, per_len, must=()):
    """Deterministic sub-dictionary: the first `per_len` words of each length in sorted D, plus `must`."""
    from keydisc.prereg import build_dictionary
    D, _ = build_dictionary()
    out = set(must)
    for p in lengths:
        out.update(sorted(w for w in D if len(w) == p)[:per_len])
    return sorted(out)
