# scripts/ - experiment script conventions

Loaded when working under `scripts/`. Moved here from the root `CLAUDE.md` on 2026-11-30. Root `exhaustion_log.json` is the authoritative experiment log; search with `run_attack.py --list --verbose | grep KEYWORD` before writing anything new.

**Naming:** `e_` = experiment, `f_` = formal campaign, `h_` = harness (in `scripts/hypothesis_tests/`), `blitz_` = fast hypothesis sweep. `_infra/` = utilities, not attacks.

**Second runner — `run_lean.py`** (root, separate from `run_attack.py`): two-phase — Phase A is local multiprocessing with zero tokens (statistical profiling, simple-cipher disproof, keyword sweeps, columnar brute-force); Phase B spends tokens on an Agent SDK synthesis pass over Phase A outputs. Use `run_lean.py` for token-efficient sweeps where the LLM only adds value at synthesis; use `run_attack.py` for script-family dispatch. Don't confuse them.

**Standard contract** (template: `scripts/examples/e_caesar_standard.py`):
```python
def attack(ciphertext: str, **params) -> list[tuple[float, str, str]]:
    """Returns [(score, plaintext, method_description), ...] sorted by score desc."""
```

**Adding a new script:** Use the template. Place under `scripts/<family>/`, name `e_<family>_<nn>_<description>.py`, register in root `exhaustion_log.json`, import constants from `kryptos.kernel.constants` (never hardcode). Bootstrap: `_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))` for 2-deep scripts (see below for 3+ levels).

- **Standalone script `_ROOT` depth**: The bootstrap snippet (`_ROOT = os.path.dirname(os.path.dirname(...))`) assumes the script is exactly 2 directories deep (e.g. `scripts/grille/e_foo.py`). Scripts at 3+ levels need additional `os.path.dirname()` wrappers or they'll get `ModuleNotFoundError`. Robust alternative: `_ROOT = os.path.dirname(os.path.abspath(__file__))` then `while not os.path.exists(os.path.join(_ROOT, 'src')): _ROOT = os.path.dirname(_ROOT)`.
