"""Phase execution: blocks, fork pool, checkpoint/resume, null phase, halts and outputs (spec sections 7, 9, 11).

Deviations from the plan's task-11 brief, per controller rulings R-P4/R-P5 and final review FR-1..FR-9:

- `cell_sizes_for` (R-P5): sizes are computed ANALYTICALLY per family descriptor, not by
  materializing every Trans in `blocks` (infeasible for F1u/F2D at full-phase scale).
  Every family's `cell_id` collapses a structural dimension (width for F1s/F1u, the specific
  permutation for F1k/F2A/F2D), so a cell's population is a closed-form count over that
  dimension, accumulated over exactly the `blocks` given.
- Merging (R-P4, realized per FR-1): every per-cell quantity a record carries is an integer
  (counters, and histograms {checks: n_systems} in place of the old float accumulators), so a
  record is merged EXACTLY and order-independently the moment it arrives, then dropped. The
  parent never holds the records, and pooled, serial and resumed runs agree bit for bit:
  `exp_consistent`, `e_false`, `E_total` and `E_cons_total` are formed once, at the end, with
  `math.fsum` in sorted order. Examples keep the smallest `examples_per_cell` by (block_id,
  index); survivors and flagged configurations are sorted by a total key at output; block sets
  are kept per family descriptor, not per cell.
- Null records (FR-1) carry no per-cell data beyond block-level counts, any survivors (a null
  survivor halts the phase anyway) and the hash of the null cell selection -- except (FR-12b,
  task 18) a compact `{cid: n_consistent}` map, `n_consistent` alone and nothing else per cell,
  added so a later phase can calibrate CONSISTENCY_EXCESS against the null (`excess_null_calibration`).
  A cell's null status is derived from per-block shuffle coverage of its descriptor.
- Null scope (FR-2, spec section 7.1): F0/F1s/F1u get a full null. For the heavy families the
  null evaluates ONLY the systems of survivor, CONSISTENCY_EXCESS and canary cells, through
  `run_sweep(cell_filter=...)`, so its cost is ~20 x (selected / all systems), not 20 x all.
- Checkpoint (FR-1, FR-4): main records store their cells compactly (zlib + base64 of a
  positional JSON encoding); the header records the universe hash, the code hash and the
  format. A resume under different code, or into a checkpoint whose header is missing, is
  refused. A pre-flight check refuses to start when the projected checkpoint does not fit.
"""
from __future__ import annotations

import base64
import csv
import glob
import hashlib
import json
import math
import multiprocessing as mp
import os
import platform
import random
import shutil
import signal
import subprocess
import sys
import time
import zlib
from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, wait
from dataclasses import dataclass
from functools import lru_cache
from itertools import islice
from typing import Any, Callable, Iterable, Iterator, Mapping, Optional

from kryptos.kernel.constants import CRIB_DICT, CT

from keydisc import transpo as T
from keydisc.prereg import (PREREG, ROOT, W_TABLE, PreregMismatch, build_dictionary, file_sha256, prereg_hash,
                            verify_frozen_inputs)
from keydisc.screen import DictIndex
from keydisc.stats import canary_cells, expected_false_per_system, poisson_upper
from keydisc.sweep import (Universe, cell_id, expected_from_hist, periods_of_cell, run_sweep, split_cell_id,
                           system_str, systems_for)

PHASE_FAMILIES = {1: ("F0", "F1s", "F1u"), 2: ("F2A",), 3: ("F2D",), 4: ("F1k",)}
FULL_NULL_FAMILIES = ("F0", "F1s", "F1u")
L = PREREG["L"]
F1W = range(PREREG["f1_widths"][0], PREREG["f1_widths"][1] + 1)
F1KW = range(PREREG["f1k_widths"][0], PREREG["f1k_widths"][1] + 1)

# FR-7: spec section 12 family keyspaces (raw configurations per system). F2D has no fixed
# number (dictionary orders); its per-cell n_raw == n_expected check covers it.
SPEC_FAMILY_CONFIGS = {"F0": 1, "F1s": 380, "F1u": 144_400, "F2A": 4_037_912 * 4, "F1k": 139_806_976}

CHECKPOINT_FORMAT = 2
CELL_FIELDS = ("n_raw", "n_systems", "n_consistent", "n_consistent_raw", "n_survivors", "n_tuples",
               "n_cons_significant", "n_verify_fail")
_NF = len(CELL_FIELDS)
# FR-1 pre-flight projection constants. Measured 2026-09-28 on the bench shuffle with the full PREREG
# universe: compressed main records cost 8.7-18.8 bytes per cell (F0 114 cells, F1s 1,588, F2A 397,
# F1k 849, F1u 13,584 cells = 221 KB, down from 4.31 MB); null records 172-197 bytes, plus a 64-char
# selection hash in the heavy phases. The constants are those maxima with ~1.7-2.3x headroom, so the
# projection is an upper estimate. The benchmark prints the measured bytes per record for the phase.
# Null records gained the per-cell n_consistent map ('ncz', FR-12b), about 56 bytes of framing plus
# about 4.1 bytes per selected cell: measured 322 bytes at 1 cell and 545 mean for full-null records,
# whose largest ncz was 840 bytes (so ~1,025 for the largest record, inferred, not measured directly);
# projected ~492 for phase 4 (~42 cells per block). 1024 covers that maximum and is ~2.1x the phase-4
# projection (N4).
CKPT_BYTES_PER_CELL = 32
CKPT_RECORD_OVERHEAD = 400
CKPT_NULL_RECORD_BYTES = 1024
CKPT_RESERVE_BYTES = 1 << 30

# FR-8: the typo-engine Mode B ledgers behind spec G6's "typo-engine zero at widths 11-13, p 3-13".
# Confirmed 2026-09-28 before freezing these hashes: rows 'columnar|w|geometry|B|KA/KA/+|layer|p|class'
# come from exact branch-and-bound over EVERY column order (runs' cfg: modes [B], families columnar),
# the KA/KA/+ cell computes t = KA(C*[g[q]]) - KA(crib) keyed by q % p (key_then_trans) or g[q] % p
# (trans_then_key) with g = columnar_gather -- the same equations as build_equations for F2 with
# before/after (pinned by test_typo_modeb_equations_match_build_equations).
TYPO_MODEB_LEDGERS = {
    "results/e_typo_matrix_transposition_01/modeB_stage1_w2-13_p1-7_2026_09_27/coverage_ledger.csv":
        "1eedcb65a0cf3a7611c7dc13cbd4a273c946a8ae951a5bd3b98e918dd4295de1",
    "results/e_typo_matrix_transposition_01/modeB_stage2a_w2-13_p8-13_2026_09_27/coverage_ledger.csv":
        "8d4403354fdf152c5d4a647870506a5fb167256eb0fc0eec4b1a6a5afe0d5f1c",
}
TYPO_EXACT_VERDICTS = ("ZERO_SURVIVORS_EXACT", "NO_TYPO_SURVIVORS_EXACT", "SURVIVORS_EXACT")
_LAYER_TO_PL = {"key_then_trans": "before", "trans_then_key": "after"}

THREAD_VARS = ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS", "NUMEXPR_NUM_THREADS")
_CODE_EXTRA = (
    os.path.join("scripts", "campaigns", "f_key_discovery_algebraic_v1.py"),
    os.path.join("scripts", "transposition", "e_typo_matrix_transposition_01.py"),
    os.path.join("src", "kryptos", "kernel", "transforms", "transposition.py"),
    os.path.join("kryptosbot", "panel_cribs.py"),
)

# T8-5: units of the ledger and result fields (raw configurations vs deduplicated systems).
FIELD_UNITS = {
    "n_raw": "raw transposition configurations enumerated in the cell (every member counted)",
    "n_expected": "analytic raw configuration count of the cell (cell_sizes_for); complete iff n_raw == n_expected",
    "n_systems": "deduplicated crib-equation systems (distinct crib keys within a block; Amendment Am2)",
    "n_consistent": "deduplicated systems that are consistent",
    "n_consistent_raw": "raw configurations whose system is consistent",
    "exp_consistent": "expected consistent count under a random CT: sum over deduplicated systems of 26^-checks",
    "hist_checks": "deduplicated systems per checks value (integer histogram; exp_consistent is derived from it)",
    "n_cons_significant": "raw configurations flagged CONSISTENCY_SIGNIFICANT (one per member)",
    "exp_cons_sig": "sum over deduplicated systems passing the configuration flag of 26^-checks",
    "n_survivors": "raw configurations with at least one dictionary word tuple",
    "n_tuples": "raw (configuration, word tuple) pairs",
    "e_false": "n_systems x the per-system analytic false-survivor expectation",
    "e_total": "sum of e_false over cells: counts deduplicated systems (Am2), not raw configurations",
    "e_cons_total": "sum of exp_cons_sig over cells: counts deduplicated systems; compare with the raw "
                    "n_cons_significant only through n_systems",
    "n_solves": "solve() calls (deduplicated systems solved)",
    "n_screen_calls": "dictionary-screen calls (consistent deduplicated systems)",
}


class HaltForAudit(RuntimeError):
    pass


class InsufficientDisk(RuntimeError):
    """The projected checkpoint does not fit on the output volume (FR-1 pre-flight)."""


class OutDirInUse(RuntimeError):
    """out_dir already holds a checkpoint or results.json and neither resume nor restart was asked (FR-6)."""


@dataclass(frozen=True)
class Block:
    family: str
    key: tuple

    @property
    def id(self) -> str:
        return self.family + "|" + ",".join(map(str, self.key))


def blocks_for_phase(phase: int, dict_words: Mapping[int, list]) -> list[Block]:
    out: list[Block] = []
    fams = PHASE_FAMILIES[phase]
    if "F0" in fams:
        out.append(Block("F0", ()))
    if "F1s" in fams:
        out.append(Block("F1s", ()))
    if "F1u" in fams:
        out += [Block("F1u", (w1,)) for w1 in F1W]
    if "F2A" in fams:
        for w in range(PREREG["f2_all_order_widths"][0], PREREG["f2_all_order_widths"][1] + 1):
            for g in T.F2_GEOMETRIES:
                prefixes = [()] if w <= 3 else [(a, b) for a in range(w) for b in range(w) if a != b]
                out += [Block("F2A", (w, g) + pre) for pre in prefixes]
    if "F2D" in fams:
        for w in range(PREREG["f2_dict_order_widths"][0], PREREG["f2_dict_order_widths"][1] + 1):
            n = len(T.f2d_unique_orders(dict_words.get(w, []), w)) if dict_words.get(w) else 0
            chunks = max(1, math.ceil(n / PREREG["f2d_chunk"])) if n else 0
            for g in T.F2_GEOMETRIES:
                out += [Block("F2D", (w, g, c)) for c in range(chunks)]
    if "F1k" in fams:
        for w1 in F1KW:
            for d1 in T.DIRECTIONS:
                for o1 in range(math.factorial(w1)):
                    for w2 in F1KW:
                        for d2 in T.DIRECTIONS:
                            out.append(Block("F1k", (w1, d1, o1, w2, d2)))
    return out


def iter_block(block: Block, dict_words: Mapping[int, list]) -> Iterator:
    f, k = block.family, block.key
    if f == "F0":
        return T.iter_f0(L)
    if f == "F1s":
        return T.iter_f1s(L, F1W)
    if f == "F1u":
        return T.iter_f1u_block(L, k[0], F1W)
    if f == "F2A":
        return T.iter_f2a_block(L, k[0], k[1], tuple(k[2:]))
    if f == "F2D":
        w, g, c = k
        orders = T.f2d_unique_orders(dict_words.get(w, []), w)
        return T.iter_f2d_block(L, w, g, orders[c * PREREG["f2d_chunk"]:(c + 1) * PREREG["f2d_chunk"]])
    if f == "F1k":
        return T.iter_f1k_block(L, *k)
    raise ValueError(f)


def descriptors_in_block(block: Block) -> int:
    """How many cell descriptors one block touches (F1s: 2 orders x 2 directions; F1u: 16)."""
    return {"F1s": 4, "F1u": 16}.get(block.family, 1)


def variant_ct(variant: str) -> str:
    if variant == "k4":
        return CT
    kind, seed = variant.split(":")
    letters = list(CT)
    random.Random(int(seed)).shuffle(letters)
    out = "".join(letters)
    if kind == "bench" and out == CT:
        raise HaltForAudit("bench shuffle equals the real CT")
    return out


# ---------------------------------------------------------------------------------------------
# Code identity and environment (FR-4, FR-9)
# ---------------------------------------------------------------------------------------------

def code_files(root: str = ROOT) -> list[str]:
    """Repo-relative paths of every file whose content can change a result, sorted."""
    pkg = sorted(os.path.relpath(p, root) for p in glob.glob(os.path.join(root, "scripts", "campaigns", "keydisc", "*.py")))
    return pkg + sorted(_CODE_EXTRA)


def _git(root: str, *args: str) -> tuple[bool, str]:
    try:
        out = subprocess.run(["git", "-C", root, *args], capture_output=True, text=True, timeout=60, check=True)
    except (OSError, subprocess.SubprocessError) as exc:
        return False, f"{type(exc).__name__}: {exc}"
    return True, out.stdout


def code_identity(root: str = ROOT) -> dict[str, Any]:
    """sha256 over (path, file sha256) of `code_files()` plus the CT and crib data; git HEAD and a dirty flag.

    git_dirty is True when any of those files differs from HEAD (uncommitted); None when git is unavailable."""
    files = code_files(root)
    per_file = {rel: file_sha256(os.path.join(root, rel)) for rel in files}
    h = hashlib.sha256()
    for rel in files:
        h.update(f"{rel}\0{per_file[rel]}\n".encode())
    h.update(json.dumps({"ct": CT, "cribs": sorted(CRIB_DICT.items())}, sort_keys=True).encode())
    ok_head, head = _git(root, "rev-parse", "HEAD")
    ok_dirty, status = _git(root, "status", "--porcelain", "--", *files)
    err = None if (ok_head and ok_dirty) else (head if not ok_head else status).strip()
    return {"code_hash": h.hexdigest(), "files": per_file, "git_head": head.strip() if ok_head else None,
            "git_dirty": bool(status.strip()) if ok_dirty else None, "git_error": err}


def _cpu_flags() -> tuple[str, str]:
    flags, model = "", ""
    try:
        with open("/proc/cpuinfo") as fh:
            for line in fh:
                if line.startswith("flags") and not flags:
                    flags = line.split(":", 1)[1].strip()
                if line.startswith("model name") and not model:
                    model = line.split(":", 1)[1].strip()
    except OSError as exc:
        flags = f"unavailable ({exc})"
    return model, " ".join(f for f in flags.split() if f.startswith(("avx", "sse4", "bmi", "popcnt")))


def env_report(workers: int, batch_size: int, affinity: Any, correctness: str) -> dict[str, Any]:
    """Org-policy environment block: versions, CPU flags, workers, batch size, threads, affinity, correctness."""
    import numpy
    model, flags = _cpu_flags()
    return {"python": sys.version.split()[0], "platform": platform.platform(), "numpy": numpy.__version__,
            "cpu_model": model, "cpu_flags_subset": flags, "workers": workers, "batch_size": batch_size,
            "affinity": affinity,
            "native_threads": {"parent": {v: os.environ.get(v) for v in THREAD_VARS},
                               "workers": "forced to 1 in every pool worker (_init_worker)"},
            "correctness": correctness}


# ---------------------------------------------------------------------------------------------
# Workers and the compact checkpoint encoding (FR-1)
# ---------------------------------------------------------------------------------------------

_STATE: dict = {}


def _init_worker(cpu_queue) -> None:
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    for var in THREAD_VARS:
        os.environ[var] = "1"
    if cpu_queue is not None:
        try:
            os.sched_setaffinity(0, {cpu_queue.get_nowait()})
        except Exception as exc:  # noqa: BLE001 - affinity is optional; log and continue unpinned
            print(f"affinity not applied: {exc!r}", flush=True)


def encode_cells(cells: Mapping[str, dict]) -> str:
    """Positional, zlib-compressed, base64 encoding of a record's cells:
    cid -> [CELL_FIELDS..., hist_checks pairs, hist_cons_sig pairs(, examples)]."""
    payload = {}
    for cid, c in cells.items():
        row: list = [c[f] for f in CELL_FIELDS]
        row.append(sorted(c["hist_checks"].items()))
        row.append(sorted(c["hist_cons_sig"].items()))
        if c["examples"]:
            row.append(c["examples"])
        payload[cid] = row
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return base64.b64encode(zlib.compress(raw, 6)).decode("ascii")


def decode_cells(blob: str) -> dict:
    return json.loads(zlib.decompress(base64.b64decode(blob)))


def encode_null_consistent(cells: Mapping[str, dict]) -> str:
    """FR-12b: zlib + base64 JSON of a null record's per-cell `n_consistent` only (no other
    per-cell field), cid -> int, for every cell the null task evaluated. Same encoding as
    `encode_cells`/`decode_cells` (a plain map here, not positional rows), so that a later phase
    can calibrate CONSISTENCY_EXCESS against the null instead of only the block-level counts FR-1
    kept."""
    payload = {cid: c["n_consistent"] for cid, c in cells.items()}
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return base64.b64encode(zlib.compress(raw, 6)).decode("ascii")


def _run_block_local(args) -> dict:
    block, variant = args
    st = _STATE
    t0 = time.perf_counter()
    is_null = variant.startswith("shuf:")
    res = run_sweep(variant_ct(variant), CRIB_DICT, st["universe"], st["index"], st["motivated"],
                    iter_block(block, st["dict_words"]), cell_sizes=st["cell_sizes"],
                    examples_cap=PREREG["examples_per_cell"], verify_survivors=True,
                    flag=PREREG["consistency_config_flag"],
                    cell_filter=st.get("null_filter") if is_null else None)
    surv = res["survivors"]
    rec = {"block": block.id, "variant": variant, "n_survivors": len(surv),
           "n_verify_fail": sum(1 for s in surv if not s.get("verified", True)), "survivors": surv,
           "n_solves": res["n_solves"], "n_screens": res["n_screens"], "elapsed": time.perf_counter() - t0}
    if is_null:
        rec["sel"] = st.get("null_sel")
        rec["ncz"] = encode_null_consistent(res["cells"])
    else:
        rec["flagged"] = res["flagged"]
        rec["cz"] = encode_cells(res["cells"])
    return rec


def _dispatch(args) -> dict:
    import keydisc.runner as me  # late lookup so tests can monkeypatch _run_block_local
    return me._run_block_local(args)


def _dispatch_batch(batch) -> list[dict]:
    return [_dispatch(t) for t in batch]


def repair_checkpoint_tail(path: str) -> int:
    if not os.path.exists(path):
        return 0
    with open(path, "rb") as fh:
        data = fh.read()
    if not data or data.endswith(b"\n"):
        return 0
    cut = data.rfind(b"\n") + 1
    with open(path, "wb") as fh:
        fh.write(data[:cut])
    return len(data) - cut


# ---------------------------------------------------------------------------------------------
# Exact, order-independent accumulators (FR-1)
# ---------------------------------------------------------------------------------------------

class _Deferred:
    """Defer SIGINT/SIGTERM while one record is merged, so an interrupt never leaves a record half
    applied (the property ruling T11-3 guarded); the interrupt is re-raised right after."""

    def __enter__(self):
        self.hit = False
        self.prev = {}
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                self.prev[sig] = signal.signal(sig, self._handler)
            except ValueError:  # not the main thread: nothing to defer
                pass
        return self

    def _handler(self, *_a) -> None:
        self.hit = True

    def __exit__(self, exc_type, *_exc) -> bool:
        for sig, prev in self.prev.items():
            signal.signal(sig, prev)
        if self.hit and exc_type is None:
            raise KeyboardInterrupt()
        return False


class MainAccumulator:
    """Merged main-phase state. Integer counters and histograms add exactly, so arrival order is irrelevant."""

    def __init__(self, examples_cap: int):
        self.cap = examples_cap
        self.cells: dict[str, list] = {}  # cid -> [CELL_FIELDS..., hist_checks dict, hist_cons_sig dict]
        self.examples: dict[str, list] = {}  # cid -> smallest `cap` of (block_id, index, example)
        self.desc_blocks: dict[str, set] = {}
        self.survivors: list = []
        self.flagged: list = []
        self.done: set = set()
        self.n_solves = 0
        self.n_screens = 0

    def add(self, rec: Mapping) -> None:
        bid = rec["block"]
        if bid in self.done:
            return
        descs = set()
        for cid, row in decode_cells(rec["cz"]).items():
            acc = self.cells.get(cid)
            if acc is None:
                acc = self.cells[cid] = [0] * _NF + [{}, {}]
            for i in range(_NF):
                acc[i] += row[i]
            for slot in (_NF, _NF + 1):
                h = acc[slot]
                for k, n in row[slot]:
                    h[k] = h.get(k, 0) + n
            if len(row) > _NF + 2:
                merged = self.examples.get(cid, []) + [(bid, i, ex) for i, ex in enumerate(row[_NF + 2])]
                merged.sort(key=lambda t: (t[0], t[1]))
                self.examples[cid] = merged[: self.cap]
            descs.add(split_cell_id(cid)[0])
        for d in descs:
            self.desc_blocks.setdefault(d, set()).add(bid)
        self.survivors.extend(rec["survivors"])
        self.flagged.extend(rec["flagged"])
        self.n_solves += rec.get("n_solves", 0)
        self.n_screens += rec.get("n_screens", 0)
        self.done.add(bid)


class NullAccumulator:
    """Null-phase state: per-block shuffle coverage, null survivors, the selection hashes seen, and
    (FR-12b) each shuffle's per-cell `n_consistent`, summed across blocks exactly the way
    `MainAccumulator` sums a K4 cell across blocks, so `excess_null_calibration` compares like
    with like. `missing_ncz` records whether any null record processed (live or replayed from a
    checkpoint) lacked the map -- e.g. an older checkpoint written before FR-12b -- in which case
    the calibration is reported unavailable rather than computed on partial data.

    F3 (task-18 fix round 1): `self.seen[block_id]` is also how `excess_null_calibration` checks
    completeness before trusting the per-shuffle counts at all. A HALTED_FOR_AUDIT null survivor
    (`on_null`'s HaltForAudit) or a KeyboardInterrupt (INTERRUPTED) can both stop `run_phase`
    partway through the null phase, leaving some (block, seed) tasks never dispatched or never
    finished -- those never reach `add`, so `self.seen[block_id]` will not cover the full
    `range(n_shuffles)` for every block the null was supposed to run. Reporting a calibration off
    that partial coverage (available=True with per-shuffle counts silently biased low by the
    missing tasks) would make `k4_rank_p` misleadingly small; `excess_null_calibration` checks
    this coverage first and reports unavailable instead."""

    def __init__(self):
        self.seen: dict[str, set] = {}
        self.survivors: list = []
        self.surv_cells: set = set()
        self.surv_blocks: set = set()
        self.sels: set = set()
        self.n_solves = 0
        self.n_screens = 0
        self.consistent: dict[int, dict[str, int]] = {}  # seed -> cid -> n_consistent
        self.missing_ncz = False

    def is_done(self, block_id: str, variant: str) -> bool:
        return int(variant.split(":")[1]) in self.seen.get(block_id, ())

    def add(self, rec: Mapping) -> None:
        seed = int(rec["variant"].split(":")[1])
        s = self.seen.setdefault(rec["block"], set())
        if seed in s:
            return
        s.add(seed)
        self.sels.add(rec.get("sel"))
        if rec["n_survivors"] or rec["n_verify_fail"]:
            self.surv_blocks.add(rec["block"])
            self.survivors.extend(rec.get("survivors", []))
            self.surv_cells.update(x["cell"] for x in rec.get("survivors", []))
        blob = rec.get("ncz")
        if blob:
            bucket = self.consistent.setdefault(seed, {})
            for cid, n in decode_cells(blob).items():
                bucket[cid] = bucket.get(cid, 0) + n
        else:
            self.missing_ncz = True
        self.n_solves += rec.get("n_solves", 0)
        self.n_screens += rec.get("n_screens", 0)


def finalize_cells(acc: MainAccumulator) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for cid in sorted(acc.cells):
        row = acc.cells[cid]
        c: dict = dict(zip(CELL_FIELDS, row[:_NF]))
        c["periods"] = list(periods_of_cell(cid))
        c["hist_checks"] = {k: row[_NF][k] for k in sorted(row[_NF])}
        c["hist_cons_sig"] = {k: row[_NF + 1][k] for k in sorted(row[_NF + 1])}
        c["exp_consistent"] = expected_from_hist(row[_NF])
        c["exp_cons_sig"] = expected_from_hist(row[_NF + 1])
        c["examples"] = [ex for _, _, ex in acc.examples.get(cid, [])]
        out[cid] = c
    return out


# ---------------------------------------------------------------------------------------------
# Cell sizes, null selection and null status
# ---------------------------------------------------------------------------------------------

def cell_sizes_for(blocks, universe: Universe, dict_words) -> dict[str, int]:
    """Analytic per-family-descriptor sizes, expanded over `systems_for` (Ruling R-P5).

    Every family's `cell_id` collapses a structural dimension: F1s/F1u drop width, F1k
    drops both permutation orders (keeping only the widths and directions), and F2A/F2D
    drop the specific permutation (keeping only width and geometry). So the population of
    a cell is a closed-form count over that dropped dimension -- computed once per
    surviving "descriptor" (the fields `cell_id` actually keeps) and independent of which
    system it is paired with. Descriptor sizes, summed over the blocks actually given:
    F0 1; F1s (order, dir) len(F1W) per F1s block seen (there is only ever one); F1u
    (o1, d1, o2, d2) len(F1W) per F1u block seen (one per width w1); F1k (w1, d1, w2, d2)
    w2! per block seen (one per o1 index); F2A (w, g) (w - len(prefix))! per block seen;
    F2D (w, g) the block's own dictionary-order chunk size. Summed over every block of a
    full un-truncated phase this reduces to the ruling's closed forms (F1s 95; F1u
    95*95; F1k w1!*w2!; F2A w!; F2D len(f2d_unique_orders(words_w, w))), but a truncated
    `blocks` list (block_limit, blocks_override) yields the smaller true population
    instead of the full-phase count -- required so `cell_sizes[cid]` always equals the
    actual number of raw items `run_sweep` will see for that cell in *this* run.

    T11-2: `f2d_unique_orders` (a dictionary-order scan) is memoized per width.
    """
    n_f1w = len(F1W)
    counts: dict[tuple, int] = {}
    reps: dict[tuple, T.Trans] = {}
    f2d_n_total: dict[int, int] = {}

    def add(desc: tuple, n: int, rep: T.Trans) -> None:
        counts[desc] = counts.get(desc, 0) + n
        reps.setdefault(desc, rep)

    for b in blocks:
        f = b.family
        if f == "F0":
            add(("F0",), 1, T.Trans("F0", (), ()))
        elif f == "F1s":
            for order in T.ORDERS:
                for d in T.DIRECTIONS:
                    add(("F1s", order, d), n_f1w, T.Trans("F1s", (0, order, d), ()))
        elif f == "F1u":
            for o1 in T.ORDERS:
                for d1 in T.DIRECTIONS:
                    for o2 in T.ORDERS:
                        for d2 in T.DIRECTIONS:
                            add(("F1u", o1, d1, o2, d2), n_f1w, T.Trans("F1u", (0, o1, d1, 0, o2, d2), ()))
        elif f == "F1k":
            w1, d1, _o1, w2, d2 = b.key
            add(("F1k", w1, d1, w2, d2), math.factorial(w2), T.Trans("F1k", (w1, (), d1, w2, (), d2), ()))
        elif f == "F2A":
            w, g, *prefix = b.key
            add(("F2A", w, g), math.factorial(w - len(prefix)), T.Trans("F2A", (w, g), ()))
        elif f == "F2D":
            w, g, c = b.key
            if w not in f2d_n_total:
                f2d_n_total[w] = len(T.f2d_unique_orders(dict_words.get(w, []), w))
            n_total = f2d_n_total[w]
            chunk = PREREG["f2d_chunk"]
            n = max(0, min(chunk, n_total - c * chunk))
            add(("F2D", w, g), n, T.Trans("F2D", (w, g), ()))
        else:
            raise ValueError(f)

    sizes: dict[str, int] = {}
    for desc, n in counts.items():
        rep = reps[desc]
        for system in systems_for(rep.family, universe):
            sizes[cell_id(rep, system)] = n
    return sizes


def e_total_upper_bound(cell_sizes: Mapping[str, int], universe: Universe) -> float:
    """Analytic phase E_total upper bound (FR-9): raw configuration counts x W-table products.
    Deduplication only lowers the realized E_total, which counts deduplicated systems."""
    return math.fsum(cell_sizes[cid] * expected_false_per_system(periods_of_cell(cid), W_TABLE, universe.rotations,
                                                                 PREREG["n_cribs"])
                     for cid in sorted(cell_sizes))


def _is_full_null(cid: str) -> bool:
    return cid.split("|", 1)[0] in FULL_NULL_FAMILIES


@lru_cache(maxsize=1 << 20)
def _poisson_bound(mu: float, q: float) -> int:
    return poisson_upper(mu, q)


def consistency_excess(c: Mapping) -> bool:
    return c["n_consistent"] > _poisson_bound(c["exp_consistent"], PREREG["poisson_quantile"])


def null_selection(cells: Mapping[str, dict], excess: set, desc_blocks: Mapping[str, set]) -> dict:
    """Cells the null evaluates (spec section 7.1, FR-2): every F0/F1s/F1u cell, plus, for the heavy
    families, survivor, CONSISTENCY_EXCESS and canary cells. The canary is unchanged: seed, fraction
    and sorted heavy cell ids. `filter` is None when every cell is selected (a full null).

    Also returns `full` and `canary` (F2, task-18 fix round 1): the two components of `selected`
    that depend only on the cell universe and the frozen canary seed/fraction, never on K4's own
    outcome (`surv` and `excess` do). `excess_null_calibration` uses `full | canary` as its
    outcome-blind scope U, per the controller ruling, so that comparing K4 against the null never
    compares a K4-selected cell set against a null that only ever got to indict that same set."""
    full = {cid for cid in cells if _is_full_null(cid)}
    surv = {cid for cid, c in cells.items() if c["n_survivors"]}
    heavy = [cid for cid in cells if cid not in full]
    canary = set(canary_cells(heavy, PREREG["canary_seed"], PREREG["canary_fraction"]))
    selected = full | surv | set(excess) | canary
    filt = None if len(selected) == len(cells) else frozenset(selected)
    sel_hash = "ALL" if filt is None else hashlib.sha256("\n".join(sorted(selected)).encode()).hexdigest()
    descs = {split_cell_id(cid)[0] for cid in selected}
    block_ids: set = set()
    for d in descs:
        block_ids |= desc_blocks.get(d, set())
    return {"selected": selected, "filter": filt, "hash": sel_hash, "block_ids": block_ids,
            "full": full, "canary": canary,
            "summary": {"n_cells": len(cells), "n_selected": len(selected), "n_full_null": len(full),
                        "n_survivor_cells": len(surv - full), "n_excess_cells": len(set(excess) - full),
                        "n_canary": len(canary), "selection_hash": sel_hash, "n_null_blocks": len(block_ids)}}


def null_statuses(cell_ids: Iterable[str], selected: set, desc_blocks: Mapping[str, set],
                  seen: Mapping[str, set], surv_cells: set, required: int) -> dict[str, str]:
    """Per-cell null status (spec section 7.1). Coverage is per cell (FR-2: only selected cells are
    evaluated by a null task) and recorded per block (FR-1), so a selected cell is NULL_CLEAN iff every
    block of its descriptor has all `required` shuffles recorded and it has no null survivor. Block
    coverage is summarized once per descriptor, not once per cell."""
    any_run: dict[str, bool] = {}
    complete: dict[str, bool] = {}
    for d, bset in desc_blocks.items():
        counts = [len(seen.get(b, ())) for b in bset]
        any_run[d] = any(counts)
        complete[d] = bool(counts) and all(n >= required for n in counts)
    out: dict[str, str] = {}
    for cid in cell_ids:
        d = split_cell_id(cid)[0]
        if cid not in selected or not any_run.get(d):
            out[cid] = "NULL_NOT_RUN"
        elif cid in surv_cells:
            out[cid] = "NULL_SURVIVOR"
        else:
            out[cid] = "NULL_CLEAN" if complete.get(d) else "NULL_NOT_RUN"
    return out


def excess_null_calibration(cells: Mapping[str, dict], excess: set, nacc: "NullAccumulator",
                            sel: Optional[Mapping], n_shuffles: int) -> dict:
    """(b): let the null calibrate CONSISTENCY_EXCESS. `exp_consistent` is structural (spec section
    7: it depends only on residue structure, i.e. which checks a system has -- not on ciphertext
    letters), so K4's bound `poisson_upper(exp_consistent, poisson_quantile)` applies unchanged to a
    shuffle's `n_consistent` for the same cell. Reporting only: this never changes a status,
    promotion or halt rule.

    F2 (task-18 fix round 1, controller ruling): compares like with like over an OUTCOME-BLIND
    cell set U, never over K4's own excess cells. The pre-fix version counted, per shuffle, cells
    IN `nacc.consistent[seed]` exceeding the bound -- for a heavy phase that set is exactly
    `selected` = full-null cells | K4's survivor cells | K4's CONSISTENCY_EXCESS cells | canary,
    so a shuffle's count only ever got a chance to indict a cell K4 itself had already flagged (or
    a cell the null always evaluates anyway), biasing the null count low and `k4_rank_p` anti-
    conservative. U is instead:
      - every cell, when `sel['filter']` is None (every cell was null-evaluated -- phase 1, and
        the brief's own original definition, unchanged there);
      - otherwise `sel['full'] | sel['canary']` -- the full-null-family cells (F0/F1s/F1u) and the
        canary sample, both of which depend only on the cell universe and the frozen canary
        seed/fraction, never on which cells K4 happened to flag.
    Both `full` and `canary` are always a subset of `selected` (`null_selection` unions them in),
    so every shuffle evaluated every cell in U regardless of scope.

    F3 (task-18 fix round 1, residual finding): a HALTED_FOR_AUDIT null survivor or a
    KeyboardInterrupt can leave some (block, seed) null tasks unrun; those never call `nacc.add`,
    so silently treating the result as complete would under-count the null distribution and read
    `k4_rank_p` too small. Reported unavailable instead whenever any block the null was supposed
    to cover is missing shuffles."""
    if sel is None:
        return {"available": False, "reason": "null did not run"}
    if nacc.missing_ncz:
        return {"available": False,
                "reason": "one or more null records lack the per-cell n_consistent map (e.g. replayed "
                          "from a checkpoint written before FR-12b)"}
    block_ids = sorted(sel["block_ids"])
    want = set(range(n_shuffles))
    n_total = len(block_ids) * n_shuffles
    n_done = sum(len(nacc.seen.get(b, set()) & want) for b in block_ids)
    if n_done < n_total:
        return {"available": False, "reason": f"null incomplete ({n_done} of {n_total} tasks)"}

    if sel["filter"] is None:
        scope, U = "ALL", set(cells)
    else:
        scope, U = "outcome_blind_subset", sel["full"] | sel["canary"]
    bound = {cid: _poisson_bound(c["exp_consistent"], PREREG["poisson_quantile"]) for cid, c in cells.items()}
    per_shuffle = [sum(1 for cid in U if cid in bound and nacc.consistent.get(seed, {}).get(cid, 0) > bound[cid])
                  for seed in range(n_shuffles)]
    k4_excess_total = len(excess)
    k4_excess_in_scope = len(excess & U)
    n_shuf = len(per_shuffle)
    null_mean = sum(per_shuffle) / n_shuf if n_shuf else 0.0
    null_max = max(per_shuffle) if per_shuffle else 0
    k4_rank_p = (1 + sum(1 for c in per_shuffle if c >= k4_excess_in_scope)) / (1 + n_shuf)
    detail = []
    for cid in sorted(excess):
        vals = [nacc.consistent.get(seed, {}).get(cid, 0) for seed in range(n_shuffles)]
        detail.append({"cell": cid, "k4_n_consistent": cells[cid]["n_consistent"],
                       "exp_consistent": cells[cid]["exp_consistent"],
                       "null_n_consistent_max": max(vals) if vals else 0,
                       "null_n_consistent_mean": sum(vals) / len(vals) if vals else 0.0})
    return {"available": True, "null_scope": scope, "n_cells_in_scope": len(U),
           "k4_excess_cells": k4_excess_total, "k4_excess_cells_in_scope": k4_excess_in_scope,
           "null_excess_cells_per_shuffle": per_shuffle,
           "null_mean": null_mean, "null_max": null_max, "k4_rank_p": k4_rank_p, "excess_cell_detail": detail}


# ---------------------------------------------------------------------------------------------
# Cross-checks (G6, FR-8), coverage (FR-7) and promotion (FR-3)
# ---------------------------------------------------------------------------------------------

def g6_check(cells: Mapping[str, dict]) -> dict:
    """Phase 2: F2 widths 2-10 one-layer consistency counts == the H-A KA/KA/+ ledger (spec G6)."""
    path = os.path.join(ROOT, PREREG["g6_ledger"])
    base = {"check": "G6: F2A one-layer counts == H-A KA/KA/+ ledger"}
    if file_sha256(path) != PREREG["g6_ledger_sha256"]:
        return {**base, "ok": False, "error": "G6 ledger hash mismatch"}
    want: dict[str, int] = {}
    with open(path) as fh:
        for row in csv.DictReader(fh):
            if row["arith"] != "KA/KA/+" or not 3 <= int(row["period"]) <= 25:
                continue
            cid = f"F2A|w={int(row['width'])}|{row['geometry']}|{_LAYER_TO_PL[row['layer']]}:{int(row['period'])}"
            want[cid] = int(row["k4"])
    mism = [(cid, v, cells.get(cid, {}).get("n_consistent_raw")) for cid, v in want.items()
            if cells.get(cid, {}).get("n_consistent_raw") != v]
    return {**base, "ok": not mism, "n_compared": len(want), "mismatches": mism[:50]}


def f0_check(cells: Mapping[str, dict], universe: Universe) -> dict:
    """Phase 1 (spec G6): F0 one layer is inconsistent on K4 at every p 3..25."""
    want = [f"F0|before:{p}" for p in universe.one_layer_periods if 3 <= p <= 25]
    missing = [cid for cid in want if cid not in cells]
    bad = [(cid, cells[cid]["n_consistent"]) for cid in want if cid in cells and cells[cid]["n_consistent"] != 0]
    return {"check": "G6: F0 one layer inconsistent at every p 3..25", "ok": bool(want) and not missing and not bad,
            "n_compared": len(want), "missing": missing, "mismatches": bad}


def typo_modeb_bounds(root: str = ROOT) -> dict:
    """{(w, geometry, placement, p): exact K4 no-typo order count} for KA/KA/+ columnar Mode B, w 11-13, p 3-13."""
    bounds: dict[tuple, int] = {}
    for rel, sha in TYPO_MODEB_LEDGERS.items():
        path = os.path.join(root, rel)
        if not os.path.exists(path) or file_sha256(path) != sha:
            raise PreregMismatch(f"typo Mode B ledger {rel} missing or sha256 mismatch")
        with open(path) as fh:
            for row in csv.DictReader(fh):
                parts = row["cell"].split("|")
                if len(parts) != 8 or parts[0] != "columnar" or parts[3] != "B" or parts[4] != "KA/KA/+":
                    continue
                w, p = int(parts[1][2:]), int(parts[6][2:])
                if not (11 <= w <= 13 and 3 <= p <= 13):
                    continue
                if row["k4_verdict"] not in TYPO_EXACT_VERDICTS:
                    raise PreregMismatch(f"typo Mode B row {row['cell']} is not an exact count ({row['k4_verdict']})")
                key = (w, parts[2], _LAYER_TO_PL[parts[5]], p)
                n = int(row["k4_no_typo_orders"])
                if bounds.setdefault(key, n) != n:
                    raise PreregMismatch(f"typo Mode B no-typo counts disagree across typo classes for {key}")
    return bounds


def typo_modeb_check(cells: Mapping[str, dict], root: str = ROOT) -> dict:
    """Phase 3 (spec G6): F2D one-layer consistent orders at w 11-13, p 3-13 <= the typo engine's exact
    Mode B count over EVERY column order (dictionary orders are a subset), which is zero on K4."""
    base = {"check": "G6: F2D one-layer w11-13 p3-13 <= typo-engine Mode B (KA/KA/+, every column order)"}
    try:
        bounds = typo_modeb_bounds(root)
    except PreregMismatch as exc:
        return {**base, "ok": False, "error": str(exc)}
    missing, bad, n = [], [], 0
    for w in (11, 12, 13):
        for g in T.F2_GEOMETRIES:
            for pl in ("before", "after"):
                for p in range(3, 14):
                    n += 1
                    cid = f"F2D|w={w}|{g}|{pl}:{p}"
                    bound = bounds.get((w, g, pl, p))
                    if bound is None or cid not in cells:
                        missing.append(cid)
                    elif cells[cid]["n_consistent_raw"] > bound:
                        bad.append((cid, bound, cells[cid]["n_consistent_raw"]))
    return {**base, "ok": not missing and not bad, "n_compared": n, "missing": missing[:50], "mismatches": bad[:50]}


def cross_check(phase: int, cells: Mapping[str, dict], universe: Universe, exploratory: bool) -> Optional[dict]:
    """The spec G6 cross-check for this phase, on the registered (non-exploratory) K4 run only."""
    if exploratory:
        return None
    if phase == 1:
        return f0_check(cells, universe)
    if phase == 2:
        return g6_check(cells)
    if phase == 3:
        return typo_modeb_check(cells)
    return None


def coverage_check(cells: Mapping[str, dict], cell_sizes: Mapping[str, int], universe: Universe,
                   families: Optional[Iterable[str]]) -> dict:
    """FR-7: every cell complete (n_raw == n_expected), and, for a full phase (`families` given), each
    family's raw configurations per system equal the spec section 12 keyspace."""
    missing = sorted(cid for cid in cell_sizes if cid not in cells)
    incomplete = sorted(cid for cid, c in cells.items() if c["n_raw"] != cell_sizes.get(cid))
    fam_errors: list = []
    if families is not None:
        totals: dict[tuple, int] = {}
        for cid, c in cells.items():
            fam = cid.split("|", 1)[0]
            key = (fam, split_cell_id(cid)[1])
            totals[key] = totals.get(key, 0) + c["n_raw"]
        for fam in families:
            if fam not in SPEC_FAMILY_CONFIGS:
                continue
            for system in systems_for(fam, universe):
                got = totals.get((fam, system_str(system)), 0)
                if got != SPEC_FAMILY_CONFIGS[fam]:
                    fam_errors.append((fam, system_str(system), got, SPEC_FAMILY_CONFIGS[fam]))
    return {"ok": not missing and not incomplete and not fam_errors, "n_cells_expected": len(cell_sizes),
            "n_missing": len(missing), "missing": missing[:20], "n_incomplete": len(incomplete),
            "incomplete": incomplete[:20], "family_totals_checked": families is not None,
            "family_errors": fam_errors[:20]}


def promotion(result: Mapping, cells: Mapping[str, dict], exploratory: bool) -> tuple[list, list]:
    """FR-3: (promoted_to_red_team, pending_audit). Candidates are verified, language-passing survivors in
    NULL_CLEAN cells of a non-exploratory run; they are promoted only from a COMPLETE run whose G6
    cross-check (when the phase has one) passed. Otherwise they are listed as pending audit."""
    cands = [s for s in result["survivors"] if s.get("verified") and s.get("language_pass")
             and cells[s["cell"]]["null_status"] == "NULL_CLEAN" and not exploratory]
    g6 = result.get("g6")
    ok = result["status"] == "COMPLETE" and (g6 is None or bool(g6.get("ok")))
    return (cands, []) if ok else ([], cands)


# ---------------------------------------------------------------------------------------------
# Checkpoint header, replay, pre-flight and execution
# ---------------------------------------------------------------------------------------------

def read_checkpoint_header(path: str) -> tuple[Optional[dict], bool]:
    """(header, has_records) from the first non-empty lines of a checkpoint."""
    if not os.path.exists(path):
        return None, False
    header = None
    with open(path) as fh:
        for raw in fh:
            line = raw.strip()
            if not line:
                continue
            rec = json.loads(line)
            if "header" in rec and header is None:
                header = rec["header"]
                continue
            return header, True
    return header, False


def validate_checkpoint_header(path: str, uhash: str, code_hash: str) -> tuple[Optional[dict], bool]:
    """Refuse to resume into a checkpoint written by another configuration or other code (T11-6, FR-4),
    or one that holds records but no header (R1-M1: a torn header write must not disable provenance)."""
    header, has_records = read_checkpoint_header(path)
    if has_records and header is None:
        raise RuntimeError(f"checkpoint {path} holds records but no provenance header -- refusing to resume "
                           "(its universe and code cannot be verified); use restart")
    if header is not None:
        if header.get("universe_hash") != uhash:
            raise RuntimeError(
                f"checkpoint universe_hash {header.get('universe_hash')!r} in {path} does not match this "
                f"run's universe_hash {uhash!r} -- refusing to resume into a checkpoint written by a "
                "different run configuration")
        if header.get("code_hash") != code_hash:
            raise RuntimeError(
                f"checkpoint code_hash {header.get('code_hash')!r} in {path} does not match this run's "
                f"code_hash {code_hash!r} -- refusing to merge records from two code versions")
    return header, has_records


def replay_checkpoint(path: str, block_ids: set, main_variant: str, on_main: Callable, on_null: Callable) -> int:
    """Stream a checkpoint's records into the accumulators; records are never held (FR-1)."""
    n = 0
    if not os.path.exists(path):
        return n
    with open(path) as fh:
        for lineno, raw in enumerate(fh):
            line = raw.strip()
            if not line:
                continue
            rec = json.loads(line)
            if "header" in rec:
                if lineno != 0:
                    raise RuntimeError(f"checkpoint header found mid-file (line {lineno}) in {path}")
                continue
            if rec["block"] not in block_ids:
                continue
            v = rec["variant"]
            if v == main_variant:
                on_main(rec)
            elif v.startswith("shuf:"):
                on_null(rec)
            else:
                raise RuntimeError(f"checkpoint record in {path} has unexpected variant {v!r} "
                                   f"(expected {main_variant!r} or a 'shuf:' null variant)")
            n += 1
    return n


def project_checkpoint_bytes(blocks: list, universe: Universe, with_null: bool) -> dict:
    """Upper estimate of the checkpoint size of a phase (FR-1 pre-flight)."""
    n_sys: dict[str, int] = {}
    n_cells = 0
    for b in blocks:
        if b.family not in n_sys:
            n_sys[b.family] = len(systems_for(b.family, universe))
        n_cells += descriptors_in_block(b) * n_sys[b.family]
    main = n_cells * CKPT_BYTES_PER_CELL + len(blocks) * CKPT_RECORD_OVERHEAD
    null_tasks = PREREG["null_shuffles"] * len(blocks) if with_null else 0
    null = null_tasks * CKPT_NULL_RECORD_BYTES
    return {"main_bytes": main, "null_bytes_upper": null, "total_bytes": main + null,
            "n_main_records": len(blocks), "n_null_tasks_upper": null_tasks}


def preflight_disk(out_dir: str, ck_path: str, projection: dict) -> dict:
    free = shutil.disk_usage(out_dir).free
    existing = os.path.getsize(ck_path) if os.path.exists(ck_path) else 0
    need = max(0, projection["total_bytes"] - existing) + CKPT_RESERVE_BYTES
    info = {**projection, "existing_bytes": existing, "free_bytes": free, "reserve_bytes": CKPT_RESERVE_BYTES,
            "required_bytes": need, "ok": free >= need}
    if not info["ok"]:
        raise InsufficientDisk(
            f"projected checkpoint needs {need / 1e9:.2f} GB (incl. {CKPT_RESERVE_BYTES / 1e9:.2f} GB reserve) "
            f"but {out_dir} has {free / 1e9:.2f} GB free -- choose an --out-dir on a volume with room")
    return info


def _resolve_affinity(affinity: str, workers: int, quiet: bool = False) -> dict:
    """Resolve, log and record the affinity mode from the PARENT process, before any worker is
    forked (Ruling T11-7 / org CPU Affinity Policy).

    'auto' has no benchmark on this VM showing pinning beats unpinned, so it must not pick
    silently -- it resolves explicitly to 'none', and that resolution is both logged (`print`,
    from the parent) and returned here for `run_phase` to record in `results.json`.

    'pin' additionally detects the Linux-visible topology (`detect_topology`) and computes the
    exact worker-to-CPU mapping (`pin_plan`) that will be used, in the parent, before any fork;
    both are logged and returned so every pinned run has an auditable topology + mapping record.
    """
    info: dict = {"requested": affinity, "mode": affinity}
    if affinity == "auto":
        info["mode"] = "none"
        info["resolution"] = "auto->none (no benchmark on this VM shows pinning beats unpinned)"
        if not quiet:
            print(f"[affinity] {info['resolution']}", flush=True)
    if info["mode"] == "pin":
        topo = T.typo_engine().detect_topology()
        plan = T.typo_engine().pin_plan(workers, topo)
        info["topology"] = topo
        info["worker_cpu_map"] = plan
        if not quiet:
            print(f"[affinity] detected topology: {topo}", flush=True)
            print(f"[affinity] worker-to-CPU mapping ({workers} workers): {plan}", flush=True)
    return info


def _execute(tasks: Iterable, workers: int, batch_size: int, cpu_plan: Optional[list], ck_path: str,
             is_done: Callable, on_result: Callable) -> None:
    """Run pending tasks, append each record to the checkpoint, then hand it to `on_result`.

    Tasks are consumed lazily and at most `4 x workers` batches are in flight, so neither the task
    list nor the futures of a multi-million-task null phase are ever materialized (FR-1)."""
    bs = max(1, batch_size)
    pending = (t for t in tasks if not is_done(t))

    def next_batch() -> list:
        return list(islice(pending, bs))

    with open(ck_path, "a") as fh:
        def emit(rec: dict) -> None:
            fh.write(json.dumps(rec, sort_keys=True) + "\n")
            fh.flush()
            on_result(rec)

        if workers <= 1:
            while True:
                batch = next_batch()
                if not batch:
                    return
                for rec in _dispatch_batch(batch):
                    emit(rec)
        ctx = mp.get_context("fork")
        cpu_q = None
        if cpu_plan:
            cpu_q = ctx.Queue()
            for c in cpu_plan:
                cpu_q.put(c)
        prev = signal.signal(signal.SIGTERM, lambda *a: (_ for _ in ()).throw(KeyboardInterrupt()))
        ex = ProcessPoolExecutor(max_workers=workers, mp_context=ctx, initializer=_init_worker, initargs=(cpu_q,))
        try:
            inflight = set()
            for _ in range(4 * workers):
                batch = next_batch()
                if not batch:
                    break
                inflight.add(ex.submit(_dispatch_batch, batch))
            while inflight:
                finished, inflight = wait(inflight, return_when=FIRST_COMPLETED)
                for fut in finished:
                    for rec in fut.result():
                        emit(rec)
                    batch = next_batch()
                    if batch:
                        inflight.add(ex.submit(_dispatch_batch, batch))
        except BaseException:
            ex.shutdown(wait=False, cancel_futures=True)
            raise
        finally:
            ex.shutdown(wait=True)
            signal.signal(signal.SIGTERM, prev)


# ---------------------------------------------------------------------------------------------
# The phase
# ---------------------------------------------------------------------------------------------

def run_phase(phase: int, out_dir: str, *, workers: int, batch_size: int = 1, affinity: str = "none",
              resume: bool = False, restart: bool = False, deviation: bool = False, variants_null: bool = True,
              block_limit: Optional[int] = None, index: Optional[DictIndex] = None,
              dict_words: Optional[Mapping[int, list]] = None, universe_override=None,
              bench_variant: Optional[str] = None, blocks_override: Optional[list] = None,
              quiet: bool = False, correctness: str = "not run by run_phase (the CLI self-test gates every run)") -> dict:
    t0 = time.time()
    # FR-5 (spec section 11): refuse a PREREG / frozen-input mismatch unless this is a declared deviation.
    lang_floor = T.typo_engine().PROMOTION_MIN_MEAN_QUADGRAM
    deviations = verify_frozen_inputs(lang_floor)
    if deviations and not deviation:
        raise PreregMismatch("; ".join(deviations) + " -- refusing; an explicit deviation (--allow-prereg-deviation) "
                             "runs EXPLORATORY with promotion disabled")
    os.makedirs(out_dir, exist_ok=True)
    ck_path = os.path.join(out_dir, "checkpoint.jsonl")
    res_path = os.path.join(out_dir, "results.json")
    # FR-6: never silently discard a checkpoint or a registered results.json.
    if not resume and not restart and (os.path.exists(ck_path) or os.path.exists(res_path)):
        raise OutDirInUse(f"{out_dir} already holds a checkpoint or results.json; pass resume to continue it "
                          "or restart to discard it deliberately")
    exploratory = (deviation or universe_override is not None or block_limit is not None
                   or blocks_override is not None or bench_variant is not None)
    if universe_override is not None:
        universe = Universe(tuple(universe_override[0]), tuple(universe_override[1]), PREREG["rotations"])
    else:
        universe = Universe(tuple(PREREG["one_layer_periods"]), tuple(PREREG["two_layer_periods"]), PREREG["rotations"])
    D, M = build_dictionary()
    if index is None:
        index = DictIndex(D)
        index.build_all()
    if dict_words is None:
        dict_words = {p: index.words[p] for p in index.words}
    full_blocks = blocks_override is None and block_limit is None
    blocks = list(blocks_override) if blocks_override is not None else blocks_for_phase(phase, dict_words)
    if block_limit is not None:
        blocks = blocks[:block_limit]
    cell_sizes = cell_sizes_for(blocks, universe, dict_words)
    _STATE.update(universe=universe, index=index, motivated=M, dict_words=dict_words, cell_sizes=cell_sizes,
                  null_filter=None, null_sel=None)
    uhash = hashlib.sha256((prereg_hash() + f"|phase={phase}|" + "|".join(b.id for b in blocks)
                            + f"|{universe}").encode()).hexdigest()
    ident = code_identity()
    main_variant = bench_variant or "k4"
    run_null = variants_null and main_variant == "k4"
    block_ids = {b.id for b in blocks}

    if resume:
        repair_checkpoint_tail(ck_path)
        header, has_records = validate_checkpoint_header(ck_path, uhash, ident["code_hash"])
    else:
        for stale in (ck_path, res_path):  # restart: discard deliberately, so no old result outlives it
            if os.path.exists(stale):
                os.remove(stale)
        header, has_records = None, False
    disk = preflight_disk(out_dir, ck_path, project_checkpoint_bytes(blocks, universe, run_null))
    if header is None and not has_records:
        # T11-6 / R1-M1: a new (or empty after tail repair) checkpoint always gets the header first.
        with open(ck_path, "w") as fh:
            fh.write(json.dumps({"header": {"universe_hash": uhash, "phase": phase, "code_hash": ident["code_hash"],
                                            "prereg_hash": prereg_hash(), "format": CHECKPOINT_FORMAT}},
                                sort_keys=True) + "\n")
    affinity_info = _resolve_affinity(affinity, workers, quiet)
    cpu_plan = affinity_info.get("worker_cpu_map")

    acc = MainAccumulator(PREREG["examples_per_cell"])
    nacc = NullAccumulator()
    status, halt_reason = "COMPLETE", ""
    sel: Optional[dict] = None

    def on_main(rec):
        with _Deferred():
            acc.add(rec)
        if rec["n_verify_fail"]:
            raise HaltForAudit(f"verification failure in {rec['block']}")

    def on_null(rec):
        with _Deferred():
            nacc.add(rec)
        if rec["n_survivors"] or rec["n_verify_fail"]:
            raise HaltForAudit(f"null survivor in {rec['block']} variant {rec['variant']}")

    try:
        if resume:
            replay_checkpoint(ck_path, block_ids, main_variant, on_main, on_null)
        _execute(((b, main_variant) for b in blocks), workers, batch_size, cpu_plan, ck_path,
                 lambda t: t[0].id in acc.done, on_main)
        if run_null:
            main_cells = finalize_cells(acc)
            sel = null_selection(main_cells, {cid for cid, c in main_cells.items() if consistency_excess(c)},
                                 acc.desc_blocks)
            foreign = nacc.sels - {sel["hash"]}
            if foreign:
                raise RuntimeError(f"checkpoint null records were run under another null selection {sorted(foreign)!r}"
                                   f" (this run: {sel['hash']!r}) -- refusing to mix null coverages")
            _STATE["null_filter"], _STATE["null_sel"] = sel["filter"], sel["hash"]
            null_blocks = [b for b in blocks if b.id in sel["block_ids"]]
            tasks = ((b, f"shuf:{s}") for s in range(PREREG["null_shuffles"]) for b in null_blocks)
            _execute(tasks, workers, batch_size, cpu_plan, ck_path, lambda t: nacc.is_done(t[0].id, t[1]), on_null)
    except HaltForAudit as exc:
        status = "HALTED_FOR_AUDIT"
        halt_reason = str(exc)
    except KeyboardInterrupt:
        status = "INTERRUPTED"
    finally:
        _STATE["null_filter"], _STATE["null_sel"] = None, None

    cells = finalize_cells(acc)
    excess = {cid for cid, c in cells.items() if consistency_excess(c)}
    statuses = null_statuses(cells, sel["selected"] if sel is not None else set(), acc.desc_blocks, nacc.seen,
                             nacc.surv_cells, PREREG["null_shuffles"])
    for cid, c in cells.items():
        c["null_status"] = statuses[cid]
        c["consistency_excess"] = cid in excess
        c["e_false"] = c["n_systems"] * expected_false_per_system(c["periods"], W_TABLE, universe.rotations, PREREG["n_cribs"])
        c["n_expected"] = cell_sizes.get(cid)
        c["complete"] = c["n_raw"] == c["n_expected"]
    coverage = coverage_check(cells, cell_sizes, universe, PHASE_FAMILIES[phase] if full_blocks else None)
    rank24 = sorted(cid for cid, c in cells.items() if c["hist_checks"] and set(c["hist_checks"]) == {0})
    excess_calibration = excess_null_calibration(cells, excess, nacc, sel, PREREG["null_shuffles"])
    typo = T.typo_engine()
    result = {
        "campaign": PREREG["campaign"], "phase": phase, "status": status, "exploratory": exploratory,
        "prereg_hash": prereg_hash(), "prereg_deviations": deviations, "universe_hash": uhash,
        "universe": str(universe), "code_hash": ident["code_hash"], "git_head": ident["git_head"],
        "git_dirty": ident["git_dirty"], "git_error": ident["git_error"], "code_files": ident["files"],
        "variant": main_variant, "n_blocks": len(blocks), "n_cells": len(cells), "n_cells_expected": len(cell_sizes),
        "e_total": math.fsum(cells[cid]["e_false"] for cid in sorted(cells)),
        "e_cons_total": math.fsum(cells[cid]["exp_cons_sig"] for cid in sorted(cells)),
        "e_total_not_chance_threshold": PREREG["e_total_not_chance"],
        "n_solves": acc.n_solves, "n_screen_calls": acc.n_screens,
        "null_n_solves": nacc.n_solves, "null_n_screen_calls": nacc.n_screens,
        "survivors": sorted(acc.survivors, key=lambda s: (s["cell"], s["words"], s["rotations"], s["T"],
                                                          json.dumps(s["params"]))),
        "flagged": sorted(acc.flagged, key=lambda f: (f["cell"], json.dumps(f["params"]))),
        "null_survivors": sorted(nacc.survivors, key=lambda s: (s["cell"], s["words"], s["rotations"], s["T"],
                                                                json.dumps(s["params"]))),
        "null_selection": sel["summary"] if sel is not None else None,
        "null_status_counts": {s: sum(1 for c in cells.values() if c["null_status"] == s)
                               for s in ("NULL_CLEAN", "NULL_SURVIVOR", "NULL_NOT_RUN")},
        "consistency_excess_cells": sorted(excess),
        "excess_null_calibration": excess_calibration,
        "rank24_cells": {"n": len(rank24), "cells": rank24[:200]},
        "g6": cross_check(phase, cells, universe, exploratory),
        "coverage_check": coverage,
        "language_gate": {"floor": lang_floor, "min_chars": typo.PROMOTION_MIN_CHARS, "min_run": typo.PROMOTION_MIN_RUN},
        "field_units": FIELD_UNITS,
        "affinity": affinity_info,
        "env": env_report(workers, batch_size, affinity_info, correctness),
        "disk_preflight": disk,
        "run_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "wall_s": time.time() - t0,
        "out_dir": out_dir,
    }
    if status == "HALTED_FOR_AUDIT":
        result["halt_reason"] = halt_reason
    if result["g6"] is not None and not result["g6"]["ok"]:
        result["status"] = "HALTED_FOR_AUDIT"
        result["halt_reason"] = f"{result['g6']['check']} failed"
    if result["status"] == "COMPLETE" and not coverage["ok"]:
        result["status"] = "HALTED_FOR_AUDIT"
        result["halt_reason"] = "coverage check failed (a cell's n_raw != n_expected or a family total != the spec keyspace)"
    result["promoted_to_red_team"], result["pending_audit"] = promotion(result, cells, exploratory)
    result["survivor_not_chance_under_random_ct"] = result["e_total"] <= PREREG["e_total_not_chance"]
    _write_outputs(out_dir, result, cells, cell_sizes)
    return result


def _excess_calibration_line(ec: Mapping) -> str:
    if not ec["available"]:
        return f"unavailable ({ec['reason']})"
    return (f"scope={ec['null_scope']} ({ec['n_cells_in_scope']} cells); "
            f"k4_in_scope={ec['k4_excess_cells_in_scope']} (of {ec['k4_excess_cells']} total) vs"
            f" null mean={ec['null_mean']:.2f} max={ec['null_max']}"
            f" (over {len(ec['null_excess_cells_per_shuffle'])} shuffles); k4_rank_p={ec['k4_rank_p']:.4g}")


def _write_outputs(out_dir: str, result: dict, cells: Mapping[str, dict], cell_sizes: Mapping[str, int]) -> None:
    with open(os.path.join(out_dir, "results.json"), "w") as fh:
        json.dump(result, fh, indent=1, sort_keys=True, default=str)
    fields = ["cell", "periods", "n_raw", "n_expected", "complete", "n_systems", "n_consistent", "n_consistent_raw",
              "exp_consistent", "exp_cons_sig", "n_survivors", "n_tuples", "n_cons_significant", "n_verify_fail",
              "null_status", "consistency_excess", "e_false"]
    with open(os.path.join(out_dir, "coverage_ledger.csv"), "w", newline="") as fh:
        # FR-7: the run's status and hashes head the ledger, so a zero is never read out of context.
        fh.write(f"# {result['campaign']} phase={result['phase']} status={result['status']} "
                 f"exploratory={result['exploratory']} universe_hash={result['universe_hash']} "
                 f"prereg_hash={result['prereg_hash']} code_hash={result['code_hash']}"
                 " -- a zero is an exact negative only in a row with complete=True of a COMPLETE run\n")
        w = csv.writer(fh)
        w.writerow(fields)
        for cid in sorted(set(cell_sizes) | set(cells)):
            c = cells.get(cid)
            if c is None:  # never reached (interrupted or halted before any block of its descriptor ran)
                w.writerow([cid, "/".join(map(str, periods_of_cell(cid))), 0, cell_sizes[cid], False]
                           + [""] * (len(fields) - 5))
                continue
            w.writerow([cid] + [c.get(f) if f != "periods" else "/".join(map(str, c["periods"])) for f in fields[1:]])
    g6 = result["g6"]
    cov = result["coverage_check"]
    lines = [f"# {result['campaign']} phase {result['phase']} ({result['status']})", "",
             f"[INTERNAL RESULT] universe_hash `{result['universe_hash']}`; prereg `{result['prereg_hash']}`;"
             f" code `{result['code_hash']}` (git {result['git_head']}, dirty={result['git_dirty']});"
             f" exploratory={result['exploratory']}.", "",
             f"- status: {result['status']}" + (f" -- {result['halt_reason']}" if result.get("halt_reason") else ""),
             f"- cells: {result['n_cells']} of {result['n_cells_expected']}; coverage check ok={cov['ok']}"
             f" (incomplete {cov['n_incomplete']}, missing {cov['n_missing']})",
             f"- survivors: {len(result['survivors'])}; promoted to red-team: {len(result['promoted_to_red_team'])};"
             f" pending audit: {len(result['pending_audit'])}",
             f"- E_total (false dictionary survivors expected under a random CT, per deduplicated system): {result['e_total']:.3e}",
             f"- E_cons_total (per deduplicated system): {result['e_cons_total']:.3e};"
             f" consistency-excess cells: {len(result['consistency_excess_cells'])}",
             f"- solves: {result['n_solves']}; screen calls: {result['n_screen_calls']}; rank-24 cells: {result['rank24_cells']['n']}",
             f"- null selection: {result['null_selection']}",
             f"- null status counts: {result['null_status_counts']}",
             f"- excess null calibration (E2): {_excess_calibration_line(result['excess_null_calibration'])}",
             f"- G6: {g6['check'] + ' ok=' + str(g6['ok']) if g6 else None}", "",
             "Units: n_raw, n_consistent_raw, n_cons_significant, n_survivors and n_tuples count raw configurations;"
             " n_systems, n_consistent, exp_consistent, exp_cons_sig, e_false, E_total and E_cons_total count"
             " deduplicated systems (Amendment Am2). See results.json field_units.",
             "coverage_ledger.csv: a zero is an exact negative only in a row with complete=True of a COMPLETE run."]
    with open(os.path.join(out_dir, "summary.md"), "w") as fh:
        fh.write("\n".join(lines) + "\n")
