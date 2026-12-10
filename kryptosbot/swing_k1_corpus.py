"""Swing K-1 corpus loader (Tier A and Tier B). See docs/superpowers/specs/2026-05-11-key-tape-m2-m5-keystream-recovery-design.md section 6."""
from __future__ import annotations

import hashlib
import json
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

REPO_ROOT = Path(__file__).resolve().parent.parent
TIER_A_PATH = REPO_ROOT / "data" / "swing_k1" / "tier_a_manifest.json"
TIER_B_PATH = REPO_ROOT / "data" / "swing_k1" / "tier_b_manifest.json"

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class UnavailableEntry:
    """A manifest entry whose backing file cannot be used as manifested.

    ``reason`` is ``"absent"`` (file not on disk) or ``"hash_mismatch"`` (file
    present but not the bytes the manifest was built from).
    """

    id: str
    path: str
    reason: Literal["absent", "hash_mismatch"]
    detail: str


class CorpusUnavailable(RuntimeError):
    """Raised when a corpus cannot be loaded exactly as manifested.

    The Swing K-1 corpora are running-key sources: which texts are in the
    corpus *is* the search space. A run over a partial corpus is not
    comparable to a run over the full one, so a NULL verdict from a partial
    corpus would overclaim. This exception therefore carries the specific
    entries at fault rather than letting a caller proceed unaware.

    Some entries live under ``reference/``, which is gitignored and local-only
    by the repository's transparency doctrine, so they are absent in any fresh
    checkout. Tests should skip on this exception; research runs should not.
    """

    def __init__(self, tier: str, unavailable: tuple[UnavailableEntry, ...]) -> None:
        self.tier = tier
        self.unavailable = unavailable
        lines = "\n".join(f"  - {u.id} ({u.reason}): {u.detail}" for u in unavailable)
        super().__init__(
            f"corpus tier {tier}: {len(unavailable)} entry/entries unavailable:\n{lines}"
        )


@dataclass(frozen=True)
class CorpusEntry:
    id: str
    kind: Literal["inline_plaintext", "file"]
    sha256: str
    _text: str  # cached normalized text
    path: str | None = None

    def text(self) -> str:
        return self._text


@dataclass(frozen=True)
class Corpus:
    tier: Literal["A", "B"]
    manifest_hash: str
    entries: tuple[CorpusEntry, ...]
    missing: tuple[UnavailableEntry, ...] = ()

    @property
    def is_partial(self) -> bool:
        """True when some manifested source could not be loaded."""
        return bool(self.missing)


def _normalize_text(raw: str) -> str:
    """Strip non-letters, uppercase."""
    return "".join(c for c in raw.upper() if c.isalpha())


def _load_manifest(
    path: Path, tier: Literal["A", "B"], *, allow_partial: bool = False
) -> Corpus:
    with open(path, "rb") as f:
        raw_bytes = f.read()
    manifest_hash = hashlib.sha256(raw_bytes).hexdigest()
    manifest = json.loads(raw_bytes.decode("utf-8"))
    entries: list[CorpusEntry] = []
    unavailable: list[UnavailableEntry] = []
    for raw_entry in manifest.get("entries", []):
        if raw_entry["kind"] == "inline_plaintext":
            text = _normalize_text(raw_entry["text"])
            sha = hashlib.sha256(text.encode("utf-8")).hexdigest()
            entries.append(
                CorpusEntry(
                    id=raw_entry["id"],
                    kind="inline_plaintext",
                    sha256=sha,
                    _text=text,
                )
            )
        elif raw_entry["kind"] == "file":
            file_path = REPO_ROOT / raw_entry["path"]
            try:
                with open(file_path, "rb") as fh:
                    disk_bytes = fh.read()
            except FileNotFoundError:
                unavailable.append(
                    UnavailableEntry(
                        id=raw_entry["id"],
                        path=raw_entry["path"],
                        reason="absent",
                        detail=f"{file_path} not on disk",
                    )
                )
                continue
            disk_sha = hashlib.sha256(disk_bytes).hexdigest()
            if disk_sha != raw_entry["sha256"]:
                unavailable.append(
                    UnavailableEntry(
                        id=raw_entry["id"],
                        path=raw_entry["path"],
                        reason="hash_mismatch",
                        detail=(
                            f"manifest {raw_entry['sha256'][:12]}, "
                            f"disk {disk_sha[:12]}"
                        ),
                    )
                )
                continue
            text = _normalize_text(disk_bytes.decode("utf-8", errors="ignore"))
            entries.append(
                CorpusEntry(
                    id=raw_entry["id"],
                    kind="file",
                    sha256=disk_sha,
                    _text=text,
                    path=str(file_path.relative_to(REPO_ROOT)),
                )
            )
        else:
            raise ValueError(f"unknown corpus entry kind: {raw_entry['kind']}")
    missing = tuple(unavailable)
    _apply_availability_policy(tier, missing, allow_partial=allow_partial)
    if missing:
        # The caller opted into a partial corpus, so the corpus is no longer the
        # thing the manifest describes. Fold the surviving entry ids into the
        # identity: a result computed here can never be confused with, or
        # compared against, one computed over the intact corpus. When nothing is
        # missing the hash is unchanged, so existing provenance records stay valid.
        digest = hashlib.sha256(raw_bytes)
        for entry in entries:
            digest.update(b"\x00")
            digest.update(entry.id.encode("utf-8"))
        manifest_hash = digest.hexdigest()
    return Corpus(
        tier=tier,
        manifest_hash=manifest_hash,
        entries=tuple(entries),
        missing=missing,
    )


def _apply_availability_policy(
    tier: Literal["A", "B"],
    unavailable: tuple[UnavailableEntry, ...],
    *,
    allow_partial: bool,
) -> None:
    """Refuse a partial corpus unless the caller explicitly opted in.

    These texts are running-key SOURCES, so which of them are present *is* the
    search space. Silently dropping one would let "we searched the corpus and
    found nothing" be reported over a smaller space than claimed. Strict is
    therefore the default, and opting out is a visible act at the call site.

    Permanently unavailable on this machine: ``cia_1996_memo.md`` (never
    committed), ``sanborn_correspondence.md`` (private class 4, deleted by the
    transparency doctrine), ``sanborn_body_of_work.md`` (manifest hash matches
    no committed version). In a fresh public checkout every file entry is
    absent, because ``reference/`` is gitignored.
    """
    if not unavailable:
        return
    if not allow_partial:
        raise CorpusUnavailable(tier, unavailable)
    logger.warning(
        "corpus tier %s loaded PARTIAL: %d of the manifested sources are "
        "unavailable (%s). Corpus identity differs from the manifest; results "
        "are not comparable to full-corpus runs.",
        tier,
        len(unavailable),
        ", ".join(u.id for u in unavailable),
    )


def load_tier_a(*, allow_partial: bool = False) -> Corpus:
    """Load the Tier A corpus.

    Raises ``CorpusUnavailable`` if any manifested source is missing or has
    unexpected content. Pass ``allow_partial=True`` to accept what is present;
    the returned corpus then reports ``.missing`` and carries a distinct
    ``manifest_hash``.
    """
    return _load_manifest(TIER_A_PATH, "A", allow_partial=allow_partial)


def load_tier_b(*, allow_partial: bool = False) -> Corpus:
    """Load the Tier B corpus. See :func:`load_tier_a` for the partial policy."""
    return _load_manifest(TIER_B_PATH, "B", allow_partial=allow_partial)
