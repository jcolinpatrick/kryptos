"""ops/deploy/verify_public_routes.py samples the sitemap, and since 2026-09-04
the sitemap deliberately omits the ~550 elimination records (noindex). The
verifier must therefore draw its record sample from the built tree, or a
deploy could break every record page without any check noticing."""
from __future__ import annotations

import importlib.util
import pathlib


def _mod():
    path = pathlib.Path(__file__).resolve().parents[1] / "ops" / "deploy" / "verify_public_routes.py"
    spec = importlib.util.spec_from_file_location("verify_public_routes", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_elimination_sample_is_drawn_from_built_tree(tmp_path):
    site = tmp_path / "site"
    for i in range(50):
        page = site / "elimination" / f"e-{i:02d}" / "index.html"
        page.parent.mkdir(parents=True)
        page.write_text("x")

    paths = _mod().local_elimination_sample(site, 10)

    assert len(paths) == 10
    assert all(p.startswith("/elimination/e-") and p.endswith("/") for p in paths)
    assert len(set(paths)) == 10
    # Spread across the tree, not the first ten alphabetically.
    assert "/elimination/e-00/" in paths and "/elimination/e-45/" in paths


def test_elimination_sample_is_empty_without_a_built_tree(tmp_path):
    assert _mod().local_elimination_sample(tmp_path / "nowhere", 10) == []
