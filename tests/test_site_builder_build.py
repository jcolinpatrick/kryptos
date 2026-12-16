from __future__ import annotations

from ops.site_builder.build import _prepare_output_dir


def test_prepare_output_dir_rotates_unwritable_tree(monkeypatch, tmp_path):
    output_dir = tmp_path / "site"
    output_dir.mkdir()
    (output_dir / "index.html").write_text("old")
    stats_dir = output_dir / "stats"
    stats_dir.mkdir()
    (stats_dir / "index.html").write_text("stats")

    def boom(path):
        raise PermissionError("simulated")

    monkeypatch.setattr("ops.site_builder.build.os.remove", boom)

    _prepare_output_dir(str(output_dir))

    rotated = [p for p in tmp_path.iterdir() if p.name.startswith("site.stale-")]
    assert rotated, "expected stale site directory to be rotated aside"
    assert output_dir.exists()
    # The access-log report must NOT survive a rebuild: the deploy publishes
    # every file in the output tree (it was public from 2026-08-24 to 2026-12-10).
    assert not (output_dir / "stats").exists()
    assert not (output_dir / "index.html").exists()


def test_prepare_output_dir_removes_log_report(tmp_path):
    output_dir = tmp_path / "site"
    (output_dir / "stats").mkdir(parents=True)
    (output_dir / "stats" / "index.html").write_text("report")
    (output_dir / "static").mkdir()
    (output_dir / "static" / "style.css").write_text("css")

    _prepare_output_dir(str(output_dir))

    assert not (output_dir / "stats").exists()
    assert (output_dir / "static" / "style.css").read_text() == "css"


def test_section_bar_widths_match_character_counts():
    """The K1-K4 bar figure must be drawn from the real character counts.

    The widths live in style.css as .fig-bar-N rather than in the template,
    because the site is served under CSP `style-src 'self'` and an inline
    style attribute would be blocked in production. That split is exactly how
    the figure went wrong: K1 carried the whole screen's 869-character count
    instead of its own 63, the CSS was sized to match, and the bars claimed
    K1 was the longest section for a day. This pins the two together.
    """
    import re
    from pathlib import Path

    from ops.site_builder.build import K4_SECTIONS

    css = Path(__file__).resolve().parents[1] / "ops/site_builder/static/style.css"
    declared = {
        int(n): float(pct)
        for n, pct in re.findall(
            r"\.fig-bar-(\d+)\s*\{\s*width:\s*([\d.]+)%", css.read_text(encoding="utf-8")
        )
    }

    assert len(declared) == len(K4_SECTIONS), (
        f"style.css declares {len(declared)} .fig-bar-N rules but "
        f"K4_SECTIONS has {len(K4_SECTIONS)} sections"
    )

    widest = max(s["chars"] for s in K4_SECTIONS)
    for i, section in enumerate(K4_SECTIONS, start=1):
        expected = 100.0 * section["chars"] / widest
        assert abs(declared[i] - expected) <= 0.1, (
            f"{section['name']} is {section['chars']} chars, so .fig-bar-{i} should be "
            f"{expected:.1f}%, but style.css says {declared[i]}%"
        )


def test_k1_is_not_the_whole_screen_length():
    """Guard the specific regression: 869 is the whole screen, not K1."""
    from ops.site_builder.build import K4_SECTIONS

    by_name = {s["name"]: s["chars"] for s in K4_SECTIONS}
    assert by_name["K1"] == 63
    assert by_name["K4"] == 97
    assert sum(by_name.values()) == 865, (
        "K1-K4 ciphertext letters total 865; 869 counts the four question marks too"
    )
    # K1 is the shortest section at 63 characters, not K4. The site claimed
    # "K4 is the shortest section on the sculpture" for a day; that was only ever
    # true while K1 carried the whole screen's 869-character count.
    assert min(by_name.values()) == by_name["K1"]
    assert sorted(by_name.values())[1] == by_name["K4"], (
        "K4 is the second-shortest section, after K1"
    )


# --- AdSense "low value content" remediation (2026-09-04) -------------------
# The 532 templated elimination records are 95% of the site's pages and were
# what the AdSense review crawler sampled. They stay published for humans who
# click through from a category page, but they must not be what search engines
# and the ad crawler see as the site: noindex, out of the sitemap, no ad tag.

def _site_env():
    from jinja2 import Environment, FileSystemLoader
    from ops.site_builder.build import TEMPLATE_DIR

    env = Environment(loader=FileSystemLoader(TEMPLATE_DIR), autoescape=True)
    env.filters["format_date"] = lambda v: (v or "")[:10]
    return env


def _page_ctx():
    return {
        "site_origin": "https://www.kryptosbot.com",
        "adsense_client_id": "ca-pub-1",
        "show_ads": True,
        "total_configs_disproven": "1",
        "build_date": "2026-09-04",
        "newest_result_date": "2026-09-04",
    }


def _elim():
    from ops.site_builder.data_loader import SiteElimination

    return SiteElimination(slug="e-foo", title="Foo", best_score=0, bean_passed=False)


def test_unindexed_pages_carry_noindex_and_no_ad_tag():
    from ops.site_builder.build import _unindexed

    html = _site_env().get_template("elimination.html").render(
        **_unindexed(_page_ctx()), e=_elim())

    meta = '<meta name="robots" content="noindex,follow">'
    assert meta in html
    assert html.index(meta) < html.index("</head>")
    assert "adsbygoogle" not in html
    # noindex,FOLLOW keeps link equity flowing to the category pages, so the
    # canonical stays.
    assert '<link rel="canonical" href="https://www.kryptosbot.com/elimination/e-foo/">' in html


def test_indexable_pages_keep_ads_and_carry_no_noindex():
    html = _site_env().get_template("elimination.html").render(
        **_page_ctx(), e=_elim())

    assert "adsbygoogle" in html
    assert 'name="robots"' not in html


def test_sitemap_lists_only_indexable_pages(tmp_path):
    import re
    from ops.site_builder.build import _write_sitemap

    _write_sitemap({"substitution": {}}, str(tmp_path))
    locs = re.findall(r"<loc>([^<]+)</loc>", (tmp_path / "sitemap.xml").read_text())

    assert "https://www.kryptosbot.com/" in locs
    assert "https://www.kryptosbot.com/browse/substitution/" in locs
    assert "https://www.kryptosbot.com/findings/" in locs
    assert not [u for u in locs if "/elimination/" in u]
    # The search and status pages are JS shells with under 50 words of text.
    assert "https://www.kryptosbot.com/search/" not in locs
    assert "https://www.kryptosbot.com/status/" not in locs


def test_unindexed_page_has_exactly_one_robots_meta():
    """The 404 template used to carry its own noindex meta; _unindexed() now
    supplies it through base.html, and two directives on one page is untidy."""
    from ops.site_builder.build import _unindexed

    html = _site_env().get_template("404.html").render(**_unindexed(_page_ctx()))

    assert html.count('<meta name="robots"') == 1
    assert '<meta name="robots" content="noindex,follow">' in html


def test_report_error_form_is_unindexed_in_build():
    """/report-error/ is a 180-word form linked from every footer. It renders
    through _unindexed() like the other shells; this reads the call site so a
    future edit cannot quietly put ads back on it."""
    import inspect
    import ops.site_builder.build as build

    src = inspect.getsource(build.build)
    call = [ln for ln in src.splitlines() if '"report_error.html"' in ln]
    assert len(call) == 1, call
    assert "_unindexed(global_ctx)" in call[0]


# Thin indexed pages (2026-10-05). Five pages are indexed and linked from the
# nav but carry little prose: the /browse/ index, the cylinder-viewer tool, the
# challenge and submit forms, and about-me (240-431 words of main content,
# against 1,000+ for the articles). Google's inventory policy forbids ads on
# low-content screens, so they stay indexed but carry no ad tag.

THIN_PAGE_TEMPLATES = ("browse.html", "submit.html", "about_me.html", "challenge.html",
                       "vic_workbench.html")


def _build_call(template: str) -> str:
    """Source text of the _render call for `template` inside build.build()."""
    import inspect
    import ops.site_builder.build as build

    lines = inspect.getsource(build.build).splitlines()
    starts = [i for i, ln in enumerate(lines) if f'"{template}"' in ln and "_render(" in ln]
    assert len(starts) == 1, (template, starts)
    call = []
    for ln in lines[starts[0]:]:
        call.append(ln)
        if ln.rstrip().endswith(")") and (len(call) == 1 or ln.strip() in ("})", ")")):
            break
    return "\n".join(call)


def test_ad_free_pages_stay_indexed_but_carry_no_ad_tag():
    from ops.site_builder.build import _ad_free

    ctx = _ad_free(_page_ctx())
    assert ctx["show_ads"] is False and ctx["noindex"] is False
    html = _site_env().get_template("submit.html").render(**ctx, total_experiments=1)

    assert "adsbygoogle" not in html
    assert 'name="robots"' not in html
    assert '<link rel="canonical" href="https://www.kryptosbot.com/submit/">' in html


def test_thin_pages_render_through_ad_free_in_build():
    """Reads the call sites so a future edit cannot quietly put ads back."""
    for template in THIN_PAGE_TEMPLATES:
        call = _build_call(template)
        assert "_ad_free(global_ctx)" in call, call
        assert "_unindexed" not in call, call  # thin, not low-value: keep indexed


def test_only_listed_category_pages_are_ad_free():
    """Category pages share one render loop, so ad-free is decided per slug.
    /browse/fractionation/ measured 696 words; the other categories run
    1,300-3,800 and keep their ads."""
    from ops.site_builder.build import _category_base_ctx

    thin = _category_base_ctx(_page_ctx(), "fractionation")
    assert thin["show_ads"] is False and thin["noindex"] is False
    for slug in ("substitution", "transposition", "multi-layer", "key-models", "bespoke"):
        assert _category_base_ctx(_page_ctx(), slug)["show_ads"] is True, slug

    call = _build_call("category.html")
    assert "**_category_base_ctx(global_ctx, cat_name)" in call, call


def test_cylinder_viewer_is_built_ad_free():
    """The cylinder viewer bypasses Jinja and builds its own <head>, so it needs
    its own guard: the call site and the rendered page."""
    import inspect
    import ops.site_builder.build as build

    calls = [ln for ln in inspect.getsource(build.build).splitlines()
             if "_build_cylinder_viewer(" in ln]
    assert calls == ["    _build_cylinder_viewer(_ad_free(global_ctx))"], calls


def test_cylinder_viewer_head_has_no_ad_tag_when_ad_free(tmp_path, monkeypatch):
    import ops.site_builder.build as build

    monkeypatch.setattr(build, "OUTPUT_DIR", str(tmp_path))
    build._build_cylinder_viewer(build._ad_free(_page_ctx()))
    html = (tmp_path / "cylinder-viewer" / "index.html").read_text()

    assert "adsbygoogle" not in html
    assert '<link rel="canonical" href="https://www.kryptosbot.com/cylinder-viewer/">' in html


def test_encoding_chart_page_is_indexed_with_ads_and_video():
    """/encoding-chart/ is a real article: indexed, ads on, canonical present,
    one h1, and a muted autoplaying <video> with a poster (the site's first)."""
    html = _site_env().get_template("encoding_chart.html").render(**_page_ctx())

    assert "adsbygoogle" in html
    assert 'name="robots"' not in html
    assert '<link rel="canonical" href="https://www.kryptosbot.com/encoding-chart/">' in html
    assert html.count("<h1") == 1
    assert "<video" in html and " muted" in html and 'poster="/static/media/' in html
    assert 'style="' not in html  # CSP drops inline styles silently


def test_encoding_chart_is_rendered_once_in_build_and_listed_in_sitemap(tmp_path):
    import inspect
    import re
    import ops.site_builder.build as build

    src = inspect.getsource(build.build)
    calls = [ln for ln in src.splitlines() if '"encoding_chart.html"' in ln]
    assert len(calls) == 1, calls
    assert "_unindexed" not in calls[0] and '"show_ads": False' not in calls[0]

    build._write_sitemap({"substitution": {}}, str(tmp_path))
    locs = re.findall(r"<loc>([^<]+)</loc>", (tmp_path / "sitemap.xml").read_text())
    assert "https://www.kryptosbot.com/encoding-chart/" in locs


def test_bean_notice_needs_the_retraction_marker_not_a_mention(tmp_path, monkeypatch):
    """Only a log note carrying the 2026-08-24 retraction marker withdraws a
    record's Bean verdict on the site. A note that merely mentions the Bean
    frame error (the 2026-12-12 audit's dependence flags do) must not print
    the stock correction on that record's page."""
    import json

    from ops.site_builder import build

    log = {
        "retracted_script": {"notes": "old note || RETRACTED 2026-08-24 (Bean frame error): this result gated on the frozen sets"},
        "flagged_script": {"notes": "FLAG 2026-12-12 (retraction audit; status left unchanged): [R1] leans on the Bean frame error retracted 2026-08-24"},
        "plain_script": {"notes": "nothing to see"},
        "no_notes_script": {},
    }
    (tmp_path / "exhaustion_log.json").write_text(json.dumps(log))
    monkeypatch.setattr(build, "PROJECT_ROOT", str(tmp_path))

    got = build._bean_frame_retracted_scripts()

    assert "retracted_script" in got
    assert "flagged_script" not in got
    assert "plain_script" not in got and "no_notes_script" not in got
