"""ops/tools/site_economics.py: the monthly self-sustainability report for
kryptosbot.com. The pure functions are tested here; the collectors talk to
AWS/GA4/AdSense and are exercised by running the tool."""
from __future__ import annotations

import importlib.util
import pathlib


def _mod():
    path = pathlib.Path(__file__).resolve().parents[1] / "ops" / "tools" / "site_economics.py"
    spec = importlib.util.spec_from_file_location("site_economics", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_previous_month_rolls_over_a_year_boundary():
    m = _mod()
    assert m.previous_month("2026-01-02") == "2025-12"
    assert m.previous_month("2026-09-04") == "2026-08"


def test_month_bounds_are_half_open_iso_instants():
    m = _mod()
    assert m.month_bounds("2026-02") == ("2026-02-01T00:00:00Z", "2026-03-01T00:00:00Z")
    assert m.month_bounds("2026-12") == ("2026-12-01T00:00:00Z", "2027-01-01T00:00:00Z")


def test_summary_marks_shortfall_and_labels_every_figure():
    m = _mod()
    s = m.summarize(
        month="2026-08",
        aws_invoice_usd=21.37,
        cloudfront_requests=210_000,
        cloudfront_gib=6.5,
        pageviews=600,
        users=150,
        adsense_usd=0.42,
    )
    assert s["status"] == "SHORTFALL"
    assert s["shortfall_usd"] == 20.95
    assert s["waf_usd_per_1k_pageviews"] == round(0.60 * 350 / 1000, 4)
    assert s["sources"]["aws_invoice_usd"] == "measured (AWS Invoicing API)"
    assert s["sources"]["adsense_usd"] == "measured (AdSense reports API)"


def test_summary_is_self_sustaining_when_earnings_cover_the_invoice():
    m = _mod()
    s = m.summarize(month="2026-08", aws_invoice_usd=21.37, cloudfront_requests=3_000_000,
                    cloudfront_gib=90.0, pageviews=200_000, users=60_000, adsense_usd=40.0)
    assert s["status"] == "SELF_SUSTAINING"
    assert s["shortfall_usd"] == 0.0


def test_summary_never_invents_a_missing_figure():
    m = _mod()
    s = m.summarize(month="2026-09", aws_invoice_usd=None, cloudfront_requests=None,
                    cloudfront_gib=None, pageviews=300, users=90, adsense_usd=None)
    assert s["status"] == "INCOMPLETE"
    assert s["aws_invoice_usd"] is None
    assert s["sources"]["aws_invoice_usd"].startswith("unavailable")
    assert s["waf_usd_per_1k_pageviews"] is None


def test_text_report_states_sources_inline():
    m = _mod()
    s = m.summarize(month="2026-08", aws_invoice_usd=21.37, cloudfront_requests=210_000,
                    cloudfront_gib=6.5, pageviews=600, users=150, adsense_usd=None)
    text = m.format_text(s)
    assert "2026-08" in text
    assert "$21.37" in text
    assert "unavailable" in text          # the AdSense figure is missing and says so
    assert "SHORTFALL" not in text        # cannot be a shortfall with an unknown revenue side
    assert "INCOMPLETE" in text


# --- corrections from the 2026-09-04 adversarial review ---------------------
# The review found figures that could print as "measured" when nothing was
# measured, and a credit-covered $0.00 invoice that would read as self-funding.

def test_credit_covered_month_is_not_self_sustaining():
    """August 2026 billed $0.00 only because $6.28 of usage was met by credits.
    Judging sustainability on the post-credit total would call that a success."""
    m = _mod()
    s = m.summarize(month="2026-08", aws_invoice_usd=0.0, aws_usage_before_credits_usd=6.28,
                    aws_credits_usd=6.28, cloudfront_requests=51_637, cloudfront_gib=1.647,
                    pageviews=223, users=38, adsense_usd=0.0)
    assert s["status"] == "SHORTFALL"
    assert s["shortfall_usd"] == 6.28
    assert "usage $6.28" in m.format_text(s)


def test_usage_below_earnings_is_self_sustaining_even_with_credits():
    m = _mod()
    s = m.summarize(month="2026-10", aws_invoice_usd=0.0, aws_usage_before_credits_usd=30.0,
                    aws_credits_usd=30.0, cloudfront_requests=1, cloudfront_gib=1.0,
                    pageviews=1000, users=100, adsense_usd=31.0)
    assert s["status"] == "SELF_SUSTAINING"


def test_egress_is_labelled_gibibytes_not_gigabytes():
    """The collector divides bytes by 1024**3, so 1,768,279,407 B is 1.647 GiB,
    which is 1.77 GB decimal. Calling it GB overstates the free-tier headroom."""
    m = _mod()
    s = m.summarize(month="2026-08", aws_invoice_usd=0.0, aws_usage_before_credits_usd=6.28,
                    aws_credits_usd=6.28, cloudfront_requests=51_637, cloudfront_gib=1.647,
                    pageviews=223, users=38, adsense_usd=None)
    assert s["cloudfront_gib"] == 1.647
    assert "GiB" in m.format_text(s)
    assert "GB egress" not in m.format_text(s)


def test_marginal_cost_is_named_for_what_it_actually_measures():
    """The model prices WAF request inspection only. Calling it the marginal
    cost of a reader hides S3 revalidation GETs and WAF log ingestion."""
    m = _mod()
    s = m.summarize(month="2026-08", aws_invoice_usd=0.0, aws_usage_before_credits_usd=6.28,
                    aws_credits_usd=6.28, cloudfront_requests=51_637, cloudfront_gib=1.647,
                    pageviews=223, users=38, adsense_usd=None)
    assert s["waf_usd_per_1k_pageviews"] == round(0.60 * (51_637 / 223) / 1000, 4)
    assert "excludes" in s["waf_basis"].lower()


def test_empty_ga4_rows_are_unavailable_not_zero():
    m = _mod()

    class G:
        GA4_DATA_API = "x"
        @staticmethod
        def _request(*a, **k):
            return {"rows": []}

    out, reasons = m.collect_ga4("tok", "1", "2026-07", G)
    assert out == {}
    assert "no rows" in reasons["pageviews"] and "no rows" in reasons["users"]


def test_empty_cloudwatch_datapoints_are_unavailable_not_zero(monkeypatch):
    m = _mod()
    monkeypatch.setattr(m, "_aws", lambda *a, **k: {"Datapoints": []})
    out, reasons = m.collect_aws("p", "2026-07", "1", "d", "b")
    assert "cloudfront_requests" not in out
    assert "no datapoints" in reasons["cloudfront_requests"].lower()


def test_blank_adsense_cells_are_unavailable_not_zero():
    m = _mod()

    class G:
        API = "x"
        @staticmethod
        def _request(url, *a, **k):
            if "reports" in url:
                return {"headers": [], "totals": {"cells": [{}, {}, {}]}}
            return {"sites": [{"state": "NEEDS_ATTENTION"}]}

    out, reasons = m.collect_adsense("tok", "pub-1", "2026-08", G)
    assert "adsense_usd" not in out
    assert reasons["adsense_usd"]
    assert out["adsense_site_state"] == "NEEDS_ATTENTION"
