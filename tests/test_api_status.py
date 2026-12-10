"""Contract tests for the submission-status endpoint.

This endpoint had no test coverage at all before 2026-08-25, which matters more
than usual because of how its failures present. `status.js` renders ANY 404 as
"No submission found for this token." So if the route ever stops matching, every
user is told their submission was lost rather than that the site is broken, and
nothing alarms: the CloudWatch canary only checks /api/health, and a 404 is not
a 5xx so the CloudFront 5xx alarm never fires.

The 400-versus-404 distinction is therefore a real contract, not a detail:
  400 = "that is not a token"        (client sent something malformed)
  404 = "no submission has that token" (well-formed, genuinely unknown)
Collapsing them would make a broken client indistinguishable from a lost record.
"""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from ops.api import app as app_module
from ops.api import queue as queue_module

VALID_SHAPE = "0" * 32          # well-formed: 32 lowercase hex
WRONG_LENGTH = "abc123"
NON_HEX = "z" * 32


@pytest.fixture()
def client(tmp_path, monkeypatch):
    """A TestClient backed by a throwaway database.

    queue._connect resolves DB_PATH from module globals at call time, so
    patching the attribute is enough to keep the real theory queue untouched.
    """
    db = tmp_path / "theory_queue.sqlite"
    monkeypatch.setattr(queue_module, "DB_PATH", str(db))
    queue_module.init_db(str(db))
    with TestClient(app_module.app) as test_client:
        yield test_client


@pytest.fixture()
def seeded_token(client, tmp_path):
    """A token that really exists in the throwaway database."""
    _, token = queue_module.add_theory(
        "A test theory submitted by the status endpoint contract tests.",
        "203.0.113.7",
        db_path=str(tmp_path / "theory_queue.sqlite"),
    )
    return token


def test_known_token_returns_the_submission(client, seeded_token):
    response = client.get(f"/api/status/{seeded_token}")
    assert response.status_code == 200
    body = response.json()
    assert set(body) >= {"status", "submitted", "theory_preview"}
    assert body["theory_preview"].startswith("A test theory")


def test_unknown_but_well_formed_token_is_404_not_400(client):
    """A well-formed token that does not exist is a lookup miss, not bad input."""
    response = client.get(f"/api/status/{VALID_SHAPE}")
    assert response.status_code == 404


@pytest.mark.parametrize("bad", [WRONG_LENGTH, NON_HEX], ids=["wrong-length", "non-hex"])
def test_malformed_token_is_400_not_404(client, bad):
    """Malformed input must not masquerade as a missing submission.

    If this ever returns 404, the status page tells the user their submission
    was not found when in fact the client sent garbage.
    """
    response = client.get(f"/api/status/{bad}")
    assert response.status_code == 400
    assert "Invalid token format" in response.json()["detail"]


def test_theory_preview_is_truncated(client, seeded_token, tmp_path):
    """The endpoint returns a preview, never the whole submission."""
    long_text = "X" * 5000
    _, token = queue_module.add_theory(
        long_text, "203.0.113.8", db_path=str(tmp_path / "theory_queue.sqlite")
    )
    body = client.get(f"/api/status/{token}").json()
    assert len(body["theory_preview"]) <= 200


# ---------------------------------------------------------------------------
# The contract Step 1 will implement: the token moves out of the URL path and
# into `Authorization: Bearer`, because AWS WAF logs httpRequest.uri verbatim
# (only query strings are redactable) and CloudFront access logs would record
# cs-uri-stem. The `authorization` header is already redacted in waf.tf.
#
# Implemented 2026-08-25. These were strict-xfail placeholders until the feature
# landed; the markers are gone and they are now the guard.
# ---------------------------------------------------------------------------

def test_header_form_returns_the_same_body_as_the_path_form(client, seeded_token):
    path_body = client.get(f"/api/status/{seeded_token}").json()
    header_body = client.get(
        "/api/status", headers={"Authorization": f"Bearer {seeded_token}"}
    ).json()
    assert header_body == path_body


def test_header_form_rejects_a_malformed_token_with_400(client):
    response = client.get(
        "/api/status", headers={"Authorization": f"Bearer {WRONG_LENGTH}"}
    )
    assert response.status_code == 400


def test_bearer_scheme_is_stripped_case_insensitively(client, seeded_token):
    """`len(token) != 32` runs on the raw value, so the scheme must go first."""
    response = client.get(
        "/api/status", headers={"Authorization": f"bearer {seeded_token}"}
    )
    assert response.status_code == 200


def test_missing_authorization_header_is_400_not_404(client):
    """No header at all must not read as "your submission was not found".

    This is the case a stale or broken client hits. 404 would send the user to
    the one conclusion that is both wrong and alarming.
    """
    response = client.get("/api/status")
    assert response.status_code == 400


def test_wrong_auth_scheme_is_rejected(client, seeded_token):
    """Only Bearer. A Basic credential is not a submission token."""
    response = client.get(
        "/api/status", headers={"Authorization": f"Basic {seeded_token}"}
    )
    assert response.status_code == 400
