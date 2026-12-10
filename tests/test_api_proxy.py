from starlette.requests import Request

from ops.api.app import _client_ip


def _request(*, forwarded: str | None = None) -> Request:
    headers = []
    if forwarded is not None:
        headers.append((b"x-forwarded-for", forwarded.encode("ascii")))
    return Request(
        {
            "type": "http",
            "method": "GET",
            "scheme": "https",
            "path": "/api/health",
            "raw_path": b"/api/health",
            "query_string": b"",
            "headers": headers,
            "client": ("54.240.196.1", 443),
            "server": ("127.0.0.1", 8321),
        }
    )


def test_client_ip_uses_viewer_address_not_spoofed_prefix() -> None:
    request = _request(
        forwarded="203.0.113.66, 198.51.100.10, 54.240.196.1"
    )

    assert _client_ip(request) == "198.51.100.10"


def test_client_ip_falls_back_to_direct_peer_without_forwarded_header() -> None:
    assert _client_ip(_request()) == "54.240.196.1"
