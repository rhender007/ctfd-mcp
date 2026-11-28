"""HTTP plumbing: error mapping, trimming and GET retries."""

import httpx
import pytest
from support import run

from ctfd_mcp.ctfd_client import (
    AuthError,
    CTFdClient,
    CTFdClientError,
    NetworkError,
    NotFoundError,
    RateLimitError,
    _html_to_text,
)


def test_html_to_text_and_nonce_parsing(base_config):
    assert _html_to_text("<p>Hello</p><div>World</div>") == "Hello\nWorld"
    client = CTFdClient(base_config, timeout=None)
    try:
        assert (
            client._extract_nonce('<input type="hidden" name="nonce" value="abc">')
            == "abc"
        )
        assert client._extract_nonce("var config = {'csrfNonce': \"def\"};") == "def"
    finally:
        run(client.aclose())


def test_full_url(base_config):
    client = CTFdClient(base_config, timeout=None)
    try:
        assert client._full_url("https://example.com/x") == "https://example.com/x"
        assert client._full_url("/files/x") == "https://ctfd.example.com/files/x"
    finally:
        run(client.aclose())


def test_error_status_mapping(make_client):
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/challenges/404":
            return httpx.Response(404, json={"success": False})
        if request.url.path == "/api/v1/challenges/401":
            return httpx.Response(401, json={"success": False})
        if request.url.path == "/api/v1/challenges/429":
            return httpx.Response(
                429,
                json={"success": False},
                headers={"Retry-After": "120"},
            )
        return httpx.Response(500, json={"success": False, "message": "boom"})

    transport = httpx.MockTransport(handler)
    client = make_client(transport)
    try:
        with pytest.raises(NotFoundError):
            run(client.get_challenge(404))
        with pytest.raises(AuthError):
            run(client.get_challenge(401))
        with pytest.raises(RateLimitError) as exc:
            run(client.get_challenge(429))
        assert exc.value.retry_after == "120"
        with pytest.raises(CTFdClientError, match="CTFd error 500"):
            run(client.get_challenge(500))
    finally:
        run(client.aclose())


def test_redirect_error(make_client):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302)

    transport = httpx.MockTransport(handler)
    client = make_client(transport)
    try:
        with pytest.raises(AuthError, match="Unexpected redirect"):
            run(client.get_challenge(1))
    finally:
        run(client.aclose())


def test_non_json_response(make_client):
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/challenges/123":
            return httpx.Response(
                200, text="<html>nope</html>", headers={"Content-Type": "text/html"}
            )
        return httpx.Response(404, json={"success": False})

    transport = httpx.MockTransport(handler)
    client = make_client(transport)
    try:
        with pytest.raises(CTFdClientError, match="non-JSON response"):
            run(client.get_challenge(123))
    finally:
        run(client.aclose())


def test_server_error_body_is_trimmed(make_client):
    page = "<html><body>" + "<p>Bad gateway noise</p>" * 400 + "</body></html>"

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text=page, headers={"Content-Type": "text/html"})

    client = make_client(httpx.MockTransport(handler))
    try:
        with pytest.raises(CTFdClientError) as exc:
            run(client.get_challenge(1))
    finally:
        run(client.aclose())

    message = str(exc.value)
    assert message.startswith("CTFd error 500: Bad gateway noise")
    assert len(message) < 600
    assert "<p>" not in message


def test_auth_error_includes_ctfd_message(make_client):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, json={"message": "Challenge is locked"})

    client = make_client(httpx.MockTransport(handler))
    try:
        with pytest.raises(AuthError, match="CTFd said: Challenge is locked"):
            run(client.get_challenge(1))
    finally:
        run(client.aclose())


def _sequence_transport(responses: list, calls: list):
    """Serve the given responses (or raise the given exceptions) in order."""

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, request.url.path))
        item = responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    return httpx.MockTransport(handler)


CHALLENGE_OK = httpx.Response(
    200, json={"success": True, "data": {"id": 1, "name": "A"}}
)


@pytest.mark.parametrize("status_code", [502, 503, 504])
def test_get_retries_gateway_errors(make_client, status_code):
    calls: list = []
    transport = _sequence_transport([httpx.Response(status_code), CHALLENGE_OK], calls)
    client = make_client(transport)
    try:
        detail = run(client.get_challenge(1))
    finally:
        run(client.aclose())

    assert detail["id"] == 1
    assert len(calls) == 2


def test_get_retries_connection_errors(make_client):
    calls: list = []
    refused = httpx.ConnectError("refused")
    transport = _sequence_transport([refused, refused, CHALLENGE_OK], calls)
    client = make_client(transport)
    try:
        detail = run(client.get_challenge(1))
    finally:
        run(client.aclose())

    assert detail["id"] == 1
    assert len(calls) == 3


def test_get_gives_up_after_two_retries(make_client):
    calls: list = []
    transport = _sequence_transport([httpx.Response(503)] * 3, calls)
    client = make_client(transport)
    try:
        with pytest.raises(CTFdClientError, match="CTFd error 503"):
            run(client.get_challenge(1))
    finally:
        run(client.aclose())

    assert len(calls) == 3


def test_get_does_not_retry_timeouts(make_client):
    calls: list = []
    transport = _sequence_transport([httpx.ReadTimeout("slow"), CHALLENGE_OK], calls)
    client = make_client(transport)
    try:
        with pytest.raises(NetworkError, match="ReadTimeout"):
            run(client.get_challenge(1))
    finally:
        run(client.aclose())

    assert len(calls) == 1


def test_flag_submission_is_never_retried(make_client):
    calls: list = []
    transport = _sequence_transport(
        [httpx.Response(503), httpx.Response(200, json={"success": True, "data": {}})],
        calls,
    )
    client = make_client(transport)
    try:
        with pytest.raises(CTFdClientError, match="CTFd error 503"):
            run(client.submit_flag(1, "flag{x}"))
    finally:
        run(client.aclose())

    assert calls == [("POST", "/api/v1/challenges/attempt")]


def test_validation_errors_dict_is_reported(make_client):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            400, json={"success": False, "errors": {"challenge_id": ["Invalid id"]}}
        )

    client = make_client(httpx.MockTransport(handler))
    try:
        with pytest.raises(CTFdClientError, match="CTFd error 400: Invalid id"):
            run(client.get_challenge(1))
    finally:
        run(client.aclose())
