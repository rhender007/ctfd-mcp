"""HTTP plumbing: error mapping, trimming and GET retries."""

import httpx
import pytest
from support import run

from ctfd_mcp.ctfd_client import (
    AuthError,
    CTFdClient,
    CTFdClientError,
    ForbiddenError,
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


def _status_transport(status_code: int, body: dict):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(status_code, json=body)

    return httpx.MockTransport(handler)


def test_403_with_a_reason_is_forbidden_not_bad_credentials(make_client):
    # Real CTFd 3.8 after the end time: GET /api/v1/challenges -> 403 + message.
    client = make_client(_status_transport(403, {"message": "MCP Test CTF has ended"}))
    try:
        with pytest.raises(ForbiddenError) as exc:
            run(client.get_challenge_list())
    finally:
        run(client.aclose())

    assert str(exc.value) == "CTFd refused the request: MCP Test CTF has ended"
    assert "CTFD_TOKEN" not in str(exc.value)
    assert isinstance(exc.value, AuthError)  # existing AuthError handling still applies


def test_generic_403_stays_an_auth_error_without_boilerplate(make_client):
    body = {
        "message": "You don't have the permission to access the requested resource. "
        "It is either read-protected or not readable by the server."
    }
    client = make_client(_status_transport(403, body))
    try:
        with pytest.raises(AuthError) as exc:
            run(client.get_challenge(1))
    finally:
        run(client.aclose())

    assert not isinstance(exc.value, ForbiddenError)
    assert str(exc.value) == "Unauthorized. Check CTFD_TOKEN permissions or value."


def test_401_keeps_ctfds_reason(make_client):
    client = make_client(
        _status_transport(401, {"message": "Your access token is invalid"})
    )
    try:
        with pytest.raises(AuthError, match="CTFd said: Your access token is invalid"):
            run(client.get_challenge(1))
    finally:
        run(client.aclose())


def test_404_drops_routing_boilerplate(make_client):
    body = {
        "message": "The requested URL was not found on the server. If you entered "
        "the URL manually please check your spelling and try again. You have "
        "requested this URI [/api/v1/hints/999] but did you mean /api/v1/hints ?"
    }
    client = make_client(_status_transport(404, body))
    try:
        with pytest.raises(NotFoundError) as exc:
            run(client.get_challenge(1))
    finally:
        run(client.aclose())

    assert str(exc.value) == "Resource not found."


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
            run(client.post_challenge_attempt(1, "flag{x}"))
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
