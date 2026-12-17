"""Tests for rollcall.probe — offline, using httpx.MockTransport."""

from __future__ import annotations

import json

import httpx
import pytest

from rollcall.probe import (
    ProbeNotAllowed,
    load_allowlist,
    probe_n8n,
)

HOST_A = "n8n-a.harborpine.test"
HOST_B = "n8n-b.harborpine.test"
HOST_C = "n8n-c.harborpine.test"

ALLOWLIST = {
    HOST_A: {"url": "http://127.0.0.1:5671"},
    HOST_B: {
        "url": "http://127.0.0.1:5672",
        "email_env": "ROLLCALL_N8N_B_EMAIL",
        "password_env": "ROLLCALL_N8N_B_PASSWORD",
    },
    HOST_C: {
        "url": "http://127.0.0.1:5673",
        "email_env": "ROLLCALL_N8N_C_EMAIL",
        "password_env": "ROLLCALL_N8N_C_PASSWORD",
    },
}

PENDING_SETTINGS = {
    "data": {
        "userManagement": {
            "authenticationMethod": "email",
            "showSetupOnFirstLoad": True,
            "smtpSetup": False,
        }
    }
}

READY_SETTINGS_ANON = {
    "data": {
        "userManagement": {
            "authenticationMethod": "email",
            "showSetupOnFirstLoad": False,
            "smtpSetup": False,
        }
    }
}

OWNER_SETTINGS = {
    "data": {
        "versionCli": "2.41.5",
        "userManagement": {"showSetupOnFirstLoad": False},
    }
}

METRICS_WITH_VERSION = (
    "# HELP n8n_nodejs_version_info Node.js version info.\n"
    'n8n_nodejs_version_info{version="v22.14.0",major="22",minor="14",patch="0"} 1\n'
    "# HELP n8n_version_info n8n version info.\n"
    'n8n_version_info{version="v2.8.3",major="2",minor="8",patch="3"} 1\n'
)


def make_client(handler) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


async def test_setup_pending_and_metrics_version(monkeypatch):
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(f"{request.method} {request.url.path}")
        if request.url.path == "/rest/settings":
            return httpx.Response(200, json=PENDING_SETTINGS)
        if request.url.path == "/metrics":
            return httpx.Response(200, text=METRICS_WITH_VERSION)
        return httpx.Response(404)

    async with make_client(handler) as client:
        result = await probe_n8n(HOST_A, ALLOWLIST, client=client)

    assert result.host == HOST_A
    assert result.version == "2.8.3"
    assert result.method == "metrics"
    assert result.owner_setup_pending is True
    assert result.evidence_url == "http://127.0.0.1:5671/metrics"
    assert "n8n_version_info" in result.snippet
    assert result.error is None
    # The metrics path wins; no login is attempted for host A (no creds configured).
    assert seen == ["GET /rest/settings", "GET /metrics"]


async def test_metrics_absent_owner_login_returns_version_cli(monkeypatch):
    monkeypatch.setenv("ROLLCALL_N8N_B_EMAIL", "owner-b@harborpine.test")
    monkeypatch.setenv("ROLLCALL_N8N_B_PASSWORD", "s3cret-demo-pass-b")
    login_payloads: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/rest/settings":
            if "n8n-auth" in request.headers.get("cookie", ""):
                return httpx.Response(200, json=OWNER_SETTINGS)
            return httpx.Response(200, json=READY_SETTINGS_ANON)
        if request.url.path == "/metrics":
            return httpx.Response(404, text="not found")
        if request.url.path == "/rest/login" and request.method == "POST":
            login_payloads.append(json.loads(request.content))
            return httpx.Response(
                200,
                json={"data": {"id": "u1"}},
                headers={"set-cookie": "n8n-auth=session-token; Path=/"},
            )
        return httpx.Response(404)

    async with make_client(handler) as client:
        result = await probe_n8n(HOST_B, ALLOWLIST, client=client)

    assert result.version == "2.41.5"
    assert result.method == "owner_login"
    assert result.owner_setup_pending is False
    assert result.evidence_url == "http://127.0.0.1:5672/rest/settings"
    assert "versionCli" in result.snippet
    assert result.error is None
    assert login_payloads == [
        {"emailOrLdapLoginId": "owner-b@harborpine.test", "password": "s3cret-demo-pass-b"}
    ]


async def test_owner_login_sends_browser_id_on_login_and_settings(monkeypatch):
    """n8n 2.41.5 only returns versionCli when browser-id matches the login's."""
    monkeypatch.setenv("ROLLCALL_N8N_B_EMAIL", "owner-b@harborpine.test")
    monkeypatch.setenv("ROLLCALL_N8N_B_PASSWORD", "s3cret-demo-pass-b")
    login_browser_id: list[str | None] = []
    settings_browser_ids: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/rest/settings":
            browser_id = request.headers.get("browser-id")
            if "n8n-auth" in request.headers.get("cookie", ""):
                settings_browser_ids.append(browser_id)
                # Real n8n omits versionCli when the browser-id header is missing.
                if browser_id is None:
                    return httpx.Response(
                        200,
                        json={"data": {"userManagement": {"showSetupOnFirstLoad": False}}},
                    )
                return httpx.Response(200, json=OWNER_SETTINGS)
            return httpx.Response(200, json=READY_SETTINGS_ANON)
        if request.url.path == "/metrics":
            return httpx.Response(404, text="not found")
        if request.url.path == "/rest/login" and request.method == "POST":
            login_browser_id.append(request.headers.get("browser-id"))
            return httpx.Response(
                200,
                json={"data": {"id": "u1"}},
                headers={"set-cookie": "n8n-auth=session-token; Path=/"},
            )
        return httpx.Response(404)

    async with make_client(handler) as client:
        result = await probe_n8n(HOST_B, ALLOWLIST, client=client)

    assert result.version == "2.41.5"
    assert result.method == "owner_login"
    assert result.error is None
    assert login_browser_id == ["rollcall-probe"]
    assert settings_browser_ids == ["rollcall-probe"]


async def test_secure_auth_cookie_is_forwarded_over_http(monkeypatch):
    """A Secure n8n-auth cookie must still be sent back over plain http."""
    monkeypatch.setenv("ROLLCALL_N8N_B_EMAIL", "owner-b@harborpine.test")
    monkeypatch.setenv("ROLLCALL_N8N_B_PASSWORD", "s3cret-demo-pass-b")
    cookie_value = "secure-session-token-do-not-leak-123"
    settings_cookies: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/rest/settings":
            cookie_header = request.headers.get("cookie")
            if cookie_header is not None:
                settings_cookies.append(cookie_header)
                if f"n8n-auth={cookie_value}" in cookie_header:
                    return httpx.Response(200, json=OWNER_SETTINGS)
                return httpx.Response(401, json={"message": "Unauthorized"})
            return httpx.Response(200, json=READY_SETTINGS_ANON)
        if request.url.path == "/metrics":
            return httpx.Response(404, text="not found")
        if request.url.path == "/rest/login" and request.method == "POST":
            return httpx.Response(
                200,
                json={"data": {"id": "u1"}},
                headers={
                    "set-cookie": f"n8n-auth={cookie_value}; Path=/; HttpOnly; Secure"
                },
            )
        return httpx.Response(404)

    async with make_client(handler) as client:
        result = await probe_n8n(HOST_B, ALLOWLIST, client=client)

    assert result.version == "2.41.5"
    assert result.method == "owner_login"
    assert result.error is None
    assert settings_cookies == [f"n8n-auth={cookie_value}"]
    # The session cookie must never leak into the result.
    for blob in (repr(result), str(result), result.model_dump_json()):
        assert cookie_value not in blob


async def test_login_without_auth_cookie_reports_error_not_crash(monkeypatch):
    monkeypatch.setenv("ROLLCALL_N8N_B_EMAIL", "owner-b@harborpine.test")
    monkeypatch.setenv("ROLLCALL_N8N_B_PASSWORD", "s3cret-demo-pass-b")

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/rest/settings":
            return httpx.Response(200, json=READY_SETTINGS_ANON)
        if request.url.path == "/metrics":
            return httpx.Response(404)
        if request.url.path == "/rest/login":
            return httpx.Response(200, json={"data": {"id": "u1"}})
        return httpx.Response(404)

    async with make_client(handler) as client:
        result = await probe_n8n(HOST_B, ALLOWLIST, client=client)

    assert result.version is None
    assert result.method == "none"
    assert result.error is not None
    assert "n8n-auth" in result.error


async def test_login_failure_gives_none_version_and_helpful_error(monkeypatch):
    monkeypatch.setenv("ROLLCALL_N8N_B_EMAIL", "owner-b@harborpine.test")
    monkeypatch.setenv("ROLLCALL_N8N_B_PASSWORD", "wrong-demo-pass-b")

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/rest/settings":
            return httpx.Response(200, json=READY_SETTINGS_ANON)
        if request.url.path == "/metrics":
            return httpx.Response(404, text="not found")
        if request.url.path == "/rest/login":
            return httpx.Response(401, json={"message": "Wrong username or password"})
        return httpx.Response(404)

    async with make_client(handler) as client:
        result = await probe_n8n(HOST_B, ALLOWLIST, client=client)

    assert result.version is None
    assert result.method == "none"
    assert result.owner_setup_pending is False
    assert result.error is not None
    assert "N8N_METRICS=true" in result.error
    assert "ROLLCALL_N8N_B_EMAIL" in result.error
    assert "HTTP 401" in result.error


async def test_missing_credentials_env_reports_names_not_values(monkeypatch):
    monkeypatch.delenv("ROLLCALL_N8N_B_EMAIL", raising=False)
    monkeypatch.delenv("ROLLCALL_N8N_B_PASSWORD", raising=False)
    called: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        called.append(request.url.path)
        if request.url.path == "/rest/settings":
            return httpx.Response(200, json=READY_SETTINGS_ANON)
        if request.url.path == "/metrics":
            return httpx.Response(404)
        return httpx.Response(500)

    async with make_client(handler) as client:
        result = await probe_n8n(HOST_B, ALLOWLIST, client=client)

    assert result.version is None
    assert result.method == "none"
    assert "/rest/login" not in called
    assert result.error is not None
    assert "ROLLCALL_N8N_B_EMAIL" in result.error
    assert "ROLLCALL_N8N_B_PASSWORD" in result.error


async def test_non_allowlisted_host_raises():
    def handler(request: httpx.Request) -> httpx.Response:  # pragma: no cover
        raise AssertionError("must not make any request")

    async with make_client(handler) as client:
        with pytest.raises(ProbeNotAllowed):
            await probe_n8n("not-ours.example.test", ALLOWLIST, client=client)


async def test_raw_url_raises_even_if_it_matches_an_entry():
    def handler(request: httpx.Request) -> httpx.Response:  # pragma: no cover
        raise AssertionError("must not make any request")

    async with make_client(handler) as client:
        for target in ("http://127.0.0.1:5671", "127.0.0.1:5671", f"http://{HOST_A}/"):
            with pytest.raises(ProbeNotAllowed):
                await probe_n8n(target, ALLOWLIST, client=client)


async def test_nodejs_version_info_is_not_n8n_version():
    metrics_only_nodejs = (
        "# HELP n8n_nodejs_version_info Node.js version info.\n"
        'n8n_nodejs_version_info{version="v22.14.0",major="22",minor="14",patch="0"} 1\n'
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/rest/settings":
            return httpx.Response(200, json=READY_SETTINGS_ANON)
        if request.url.path == "/metrics":
            return httpx.Response(200, text=metrics_only_nodejs)
        return httpx.Response(404)

    async with make_client(handler) as client:
        result = await probe_n8n(HOST_A, ALLOWLIST, client=client)

    assert result.version is None
    assert result.method == "none"
    assert result.version != "22.14.0"
    assert result.error is not None
    assert "n8n_version_info line not found" in result.error


async def test_metrics_prefers_n8n_version_over_nodejs_version():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/rest/settings":
            return httpx.Response(200, json=PENDING_SETTINGS)
        if request.url.path == "/metrics":
            # Node.js line comes first in the body; n8n line must still win.
            return httpx.Response(200, text=METRICS_WITH_VERSION)
        return httpx.Response(404)

    async with make_client(handler) as client:
        result = await probe_n8n(HOST_C, ALLOWLIST, client=client)

    assert result.version == "2.8.3"
    assert result.method == "metrics"


async def test_credential_values_never_appear_in_result_or_repr(monkeypatch):
    email = "secret-owner-b@harborpine.test"
    password = "hunter2-do-not-leak-xyz"
    monkeypatch.setenv("ROLLCALL_N8N_B_EMAIL", email)
    monkeypatch.setenv("ROLLCALL_N8N_B_PASSWORD", password)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/rest/settings":
            return httpx.Response(200, json=READY_SETTINGS_ANON)
        if request.url.path == "/metrics":
            return httpx.Response(404)
        if request.url.path == "/rest/login":
            # Even a server that echoes the password must not leak into the result.
            return httpx.Response(401, json={"echo": password})
        return httpx.Response(404)

    async with make_client(handler) as client:
        result = await probe_n8n(HOST_B, ALLOWLIST, client=client)

    dumped = result.model_dump_json()
    for blob in (repr(result), str(result), dumped):
        assert email not in blob
        assert password not in blob
    # Credential env var names are fine and helpful.
    assert "ROLLCALL_N8N_B_EMAIL" in (result.error or "")


async def test_network_error_is_reported_not_raised():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    async with make_client(handler) as client:
        result = await probe_n8n(HOST_A, ALLOWLIST, client=client)

    assert result.version is None
    assert result.method == "none"
    assert result.owner_setup_pending is None
    assert result.error is not None
    assert "ConnectError" in result.error


async def test_redirects_are_not_followed():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/rest/settings":
            return httpx.Response(302, headers={"location": "http://elsewhere.example/steal"})
        return httpx.Response(302, headers={"location": "http://elsewhere.example/steal"})

    async with make_client(handler) as client:
        result = await probe_n8n(HOST_A, ALLOWLIST, client=client)

    assert result.version is None
    assert "HTTP 302" in (result.error or "")


def test_load_allowlist_and_demo_host_override(tmp_path, monkeypatch):
    path = tmp_path / "targets.json"
    path.write_text(
        json.dumps(
            {
                HOST_A: {"url": "http://127.0.0.1:5671"},
                HOST_B: "http://127.0.0.1:5672",
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.delenv("ROLLCALL_DEMO_HOST", raising=False)
    loaded = load_allowlist(path)
    assert loaded[HOST_A]["url"] == "http://127.0.0.1:5671"
    assert loaded[HOST_B]["url"] == "http://127.0.0.1:5672"

    monkeypatch.setenv("ROLLCALL_DEMO_HOST", "buildbox.lan")
    loaded = load_allowlist(path)
    assert loaded[HOST_A]["url"] == "http://buildbox.lan:5671"
    assert loaded[HOST_B]["url"] == "http://buildbox.lan:5672"
    assert set(loaded) == {HOST_A, HOST_B}


def test_committed_allowlist_is_valid(monkeypatch):
    monkeypatch.delenv("ROLLCALL_DEMO_HOST", raising=False)
    allowlist = load_allowlist("demo/probe-targets.json")
    assert set(allowlist) == {HOST_A, HOST_B, HOST_C}
    assert allowlist[HOST_A]["url"] == "http://127.0.0.1:5671"
    assert allowlist[HOST_B]["email_env"] == "ROLLCALL_N8N_B_EMAIL"
    assert allowlist[HOST_B]["password_env"] == "ROLLCALL_N8N_B_PASSWORD"
    assert allowlist[HOST_C]["url"] == "http://127.0.0.1:5673"
    # No credential values are stored in the allow-list file, only env var names.
    for entry in allowlist.values():
        assert set(entry) <= {"url", "email_env", "password_env"}
