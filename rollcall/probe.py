"""Live probe of n8n instances the agency lists as its own.

n8n does not reveal its version to anonymous visitors. The probe uses what an
owner has, in this order:

1. ``GET /rest/settings`` (no auth) -> ``data.userManagement.showSetupOnFirstLoad``
   tells whether the owner account was never created.
2. ``GET /metrics`` (Prometheus, present when ``N8N_METRICS=true``) -> the
   ``n8n_version_info{version="vX.Y.Z",...} 1`` line gives the version.
3. Owner login (``POST /rest/login`` then ``GET /rest/settings`` with the
   session cookie) -> ``data.versionCli``. n8n binds the session to a
   ``browser-id`` header (sent on both requests), and sets the ``n8n-auth``
   cookie with ``Secure``, so over plain http the cookie is read from the
   login response and sent back explicitly as a ``Cookie`` header.

Hard rule: Rollcall only probes hosts present in the allow-list. Credential
values (and the session cookie) are never written to results, logs or
exceptions.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit, urlunsplit

import httpx
from pydantic import BaseModel

DEFAULT_ALLOWLIST_PATH = "demo/probe-targets.json"
REQUEST_TIMEOUT = 5.0
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
SNIPPET_LIMIT = 300
DEMO_HOST_ENV = "ROLLCALL_DEMO_HOST"
BROWSER_ID_HEADER = "browser-id"
BROWSER_ID_VALUE = "rollcall-probe"
SESSION_COOKIE_NAME = "n8n-auth"

ProbeMethod = Literal["metrics", "owner_login", "none"]


class ProbeNotAllowed(Exception):
    """Raised when a host is not on the agency's allow-list of owned hosts."""


class ProbeResult(BaseModel):
    host: str
    version: str | None = None
    method: ProbeMethod = "none"
    owner_setup_pending: bool | None = None
    evidence_url: str | None = None
    snippet: str | None = None
    error: str | None = None


# Prometheus line: n8n_version_info{version="v2.8.3",major="2",minor="8",patch="3"} 1
_METRICS_VERSION_RE = re.compile(r"^n8n_version_info\{([^}]*)\}", re.MULTILINE)
_LABEL_RE = re.compile(r'([A-Za-z_][A-Za-z0-9_]*)="((?:[^"\\]|\\.)*)"')


class _Response:
    def __init__(
        self,
        status: int,
        body: bytes,
        truncated: bool = False,
        cookies: dict[str, str] | None = None,
    ):
        self.status = status
        self.body = body
        self.truncated = truncated
        # Cookies set by this response, including ``Secure`` ones that the
        # client's cookie jar would refuse to send back over plain http.
        self.cookies = cookies or {}

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    def json(self) -> Any:
        import json

        return json.loads(self.text)


def _normalise_url(url: str) -> str:
    return url.rstrip("/")


def _normalise_entry(entry: Any) -> dict[str, Any]:
    """Allow both ``"http://host:port"`` and ``{"url": ...}`` allow-list entries."""
    if isinstance(entry, str):
        return {"url": entry}
    if isinstance(entry, dict):
        return dict(entry)
    raise ValueError("allow-list entry must be a URL string or an object")


def _apply_demo_host(url: str, demo_host: str | None) -> str:
    """Replace the URL's host (and optional port) with ``ROLLCALL_DEMO_HOST``."""
    if not demo_host or not demo_host.strip():
        return url
    raw = demo_host.strip()
    parsed = urlsplit(raw if "://" in raw else "//" + raw)
    host = parsed.hostname
    if not host:
        return url
    parts = urlsplit(url)
    port = parsed.port if parsed.port is not None else parts.port
    netloc = f"{host}:{port}" if port is not None else host
    return urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))


def load_allowlist(path: str | Path = DEFAULT_ALLOWLIST_PATH) -> dict[str, dict[str, Any]]:
    """Load the allow-list of owned hosts.

    If ``ROLLCALL_DEMO_HOST`` is set (e.g. a LAN hostname), it replaces the
    host part of every entry's URL. The allow-list keys (host labels) do not
    change, and the ports stay as written in the file.
    """
    p = Path(path)
    if not p.exists() and str(path) == DEFAULT_ALLOWLIST_PATH:
        p = Path(__file__).resolve().parent.parent / DEFAULT_ALLOWLIST_PATH
    import json

    raw = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("allow-list file must contain a JSON object keyed by host label")
    demo_host = os.environ.get(DEMO_HOST_ENV)
    result: dict[str, dict[str, Any]] = {}
    for label, entry in raw.items():
        if not isinstance(label, str) or not label.strip():
            raise ValueError("allow-list keys must be non-empty host labels")
        norm = _normalise_entry(entry)
        url = norm.get("url")
        if not isinstance(url, str) or not url:
            raise ValueError(f"allow-list entry {label!r} is missing 'url'")
        norm["url"] = _normalise_url(_apply_demo_host(url, demo_host))
        result[label] = norm
    return result


def _reject_raw_target(host_label: Any) -> None:
    if not isinstance(host_label, str) or not host_label.strip():
        raise ProbeNotAllowed("probe target must be a host label from the allow-list")
    label = host_label.strip()
    if (
        "://" in label
        or "/" in label
        or ":" in label
        or "@" in label
        or "?" in label
        or "#" in label
        or any(ch.isspace() for ch in label)
    ):
        raise ProbeNotAllowed(
            f"refusing raw target {host_label!r}: pass an allow-list host label "
            "(e.g. 'n8n-a.harborpine.test'), not a URL"
        )


async def _fetch(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    **kwargs: Any,
) -> _Response:
    """One HTTP request with 5 s timeout, no redirects and a 2 MB size cap."""
    async with client.stream(
        method,
        url,
        timeout=REQUEST_TIMEOUT,
        follow_redirects=False,
        **kwargs,
    ) as resp:
        chunks: list[bytes] = []
        size = 0
        truncated = False
        async for chunk in resp.aiter_bytes():
            if size + len(chunk) > MAX_RESPONSE_BYTES:
                chunks.append(chunk[: MAX_RESPONSE_BYTES - size])
                truncated = True
                break
            chunks.append(chunk)
            size += len(chunk)
        cookies = {cookie.name: cookie.value for cookie in resp.cookies.jar}
        return _Response(resp.status_code, b"".join(chunks), truncated, cookies)


def _short(text: str) -> str:
    text = text.strip()
    if len(text) > SNIPPET_LIMIT:
        return text[:SNIPPET_LIMIT] + "..."
    return text


def _extract_metrics_version(text: str) -> tuple[str, str] | None:
    """Return ``(version, matched_line)`` from Prometheus output, or None.

    Only the ``n8n_version_info`` series counts; ``n8n_nodejs_version_info``
    is a different metric and must not be mistaken for the n8n version.
    """
    for match in _METRICS_VERSION_RE.finditer(text):
        labels = dict(_LABEL_RE.findall(match.group(1)))
        version = labels.get("version")
        if not version:
            major, minor, patch = labels.get("major"), labels.get("minor"), labels.get("patch")
            if major and minor and patch:
                version = f"{major}.{minor}.{patch}"
        if not version:
            continue
        version = version.strip().lstrip("vV")
        if not version:
            continue
        line = text[match.start(): text.find("\n", match.start()) if text.find("\n", match.start()) != -1 else len(text)]
        return version, _short(line)
    return None


def _extract_json_value_snippet(text: str, key: str) -> str | None:
    m = re.search(rf'"{re.escape(key)}"\s*:\s*("(?:[^"\\]|\\.)*"|true|false|null|-?\d+)', text)
    return _short(m.group(0)) if m else None


def _scrub(value: str | None, secrets: list[str]) -> str | None:
    if value is None:
        return None
    for secret in secrets:
        if secret:
            value = value.replace(secret, "***")
    return value


async def probe_n8n(
    host_label: str,
    allowlist: dict[str, Any],
    *,
    client: httpx.AsyncClient | None = None,
) -> ProbeResult:
    """Probe one allow-listed n8n host and return a :class:`ProbeResult`.

    Raises :class:`ProbeNotAllowed` for hosts not in ``allowlist`` or when a
    raw URL is passed instead of a host label. Network and HTTP errors are
    reported in ``ProbeResult.error``, never raised.
    """
    _reject_raw_target(host_label)
    label = host_label.strip()
    if not isinstance(allowlist, dict) or label not in allowlist:
        raise ProbeNotAllowed(
            f"host {label!r} is not in the probe allow-list; "
            "Rollcall only probes hosts the agency lists as its own"
        )

    entry = _normalise_entry(allowlist[label])
    base = _normalise_url(str(entry["url"]))
    settings_url = f"{base}/rest/settings"
    metrics_url = f"{base}/metrics"
    login_url = f"{base}/rest/login"

    diagnostics: list[str] = []
    owner_setup_pending: bool | None = None
    version: str | None = None
    method: ProbeMethod = "none"
    evidence_url: str | None = None
    snippet: str | None = None

    secrets: list[str] = []

    async def run(c: httpx.AsyncClient) -> None:
        nonlocal owner_setup_pending, version, method, evidence_url, snippet

        # Step 1: anonymous settings -> owner setup pending?
        try:
            resp = await _fetch(c, "GET", settings_url)
            if resp.status == 200:
                try:
                    payload = resp.json()
                except ValueError:
                    diagnostics.append("settings: response was not valid JSON")
                else:
                    data = payload.get("data") if isinstance(payload, dict) else None
                    um = data.get("userManagement") if isinstance(data, dict) else None
                    if isinstance(um, dict) and "showSetupOnFirstLoad" in um:
                        owner_setup_pending = bool(um["showSetupOnFirstLoad"])
                    else:
                        diagnostics.append(
                            "settings: data.userManagement.showSetupOnFirstLoad not present"
                        )
            else:
                diagnostics.append(f"settings: HTTP {resp.status}")
        except httpx.HTTPError as exc:
            diagnostics.append(f"settings: {type(exc).__name__}: {exc}")
        except Exception as exc:  # never raise for network/parse errors
            diagnostics.append(f"settings: {type(exc).__name__}: {exc}")

        # Step 2: Prometheus /metrics -> n8n_version_info
        try:
            resp = await _fetch(c, "GET", metrics_url)
            if resp.status == 200:
                found = _extract_metrics_version(resp.text)
                if found is not None:
                    version, snippet = found
                    method = "metrics"
                    evidence_url = metrics_url
                    return
                diagnostics.append("metrics: n8n_version_info line not found")
            else:
                diagnostics.append(f"metrics: HTTP {resp.status}")
        except httpx.HTTPError as exc:
            diagnostics.append(f"metrics: {type(exc).__name__}: {exc}")
        except Exception as exc:
            diagnostics.append(f"metrics: {type(exc).__name__}: {exc}")

        # Step 3: owner login -> GET /rest/settings -> data.versionCli
        email_env = entry.get("email_env")
        password_env = entry.get("password_env")
        if not email_env or not password_env:
            diagnostics.append("owner_login: no credential env var names in allow-list entry")
            return

        email = os.environ.get(str(email_env), "")
        password = os.environ.get(str(password_env), "")
        if email:
            secrets.append(email)
        if password:
            secrets.append(password)
        if not email or not password:
            missing = [name for name, val in ((email_env, email), (password_env, password)) if not val]
            diagnostics.append(
                "owner_login: environment variable(s) not set: " + ", ".join(str(n) for n in missing)
            )
            return

        # n8n binds the login session to the browser-id header, so both the
        # login and the follow-up settings request must carry the same value.
        browser_headers = {BROWSER_ID_HEADER: BROWSER_ID_VALUE}
        try:
            resp = await _fetch(
                c,
                "POST",
                login_url,
                json={"emailOrLdapLoginId": email, "password": password},
                headers=browser_headers,
            )
        except httpx.HTTPError as exc:
            diagnostics.append(f"owner_login: login request failed: {type(exc).__name__}: {exc}")
            return
        except Exception as exc:
            diagnostics.append(f"owner_login: login request failed: {type(exc).__name__}: {exc}")
            return

        if resp.status != 200:
            diagnostics.append(
                f"owner_login: login failed with HTTP {resp.status} "
                f"(check {email_env} and {password_env})"
            )
            return

        session_cookie = resp.cookies.get(SESSION_COOKIE_NAME)
        if not session_cookie:
            diagnostics.append(
                f"owner_login: login response did not set the {SESSION_COOKIE_NAME} cookie"
            )
            return
        secrets.append(session_cookie)

        # The cookie is Secure, so httpx will not send it back over plain http.
        # Forward it explicitly; the value never leaves this request.
        settings_headers = {
            BROWSER_ID_HEADER: BROWSER_ID_VALUE,
            "Cookie": f"{SESSION_COOKIE_NAME}={session_cookie}",
        }
        try:
            resp = await _fetch(c, "GET", settings_url, headers=settings_headers)
        except httpx.HTTPError as exc:
            diagnostics.append(f"owner_login: settings request failed: {type(exc).__name__}: {exc}")
            return
        except Exception as exc:
            diagnostics.append(f"owner_login: settings request failed: {type(exc).__name__}: {exc}")
            return

        if resp.status != 200:
            diagnostics.append(f"owner_login: settings after login returned HTTP {resp.status}")
            return
        try:
            payload = resp.json()
        except ValueError:
            diagnostics.append("owner_login: settings response was not valid JSON")
            return
        data = payload.get("data") if isinstance(payload, dict) else None
        version_cli = data.get("versionCli") if isinstance(data, dict) else None
        if not version_cli:
            diagnostics.append("owner_login: data.versionCli not present in settings")
            return
        version = str(version_cli).strip().lstrip("vV")
        method = "owner_login"
        evidence_url = settings_url
        snippet = _extract_json_value_snippet(resp.text, "versionCli")

    if client is None:
        async with httpx.AsyncClient(follow_redirects=False, timeout=REQUEST_TIMEOUT) as owned:
            await run(owned)
    else:
        await run(client)

    error: str | None = None
    if version is None:
        method = "none"
        detail = "; ".join(diagnostics) if diagnostics else "no version source succeeded"
        error = (
            f"could not determine n8n version for {label}: {detail}. "
            "Enable N8N_METRICS=true on the instance (exposes /metrics with "
            "n8n_version_info) or add owner login env vars to the allow-list entry."
        )

    return ProbeResult(
        host=label,
        version=version,
        method=method,
        owner_setup_pending=owner_setup_pending,
        evidence_url=evidence_url,
        snippet=_scrub(snippet, secrets),
        error=_scrub(error, secrets),
    )
