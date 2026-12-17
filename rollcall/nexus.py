"""Fireworks Nexus client: JSON calls, retries, served-model + cost capture, and FakeNexus for tests.

All LLM traffic goes through ``NexusClient.chat_json``. Every call — success or failure — produces a
``CallRecord`` that is passed to the optional ``on_call`` callback (sync or async). The API key is read
from the environment (or a key file named by an environment variable) and is never logged or stored in a
record.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import os
import random
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Awaitable, Callable

import httpx

from .models import CallRecord

DEFAULT_BASE_URL = "https://api.fireworks.ai/inference/v1"
DEFAULT_MODEL = "auto"

_RETRYABLE_STATUS = {408, 409, 429}
_BACKOFF_BASE_S = 0.5
_BACKOFF_CAP_S = 20.0
_RETRY_AFTER_CAP_S = 20.0

OnCall = Callable[[CallRecord], Any]

# Module-level hook so tests can patch sleep to be instant without touching asyncio globally.
_sleep = asyncio.sleep


class NexusError(Exception):
    """Base error for a failed Nexus call; carries the CallRecord describing the failure."""

    def __init__(self, message: str, record: CallRecord | None = None):
        super().__init__(message)
        self.record = record


class NexusJSONError(NexusError):
    """The model's answer could not be parsed as JSON even after one repair attempt."""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _new_call_id() -> str:
    return uuid.uuid4().hex


def strip_json_fences(text: str) -> str:
    """Remove a leading/trailing ```json ... ``` (or plain ```) fence from a model answer."""
    stripped = text.strip()
    if not stripped.startswith("```"):
        return stripped
    # Drop the opening fence line (e.g. "```json" or "```").
    newline = stripped.find("\n")
    if newline == -1:
        # Single-line fence such as ```{"a": 1}```
        body = stripped[3:]
        if body.lower().startswith("json"):
            body = body[4:]
        body = body.strip()
        if body.endswith("```"):
            body = body[:-3]
        return body.strip()
    body = stripped[newline + 1 :]
    if body.rstrip().endswith("```"):
        body = body.rstrip()[:-3]
    return body.strip()


def parse_json_content(content: str) -> dict | None:
    """Parse a model answer as a JSON object, stripping code fences. Return None on failure."""
    if not isinstance(content, str) or not content.strip():
        return None
    candidate = strip_json_fences(content)
    try:
        parsed = json.loads(candidate)
    except (json.JSONDecodeError, ValueError):
        return None
    return parsed if isinstance(parsed, dict) else None


def _parse_retry_after(value: str | None) -> float | None:
    """Parse a Retry-After header value (seconds); return None if absent or unparseable."""
    if not value:
        return None
    try:
        seconds = float(value.strip())
    except ValueError:
        return None
    if seconds < 0:
        return None
    return min(seconds, _RETRY_AFTER_CAP_S)


def _backoff_delay(attempt: int) -> float:
    """Exponential backoff with jitter for the given 1-based attempt number."""
    base = min(_BACKOFF_BASE_S * (2 ** (attempt - 1)), _BACKOFF_CAP_S)
    return base + random.uniform(0, base * 0.25)


def _is_retryable_status(status_code: int) -> bool:
    return status_code in _RETRYABLE_STATUS or 500 <= status_code <= 599


def _extract_message_content(body: Any) -> tuple[bool, Any]:
    """Return (ok, content) from a chat completion body.

    ``ok`` is False when the choices list is missing/empty or the message content is missing,
    ``None``, whitespace-only, or not a string/object. Callers treat that as a retryable empty
    response.
    """
    if not isinstance(body, dict):
        return True, None
    choices = body.get("choices")
    if not isinstance(choices, list) or not choices:
        return False, None
    try:
        content = choices[0]["message"]["content"]
    except (KeyError, IndexError, TypeError):
        return False, None
    if content is None:
        return False, None
    if isinstance(content, str):
        if not content.strip():
            return False, None
        return True, content
    if isinstance(content, dict):
        return True, content
    return False, None


async def _emit(on_call: OnCall | None, record: CallRecord) -> None:
    """Call the on_call callback, awaiting it if it returns an awaitable."""
    if on_call is None:
        return
    result = on_call(record)
    if inspect.isawaitable(result):
        await result


class NexusClient:
    """Async Fireworks Nexus (OpenAI-compatible chat completions) client."""

    def __init__(
        self,
        api_key: str,
        base_url: str = DEFAULT_BASE_URL,
        model: str = DEFAULT_MODEL,
        timeout: float = 90,
        max_attempts: int = 4,
        on_call: OnCall | None = None,
        *,
        run_id: str | None = None,
        client: httpx.AsyncClient | None = None,
    ):
        if not api_key:
            raise ValueError("NexusClient requires an API key")
        self._api_key = api_key
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.timeout = timeout
        self.max_attempts = max(1, int(max_attempts))
        self.on_call = on_call
        self.run_id = run_id
        self._injected_client = client
        self._http: httpx.AsyncClient | None = client

    def __repr__(self) -> str:
        return (
            f"NexusClient(base_url={self.base_url!r}, model={self.model!r}, "
            f"timeout={self.timeout!r}, max_attempts={self.max_attempts!r})"
        )

    __str__ = __repr__

    @classmethod
    def from_env(cls, **kwargs: Any) -> "NexusClient":
        """Build a client from ``FIREWORKS_API_KEY`` or the file named by ``ROLLCALL_FIREWORKS_KEY_FILE``."""
        api_key = os.environ.get("FIREWORKS_API_KEY", "").strip()
        if not api_key:
            key_file = os.environ.get("ROLLCALL_FIREWORKS_KEY_FILE", "").strip()
            if key_file:
                path = Path(key_file).expanduser()
                try:
                    api_key = path.read_text(encoding="utf-8").strip()
                except OSError as exc:
                    raise RuntimeError(
                        f"Could not read FIREWORKS key file from ROLLCALL_FIREWORKS_KEY_FILE: {exc.strerror}"
                    ) from None
        if not api_key:
            raise RuntimeError(
                "No Fireworks API key: set FIREWORKS_API_KEY or ROLLCALL_FIREWORKS_KEY_FILE"
            )
        return cls(api_key, **kwargs)

    def _redact(self, text: str) -> str:
        """Make sure the API key never leaks into error strings."""
        if self._api_key and self._api_key in text:
            return text.replace(self._api_key, "***")
        return text

    def _get_http(self) -> httpx.AsyncClient:
        if self._http is None:
            self._http = httpx.AsyncClient(
                base_url=self.base_url,
                timeout=httpx.Timeout(self.timeout),
            )
        return self._http

    async def aclose(self) -> None:
        """Close the underlying HTTP client (no-op for an injected client)."""
        if self._http is not None and self._injected_client is None:
            await self._http.aclose()
            self._http = None

    async def __aenter__(self) -> "NexusClient":
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()

    def _headers(self, end_user_id: str | None, session_id: str | None) -> dict[str, str]:
        headers = {
            "Authorization": f"Bearer {self._api_key}",
            "Content-Type": "application/json",
        }
        if end_user_id is not None:
            headers["x-fireworks-end-user-id"] = end_user_id
        if session_id is not None:
            headers["x-fireworks-session-id"] = session_id
        return headers

    def _payload(self, messages: list[dict], max_tokens: int) -> dict:
        return {
            "model": self.model,
            "messages": messages,
            "max_tokens": max_tokens,
            "temperature": 0,
            "response_format": {"type": "json_object"},
        }

    async def _post_once(
        self, messages: list[dict], *, max_tokens: int, end_user_id: str | None, session_id: str | None
    ) -> tuple[httpx.Response, int, str | None]:
        """One HTTP request. Returns (response, attempts_used, error_text_if_transport_failure).

        Retries retryable statuses and transport errors up to ``max_attempts``. Non-retryable HTTP
        statuses are returned immediately for the caller to turn into an error.
        """
        http = self._get_http()
        url = f"{self.base_url}/chat/completions"
        headers = self._headers(end_user_id, session_id)
        payload = self._payload(messages, max_tokens)

        last_error: str | None = None
        response: httpx.Response | None = None
        for attempt in range(1, self.max_attempts + 1):
            try:
                response = await http.post(url, json=payload, headers=headers)
            except httpx.TransportError as exc:
                last_error = self._redact(f"transport error: {type(exc).__name__}: {exc}")
                response = None
                if attempt < self.max_attempts:
                    await _sleep(_backoff_delay(attempt))
                continue

            if _is_retryable_status(response.status_code):
                last_error = self._redact(
                    f"HTTP {response.status_code}: {response.text[:200]}"
                )
                if attempt < self.max_attempts:
                    retry_after = _parse_retry_after(response.headers.get("retry-after"))
                    delay = retry_after if retry_after is not None else _backoff_delay(attempt)
                    await _sleep(delay)
                continue

            # A 2xx answer with no choices or an empty message is retryable too: gateways and
            # models sometimes return an empty completion under load.
            if response.status_code < 400:
                try:
                    body = response.json()
                except ValueError:
                    return response, attempt, None
                if isinstance(body, dict):
                    ok, _ = _extract_message_content(body)
                    if not ok:
                        last_error = "empty response from model"
                        if attempt < self.max_attempts:
                            await _sleep(_backoff_delay(attempt))
                        continue

            return response, attempt, None

        assert last_error is not None
        return response, self.max_attempts, last_error  # type: ignore[return-value]

    async def _request_json(
        self,
        messages: list[dict],
        *,
        max_tokens: int,
        end_user_id: str | None,
        session_id: str | None,
        started: float,
        totals: dict[str, Any],
    ) -> tuple[dict, dict[str, Any]]:
        """Send one logical request (with retries) and return (parsed JSON, response meta)."""
        response, attempts, transport_error = await self._post_once(
            messages,
            max_tokens=max_tokens,
            end_user_id=end_user_id,
            session_id=session_id,
        )
        totals["attempts"] += attempts

        if transport_error is not None or response is None:
            raise NexusError(transport_error or "transport error")

        if response.status_code >= 400:
            raise NexusError(
                self._redact(f"HTTP {response.status_code}: {response.text[:300]}")
            )

        try:
            body = response.json()
        except ValueError:
            raise NexusError("response body is not JSON") from None
        if not isinstance(body, dict):
            raise NexusError("response body is not a JSON object")

        usage = body.get("usage") or {}
        if isinstance(usage, dict):
            totals["prompt_tokens"] += int(usage.get("prompt_tokens") or 0)
            totals["completion_tokens"] += int(usage.get("completion_tokens") or 0)
            cost = usage.get("cost")
            if cost is not None:
                try:
                    totals["cost_usd"] += float(cost)
                except (TypeError, ValueError):
                    pass

        served = response.headers.get("x-firerouter-served-model") or body.get("model")
        if served:
            totals["served_model"] = str(served)

        ok, content = _extract_message_content(body)
        if not ok:
            raise NexusError("empty response from model")

        if isinstance(content, dict):
            # Some gateways return an already-parsed object; accept it.
            return content, {"raw": json.dumps(content)}

        return {}, {"raw": content}

    async def chat_json(
        self,
        messages: list[dict],
        *,
        purpose: str,
        client_id: str | None = None,
        ghsa_id: str | None = None,
        end_user_id: str | None = None,
        session_id: str | None = None,
        max_tokens: int = 3000,
        run_id: str | None = None,
    ) -> tuple[dict, CallRecord]:
        """POST a JSON-mode chat completion and return (parsed dict, CallRecord).

        Raises ``NexusError`` for HTTP/transport failures and ``NexusJSONError`` when the answer is not
        valid JSON after one repair attempt. Both carry the error ``CallRecord``; the record is also
        passed to ``on_call``.
        """
        started = time.monotonic()
        started_at = _now()
        call_id = _new_call_id()
        effective_run_id = run_id if run_id is not None else self.run_id
        totals: dict[str, Any] = {
            "attempts": 0,
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "cost_usd": 0.0,
            "served_model": None,
        }

        def make_record(*, status: str, error: str | None = None) -> CallRecord:
            return CallRecord(
                call_id=call_id,
                run_id=effective_run_id,
                purpose=purpose,
                client_id=client_id,
                ghsa_id=ghsa_id,
                served_model=totals["served_model"],
                latency_ms=int((time.monotonic() - started) * 1000),
                prompt_tokens=totals["prompt_tokens"],
                completion_tokens=totals["completion_tokens"],
                cost_usd=round(totals["cost_usd"], 8),
                attempts=max(1, totals["attempts"]),
                status=status,
                error=error,
                created_at=started_at,
            )

        async def fail(error: str, exc_cls: type[NexusError] = NexusError) -> None:
            record = make_record(status="error", error=self._redact(error))
            await _emit(self.on_call, record)
            raise exc_cls(record.error or error, record)

        # --- first answer ---------------------------------------------------------
        try:
            parsed, meta = await self._request_json(
                messages,
                max_tokens=max_tokens,
                end_user_id=end_user_id,
                session_id=session_id,
                started=started,
                totals=totals,
            )
        except NexusError as exc:
            await fail(str(exc))

        raw: str = meta.get("raw", "")
        if parsed:
            record = make_record(status="ok")
            await _emit(self.on_call, record)
            return parsed, record

        data = parse_json_content(raw)
        if data is None:
            # --- one repair attempt -------------------------------------------------
            repair_messages = [
                *messages,
                {"role": "assistant", "content": raw},
                {"role": "user", "content": "Return only valid JSON."},
            ]
            try:
                repaired_parsed, repaired_meta = await self._request_json(
                    repair_messages,
                    max_tokens=max_tokens,
                    end_user_id=end_user_id,
                    session_id=session_id,
                    started=started,
                    totals=totals,
                )
            except NexusError as exc:
                await fail(str(exc))

            raw_repair: str = repaired_meta.get("raw", "")
            data = repaired_parsed or parse_json_content(raw_repair)
            if data is None:
                await fail("model did not return valid JSON after repair", NexusJSONError)

        record = make_record(status="ok")
        await _emit(self.on_call, record)
        return data, record


class FakeNexus:
    """In-memory stand-in for ``NexusClient`` for offline tests.

    ``responses`` may be:
      * a dict keyed by ``purpose`` whose value is a dict (returned as-is) or a list of dicts
        (popped from the front, in order);
      * a callable ``handler(messages, purpose)`` (or keyword args) returning a dict;
      * ``None``: every call raises.

    A scripted ``Exception`` instance is raised (and recorded as an error CallRecord). CallRecords are
    appended to ``self.calls`` with ``served_model="fake"`` and also passed to ``on_call``.
    """

    def __init__(
        self,
        responses: dict[str, Any] | Callable[..., Any] | None = None,
        *,
        on_call: OnCall | None = None,
        run_id: str | None = None,
        served_model: str = "fake",
    ):
        self.responses = responses
        self.on_call = on_call
        self.run_id = run_id
        self.served_model = served_model
        self.calls: list[CallRecord] = []
        self.requests: list[dict[str, Any]] = []

    def __repr__(self) -> str:
        return f"FakeNexus(calls={len(self.calls)})"

    def _next_response(
        self,
        messages: list[dict],
        purpose: str,
        client_id: str | None,
        ghsa_id: str | None,
    ) -> Any:
        script = self.responses
        if script is None:
            raise RuntimeError(f"FakeNexus has no scripted response for purpose {purpose!r}")
        if callable(script):
            try:
                names = set(inspect.signature(script).parameters)
            except (TypeError, ValueError):
                names = set()
            if {"messages", "purpose"} <= names:
                kwargs: dict[str, Any] = {"messages": messages, "purpose": purpose}
                if "client_id" in names:
                    kwargs["client_id"] = client_id
                if "ghsa_id" in names:
                    kwargs["ghsa_id"] = ghsa_id
                return script(**kwargs)
            return script(messages, purpose)
        if purpose in script:
            value = script[purpose]
        elif "*" in script:
            value = script["*"]
        else:
            raise RuntimeError(f"FakeNexus has no scripted response for purpose {purpose!r}")
        if isinstance(value, list):
            if not value:
                raise RuntimeError(f"FakeNexus script for purpose {purpose!r} is exhausted")
            return value.pop(0)
        return value

    async def chat_json(
        self,
        messages: list[dict],
        *,
        purpose: str,
        client_id: str | None = None,
        ghsa_id: str | None = None,
        end_user_id: str | None = None,
        session_id: str | None = None,
        max_tokens: int = 3000,
        run_id: str | None = None,
    ) -> tuple[dict, CallRecord]:
        started = time.monotonic()
        created_at = _now()
        effective_run_id = run_id if run_id is not None else self.run_id
        self.requests.append(
            {
                "messages": messages,
                "purpose": purpose,
                "client_id": client_id,
                "ghsa_id": ghsa_id,
                "end_user_id": end_user_id,
                "session_id": session_id,
                "max_tokens": max_tokens,
                "run_id": effective_run_id,
            }
        )

        def make_record(
            *,
            status: str,
            served_model: str | None,
            error: str | None = None,
            prompt_tokens: int = 0,
            completion_tokens: int = 0,
            cost_usd: float = 0.0,
        ) -> CallRecord:
            return CallRecord(
                call_id=uuid.uuid4().hex,
                run_id=effective_run_id,
                purpose=purpose,
                client_id=client_id,
                ghsa_id=ghsa_id,
                served_model=served_model,
                latency_ms=int((time.monotonic() - started) * 1000),
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                cost_usd=cost_usd,
                attempts=1,
                status=status,
                error=error,
                created_at=created_at,
            )

        try:
            response = self._next_response(messages, purpose, client_id, ghsa_id)
        except Exception as exc:
            record = make_record(status="error", served_model=self.served_model, error=str(exc))
            self.calls.append(record)
            await _emit(self.on_call, record)
            raise

        if isinstance(response, BaseException):
            record = make_record(status="error", served_model=self.served_model, error=str(response))
            self.calls.append(record)
            await _emit(self.on_call, record)
            raise response

        if isinstance(response, str):
            # Raw text answers go through the same fence/JSON handling as the real client.
            parsed = parse_json_content(response)
            if parsed is None:
                record = make_record(
                    status="error",
                    served_model=self.served_model,
                    error="model did not return valid JSON after repair",
                )
                self.calls.append(record)
                await _emit(self.on_call, record)
                raise NexusJSONError(record.error or "invalid JSON", record)
            data = parsed
        elif isinstance(response, dict):
            data = response
        else:
            raise TypeError(f"FakeNexus scripted response must be a dict or Exception, got {type(response)!r}")

        record = make_record(status="ok", served_model=self.served_model)
        self.calls.append(record)
        await _emit(self.on_call, record)
        return data, record

    async def aclose(self) -> None:
        return None

    async def __aenter__(self) -> "FakeNexus":
        return self

    async def __aexit__(self, *exc: object) -> None:
        return None
