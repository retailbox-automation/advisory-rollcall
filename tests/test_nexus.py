"""Nexus client tests — offline only (httpx.MockTransport)."""

import json

import httpx
import pytest

from rollcall import nexus as nexus_module
from rollcall.models import CallRecord
from rollcall.nexus import (
    FakeNexus,
    NexusClient,
    NexusError,
    NexusJSONError,
    parse_json_content,
    strip_json_fences,
)

API_KEY = "sk-test-DO-NOT-LEAK-9f3a2b"


def make_client(handler, **kwargs) -> NexusClient:
    http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return NexusClient(API_KEY, client=http, **kwargs)


def completion(
    content,
    *,
    body_model="accounts/fireworks/models/body-model",
    header_model=None,
    usage=None,
):
    body = {
        "model": body_model,
        "choices": [{"index": 0, "message": {"role": "assistant", "content": content}}],
    }
    if usage is not None:
        body["usage"] = usage
    headers = {"content-type": "application/json"}
    if header_model is not None:
        headers["x-firerouter-served-model"] = header_model
    return httpx.Response(200, json=body, headers=headers)


@pytest.fixture
def instant_sleep(monkeypatch):
    delays: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        delays.append(seconds)

    monkeypatch.setattr(nexus_module, "_sleep", fake_sleep)
    return delays


MESSAGES = [
    {"role": "system", "content": "be helpful"},
    {"role": "user", "content": "give me json"},
]


async def test_success_path_records_model_cost_tokens_and_headers():
    seen: list[httpx.Request] = []
    records: list[CallRecord] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return completion(
            '{"facts": [{"product": "n8n"}]}',
            header_model="accounts/fireworks/models/served-open-weight",
            usage={"prompt_tokens": 120, "completion_tokens": 45, "cost": 0.00123},
        )

    client = make_client(handler, on_call=records.append)
    data, record = await client.chat_json(
        MESSAGES,
        purpose="extract",
        client_id="c001",
        end_user_id="client-abc123",
        session_id="run-7",
        max_tokens=1234,
        run_id="run-7",
    )

    assert data == {"facts": [{"product": "n8n"}]}
    assert len(seen) == 1
    request = seen[0]
    assert request.method == "POST"
    assert request.url.path.endswith("/chat/completions")
    assert request.headers["authorization"] == f"Bearer {API_KEY}"
    assert request.headers["x-fireworks-end-user-id"] == "client-abc123"
    assert request.headers["x-fireworks-session-id"] == "run-7"
    sent = json.loads(request.content)
    assert sent["model"] == "auto"
    assert sent["messages"] == MESSAGES
    assert sent["max_tokens"] == 1234
    assert sent["temperature"] == 0
    assert sent["response_format"] == {"type": "json_object"}

    assert record.status == "ok"
    assert record.served_model == "accounts/fireworks/models/served-open-weight"
    assert record.cost_usd == pytest.approx(0.00123)
    assert record.prompt_tokens == 120
    assert record.completion_tokens == 45
    assert record.attempts == 1
    assert record.purpose == "extract"
    assert record.client_id == "c001"
    assert record.run_id == "run-7"
    assert record.error is None
    assert records == [record]


async def test_served_model_falls_back_to_body_model():
    def handler(request):
        return completion('{"ok": true}', body_model="accounts/fireworks/models/fallback")

    client = make_client(handler)
    _, record = await client.chat_json(MESSAGES, purpose="extract")
    assert record.served_model == "accounts/fireworks/models/fallback"


async def test_retry_on_429_honours_retry_after(instant_sleep):
    calls = {"n": 0}

    def handler(request):
        calls["n"] += 1
        if calls["n"] == 1:
            return httpx.Response(429, text="slow down", headers={"Retry-After": "2"})
        return completion('{"ok": true}')

    records: list[CallRecord] = []
    client = make_client(handler, on_call=records.append)
    data, record = await client.chat_json(MESSAGES, purpose="extract")

    assert data == {"ok": True}
    assert calls["n"] == 2
    assert record.attempts == 2
    assert record.status == "ok"
    assert instant_sleep == [2.0]
    assert records == [record]


async def test_retry_after_is_capped_at_20_seconds(instant_sleep):
    calls = {"n": 0}

    def handler(request):
        calls["n"] += 1
        if calls["n"] == 1:
            return httpx.Response(429, text="slow", headers={"Retry-After": "120"})
        return completion('{"ok": true}')

    client = make_client(handler)
    await client.chat_json(MESSAGES, purpose="extract")
    assert instant_sleep == [20.0]


async def test_exponential_backoff_with_jitter(instant_sleep):
    calls = {"n": 0}

    def handler(request):
        calls["n"] += 1
        if calls["n"] == 1:
            return httpx.Response(503, text="unavailable")
        if calls["n"] == 2:
            return httpx.Response(409, text="conflict")
        return completion('{"ok": true}')

    client = make_client(handler)
    _, record = await client.chat_json(MESSAGES, purpose="extract")
    assert record.attempts == 3
    assert len(instant_sleep) == 2
    assert 0.5 <= instant_sleep[0] <= 0.625
    assert 1.0 <= instant_sleep[1] <= 1.25


async def test_transport_error_is_retried(instant_sleep):
    calls = {"n": 0}

    def handler(request):
        calls["n"] += 1
        if calls["n"] == 1:
            raise httpx.ConnectError("boom", request=request)
        return completion('{"ok": true}')

    client = make_client(handler)
    data, record = await client.chat_json(MESSAGES, purpose="extract")
    assert data == {"ok": True}
    assert record.attempts == 2
    assert record.status == "ok"


async def test_exhausted_retries_raise_with_error_record(instant_sleep):
    calls = {"n": 0}

    def handler(request):
        calls["n"] += 1
        return httpx.Response(500, text="nope")

    records: list[CallRecord] = []
    client = make_client(handler, max_attempts=3, on_call=records.append)
    with pytest.raises(NexusError) as excinfo:
        await client.chat_json(MESSAGES, purpose="extract", client_id="c002")

    record = excinfo.value.record
    assert calls["n"] == 3
    assert record is not None
    assert record.status == "error"
    assert record.attempts == 3
    assert "500" in (record.error or "")
    assert records == [record]


async def test_empty_content_is_retried_then_succeeds(instant_sleep):
    calls = {"n": 0}

    def handler(request):
        calls["n"] += 1
        if calls["n"] == 1:
            return completion("")
        if calls["n"] == 2:
            return completion("   \n  ")
        return completion('{"ok": true}')

    client = make_client(handler, on_call=None)
    data, record = await client.chat_json(MESSAGES, purpose="extract")

    assert data == {"ok": True}
    assert calls["n"] == 3
    assert record.attempts == 3
    assert record.status == "ok"
    assert len(instant_sleep) == 2


async def test_missing_choices_is_retried_then_succeeds(instant_sleep):
    calls = {"n": 0}

    def handler(request):
        calls["n"] += 1
        if calls["n"] == 1:
            return httpx.Response(200, json={"model": "m"})
        return completion('{"ok": true}')

    client = make_client(handler)
    data, record = await client.chat_json(MESSAGES, purpose="extract")
    assert data == {"ok": True}
    assert calls["n"] == 2
    assert record.attempts == 2
    assert record.status == "ok"


async def test_always_empty_raises_nexus_error_with_record(instant_sleep):
    calls = {"n": 0}
    records: list[CallRecord] = []

    def handler(request):
        calls["n"] += 1
        return completion("   ")

    client = make_client(handler, max_attempts=3, on_call=records.append)
    with pytest.raises(NexusError) as excinfo:
        await client.chat_json(MESSAGES, purpose="extract", client_id="c003")

    assert calls["n"] == 3
    record = excinfo.value.record
    assert record is not None
    assert record.status == "error"
    assert record.attempts == 3
    assert record.error == "empty response from model"
    assert str(excinfo.value) == "empty response from model"
    assert records == [record]


async def test_always_missing_choices_raises_empty_response_error(instant_sleep):
    calls = {"n": 0}

    def handler(request):
        calls["n"] += 1
        return httpx.Response(200, json={"model": "m", "choices": []})

    client = make_client(handler, max_attempts=2)
    with pytest.raises(NexusError) as excinfo:
        await client.chat_json(MESSAGES, purpose="extract")

    assert calls["n"] == 2
    assert excinfo.value.record.status == "error"
    assert excinfo.value.record.error == "empty response from model"


async def test_non_retryable_400_is_not_retried(instant_sleep):
    calls = {"n": 0}

    def handler(request):
        calls["n"] += 1
        return httpx.Response(400, text="bad request")

    client = make_client(handler)
    with pytest.raises(NexusError) as excinfo:
        await client.chat_json(MESSAGES, purpose="extract")
    assert calls["n"] == 1
    assert excinfo.value.record.attempts == 1
    assert excinfo.value.record.status == "error"


async def test_json_fences_are_stripped():
    def handler(request):
        return completion('```json\n{"facts": [{"product": "n8n"}]}\n```')

    client = make_client(handler)
    data, record = await client.chat_json(MESSAGES, purpose="extract")
    assert data == {"facts": [{"product": "n8n"}]}
    assert record.status == "ok"


def test_strip_json_fences_and_parse_helper():
    assert strip_json_fences('```json\n{"a": 1}\n```') == '{"a": 1}'
    assert strip_json_fences('```\n{"a": 1}\n```') == '{"a": 1}'
    assert strip_json_fences('{"a": 1}') == '{"a": 1}'
    assert parse_json_content('```json\n{"a": 1}\n```') == {"a": 1}
    assert parse_json_content("not json") is None
    assert parse_json_content("[1, 2]") is None


async def test_one_repair_attempt_appends_bad_answer_and_instruction():
    requests: list[dict] = []

    def handler(request):
        sent = json.loads(request.content)
        requests.append(sent)
        if len(requests) == 1:
            return completion(
                "not json at all",
                header_model="served-model",
                usage={"prompt_tokens": 10, "completion_tokens": 3, "cost": 0.0001},
            )
        return completion(
            '{"fixed": true}',
            header_model="served-model",
            usage={"prompt_tokens": 20, "completion_tokens": 4, "cost": 0.0002},
        )

    client = make_client(handler)
    data, record = await client.chat_json(MESSAGES, purpose="extract")
    assert data == {"fixed": True}
    assert len(requests) == 2
    repair_messages = requests[1]["messages"]
    assert repair_messages[: len(MESSAGES)] == MESSAGES
    assert repair_messages[-2] == {"role": "assistant", "content": "not json at all"}
    assert repair_messages[-1] == {"role": "user", "content": "Return only valid JSON."}
    assert record.status == "ok"
    assert record.attempts == 2
    assert record.prompt_tokens == 30
    assert record.completion_tokens == 7
    assert record.cost_usd == pytest.approx(0.0003)
    assert record.served_model == "served-model"


async def test_nexus_json_error_after_bad_repair():
    calls = {"n": 0}
    records: list[CallRecord] = []

    def handler(request):
        calls["n"] += 1
        return completion("still {not json")

    client = make_client(handler, on_call=records.append)
    with pytest.raises(NexusJSONError) as excinfo:
        await client.chat_json(MESSAGES, purpose="extract", client_id="c009")

    assert calls["n"] == 2  # first answer + one repair
    record = excinfo.value.record
    assert record is not None
    assert record.status == "error"
    assert record.attempts == 2
    assert "JSON" in (record.error or "")
    assert records == [record]


async def test_async_on_call_is_awaited():
    seen: list[CallRecord] = []

    async def on_call(record: CallRecord) -> None:
        seen.append(record)

    def handler(request):
        return completion('{"ok": true}')

    client = make_client(handler, on_call=on_call)
    _, record = await client.chat_json(MESSAGES, purpose="extract")
    assert seen == [record]


async def test_key_never_appears_in_record_or_repr():
    def handler(request):
        return completion('{"ok": true}')

    client = make_client(handler)
    _, record = await client.chat_json(MESSAGES, purpose="extract")
    assert API_KEY not in str(record)
    assert API_KEY not in record.model_dump_json()
    assert API_KEY not in str(client)
    assert API_KEY not in repr(client)

    def failing_handler(request):
        raise httpx.ConnectError(f"failed with {API_KEY}", request=request)

    bad_client = make_client(failing_handler, max_attempts=1)
    with pytest.raises(NexusError) as excinfo:
        await bad_client.chat_json(MESSAGES, purpose="extract")
    assert API_KEY not in str(excinfo.value)
    assert API_KEY not in (excinfo.value.record.error or "")


def test_from_env_reads_env_var(monkeypatch):
    monkeypatch.setenv("FIREWORKS_API_KEY", "sk-from-env")
    monkeypatch.delenv("ROLLCALL_FIREWORKS_KEY_FILE", raising=False)
    client = NexusClient.from_env(model="auto")
    assert client.model == "auto"
    assert API_KEY not in str(client)
    assert "sk-from-env" not in str(client)
    # The key is used for auth and never exposed.
    assert client._api_key == "sk-from-env"


def test_from_env_reads_key_file(monkeypatch, tmp_path):
    key_file = tmp_path / "fireworks.key"
    key_file.write_text("sk-from-file\n", encoding="utf-8")
    monkeypatch.delenv("FIREWORKS_API_KEY", raising=False)
    monkeypatch.setenv("ROLLCALL_FIREWORKS_KEY_FILE", str(key_file))
    client = NexusClient.from_env()
    assert client._api_key == "sk-from-file"


def test_from_env_missing_key_raises(monkeypatch, tmp_path):
    monkeypatch.delenv("FIREWORKS_API_KEY", raising=False)
    monkeypatch.setenv("ROLLCALL_FIREWORKS_KEY_FILE", str(tmp_path / "missing.key"))
    with pytest.raises(RuntimeError):
        NexusClient.from_env()


# --- FakeNexus -----------------------------------------------------------------------


async def test_fake_nexus_scripted_by_purpose_and_callable():
    fake = FakeNexus(
        {
            "extract": [{"facts": [{"product": "n8n"}]}, {"facts": []}],
            "conditions": {"requires_login": "yes"},
        }
    )
    data1, rec1 = await fake.chat_json(MESSAGES, purpose="extract", client_id="c001", run_id="r1")
    data2, rec2 = await fake.chat_json(MESSAGES, purpose="extract", client_id="c002", run_id="r1")
    data3, rec3 = await fake.chat_json(MESSAGES, purpose="conditions", ghsa_id="GHSA-x")

    assert data1 == {"facts": [{"product": "n8n"}]}
    assert data2 == {"facts": []}
    assert data3 == {"requires_login": "yes"}
    assert rec1.served_model == "fake"
    assert rec2.served_model == "fake"
    assert rec1.run_id == "r1"
    assert rec1.client_id == "c001"
    assert rec3.ghsa_id == "GHSA-x"
    assert [c.status for c in fake.calls] == ["ok", "ok", "ok"]
    assert fake.requests[0]["messages"] == MESSAGES

    def handler(messages, purpose):
        return {"echo": purpose}

    callable_fake = FakeNexus(handler)
    data4, _ = await callable_fake.chat_json(MESSAGES, purpose="email")
    assert data4 == {"echo": "email"}


async def test_fake_nexus_records_error_and_async_callback():
    seen: list[CallRecord] = []

    async def on_call(record: CallRecord) -> None:
        seen.append(record)

    fake = FakeNexus({"extract": [NexusError("boom"), {"facts": []}]}, on_call=on_call)
    with pytest.raises(NexusError):
        await fake.chat_json(MESSAGES, purpose="extract")
    data, record = await fake.chat_json(MESSAGES, purpose="extract")
    assert data == {"facts": []}
    assert record.status == "ok"
    assert seen[0].status == "error"
    assert seen[0].error == "boom"
    assert seen[1].status == "ok"
