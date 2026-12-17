"""Fireworks usage-savings client tests — offline only (httpx.MockTransport)."""

from datetime import date

import httpx
import pytest

from rollcall.savings import (
    MAX_WINDOW_DAYS,
    PAGE_SIZE,
    SavingsBasis,
    SavingsReport,
    SavingsRow,
    parse_money,
    parse_tokens,
    query_savings,
)

URL = "https://api.fireworks.ai/v1/accounts/retailbox/usageSavings:query"


def make_row(
    *,
    model="accounts/fireworks/models/deepseek-v3",
    day=(2026, 12, 17),
    actual_units="1",
    actual_nanos=250_000_000,
    baseline_units="3",
    baseline_nanos=500_000_000,
    savings_units="2",
    savings_nanos=250_000_000,
    input_tokens="1200",
    output_tokens="340",
):
    return {
        "dimensions": {
            "startDate": {"year": day[0], "month": day[1], "day": day[2]},
            "model": model,
            "user": "user-1",
            "unknownModel": False,
            "unattributedDimensions": False,
        },
        "actualTotalCost": {"currencyCode": "USD", "units": actual_units, "nanos": actual_nanos},
        "baselineCost": {"currencyCode": "USD", "units": baseline_units, "nanos": baseline_nanos},
        "estimatedSavings": {"currencyCode": "USD", "units": savings_units, "nanos": savings_nanos},
        "estimatedSavingsFraction": 0.642857,
        "cacheHitRateFraction": 0.25,
        "inputTokens": input_tokens,
        "cacheReadInputTokens": "80",
        "cacheWriteInputTokens": "10",
        "outputTokens": output_tokens,
    }


def make_client(handler):
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


# --- parsing -------------------------------------------------------------------------


def test_parse_money_handles_units_and_nanos():
    assert parse_money({"currencyCode": "USD", "units": "2", "nanos": 500_000_000}) == 2.5
    assert parse_money({"currencyCode": "USD", "units": "0", "nanos": 1}) == pytest.approx(1e-9)
    assert parse_money({"units": "10", "nanos": 0}) == 10.0
    assert parse_money({"units": 3}) == 3.0
    assert parse_money(None) == 0.0
    assert parse_money("4.25") == 4.25


def test_parse_money_is_negative_safe():
    assert parse_money({"units": "-1", "nanos": -500_000_000}) == -1.5
    assert parse_money({"units": "-2", "nanos": 250_000_000}) == -2.25
    assert parse_money({"units": "-3", "nanos": 0}) == -3.0


def test_parse_tokens_accepts_strings_and_ints():
    assert parse_tokens("12345") == 12345
    assert parse_tokens(42) == 42
    assert parse_tokens(None) == 0
    assert parse_tokens("") == 0
    assert parse_tokens("not-a-number") == 0


# --- request shape -------------------------------------------------------------------


async def test_query_savings_sends_expected_request_and_parses_rows():
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(
            200,
            json={
                "usageSavings": [make_row()],
                "total": make_row(model=None),
                "basis": {
                    "baselineProvider": "PROVIDER_ANTHROPIC",
                    "baselineModelId": "claude-opus-5-5",
                },
            },
        )

    baseline = {"provider": "PROVIDER_ANTHROPIC", "id": "claude-opus-5-5"}
    async with make_client(handler) as client:
        report = await query_savings(
            "test-key",
            "retailbox",
            start=date(2026, 12, 17),
            end=date(2026, 12, 17),
            group_by=("MODEL",),
            time_dimension="DAY",
            scope="SELF",
            baseline=baseline,
            client=client,
        )

    assert report.error is None
    assert report.ok
    assert report.fetched_at
    assert len(seen) == 1
    request = seen[0]
    assert request.method == "POST"
    assert str(request.url) == URL
    assert request.headers["authorization"] == "Bearer test-key"
    body = request.read().decode()
    import json

    payload = json.loads(body)
    assert payload["startDate"] == {"year": 2026, "month": 12, "day": 17}
    # endDate is exclusive: the day after the last day.
    assert payload["endDate"] == {"year": 2026, "month": 12, "day": 18}
    assert payload["timeDimension"] == "DAY"
    assert payload["groupBy"] == ["MODEL"]
    assert payload["scope"] == "SELF"
    assert payload["baseline"] == baseline
    assert payload["pageSize"] == PAGE_SIZE == 1000

    assert len(report.rows) == 1
    row = report.rows[0]
    assert isinstance(row, SavingsRow)
    assert row.start_date == "2026-12-17"
    assert row.model == "accounts/fireworks/models/deepseek-v3"
    assert row.user == "user-1"
    assert row.actual_total_cost == 1.25
    assert row.baseline_cost == 3.5
    assert row.estimated_savings == 2.25
    assert row.estimated_savings_fraction == pytest.approx(0.642857)
    assert row.cache_hit_rate_fraction == 0.25
    assert row.input_tokens == 1200
    assert row.cache_read_input_tokens == 80
    assert row.cache_write_input_tokens == 10
    assert row.output_tokens == 340

    assert report.total is not None
    assert report.total.actual_total_cost == 1.25
    assert report.basis == SavingsBasis(
        baseline_provider="PROVIDER_ANTHROPIC", baseline_model_id="claude-opus-5-5"
    )


async def test_query_savings_follows_next_page_token():
    payloads = []

    def handler(request: httpx.Request) -> httpx.Response:
        import json

        payload = json.loads(request.read().decode())
        payloads.append(payload)
        if "nextPageToken" not in payload:
            return httpx.Response(
                200,
                json={
                    "usageSavings": [make_row(model="model-a")],
                    "nextPageToken": "page-2",
                },
            )
        return httpx.Response(
            200,
            json={
                "usageSavings": [make_row(model="model-b")],
                "total": make_row(model=None),
                "basis": {"baselineProvider": "P", "baselineModelId": "m"},
            },
        )

    async with make_client(handler) as client:
        report = await query_savings(
            "k", "retailbox", start=date(2026, 12, 1), end=date(2026, 12, 17), client=client
        )

    assert report.error is None
    assert len(payloads) == 2
    assert "nextPageToken" not in payloads[0]
    assert payloads[1]["nextPageToken"] == "page-2"
    assert [row.model for row in report.rows] == ["model-a", "model-b"]
    assert report.total is not None
    assert report.basis is not None and report.basis.baseline_provider == "P"


async def test_query_savings_omits_time_dimension_when_none():
    bodies = []

    def handler(request: httpx.Request) -> httpx.Response:
        import json

        bodies.append(json.loads(request.read().decode()))
        return httpx.Response(200, json={"usageSavings": []})

    async with make_client(handler) as client:
        report = await query_savings(
            "k",
            "retailbox",
            start=date(2026, 12, 1),
            end=date(2026, 12, 2),
            time_dimension=None,
            client=client,
        )
    assert report.error is None
    assert "timeDimension" not in bodies[0]
    assert bodies[0]["endDate"] == {"year": 2026, "month": 12, "day": 3}


# --- errors never raise --------------------------------------------------------------


async def test_query_savings_returns_error_on_http_failure():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, json={"error": "denied"})

    async with make_client(handler) as client:
        report = await query_savings(
            "secret-key", "retailbox", start=date(2026, 12, 1), end=date(2026, 12, 2), client=client
        )
    assert isinstance(report, SavingsReport)
    assert report.error is not None and "403" in report.error
    assert "secret-key" not in report.error
    assert report.rows == []


async def test_query_savings_returns_error_on_transport_failure():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    async with make_client(handler) as client:
        report = await query_savings(
            "k", "retailbox", start=date(2026, 12, 1), end=date(2026, 12, 2), client=client
        )
    assert report.error is not None and "transport error" in report.error


async def test_query_savings_rejects_window_over_92_days_without_calling_api():
    called = []

    def handler(request: httpx.Request) -> httpx.Response:  # pragma: no cover
        called.append(request)
        return httpx.Response(200, json={})

    start = date(2026, 1, 1)
    end = date.fromordinal(start.toordinal() + MAX_WINDOW_DAYS)  # 93 days inclusive
    async with make_client(handler) as client:
        report = await query_savings("k", "retailbox", start=start, end=end, client=client)
    assert report.error is not None and "92" in report.error
    assert called == []


async def test_query_savings_rejects_end_before_start_and_missing_ids():
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(200, json={}))) as client:
        report = await query_savings(
            "k", "retailbox", start=date(2026, 12, 5), end=date(2026, 12, 1), client=client
        )
        assert report.error is not None and "before" in report.error
        report2 = await query_savings(
            "k", "", start=date(2026, 12, 1), end=date(2026, 12, 1), client=client
        )
        assert report2.error is not None and "account" in report2.error
        report3 = await query_savings(
            "", "retailbox", start=date(2026, 12, 1), end=date(2026, 12, 1), client=client
        )
        assert report3.error is not None and "key" in report3.error
