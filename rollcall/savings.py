"""Fireworks Nexus usage-savings client (``usageSavings:query``).

Queries the Fireworks usage savings endpoint for an account and turns the
response into plain Python dataclasses. Errors never raise: they are returned
in ``SavingsReport.error`` so callers (CLI, UI) can show them.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from typing import Any, Iterable

import httpx

SAVINGS_BASE_URL = "https://api.fireworks.ai/v1"
MAX_WINDOW_DAYS = 92
PAGE_SIZE = 1000
MAX_PAGES = 100
DEFAULT_TIMEOUT = 30.0

# Example baseline the API accepts: {"provider": "PROVIDER_ANTHROPIC", "id": "claude-opus-5-5"}


@dataclass
class SavingsRow:
    """One row (or the total) of a usage-savings query."""

    start_date: str | None = None
    model: str | None = None
    user: str | None = None
    unknown_model: bool = False
    unattributed_dimensions: bool = False
    actual_total_cost: float = 0.0
    baseline_cost: float = 0.0
    estimated_savings: float = 0.0
    estimated_savings_fraction: float | None = None
    cache_hit_rate_fraction: float | None = None
    input_tokens: int = 0
    cache_read_input_tokens: int = 0
    cache_write_input_tokens: int = 0
    output_tokens: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class SavingsBasis:
    baseline_provider: str | None = None
    baseline_model_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class SavingsReport:
    rows: list[SavingsRow] = field(default_factory=list)
    total: SavingsRow | None = None
    basis: SavingsBasis | None = None
    fetched_at: str = ""
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None

    def to_dict(self) -> dict[str, Any]:
        return {
            "rows": [row.to_dict() for row in self.rows],
            "total": self.total.to_dict() if self.total is not None else None,
            "basis": self.basis.to_dict() if self.basis is not None else None,
            "fetched_at": self.fetched_at,
            "error": self.error,
        }


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _redact(text: str, secret: str) -> str:
    if secret and secret in text:
        return text.replace(secret, "***")
    return text


def parse_money(value: Any) -> float:
    """Parse an API money object ``{"currencyCode", "units", "nanos"}`` into a float.

    ``units`` is a string (possibly negative) and ``nanos`` is an int in
    [-999_999_999, 999_999_999]. Plain numbers and numeric strings are accepted
    too. Missing or unparseable values become 0.0.
    """
    if value is None:
        return 0.0
    if isinstance(value, bool):
        return 0.0
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(Decimal(value.strip()))
        except (InvalidOperation, ValueError):
            return 0.0
    if not isinstance(value, dict):
        return 0.0
    raw_units = value.get("units", 0)
    raw_nanos = value.get("nanos", 0)
    try:
        units = Decimal(str(raw_units if raw_units not in (None, "") else 0))
        nanos = Decimal(str(raw_nanos if raw_nanos not in (None, "") else 0))
    except (InvalidOperation, ValueError):
        return 0.0
    # Sign-magnitude encoders may send a positive nanos alongside negative units.
    if units < 0 and nanos > 0:
        nanos = -nanos
    return float(units + nanos / Decimal(1_000_000_000))


def parse_tokens(value: Any) -> int:
    """Token counts arrive as strings (int64 in JSON); return an int."""
    if value is None or isinstance(value, bool):
        return 0
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return 0
        try:
            return int(Decimal(text))
        except (InvalidOperation, ValueError):
            return 0
    return 0


def _parse_optional_float(value: Any) -> float | None:
    if value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _parse_date_value(value: Any) -> str | None:
    """Normalise ``{"year", "month", "day"}`` (or a string) to ``YYYY-MM-DD``."""
    if value is None:
        return None
    if isinstance(value, str):
        return value or None
    if isinstance(value, dict):
        year = value.get("year")
        month = value.get("month")
        day = value.get("day")
        if year and month and day:
            try:
                return date(int(year), int(month), int(day)).isoformat()
            except (TypeError, ValueError):
                return None
    return None


def _parse_row(raw: Any) -> SavingsRow:
    if not isinstance(raw, dict):
        return SavingsRow()
    dims = raw.get("dimensions")
    if not isinstance(dims, dict):
        dims = {}
    return SavingsRow(
        start_date=_parse_date_value(dims.get("startDate")),
        model=dims.get("model") if isinstance(dims.get("model"), str) else None,
        user=dims.get("user") if isinstance(dims.get("user"), str) else None,
        unknown_model=bool(dims.get("unknownModel") or False),
        unattributed_dimensions=bool(dims.get("unattributedDimensions") or False),
        actual_total_cost=parse_money(raw.get("actualTotalCost")),
        baseline_cost=parse_money(raw.get("baselineCost")),
        estimated_savings=parse_money(raw.get("estimatedSavings")),
        estimated_savings_fraction=_parse_optional_float(raw.get("estimatedSavingsFraction")),
        cache_hit_rate_fraction=_parse_optional_float(raw.get("cacheHitRateFraction")),
        input_tokens=parse_tokens(raw.get("inputTokens")),
        cache_read_input_tokens=parse_tokens(raw.get("cacheReadInputTokens")),
        cache_write_input_tokens=parse_tokens(raw.get("cacheWriteInputTokens")),
        output_tokens=parse_tokens(raw.get("outputTokens")),
    )


def _parse_basis(raw: Any) -> SavingsBasis | None:
    if not isinstance(raw, dict):
        return None
    provider = raw.get("baselineProvider")
    model_id = raw.get("baselineModelId")
    return SavingsBasis(
        baseline_provider=provider if isinstance(provider, str) else None,
        baseline_model_id=model_id if isinstance(model_id, str) else None,
    )


def _date_obj(value: Any) -> dict[str, int]:
    return {"year": value.year, "month": value.month, "day": value.day}


def _build_body(
    *,
    start: date,
    end: date,
    group_by: list[str],
    time_dimension: str | None,
    scope: str,
    baseline: dict[str, Any] | None,
    page_token: str | None,
) -> dict[str, Any]:
    body: dict[str, Any] = {
        # endDate is exclusive: the day AFTER the last day in the window.
        "startDate": _date_obj(start),
        "endDate": _date_obj(end + timedelta(days=1)),
        "groupBy": group_by,
        "scope": scope,
        "pageSize": PAGE_SIZE,
    }
    if time_dimension is not None:
        body["timeDimension"] = time_dimension
    if baseline is not None:
        body["baseline"] = dict(baseline)
    if page_token:
        body["nextPageToken"] = page_token
    return body


def _error_report(message: str) -> SavingsReport:
    return SavingsReport(rows=[], total=None, basis=None, fetched_at=_now_iso(), error=message)


async def query_savings(
    api_key: str,
    account_id: str,
    *,
    start: date,
    end: date,
    group_by: Iterable[str] = ("MODEL",),
    time_dimension: str | None = "DAY",
    scope: str = "SELF",
    baseline: dict[str, Any] | None = None,
    client: httpx.AsyncClient | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> SavingsReport:
    """Query ``usageSavings:query`` and return a :class:`SavingsReport`.

    ``start`` and ``end`` are inclusive; the API receives ``end + 1 day`` as its
    exclusive ``endDate``. The window may span at most 92 days. Any error
    (validation, HTTP, transport, bad JSON) is returned in ``report.error``.
    """
    fetched_at = _now_iso()
    if not api_key:
        return _error_report("missing Fireworks API key")
    if not account_id or not str(account_id).strip():
        return _error_report("missing Fireworks account id (set ROLLCALL_FIREWORKS_ACCOUNT)")
    if not isinstance(start, date) or not isinstance(end, date):
        return _error_report("start and end must be dates")
    if end < start:
        return _error_report("end date is before start date")
    window_days = (end - start).days + 1
    if window_days > MAX_WINDOW_DAYS:
        return _error_report(
            f"date window is {window_days} days; the API allows at most {MAX_WINDOW_DAYS}"
        )

    if isinstance(group_by, str):
        groups = [group_by]
    else:
        groups = [str(g) for g in group_by]

    url = f"{SAVINGS_BASE_URL}/accounts/{account_id}/usageSavings:query"
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }

    owned = client is None
    http = client if client is not None else httpx.AsyncClient(timeout=httpx.Timeout(timeout))

    rows: list[SavingsRow] = []
    total: SavingsRow | None = None
    basis: SavingsBasis | None = None
    next_token: str | None = None

    try:
        for _page in range(MAX_PAGES):
            body = _build_body(
                start=start,
                end=end,
                group_by=groups,
                time_dimension=time_dimension,
                scope=scope,
                baseline=baseline,
                page_token=next_token,
            )
            try:
                response = await http.post(url, json=body, headers=headers)
            except httpx.HTTPError as exc:
                message = _redact(f"transport error: {type(exc).__name__}: {exc}", api_key)
                return SavingsReport(rows, total, basis, fetched_at, message)

            if response.status_code >= 400:
                snippet = _redact(response.text[:300], api_key)
                return SavingsReport(
                    rows,
                    total,
                    basis,
                    fetched_at,
                    f"HTTP {response.status_code}: {snippet}",
                )

            try:
                data = response.json()
            except ValueError:
                return SavingsReport(rows, total, basis, fetched_at, "response body is not JSON")
            if not isinstance(data, dict):
                return SavingsReport(rows, total, basis, fetched_at, "response body is not an object")

            raw_rows = data.get("usageSavings")
            if isinstance(raw_rows, list):
                rows.extend(_parse_row(item) for item in raw_rows)

            if data.get("total") is not None:
                total = _parse_row(data.get("total"))
            if data.get("basis") is not None:
                parsed_basis = _parse_basis(data.get("basis"))
                if parsed_basis is not None:
                    basis = parsed_basis

            token = data.get("nextPageToken") or data.get("next_page_token")
            next_token = token if isinstance(token, str) and token else None
            if not next_token:
                break
        else:
            return SavingsReport(
                rows, total, basis, fetched_at, f"pagination exceeded {MAX_PAGES} pages"
            )
    finally:
        if owned:
            await http.aclose()

    return SavingsReport(rows=rows, total=total, basis=basis, fetched_at=fetched_at, error=None)
