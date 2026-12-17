"""Fetch vendor repository advisories from GitHub, normalise, cache, stale fallback, snapshot mode.

The vendor's own repository advisories often land weeks before the global GitHub
Advisory Database, so Rollcall reads ``/repos/{repo}/security-advisories`` directly.
Never raises for one bad product: live fetch failure falls back to the cache,
then to the committed snapshot, and is reported in ``FeedResult.errors``.
"""

from __future__ import annotations

import asyncio
import json
import os
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Iterable

import httpx
from pydantic import ValidationError

from .catalog import PRODUCTS, Product
from .models import Advisory, AffectedRange, Severity

GITHUB_API = "https://api.github.com"

# GitHub uses "moderate"; our Severity literal is "medium".
_SEVERITY_ALIASES = {"moderate": "medium"}

VALID_SEVERITIES = ("low", "medium", "high", "critical", "unknown")


@dataclass
class FeedResult:
    advisories: list[Advisory] = field(default_factory=list)
    stale: bool = False
    errors: list[str] = field(default_factory=list)
    sources: dict[str, str] = field(default_factory=dict)  # product key -> "live"|"cache"|"snapshot"|"error"


def _normalize_severity(raw: object) -> Severity:
    if not isinstance(raw, str):
        return "unknown"
    text = raw.strip().lower()
    text = _SEVERITY_ALIASES.get(text, text)
    return text if text in VALID_SEVERITIES else "unknown"  # type: ignore[return-value]


def _to_advisories(items: list[dict], product_key: str) -> list[Advisory]:
    """Map raw GitHub repository-advisory JSON to Advisory models for one product."""
    advisories: list[Advisory] = []
    for item in items:
        if item.get("withdrawn_at"):
            continue  # skip withdrawn advisories
        ranges = [
            AffectedRange(
                package=vuln.get("package", {}).get("name", ""),
                ecosystem=vuln.get("package", {}).get("ecosystem", ""),
                vulnerable_version_range=vuln.get("vulnerable_version_range"),
                patched_versions=vuln.get("patched_versions"),
            )
            for vuln in item.get("vulnerabilities", [])
        ]
        try:
            advisories.append(
                Advisory(
                    ghsa_id=item["ghsa_id"],
                    cve_id=item.get("cve_id"),
                    product=product_key,
                    severity=_normalize_severity(item.get("severity")),
                    cvss_score=item.get("cvss_score"),
                    summary=item.get("summary", ""),
                    description=item.get("description", ""),
                    published_at=item["published_at"],
                    updated_at=item["updated_at"],
                    url=item.get("html_url", ""),
                    ranges=ranges,
                )
            )
        except (KeyError, ValidationError):
            continue  # a malformed advisory never breaks the feed
    return advisories


def _resolve(product: str | Product) -> Product:
    if isinstance(product, Product):
        return product
    found = PRODUCTS.get(product)
    if found is None:
        raise KeyError(f"unknown product key: {product!r}")
    return found


def _fetch_url(prod: Product) -> str:
    return (
        f"{GITHUB_API}/repos/{prod.repo}/security-advisories"
        "?state=published&per_page=100&sort=published&direction=desc"
    )


def _fetch_headers(token: str | None) -> dict[str, str]:
    token = token or os.environ.get("GITHUB_TOKEN")
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def fetch_product(
    product: str | Product,
    *,
    token: str | None = None,
    client: httpx.Client | None = None,
    timeout: float = 20,
) -> list[Advisory]:
    """Fetch the published repository security advisories for one product from the GitHub API."""
    prod = _resolve(product)
    headers = _fetch_headers(token)
    url = _fetch_url(prod)
    if client is not None:
        response = client.get(url, headers=headers)
        response.raise_for_status()
        return _to_advisories(response.json(), prod.key)
    with httpx.Client(timeout=timeout) as own:
        response = own.get(url, headers=headers)
        response.raise_for_status()
        return _to_advisories(response.json(), prod.key)


async def fetch_product_async(
    product: str | Product,
    *,
    token: str | None = None,
    client: httpx.AsyncClient | None = None,
    timeout: float = 20,
) -> list[Advisory]:
    """Async twin of ``fetch_product`` for one product from the GitHub API."""
    prod = _resolve(product)
    headers = _fetch_headers(token)
    url = _fetch_url(prod)
    if client is not None:
        response = await client.get(url, headers=headers)
        response.raise_for_status()
        return _to_advisories(response.json(), prod.key)
    async with httpx.AsyncClient(timeout=timeout) as own:
        response = await own.get(url, headers=headers)
        response.raise_for_status()
        return _to_advisories(response.json(), prod.key)


def load_snapshot(product_key: str, dir: str = "data/advisories-snapshot") -> list[Advisory]:
    """Read the same JSON shape as the live endpoint from the committed snapshot directory."""
    path = Path(dir) / f"{product_key}.json"
    items = json.loads(path.read_text(encoding="utf-8"))
    return _to_advisories(items, product_key)


def _since(advisories: list[Advisory], since: date | None) -> list[Advisory]:
    if since is None:
        return advisories
    return [a for a in advisories if a.published_at.date() >= since]


def _load_cache(path: Path) -> list[Advisory]:
    items = json.loads(path.read_text(encoding="utf-8"))
    return [Advisory.model_validate(item) for item in items]


def _write_cache(path: Path, advisories: list[Advisory]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = [a.model_dump(mode="json") for a in advisories]
    path.write_text(json.dumps(payload, indent=1), encoding="utf-8")


def _apply_live_outcome(
    result: FeedResult,
    prod: Product,
    outcome: list[Advisory] | Exception,
    *,
    since: date | None,
    cache_dir: Path,
    snapshot_dir: str | Path,
) -> None:
    """Record one product's live fetch outcome (or its error fallback) into ``result``."""
    if not isinstance(outcome, Exception):
        _write_cache(cache_dir / f"{prod.key}.json", outcome)
        result.advisories.extend(_since(outcome, since))
        result.sources[prod.key] = "live"
        return

    reason = f"{prod.key}: live fetch failed ({outcome})"
    cache_path = cache_dir / f"{prod.key}.json"
    if cache_path.exists():
        try:
            advisories = _load_cache(cache_path)
            result.advisories.extend(_since(advisories, since))
            result.sources[prod.key] = "cache"
            result.errors.append(f"{reason}; using cache")
        except (OSError, json.JSONDecodeError, ValidationError) as cache_exc:
            result.errors.append(f"{reason}; cache unreadable ({cache_exc})")
            result.sources[prod.key] = "error"
        result.stale = True
        return
    try:
        advisories = load_snapshot(prod.key, dir=str(snapshot_dir))
        result.advisories.extend(_since(advisories, since))
        result.sources[prod.key] = "snapshot"
        result.errors.append(f"{reason}; using snapshot")
    except (OSError, json.JSONDecodeError, ValidationError) as snap_exc:
        result.errors.append(f"{reason}; snapshot unavailable ({snap_exc})")
        result.sources[prod.key] = "error"
    result.stale = True


def _apply_snapshot(
    result: FeedResult,
    prod: Product,
    *,
    since: date | None,
    snapshot_dir: str | Path,
) -> None:
    try:
        advisories = load_snapshot(prod.key, dir=str(snapshot_dir))
    except (OSError, json.JSONDecodeError, ValidationError) as exc:
        result.errors.append(f"{prod.key}: snapshot unavailable ({exc})")
        result.sources[prod.key] = "error"
        return
    result.advisories.extend(_since(advisories, since))
    result.sources[prod.key] = "snapshot"


def _resolve_all(
    products: Iterable[str | Product], result: FeedResult
) -> list[tuple[Product | None, str | None]]:
    """Resolve product keys in order; unknown keys are reported in ``result`` and kept as placeholders."""
    entries: list[tuple[Product | None, str | None]] = []
    for product in products:
        try:
            entries.append((_resolve(product), None))
        except KeyError as exc:
            result.stale = True
            entries.append((None, str(exc)))
    return entries


def get_advisories(
    products: Iterable[str | Product],
    *,
    since: date | None = None,
    mode: str = "live",
    cache_dir: str | Path = "data/cache",
    snapshot_dir: str | Path = "data/advisories-snapshot",
    token: str | None = None,
    client: httpx.Client | None = None,
) -> FeedResult:
    """Collect advisories for several products, never raising for one bad product.

    Live mode writes a cache file per product; on any network/HTTP error (including
    403 rate limit) it falls back to the cache, then to the snapshot, and marks
    ``stale=True`` with the reason in ``errors``.
    """
    result = FeedResult()
    cache_dir = Path(cache_dir)
    entries = _resolve_all(products, result)
    for prod, resolve_error in entries:
        if prod is None:
            result.errors.append(resolve_error or "unknown product")
            continue
        if mode == "snapshot":
            _apply_snapshot(result, prod, since=since, snapshot_dir=snapshot_dir)
            continue

        # live mode
        try:
            outcome: list[Advisory] | Exception = fetch_product(prod, token=token, client=client)
        except Exception as exc:  # noqa: BLE001 - one bad product must not break the feed
            outcome = exc
        _apply_live_outcome(
            result, prod, outcome, since=since, cache_dir=cache_dir, snapshot_dir=snapshot_dir
        )
    return result


async def get_advisories_async(
    products: Iterable[str | Product],
    *,
    since: date | None = None,
    mode: str = "live",
    cache_dir: str | Path = "data/cache",
    snapshot_dir: str | Path = "data/advisories-snapshot",
    token: str | None = None,
    client: httpx.AsyncClient | None = None,
) -> FeedResult:
    """Async twin of ``get_advisories``; live mode fetches all products concurrently.

    Uses one shared ``httpx.AsyncClient`` (created here when ``client`` is None) and
    ``asyncio.gather`` so total wall time is the slowest product, not the sum. Per-product
    fallback and ``stale``/``errors``/``sources`` semantics match ``get_advisories``.
    """
    if mode != "live":
        return get_advisories(
            products,
            since=since,
            mode=mode,
            cache_dir=cache_dir,
            snapshot_dir=snapshot_dir,
            token=token,
        )

    result = FeedResult()
    cache_dir = Path(cache_dir)
    entries = _resolve_all(products, result)
    resolved = [prod for prod, _ in entries if prod is not None]
    if not resolved:
        for _prod, resolve_error in entries:
            result.errors.append(resolve_error or "unknown product")
        return result

    async def fetch_one(
        prod: Product, http_client: httpx.AsyncClient
    ) -> list[Advisory] | Exception:
        try:
            return await fetch_product_async(prod, token=token, client=http_client)
        except Exception as exc:  # noqa: BLE001 - one bad product must not break the feed
            return exc

    if client is not None:
        outcomes = await asyncio.gather(*(fetch_one(prod, client) for prod in resolved))
    else:
        async with httpx.AsyncClient(timeout=20) as shared:
            outcomes = await asyncio.gather(*(fetch_one(prod, shared) for prod in resolved))

    outcome_iter = iter(outcomes)
    for prod, resolve_error in entries:
        if prod is None:
            result.errors.append(resolve_error or "unknown product")
            continue
        _apply_live_outcome(
            result,
            prod,
            next(outcome_iter),
            since=since,
            cache_dir=cache_dir,
            snapshot_dir=snapshot_dir,
        )
    return result
