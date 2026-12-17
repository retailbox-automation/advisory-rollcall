"""Fetch vendor repository advisories from GitHub, normalise, cache, stale fallback, snapshot mode.

The vendor's own repository advisories often land weeks before the global GitHub
Advisory Database, so Rollcall reads ``/repos/{repo}/security-advisories`` directly.
Never raises for one bad product: live fetch failure falls back to the cache,
then to the committed snapshot, and is reported in ``FeedResult.errors``.
"""

from __future__ import annotations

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


def fetch_product(
    product: str | Product,
    *,
    token: str | None = None,
    client: httpx.Client | None = None,
    timeout: float = 20,
) -> list[Advisory]:
    """Fetch the published repository security advisories for one product from the GitHub API."""
    prod = _resolve(product)
    token = token or os.environ.get("GITHUB_TOKEN")
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    url = (
        f"{GITHUB_API}/repos/{prod.repo}/security-advisories"
        "?state=published&per_page=100&sort=published&direction=desc"
    )
    if client is not None:
        response = client.get(url, headers=headers)
        response.raise_for_status()
        return _to_advisories(response.json(), prod.key)
    with httpx.Client(timeout=timeout) as own:
        response = own.get(url, headers=headers)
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
    for product in products:
        try:
            prod = _resolve(product)
        except KeyError as exc:
            result.stale = True
            result.errors.append(str(exc))
            continue
        if mode == "snapshot":
            try:
                advisories = load_snapshot(prod.key, dir=str(snapshot_dir))
            except (OSError, json.JSONDecodeError, ValidationError) as exc:
                result.errors.append(f"{prod.key}: snapshot unavailable ({exc})")
                result.sources[prod.key] = "error"
                continue
            result.advisories.extend(_since(advisories, since))
            result.sources[prod.key] = "snapshot"
            continue

        # live mode
        try:
            advisories = fetch_product(prod, token=token, client=client)
            _write_cache(cache_dir / f"{prod.key}.json", advisories)
            result.advisories.extend(_since(advisories, since))
            result.sources[prod.key] = "live"
        except Exception as exc:  # noqa: BLE001 - one bad product must not break the feed
            reason = f"{prod.key}: live fetch failed ({exc})"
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
                continue
            try:
                advisories = load_snapshot(prod.key, dir=str(snapshot_dir))
                result.advisories.extend(_since(advisories, since))
                result.sources[prod.key] = "snapshot"
                result.errors.append(f"{reason}; using snapshot")
            except (OSError, json.JSONDecodeError, ValidationError) as snap_exc:
                result.errors.append(f"{reason}; snapshot unavailable ({snap_exc})")
                result.sources[prod.key] = "error"
            result.stale = True
    return result
