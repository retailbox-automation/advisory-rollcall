"""LLM reading of an advisory: preconditions (login needed? privilege? feature?) with a verified quote.

One LLM call per advisory that matters to at least one client. The model must quote one sentence
verbatim from the advisory description to support its login / role answer; the quote is checked as a
normalised substring of ``summary + description``. A failed quote keeps the fields but marks the
result unverified and forces ``requires_login`` to ``"unknown"``.
"""

from __future__ import annotations

from typing import Any

from .extract import normalise
from .models import Advisory, Conditions
from .nexus import FakeNexus, NexusClient
from .store import Store

ONE_LINER_MAX = 160
_REQUIRES_LOGIN_VALUES = {"yes", "no", "unknown"}
_MIN_ROLE_VALUES = {"none", "member", "admin", "unknown"}
_FEATURE_NONE_VALUES = {"", "none", "null", "n/a"}


def build_messages(advisory: Advisory) -> list[dict]:
    """Build the system + user messages asking the model for the advisory's preconditions as JSON."""
    system = (
        "You are a security analyst reading a vendor security advisory. You extract the "
        "preconditions an attacker needs to exploit the issue.\n"
        "Rules:\n"
        "1. `requires_login`: \"yes\" if an attacker must be logged in, \"no\" if the issue can be "
        "triggered without any login, \"unknown\" if the text does not make it clear.\n"
        "2. `min_role`: \"none\" when no login is needed, \"member\" when any logged-in member is "
        "enough, \"admin\" when an administrator/owner is required, \"unknown\" if unclear.\n"
        "3. `requires_feature`: the specific feature or setting that must be enabled (for example "
        "\"n8n Assistant browser tools\"), or null when the issue affects a default install.\n"
        "4. `one_liner`: plain English, at most 160 characters, what the issue is and who can "
        "trigger it. No unexplained jargon: write \"remote code execution\" instead of \"RCE\", "
        "\"cross-site scripting\" instead of \"XSS\".\n"
        "5. `quote`: ONE sentence copied verbatim from the advisory description that supports your "
        "`requires_login` / `min_role` answer. Copy it exactly; do not paraphrase, shorten or add "
        "ellipses. If nothing supports it, use an empty string.\n"
        "Respond with a single JSON object of this shape:\n"
        "{\"requires_login\": \"yes\" | \"no\" | \"unknown\", "
        "\"min_role\": \"none\" | \"member\" | \"admin\" | \"unknown\", "
        "\"requires_feature\": \"<feature>\" | null, "
        "\"one_liner\": \"<plain English, <= 160 chars>\", "
        "\"quote\": \"<verbatim sentence>\"}"
    )
    user = (
        f"Advisory: {advisory.ghsa_id}\n"
        f"Severity: {advisory.severity}\n"
        f"Summary: {advisory.summary}\n\n"
        f"Description:\n{advisory.description}\n\n"
        "Return the preconditions as a single JSON object."
    )
    return [
        {"role": "system", "content": system},
        {"role": "user", "content": user},
    ]


def _clamp_enum(value: Any, allowed: set[str]) -> str:
    if isinstance(value, str):
        low = value.strip().lower()
        if low in allowed:
            return low
    return "unknown"


def _parse_feature(value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        value = str(value)
    text = value.strip()
    if text.lower() in _FEATURE_NONE_VALUES:
        return None
    return text


def _parse_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value.strip()
    return str(value).strip()


def verify(cond_dict: dict | Conditions, advisory: Advisory) -> Conditions:
    """Turn a raw model answer into a verified ``Conditions`` object.

    - Enum fields are clamped to their allowed values (invalid → ``"unknown"``).
    - ``one_liner`` is truncated to 160 characters.
    - ``quote`` must be a normalised substring of the advisory's summary + description. When it is
      not, the fields are kept but ``verified`` is False and ``requires_login`` is forced to
      ``"unknown"``.
    """
    if isinstance(cond_dict, Conditions):
        raw = cond_dict.model_dump()
    elif isinstance(cond_dict, dict):
        raw = cond_dict
    else:
        raise TypeError(f"verify expects a dict or Conditions, got {type(cond_dict)!r}")

    requires_login = _clamp_enum(raw.get("requires_login"), _REQUIRES_LOGIN_VALUES)
    min_role = _clamp_enum(raw.get("min_role"), _MIN_ROLE_VALUES)
    requires_feature = _parse_feature(raw.get("requires_feature"))
    quote = _parse_text(raw.get("quote"))

    one_liner = _parse_text(raw.get("one_liner"))
    if not one_liner:
        one_liner = advisory.summary.strip()
    one_liner = one_liner[:ONE_LINER_MAX]

    haystack = normalise(f"{advisory.summary}\n{advisory.description}")
    needle = normalise(quote)
    verified = bool(needle) and needle in haystack
    if not verified:
        requires_login = "unknown"

    return Conditions(
        ghsa_id=advisory.ghsa_id,
        requires_login=requires_login,  # type: ignore[arg-type]
        min_role=min_role,  # type: ignore[arg-type]
        requires_feature=requires_feature,
        one_liner=one_liner,
        quote=quote,
        verified=verified,
    )


def _cache_key(advisory: Advisory) -> str:
    return advisory.updated_at.isoformat()


async def get_conditions(
    advisory: Advisory,
    nexus: NexusClient | FakeNexus,
    store: Store | None = None,
    run_id: str | None = None,
) -> Conditions:
    """Return the advisory's preconditions, using the store cache keyed by (ghsa_id, updated_at)."""
    updated_at = _cache_key(advisory)
    if store is not None:
        cached = store.get_conditions(advisory.ghsa_id, updated_at)
        if cached is not None:
            return cached

    messages = build_messages(advisory)
    data, record = await nexus.chat_json(
        messages,
        purpose="conditions",
        ghsa_id=advisory.ghsa_id,
        session_id=run_id,
        run_id=run_id,
    )
    conditions = verify(data, advisory)
    conditions.served_model = record.served_model
    if store is not None:
        store.save_conditions(conditions, advisory_updated_at=updated_at)
    return conditions
