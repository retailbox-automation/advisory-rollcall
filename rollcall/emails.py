"""LLM draft of the client note + number check against the facts.

One LLM call per client with at least one AFFECTED or CHECK_VERSION verdict. The model writes a
short, plain-English note (at most 120 words, at most two advisory ids by name, the rest as
"and N more"; leads with what it means for the client and what we will do and when; no blame,
signed "— Harbor & Pine Automation"). Every version-like token and every GHSA id in the draft must
exist in that client's facts, verdicts or advisories; otherwise the draft is regenerated once with
the exact problems listed, and if it still fails it is returned with ``checked=False``.
"""

from __future__ import annotations

import json
import re
from typing import Any, Iterable

from .extract import default_end_user_id
from .models import Advisory, Client, EmailDraft, StackFact, Verdict
from .nexus import FakeNexus, NexusClient

SIGNATURE = "— Harbor & Pine Automation"
MAX_WORDS = 120

_VERSION_TOKEN_RE = re.compile(r"\d+\.\d+(?:\.\d+)?")
_GHSA_RE = re.compile(r"GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}", re.IGNORECASE)

_MONTHS = (
    "January", "February", "March", "April", "May", "June", "July", "August",
    "September", "October", "November", "December",
    "Jan", "Feb", "Mar", "Apr", "Jun", "Jul", "Aug", "Sep", "Sept", "Oct", "Nov", "Dec",
)
_WEEKDAYS = (
    "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday",
    "Mon", "Tue", "Tues", "Wed", "Thu", "Thur", "Thurs", "Fri", "Sat", "Sun",
)
_CALENDAR_RE = re.compile(
    r"\b(?:\d{4}-\d{2}-\d{2}|\d{1,2}/\d{1,2}(?:/\d{2,4})?|\d{1,2}:\d{2})\b"
    r"|\b(?:" + "|".join(_MONTHS) + r"|" + "|".join(_WEEKDAYS) + r")\b",
    re.IGNORECASE,
)


def _field(obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


def build_messages(
    client_name: str,
    verdict_rows: Iterable[Verdict],
    facts: Iterable[StackFact],
    advisories: Iterable[Advisory],
) -> list[dict]:
    """Build the system + user messages asking for a plain-English client email as JSON."""
    system = (
        "You write a short, calm email from an automation agency to one of its small-business "
        "clients about a security advisory that may affect them.\n"
        "Tone and content rules:\n"
        "1. Plain English. No jargon: if you must mention a technical term, explain it in plain "
        "words. Avoid abbreviations such as RCE or XSS.\n"
        "2. The body must be at most 120 words.\n"
        "3. Lead with what it means for this client (their product, version and hosting if known) "
        "and what we will do and when. Mention what happened only briefly.\n"
        "4. Mention at most two advisory ids (GHSA ids) by name. If there are more, do not list "
        "them; summarise the rest as \"and N more\" (for example \"and 4 more\").\n"
        "5. No blame, no panic, no hype.\n"
        "6. Only mention version numbers and GHSA ids that appear in the information below. Never "
        "invent a version number or an advisory id.\n"
        "7. Never state calendar dates, weekdays, clock times or time zones. Use relative timing "
        "only (for example \"within two business days\", \"this week\"). Never promise a "
        "maintenance window.\n"
        f"8. End the body with \"{SIGNATURE}\" on its own line.\n"
        "Respond with a single JSON object: {\"subject\": \"...\", \"body\": \"...\"}"
    )

    verdict_lines: list[str] = []
    for row in verdict_rows:
        parts = [
            f"- {_field(row, 'product')} / {_field(row, 'ghsa_id')}: {_field(row, 'status')}",
        ]
        version = _field(row, "version")
        parts.append(f"version {version}" if version else "version unknown")
        fixed_in = _field(row, "fixed_in")
        if fixed_in:
            parts.append(f"fixed in {fixed_in}")
        verdict_lines.append(", ".join(parts))
    verdict_block = "\n".join(verdict_lines) if verdict_lines else "- (none)"

    fact_lines: list[str] = []
    for fact in facts:
        parts = [f"- {_field(fact, 'product')}"]
        version = _field(fact, "version")
        parts.append(f"version {version}" if version else "version not recorded")
        hosting = _field(fact, "hosting")
        host_label = _field(fact, "host_label")
        parts.append(f"hosting: {hosting}" + (f" ({host_label})" if host_label else ""))
        fact_lines.append(", ".join(parts))
    fact_block = "\n".join(fact_lines) if fact_lines else "- (none)"

    advisory_lines: list[str] = []
    seen: set[str] = set()
    for advisory in advisories:
        ghsa_id = _field(advisory, "ghsa_id")
        if ghsa_id in seen:
            continue
        seen.add(ghsa_id)
        advisory_lines.append(
            f"- {ghsa_id} (severity {_field(advisory, 'severity')}): {_field(advisory, 'summary')}"
        )
    advisory_block = "\n".join(advisory_lines) if advisory_lines else "- (none)"

    user = (
        f"Client: {client_name}\n\n"
        f"Confirmed issues:\n{verdict_block}\n\n"
        f"Client's stack facts:\n{fact_block}\n\n"
        f"Advisories:\n{advisory_block}\n\n"
        "Write the email as a single JSON object with keys \"subject\" and \"body\"."
    )
    return [
        {"role": "system", "content": system},
        {"role": "user", "content": user},
    ]


def allowed_tokens(
    facts: Iterable[StackFact],
    verdicts: Iterable[Verdict],
    advisories: Iterable[Advisory],
) -> set[str]:
    """The version-like tokens and GHSA ids an email for this client is allowed to mention."""
    tokens: set[str] = set()
    for fact in facts:
        version = _field(fact, "version")
        if version:
            tokens.add(str(version).strip().lower())
    for verdict in verdicts:
        for key in ("version", "fixed_in"):
            value = _field(verdict, key)
            if value:
                tokens.add(str(value).strip().lower())
    for advisory in advisories:
        ghsa_id = _field(advisory, "ghsa_id")
        if ghsa_id:
            tokens.add(str(ghsa_id).strip().lower())
    return tokens


def _draft_text(draft: Any) -> tuple[str, str]:
    if isinstance(draft, EmailDraft):
        return draft.subject, draft.body
    if isinstance(draft, dict):
        subject = draft.get("subject") or ""
        body = draft.get("body") or ""
        return str(subject), str(body)
    subject = getattr(draft, "subject", "") or ""
    body = getattr(draft, "body", "") or ""
    return str(subject), str(body)


def check(draft: Any, allowed_tokens: set[str] | Iterable[str]) -> list[str]:
    """Return problems for every unknown version token, GHSA id, or calendar date/time.

    ``draft`` may be a dict with ``subject``/``body`` or an ``EmailDraft``. ``allowed_tokens`` is
    the set built by :func:`allowed_tokens` (comparison is case-insensitive). Month names,
    weekday names, clock times and date patterns are flagged unless the exact matched string is
    an allowed token.
    """
    allowed = {str(token).strip().lower() for token in allowed_tokens if token}
    subject, body = _draft_text(draft)
    problems: list[str] = []

    for where, text in (("subject", subject), ("body", body)):
        seen_versions: set[str] = set()
        for token in _VERSION_TOKEN_RE.findall(text):
            key = token.lower()
            if key in seen_versions:
                continue
            seen_versions.add(key)
            if key not in allowed:
                problems.append(
                    f"version {token} in {where} is not in this client's facts or verdicts"
                )
        seen_ids: set[str] = set()
        for ghsa_id in _GHSA_RE.findall(text):
            key = ghsa_id.lower()
            if key in seen_ids:
                continue
            seen_ids.add(key)
            if key not in allowed:
                problems.append(f"advisory id {ghsa_id.upper()} in {where} is not in the advisories")
        seen_calendar: set[str] = set()
        for match in _CALENDAR_RE.finditer(text):
            token = match.group(0)
            key = token.lower()
            if key in seen_calendar or key in allowed:
                continue
            seen_calendar.add(key)
            problems.append(
                f"date or time \"{token}\" in {where} must not state calendar dates, weekdays, "
                "clock times or time zones"
            )
    return problems


def _extract_draft(data: Any) -> tuple[str, str]:
    if not isinstance(data, dict):
        return "", ""
    subject = data.get("subject")
    body = data.get("body")
    return (
        subject.strip() if isinstance(subject, str) else "",
        body.strip() if isinstance(body, str) else "",
    )


def _problem_message(problems: list[str]) -> str:
    lines = "\n".join(f"- {problem}" for problem in problems)
    return (
        "Your draft had these problems:\n"
        f"{lines}\n"
        "Rewrite the email fixing every problem. Only mention version numbers and GHSA ids that "
        "appear in the information provided. Return only JSON of this shape: "
        "{\"subject\": \"...\", \"body\": \"...\"}."
    )


async def draft_email(
    client: Client,
    verdict_rows: list[Verdict],
    facts: list[StackFact],
    advisories: list[Advisory],
    nexus: NexusClient | FakeNexus,
    *,
    run_id: str | None = None,
    end_user_id: str | None = None,
) -> EmailDraft:
    """Draft one client email, regenerating once if the number check finds problems."""
    client_id = _field(client, "client_id")
    client_name = _field(client, "name") or client_id
    allowed = allowed_tokens(facts, verdict_rows, advisories)

    messages = build_messages(client_name, verdict_rows, facts, advisories)
    call_kwargs = dict(
        purpose="email",
        client_id=client_id,
        end_user_id=end_user_id or default_end_user_id(client_id),
        session_id=run_id,
        run_id=run_id,
    )

    data, record = await nexus.chat_json(messages, **call_kwargs)
    subject, body = _extract_draft(data)
    problems = check({"subject": subject, "body": body}, allowed)

    if problems:
        repair_messages = [
            *messages,
            {"role": "assistant", "content": json.dumps({"subject": subject, "body": body})},
            {"role": "user", "content": _problem_message(problems)},
        ]
        data, record = await nexus.chat_json(repair_messages, **call_kwargs)
        subject, body = _extract_draft(data)
        problems = check({"subject": subject, "body": body}, allowed)

    return EmailDraft(
        client_id=client_id,
        subject=subject,
        body=body,
        checked=not problems,
        problems=problems,
        served_model=record.served_model,
    )
