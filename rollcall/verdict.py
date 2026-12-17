"""Deterministic verdict + exploitability rules (pure, no I/O).

The status table:

| condition                          | status                                   |
|------------------------------------|------------------------------------------|
| hosting == vendor_cloud            | VENDOR_MANAGED                           |
| version is None                    | CHECK_VERSION                            |
| ``versions.check`` returns None    | CHECK_VERSION ("version ambiguous")      |
| ``versions.check`` returns True    | AFFECTED                                 |
| ``versions.check`` returns False   | NOT_AFFECTED                             |

Exploitability is computed for AFFECTED verdicts only; every verdict carries short ``reasons`` that
name the evidence (version + doc, advisory condition, exposure fact) behind the answer.
"""

from __future__ import annotations

import re

from . import versions
from .extract import normalise
from .models import Advisory, Conditions, Exploitability, StackFact, Verdict

_DATE_PREFIX_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})")
_LEVELS = ("HIGH", "MEDIUM", "LOW", "UNKNOWN")


def _version_in_quote(version: str, quote: str) -> bool:
    """True when ``version`` appears in ``quote`` as a standalone version token."""
    needle = normalise(version)
    if not needle:
        return False
    pattern = r"(?<!\d)(?<!\d\.)" + re.escape(needle) + r"(?!\d)(?!\.\d)"
    return re.search(pattern, normalise(quote)) is not None


def _version_source_doc(fact: StackFact) -> str | None:
    """Doc id of the evidence quote that carries the fact's version, preferring the newest doc."""
    if not fact.version:
        return None
    matching = [ev for ev in fact.evidence if _version_in_quote(fact.version, ev.quote)]
    if not matching:
        return None

    def sort_key(ev) -> str:
        match = _DATE_PREFIX_RE.match(ev.doc_id)
        return match.group(1) if match else ""

    return max(matching, key=sort_key).doc_id


def _version_reason(fact: StackFact) -> str:
    if fact.version is None:
        reason = "no version recorded in the notes"
        if fact.version_kind != "unknown":
            reason += f" (version kind: {fact.version_kind})"
        return reason
    doc = _version_source_doc(fact)
    if doc is not None:
        return f"version {fact.version} from {doc}"
    return f"version {fact.version}"


def _login_reason(cond: Conditions | None) -> str:
    if cond is None or cond.requires_login == "unknown":
        return "advisory does not say whether a login is needed"
    if cond.requires_login == "no":
        return "advisory says no login is needed"
    if cond.min_role == "admin":
        return "advisory says a logged-in admin is needed"
    if cond.min_role == "member":
        return "advisory says a logged-in member is needed"
    return "advisory says a login is needed"


def _step_down(level: Exploitability) -> Exploitability:
    index = _LEVELS.index(level)
    if index >= len(_LEVELS) - 1:
        return level
    return _LEVELS[index + 1]  # type: ignore[return-value]


def exploitability(
    fact: StackFact,
    advisory: Advisory,
    cond: Conditions | None,
) -> tuple[Exploitability, list[str]]:
    """Rate how exploitable an AFFECTED finding is, with reasons citing the facts/conditions used.

    Rules, in order:
    - owner account never created → HIGH;
    - no login required and not known to be internal-only → HIGH;
    - login required and only one person has one → LOW;
    - admin role required → LOW;
    - not internet exposed → one level down;
    - critical severity → one level up, otherwise MEDIUM;
    - missing data → UNKNOWN.
    """
    exposure = fact.exposure
    if exposure.owner_setup_pending is True:
        return "HIGH", ["owner account was never created — anyone who reaches the URL can claim it"]

    login = cond.requires_login if cond is not None else "unknown"
    role = cond.min_role if cond is not None else "unknown"

    if login == "no" and exposure.internet_exposed is not False:
        reasons = [_login_reason(cond)]
        reasons.append(
            "internet exposed" if exposure.internet_exposed is True else "not known to be internal-only"
        )
        return "HIGH", reasons

    if login == "yes" and exposure.user_count == 1:
        return "LOW", [_login_reason(cond), "only one person has a login"]

    if login == "yes" and role == "admin":
        return "LOW", [_login_reason(cond)]

    if login == "unknown":
        return "UNKNOWN", ["login requirement unknown — not enough information to rate exploitability"]

    if exposure.internet_exposed is None:
        return "UNKNOWN", ["internet exposure unknown — not enough information to rate exploitability"]

    reasons = [_login_reason(cond)]
    if advisory.severity == "critical":
        level: Exploitability = "HIGH"
        reasons.append("severity is critical — one level up")
    else:
        level = "MEDIUM"
        reasons.append(f"severity is {advisory.severity}")

    if exposure.internet_exposed is False:
        reasons.append("not internet exposed (behind VPN or internal) — one level down")
        level = _step_down(level)
    else:
        reasons.append("internet exposed")

    return level, reasons


def decide(fact: StackFact, advisory: Advisory, cond: Conditions | None) -> Verdict:
    """Return the deterministic verdict for one (client, product fact, advisory) triple."""
    base = dict(
        client_id=fact.client_id,
        product=fact.product,
        ghsa_id=advisory.ghsa_id,
        version=fact.version,
        fixed_in=None,
        probe=None,
    )

    if fact.hosting == "vendor_cloud":
        reason = "hosting is vendor cloud"
        if fact.host_label:
            reason += f" ({fact.host_label})"
        reasons = [reason, "vendor patches it; confirm in their status page"]
        return Verdict(**base, status="VENDOR_MANAGED", exploitability="UNKNOWN", reasons=reasons)

    version_reason = _version_reason(fact)

    if fact.version is None:
        reasons = [version_reason]
        if fact.host_label:
            reasons.append(f"host is {fact.host_label}")
        reasons.append("version unknown — check it, or probe the host if it is allow-listed")
        return Verdict(**base, status="CHECK_VERSION", exploitability="UNKNOWN", reasons=reasons)

    result = versions.check(fact.version, advisory.ranges)

    if result.vulnerable is None:
        reasons = [version_reason, f"version check: {result.rule}"]
        return Verdict(**base, status="CHECK_VERSION", exploitability="UNKNOWN", reasons=reasons)

    if result.vulnerable:
        fixed_in = result.fixed_in
        reasons = [version_reason, "inside a vulnerable version range"]
        if fixed_in is not None:
            reasons.append(f"fixed in {fixed_in}")
        else:
            reasons.append("no fixed version listed in the advisory")
        level, exp_reasons = exploitability(fact, advisory, cond)
        reasons.extend(exp_reasons)
        if cond is not None and cond.verified and cond.requires_feature:
            reasons.append(f"only affects installs using {cond.requires_feature}")
        return Verdict(
            **{**base, "fixed_in": fixed_in},
            status="AFFECTED",
            exploitability=level,
            reasons=reasons,
        )

    reasons = [version_reason, result.rule]
    return Verdict(**base, status="NOT_AFFECTED", exploitability="UNKNOWN", reasons=reasons)
