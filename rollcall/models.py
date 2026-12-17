"""Pydantic v2 models shared by everything (the contract — do not rename fields)."""

from datetime import date, datetime
from typing import Literal

from pydantic import BaseModel

Severity = Literal["low", "medium", "high", "critical", "unknown"]
Hosting = Literal["ours", "client", "vendor_cloud", "unknown"]
VersionKind = Literal["exact", "docker_tag", "approximate", "unknown"]
YesNoUnknown = Literal["yes", "no", "unknown"]


class Product(BaseModel):
    key: str                 # "n8n"
    name: str                # "n8n"
    aliases: list[str]       # ["n8n", "n8n.io", "n8nio/n8n"]
    repo: str                # "n8n-io/n8n"
    packages: list[str]      # ["n8n", "n8nio/n8n"]


class Doc(BaseModel):
    doc_id: str              # file name, e.g. "2026-11-03_email.txt"
    date: date | None        # from the file name prefix YYYY-MM-DD, else None
    kind: str                # "notes" | "email" | "invoice" | "compose" | "chat" | "other"
    text: str


class Client(BaseModel):
    client_id: str           # "c017"
    name: str                # fictional
    docs: list[Doc]


class Evidence(BaseModel):
    doc_id: str
    quote: str               # must appear verbatim (whitespace/case-normalised) in that doc


class Exposure(BaseModel):
    internet_exposed: bool | None = None     # public URL vs VPN/internal
    user_count: int | None = None            # people with a login
    owner_setup_pending: bool | None = None  # n8n owner account never created (anyone can claim it)


class StackFact(BaseModel):
    client_id: str
    product: str             # catalog key
    version: str | None      # normalised "2.41.5" (no "v"); None if not stated
    version_kind: VersionKind
    hosting: Hosting
    host_label: str | None = None    # "our Hetzner box", "n8n-a.brightline.test"
    exposure: Exposure = Exposure()
    evidence: list[Evidence]
    verified: bool = False
    rejected_reason: str | None = None
    served_model: str | None = None


class AffectedRange(BaseModel):
    package: str
    ecosystem: str
    vulnerable_version_range: str | None   # "< 2.50.9", ">= 2.0.0, < 2.8.4"
    patched_versions: str | None           # ">= 2.50.9"


class Advisory(BaseModel):
    ghsa_id: str
    cve_id: str | None
    product: str             # catalog key
    severity: Severity
    cvss_score: float | None
    summary: str
    description: str
    published_at: datetime
    updated_at: datetime
    url: str
    ranges: list[AffectedRange]


class Conditions(BaseModel):
    ghsa_id: str
    requires_login: YesNoUnknown
    min_role: Literal["none", "member", "admin", "unknown"]
    requires_feature: str | None     # "n8n Assistant browser tools", None if any install
    one_liner: str                   # plain-English, <= 160 chars
    quote: str                       # verbatim sentence from the advisory supporting requires_login/min_role
    verified: bool = False
    served_model: str | None = None


Status = Literal["AFFECTED", "CHECK_VERSION", "NOT_AFFECTED", "VENDOR_MANAGED"]
Exploitability = Literal["HIGH", "MEDIUM", "LOW", "UNKNOWN"]


class Verdict(BaseModel):
    client_id: str
    product: str
    ghsa_id: str
    status: Status
    exploitability: Exploitability
    version: str | None
    fixed_in: str | None
    reasons: list[str]               # short human-readable reasons, each traceable to a fact/condition
    probe: dict | None = None        # probe result when the version came from a live probe


class CallRecord(BaseModel):
    call_id: str
    run_id: str | None
    purpose: str                     # "extract" | "conditions" | "email"
    client_id: str | None = None
    ghsa_id: str | None = None
    served_model: str | None
    latency_ms: int
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cost_usd: float = 0.0
    attempts: int = 1
    status: Literal["ok", "error"]
    error: str | None = None
    created_at: datetime


class ProductRollup(BaseModel):
    product: str
    version: str | None
    version_source: Literal["notes", "live probe"] | None
    hosting: Hosting
    host_label: str | None
    status: Status
    exploitability: Exploitability
    affecting_advisories: list[str]
    fixed_in: str | None
    reasons: list[str]


class ClientRollup(BaseModel):
    client_id: str
    client_name: str
    status: Status
    products: list[ProductRollup]


class EmailDraft(BaseModel):
    client_id: str
    subject: str
    body: str
    checked: bool                    # every version / GHSA id in the body exists in facts/advisories
    problems: list[str] = []
    served_model: str | None = None
