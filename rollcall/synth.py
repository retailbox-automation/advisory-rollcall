"""Deterministic synthetic agency generator with ground truth (see docs/SPEC.md).

Generates the fictional agency "Harbor & Pine Automation" with 60 small-business
clients. Each client folder holds 2-4 realistic agency documents (meeting notes,
email threads, invoices, compose snippets, chat exports) full of the messiness a
real agency produces: exact and approximate versions, docker tags, conflicting
dates, decoys, hosting and exposure notes.

The same seed always produces byte-identical files. ``generate`` returns a dict
with the output directory, client count, pattern counters and product counts.
"""

from __future__ import annotations

import argparse
import json
import random
import re
import shutil
from collections import Counter
from dataclasses import dataclass, field
from datetime import date, timedelta
from pathlib import Path

from .catalog import PRODUCTS

AGENCY_NAME = "Harbor & Pine Automation"
DATE_START = date(2026, 3, 1)
DATE_END = date(2026, 12, 15)

STAFF = ["Dana", "Luis", "Priya", "Tom", "Ana"]
CONTACTS = [
    "Sam", "Marta", "Ken", "Owen", "Ivy", "Ravi", "Nora", "Theo", "Bea", "Hugo",
    "Mae", "Dev", "Lena", "Cody", "Fay", "Gus", "Hana", "Ira", "Jo", "Kit",
]
DAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday"]
MONTHS = [
    "January", "February", "March", "April", "May", "June",
    "July", "August", "September", "October", "November", "December",
]

# The three special clients hosted on our own demo boxes (the live probe resolves them).
DEMO_HOSTS = {
    "c058": "n8n-a.harborpine.test",
    "c059": "n8n-b.harborpine.test",
    "c060": "n8n-c.harborpine.test",
}

IMAGE_REPOS = {
    "n8n": "n8nio/n8n",
    "flowise": "flowiseai/flowise",
    "directus": "directus/directus",
    "nocodb": "nocodb/nocodb",
    "budibase": "budibase/budibase",
    "langflow": "langflowai/langflow",
}

SERVICE_INFO = {
    "n8n": ("5678", "N8N_HOST=n8n.{slug}.test", "/home/node/.n8n"),
    "flowise": ("3000", "PORT=3000", "/root/.flowise"),
    "directus": ("8055", "HOST=0.0.0.0", "/directus/database"),
    "nocodb": ("8080", "NC_PORT=8080", "/usr/app/data"),
    "budibase": ("10000", "PORT=10000", "/data"),
    "langflow": ("7860", "LANGFLOW_PORT=7860", "/app/data"),
}

PREFIXES = [
    "Copperline", "Maple Street", "Harborview", "Pinecrest", "Birchwood", "Cedar & Co",
    "Willowbrook", "Amber Lane", "Silverleaf", "Ironwood", "Bluebird", "Juniper",
    "Summit", "Redwood", "Larkspur", "Stonebridge", "Golden Fern", "Ashgrove",
    "Oak & Ivy", "Brightwater", "Clearview", "Foxglove", "Mosswood", "Quarry Hill",
    "Saffron", "Tidewater", "Umberly", "Violet Row", "Wrenfield", "Bramble",
]
SUFFIXES = [
    "Roofing", "Dental", "Bakery", "Plumbing", "Florist", "Bookkeeping", "Landscaping",
    "Auto Repair", "Veterinary", "Tailoring", "Brewing", "Locksmith", "Pharmacy",
    "Joinery", "Movers", "Cleaning", "Electrical", "Painting", "Catering", "Optometry",
    "Physio", "Accounting", "Studio", "Motors", "Interiors", "Print Shop", "Coffee",
    "Garden Centre", "Hardware", "Pet Care", "Wellness", "Surveying", "Upholstery",
    "Signworks", "Cycle Works", "Framing", "Pottery", "Grocers", "Barbers",
    "Music School", "Tutoring", "Fitness", "Carpentry", "Glazing", "Flooring",
    "Paving", "Fencing", "Tiling", "Solar", "Couriers", "Storage", "Events",
]

OURS_LABELS = [
    "our Hetzner box", "our Zeabur project", "our Hetzner box (box-01)",
    "our Hetzner box (box-02)",
]
CLIENT_LABELS = [
    "their own VPS", "their DigitalOcean droplet", "their Mac mini in the office",
    "their Synology NAS",
]

# Versions chosen from the real advisories snapshot for each product.
OTHER_VERSIONS = {
    "flowise": ["3.1.4", "3.1.3", "3.1.4", "3.1.2", "3.1.3", "3.1.4", "3.1.1", "3.1.3", "3.1.4", "3.1.0"],
    "directus": ["12.7.0", "12.6.1", "12.5.0", "12.4.0", "12.3.0", "12.7.0", "11.17.0", "12.6.1"],
    "nocodb": ["2026.10.2", "2026.10.1", "2026.10.0", "2026.09.1", "2026.08.1", "2026.10.2"],
    "budibase": ["4.5.0", "4.4.0", "4.3.0", "4.2.0", "4.5.0"],
    "langflow": ["1.13.0", "1.12.0", "1.11.0", "1.10.3", "1.13.0"],
}

APPROX_LINES = {
    "n8n": ["still on some 1.x build", "on a 2.4x-ish build", "somewhere around 2.4 I think",
            "2.x-ish, not sure of the patch", "looks like a 2.4x build"],
    "flowise": ["3.1x-ish", "still on some 3.x build", "3.0-ish probably"],
    "directus": ["11.x-ish", "still on some 11.x build", "around 12.x"],
    "nocodb": ["still on a 2026.x build", "some 2026.x build from the autumn", "2026.x-ish"],
    "budibase": ["4.2x-ish", "still on some 4.x build", "4.x-ish"],
    "langflow": ["1.1x-ish", "still on some 1.x build", "1.10-ish"],
}


@dataclass
class FactPlan:
    product: str
    version: str | None
    version_kind: str
    presentation: str
    hosting: str
    host_label: str | None
    exposure: dict = field(default_factory=dict)
    role: str = ""
    old_version: str | None = None
    user_name: str | None = None
    version_line: str | None = None
    old_line: str | None = None
    hosting_line: str = ""
    exposure_lines: list[str] = field(default_factory=list)


def _slugify(name: str) -> str:
    text = name.lower().replace("&", " and ")
    text = re.sub(r"[^a-z0-9]+", "-", text).strip("-")
    return re.sub(r"-+", "-", text)


def _make_names(rng: random.Random, count: int) -> list[str]:
    names: list[str] = []
    seen: set[str] = set()
    while len(names) < count:
        candidate = f"{rng.choice(PREFIXES)} {rng.choice(SUFFIXES)}"
        if candidate in seen:
            continue
        seen.add(candidate)
        names.append(candidate)
    return names


def _date_pool() -> list[date]:
    days = (DATE_END - DATE_START).days
    return [DATE_START + timedelta(days=i) for i in range(days + 1)]


def _prose_line(rng: random.Random, disp: str, version: str, with_v: bool = False) -> str:
    v = f"v{version}" if with_v else version
    day = rng.choice(DAYS)
    if with_v:
        templates = [
            f"bumped {disp} to {v} on {day}",
            f"{disp} is on {v} now",
            f"upgraded {disp} to {v} last night",
            f"running {v} of {disp}",
            f"checked {disp} - it's on {v}",
        ]
    else:
        templates = [
            f"bumped {disp} to {v} on {day}",
            f"{disp} is on {v} as of last week",
            f"upgraded {disp} to {v} on {day}",
            f"running {disp} {v} now",
            f"checked {disp} - it's on {v}",
            f"{disp} stayed on {v} after the {day} restart",
        ]
    return rng.choice(templates)


def _implied_line(rng: random.Random, disp: str) -> str:
    templates = [
        f"we updated {disp} in September",
        f"should be on the latest {disp} build",
        f"did the {disp} upgrade a while back, didn't note the version",
        f"{disp} is on whatever the latest stable was",
    ]
    return rng.choice(templates)


def _hosting_line(rng: random.Random, disp: str, hosting: str, host_label: str | None) -> str:
    if hosting == "ours":
        return rng.choice([
            f"{disp} runs on {host_label}",
            f"{disp} is hosted on {host_label}",
            f"it's on {host_label} (ours)",
        ])
    if hosting == "client":
        return rng.choice([
            f"{disp} runs on {host_label}",
            f"{disp} is on {host_label}",
            f"hosted on {host_label}",
        ])
    return rng.choice([
        f"{disp} is on {host_label}",
        f"they're on {host_label} now",
    ])


def _prepare_fact_lines(rng: random.Random, cid: str, fact: FactPlan, contact: str) -> None:
    disp = PRODUCTS[fact.product].name
    if fact.presentation == "conflict":
        fact.old_line = _prose_line(rng, disp, fact.old_version or "")
        fact.version_line = _prose_line(rng, disp, fact.version or "")
    elif fact.presentation == "prose":
        fact.version_line = _prose_line(rng, disp, fact.version or "")
    elif fact.presentation == "prose_v":
        fact.version_line = _prose_line(rng, disp, fact.version or "", with_v=True)
    elif fact.presentation == "approx":
        fact.version_line = rng.choice(APPROX_LINES[fact.product])
    elif fact.presentation in ("implied", "demo"):
        fact.version_line = _implied_line(rng, disp)
    # docker_tag and cloud carry no prose version line

    fact.hosting_line = _hosting_line(rng, disp, fact.hosting, fact.host_label)

    lines: list[str] = []
    exp = fact.exposure
    count = exp.get("user_count")
    if count == 1:
        lines.append(f"only {fact.user_name} logs in to {disp}")
    elif isinstance(count, int) and count > 1:
        lines.append(f"{count} people edit {disp} workflows")
    if exp.get("internet_exposed") is True:
        lines.append(f"{disp} has a public webhook URL")
    elif exp.get("internet_exposed") is False:
        lines.append(f"{disp} sits behind their VPN, not public")
    if exp.get("owner_setup_pending") is True:
        if cid == "c058":
            lines.append("the owner setup was never finished")
        else:
            lines.append("we never finished the owner setup")
    fact.exposure_lines = lines


# ---------------------------------------------------------------------------
# Document rendering


def _render_notes(rng: random.Random, client_name: str, d: date, lines: list[str], contact: str) -> str:
    s1, s2 = rng.sample(STAFF, 2)
    month = MONTHS[d.month - 1]
    filler = rng.choice([
        "Client says they recieve a lot of spam form submissions - keep an eye on it",
        "Luis thinks the old scedule is still in the shared sheet, pls check",
        f"Reminder: invoice for {month} is overdue, acct team will chase",
        "Tom will look at the backup job b4 Friday, tbd on exact time",
        "btw the weekly report has a typo in the header, low priority",
        "Client asked for a small change to the contact form, approx 1 hr work",
        "Ana flagged the seperate staging login is still active, clean it up",
    ])
    bullets = list(lines) + [filler]
    body = "\n".join(f"- {line}" for line in bullets)
    return (
        f"{client_name} - weekly sync ({d.isoformat()})\n"
        f"Attending: {s1}, {s2} (H&P), {contact} (client)\n\n"
        f"Notes:\n{body}\n\n"
        f"Actions:\n"
        f"- {s1} to send {month} invoice reminder (acct still waiting)\n"
        f"- {s2} to check backups w/ client next wk\n"
        f"- {contact} to confirm access for the next change window (tbd)\n"
    )


def _render_email(rng: random.Random, client_name: str, slug: str, d: date, lines: list[str], contact: str) -> str:
    s1 = rng.choice(STAFF)
    subject = rng.choice([
        "Re: automation check-in",
        "Re: monthly maintenance",
        "Re: quick status update",
        "Re: your automations",
    ])
    body = "\n\n".join(lines) if lines else "Just checking in on things."
    old_date = d - timedelta(days=rng.randint(2, 9))
    quoted = rng.choice([
        "Can you check the workflow that pushes invoices to the sheet? It stopped again.",
        "Any news on the change we talked about?",
        "Thanks - also, the report didn't arrive this morning.",
        "Could we move the Friday sync to Thursday?",
    ])
    phone = rng.randint(1000, 9999)
    return (
        f"From: {s1} <{s1.lower()}@harbor-pine.test>\n"
        f"To: {contact} <{contact.lower()}@{slug}.test>\n"
        f"Date: {d.isoformat()}\n"
        f"Subject: {subject}\n\n"
        f"Hi {contact},\n\n"
        f"{body}\n\n"
        f"Best,\n{s1}\n{AGENCY_NAME}\n+1 (555) 010-{phone}\n\n"
        f"> On {old_date.isoformat()}, {contact} wrote:\n"
        f"> {quoted}\n"
    )


def _render_chat(rng: random.Random, client_name: str, d: date, lines: list[str]) -> str:
    s1, s2 = rng.sample(STAFF, 2)
    t = rng.randint(9, 15) * 60 + rng.randint(0, 50)
    filler = rng.choice([
        "ok thanks, will do",
        "client ok with that?",
        "sounds good, I'll update the sheet",
        "yep, on it",
        "cool, ping me when it's done",
    ])
    messages = list(lines) + [filler]
    speakers = [s1, s2]
    out = [f"# H&P internal chat export - {d.isoformat()} - {client_name}"]
    for i, line in enumerate(messages):
        out.append(f"[{t // 60:02d}:{t % 60:02d}] {speakers[i % 2]}: {line}")
        t += rng.randint(2, 7)
    return "\n".join(out) + "\n"


def _render_invoice(rng: random.Random, client_name: str, d: date, facts: list[FactPlan]) -> str:
    inv = rng.randint(1000, 9999)
    items: list[str] = []
    total = 0
    for f in facts:
        disp = PRODUCTS[f.product].name
        if f.hosting == "ours":
            amt = 40 if f.product == "n8n" else 30
            items.append(f"Managed hosting \u2013 {disp} ({f.host_label}) ... ${amt}.00")
        elif f.hosting == "client":
            amt = 60 if f.product == "n8n" else 45
            items.append(f"Support retainer \u2013 {disp} ({f.host_label}) ... ${amt}.00")
        else:
            amt = 25
            items.append(f"Cloud admin \u2013 {disp} ({f.host_label}) ... ${amt}.00")
        total += amt
    hrs = rng.randint(1, 4)
    hours_label = "hr" if hrs == 1 else "hrs"
    items.append(f"Automation changes \u2013 {hrs} {hours_label} ... ${hrs * 75}.00")
    total += hrs * 75
    body = "\n".join(items)
    return (
        f"HARBOR & PINE AUTOMATION\n"
        f"Invoice #{inv} \u2013 {d.isoformat()}\n"
        f"Bill to: {client_name}\n"
        f"Terms: Net 14\n\n"
        f"{body}\n\n"
        f"Total due: ${total}.00\n"
    )


def _render_compose(rng: random.Random, client_name: str, slug: str, d: date, facts: list[FactPlan]) -> str:
    docker_facts = [f for f in facts if f.presentation == "docker_tag"]
    comments = "\n".join(f"# {f.hosting_line}" for f in docker_facts)
    services: list[str] = []
    volumes: list[str] = []
    for f in docker_facts:
        repo = IMAGE_REPOS[f.product]
        port, env, data_path = SERVICE_INFO[f.product]
        env = env.format(slug=slug)
        services.append(
            f"  {f.product}:\n"
            f"    image: {repo}:{f.version}\n"
            f"    restart: unless-stopped\n"
            f"    ports:\n"
            f"      - \"{port}:{port}\"\n"
            f"    environment:\n"
            f"      - {env}\n"
            f"    volumes:\n"
            f"      - {f.product}_data:{data_path}\n"
        )
        volumes.append(f"  {f.product}_data:")
    return (
        f"# {client_name} - infra snapshot ({d.isoformat()})\n"
        f"{comments}\n"
        f"services:\n"
        + "".join(services)
        + "\nvolumes:\n"
        + "\n".join(volumes)
        + "\n"
    )


def _build_docs(
    rng: random.Random,
    cid: str,
    info: dict,
    facts: list[FactPlan],
    extra_lines: list[str],
) -> list[dict]:
    name, slug, contact = info["name"], info["slug"], info["contact"]
    demo = cid in DEMO_HOSTS
    prose_kinds = ["notes", "email", "chat"]
    need_compose = any(f.presentation == "docker_tag" for f in facts)
    has_conflict = any(f.presentation == "conflict" for f in facts)
    n_docs = rng.randint(2, 4)

    if demo:
        n_docs = min(n_docs, 3)
        kinds = ["notes"] + rng.sample(["email", "chat"], n_docs - 1)
    else:
        need_prose = 2 if has_conflict else 1
        min_docs = need_prose + (1 if need_compose else 0)
        n_docs = max(n_docs, min_docs)
        kinds = []
        if need_compose:
            kinds.append("compose")
        remaining = n_docs - len(kinds)
        pool = ["notes", "email", "chat", "invoice"]
        kinds.extend(rng.sample(pool, remaining))
        while sum(k in prose_kinds for k in kinds) < need_prose:
            candidates = [i for i, k in enumerate(kinds) if k not in prose_kinds]
            if not candidates:
                break
            i = candidates[-1]  # prefer replacing invoice over compose
            choices = [k for k in prose_kinds if k not in kinds]
            kinds[i] = rng.choice(choices) if choices else "notes"

    dates = sorted(rng.sample(_date_pool(), len(kinds)))
    slots: list[str | None] = [None] * len(kinds)
    remaining_kinds = list(kinds)
    newest_prose = rng.choice([k for k in remaining_kinds if k in prose_kinds])
    remaining_kinds.remove(newest_prose)
    slots[-1] = newest_prose
    if has_conflict:
        oldest_prose = rng.choice([k for k in remaining_kinds if k in prose_kinds])
        remaining_kinds.remove(oldest_prose)
        slots[0] = oldest_prose
    rng.shuffle(remaining_kinds)
    empty_idxs = [i for i, s in enumerate(slots) if s is None]
    for i, k in zip(empty_idxs, remaining_kinds):
        slots[i] = k
    doc_kinds = [s or "notes" for s in slots]
    docs = [{"date": dates[i], "kind": doc_kinds[i], "lines": []} for i in range(len(doc_kinds))]
    prose_indices = [i for i, k in enumerate(doc_kinds) if k in prose_kinds]

    # Version lines: conflicting dates put the old value in the oldest doc and the
    # current value in the newest doc; other prose lines go to the newest doc.
    for f in facts:
        if f.presentation == "conflict":
            docs[0]["lines"].append(f.old_line)
            docs[-1]["lines"].append(f.version_line)
        elif f.presentation == "docker_tag":
            continue
        elif f.version_line:
            docs[-1]["lines"].append(f.version_line)

    notes_index = doc_kinds.index("notes") if "notes" in doc_kinds else -1
    rr = 0
    for f in facts:
        if demo:
            target = notes_index
        else:
            target = prose_indices[rr % len(prose_indices)]
            rr += 1
        docs[target]["lines"].append(f.hosting_line)
        for line in f.exposure_lines:
            if demo:
                docs[target]["lines"].append(line)
            else:
                target = prose_indices[rr % len(prose_indices)]
                rr += 1
                docs[target]["lines"].append(line)

    if extra_lines:
        docs[-1]["lines"].extend(extra_lines)

    rendered = []
    for doc in docs:
        d, kind, lines = doc["date"], doc["kind"], doc["lines"]
        if kind == "notes":
            text = _render_notes(rng, name, d, lines, contact)
        elif kind == "email":
            text = _render_email(rng, name, slug, d, lines, contact)
        elif kind == "chat":
            text = _render_chat(rng, name, d, lines)
        elif kind == "invoice":
            text = _render_invoice(rng, name, d, facts)
        else:
            text = _render_compose(rng, name, slug, d, facts)
        rendered.append({"date": d, "kind": kind, "text": text})
    return rendered


def generate(out_dir: str | Path = "data/agency", seed: int = 1712) -> dict:
    """Generate the synthetic agency under ``out_dir`` and return a summary dict."""
    rng = random.Random(seed)
    counters: Counter[str] = Counter()
    product_counts: Counter[str] = Counter()

    client_ids = [f"c{i:03d}" for i in range(1, 61)]
    names = _make_names(rng, 60)
    meta: dict[str, dict] = {}
    for cid, name in zip(client_ids, names):
        meta[cid] = {"name": name, "slug": _slugify(name), "contact": rng.choice(CONTACTS)}

    # --- n8n roles: 3 cloud, 6 patched, 4 backport-patched, 13 affected,
    #     4 approximate, 3 implied-unknown, 3 demo-hosted -------------------
    regular_ids = [f"c{i:03d}" for i in range(1, 34)]
    rng.shuffle(regular_ids)
    roles: dict[str, tuple[str, str | None]] = {}
    for cid in regular_ids[0:3]:
        roles[cid] = ("cloud", None)
    for cid, v in zip(regular_ids[3:9], ["2.50.9", "3.5.6", "3.6.1", "2.50.9", "3.6.1", "3.5.6"]):
        roles[cid] = ("patched", v)
    for cid, v in zip(regular_ids[9:13], ["2.41.5", "2.41.5", "1.123.90", "1.123.106"]):
        roles[cid] = ("backport", v)
    affected_versions = [
        "2.30.0", "2.38.1", "2.49.7", "2.50.2", "2.41.3", "2.42.0", "2.47.2",
        "1.122.0", "2.38.0", "2.49.0", "3.4.1", "2.44.1", "2.50.8",
    ]
    for cid, v in zip(regular_ids[13:26], affected_versions):
        roles[cid] = ("affected", v)
    for cid in regular_ids[26:30]:
        roles[cid] = ("approx", None)
    for cid in regular_ids[30:33]:
        roles[cid] = ("implied", None)
    for cid in DEMO_HOSTS:
        roles[cid] = ("demo", None)

    conflict_pairs = {
        "2.49.7": "2.30.0",
        "2.50.2": "2.38.1",
        "2.47.2": "2.41.3",
        "2.44.1": "2.42.0",
        "2.50.8": "2.49.0",
    }
    versioned = sorted(
        (cid, role, v) for cid, (role, v) in roles.items()
        if role in ("patched", "backport", "affected")
    )
    conflict_ids = {cid for cid, role, v in versioned if role == "affected" and v in conflict_pairs}
    docker_candidates = [cid for cid, role, v in versioned if cid not in conflict_ids]
    docker_ids = set(rng.sample(docker_candidates, 6))
    prose_candidates = [cid for cid, role, v in versioned if cid not in conflict_ids and cid not in docker_ids]
    rng.shuffle(prose_candidates)
    prose_v_ids = set(prose_candidates[:6])

    facts_by_client: dict[str, list[FactPlan]] = {cid: [] for cid in client_ids}

    def choose_hosting() -> tuple[str, str]:
        if rng.random() < 0.62:
            return "ours", rng.choice(OURS_LABELS)
        return "client", rng.choice(CLIENT_LABELS)

    for cid in sorted(roles):
        role, v = roles[cid]
        if role == "cloud":
            fact = FactPlan("n8n", None, "unknown", "cloud", "vendor_cloud", "n8n Cloud", role=role)
        elif role == "demo":
            fact = FactPlan("n8n", None, "unknown", "demo", "ours", DEMO_HOSTS[cid], role=role)
        elif role == "approx":
            hosting, label = choose_hosting()
            fact = FactPlan("n8n", None, "approximate", "approx", hosting, label, role=role)
        elif role == "implied":
            hosting, label = choose_hosting()
            fact = FactPlan("n8n", None, "unknown", "implied", hosting, label, role=role)
        else:
            hosting, label = choose_hosting()
            if cid in conflict_ids:
                fact = FactPlan("n8n", v, "exact", "conflict", hosting, label, role=role,
                                old_version=conflict_pairs[v])
            elif cid in docker_ids:
                fact = FactPlan("n8n", v, "docker_tag", "docker_tag", hosting, label, role=role)
            elif cid in prose_v_ids:
                fact = FactPlan("n8n", v, "exact", "prose_v", hosting, label, role=role)
            else:
                fact = FactPlan("n8n", v, "exact", "prose", hosting, label, role=role)
        facts_by_client[cid].append(fact)

    # --- other products: 10 flowise, 8 directus, 6 nocodb, 5 budibase, 5 langflow
    primaries = (
        [(f"c{i:03d}", "flowise") for i in range(34, 42)]
        + [(f"c{i:03d}", "directus") for i in range(42, 48)]
        + [(f"c{i:03d}", "nocodb") for i in range(48, 52)]
        + [(f"c{i:03d}", "budibase") for i in range(52, 55)]
        + [(f"c{i:03d}", "langflow") for i in range(55, 58)]
    )
    extras = list(zip(
        [f"c{i:03d}" for i in range(1, 11)],
        ["flowise", "flowise", "directus", "directus", "nocodb",
         "nocodb", "budibase", "budibase", "langflow", "langflow"],
    ))
    other_assignments = primaries + extras
    pres_slots = (
        ["docker_tag"] * 8 + ["approx"] * 2 + ["implied"] * 2
        + ["prose"] * 11 + ["prose_v"] * 11
    )
    rng.shuffle(pres_slots)
    version_idx = {key: 0 for key in OTHER_VERSIONS}
    for (cid, product), pres in zip(other_assignments, pres_slots):
        version = OTHER_VERSIONS[product][version_idx[product]]
        version_idx[product] += 1
        hosting, label = choose_hosting()
        if pres == "approx":
            fact = FactPlan(product, None, "approximate", "approx", hosting, label)
        elif pres == "implied":
            fact = FactPlan(product, None, "unknown", "implied", hosting, label)
        elif pres == "docker_tag":
            fact = FactPlan(product, version, "docker_tag", "docker_tag", hosting, label)
        elif pres == "prose_v":
            fact = FactPlan(product, version, "exact", "prose_v", hosting, label)
        else:
            fact = FactPlan(product, version, "exact", "prose", hosting, label)
        facts_by_client[cid].append(fact)

    # Two managed-cloud facts so vendor_cloud appears five times overall (3 n8n Cloud).
    for cid, product, label in (("c042", "directus", "Directus Cloud"), ("c048", "nocodb", "NocoDB Cloud")):
        for fact in facts_by_client[cid]:
            if fact.product == product:
                fact.hosting = "vendor_cloud"
                fact.host_label = label

    # --- exposure facts -----------------------------------------------------
    internet_cycle = [True, False, None, True, False, True, None, False, True, False]
    user_cycle = [1, 4, None, 1, 3, None, 1, 2, None, 5, 1, 2, None, 1, 6, None, 3, 1, 4, None]
    ordered_facts = [
        (cid, fact)
        for cid in client_ids
        for fact in sorted(facts_by_client[cid], key=lambda x: x.product)
        if cid not in DEMO_HOSTS
    ]
    for idx, (cid, fact) in enumerate(ordered_facts):
        fact.exposure = {
            "internet_exposed": internet_cycle[idx % len(internet_cycle)],
            "user_count": user_cycle[idx % len(user_cycle)],
            "owner_setup_pending": None,
        }
    demo_exposures = {
        "c058": {"internet_exposed": True, "user_count": None, "owner_setup_pending": True},
        "c059": {"internet_exposed": False, "user_count": 1, "owner_setup_pending": None},
        "c060": {"internet_exposed": True, "user_count": 4, "owner_setup_pending": None},
    }
    for cid, exp in demo_exposures.items():
        facts_by_client[cid][0].exposure = dict(exp)

    pending_assigned = 0
    for cid, fact in ordered_facts:
        if pending_assigned >= 4:
            break
        if fact.product == "n8n" and fact.hosting != "vendor_cloud":
            fact.exposure["owner_setup_pending"] = True
            pending_assigned += 1

    for cid, fact in ordered_facts:
        if fact.exposure.get("user_count") == 1:
            fact.user_name = rng.choice(STAFF)
    facts_by_client["c059"][0].user_name = "Priya"

    # --- decoys ---------------------------------------------------------------
    decoy_clients = rng.sample(client_ids, 12)
    decoys_by_client: dict[str, list[str]] = {cid: [] for cid in client_ids}
    for cid in sorted(decoy_clients):
        fact_keys = {fact.product for fact in facts_by_client[cid]}
        candidates = sorted(key for key in PRODUCTS if key not in fact_keys)
        decoys_by_client[cid].append(rng.choice(candidates))

    for cid in client_ids:
        contact = meta[cid]["contact"]
        for fact in facts_by_client[cid]:
            _prepare_fact_lines(rng, cid, fact, contact)

    extra_lines_by_client: dict[str, list[str]] = {cid: [] for cid in client_ids}
    for cid in client_ids:
        lines: list[str] = []
        if decoys_by_client[cid]:
            decoy_name = PRODUCTS[decoys_by_client[cid][0]].name
            chosen = PRODUCTS[facts_by_client[cid][0].product].name
            lines.append(rng.choice([
                f"they asked about {decoy_name} but we went with {chosen}",
                f"{decoy_name} came up in the call but we're not using it",
                f"we looked at {decoy_name} last year, nothing live there",
                f"still deciding on {decoy_name}? No - parked it, not deployed",
            ]))
        if cid not in DEMO_HOSTS and any(f.product == "n8n" for f in facts_by_client[cid]):
            if int(cid[1:]) % 5 == 0:
                lines.append("migrated off Zapier onto n8n")
        extra_lines_by_client[cid] = lines

    # --- pattern counters -----------------------------------------------------
    for cid in client_ids:
        for fact in facts_by_client[cid]:
            pres = fact.presentation
            if pres == "prose":
                counters["exact_version_prose"] += 1
            elif pres == "prose_v":
                counters["exact_version_prose_v"] += 1
            elif pres == "conflict":
                counters["conflicting_dates"] += 1
                counters["exact_version_prose"] += 1
            elif pres == "docker_tag":
                counters["docker_tag"] += 1
            elif pres == "approx":
                counters["approximate_version"] += 1
            elif pres in ("implied", "demo"):
                counters["unknown_implied"] += 1
            counters[f"hosting_{fact.hosting}"] += 1
            exp = fact.exposure
            uc = exp.get("user_count")
            if uc == 1:
                counters["exposure_one_user"] += 1
            elif isinstance(uc, int) and uc > 1:
                counters["exposure_multi_user"] += 1
            if exp.get("internet_exposed") is True:
                counters["exposure_public_webhook"] += 1
            elif exp.get("internet_exposed") is False:
                counters["exposure_behind_vpn"] += 1
            if exp.get("owner_setup_pending") is True:
                counters["exposure_owner_setup_pending"] += 1
            product_counts[fact.product] += 1
        counters["decoy"] += len(decoys_by_client[cid])

    # --- write files ------------------------------------------------------------
    out_path = Path(out_dir)
    if out_path.exists():
        for child in sorted(out_path.iterdir()):
            if child.is_dir():
                shutil.rmtree(child)
            else:
                child.unlink()
    out_path.mkdir(parents=True, exist_ok=True)

    ground_truth: dict[str, dict] = {}
    for cid in client_ids:
        info = meta[cid]
        facts = sorted(facts_by_client[cid], key=lambda x: x.product)
        docs = _build_docs(rng, cid, info, facts, extra_lines_by_client[cid])
        cdir = out_path / f"{cid}_{info['slug']}"
        cdir.mkdir(parents=True, exist_ok=True)
        for doc in docs:
            fname = f"{doc['date'].isoformat()}_{doc['kind']}.txt"
            (cdir / fname).write_text(doc["text"], encoding="utf-8")
        ground_truth[cid] = {
            "name": info["name"],
            "facts": [
                {
                    "product": fact.product,
                    "version": fact.version,
                    "version_kind": fact.version_kind,
                    "hosting": fact.hosting,
                    "host_label": fact.host_label,
                    "exposure": {
                        "internet_exposed": fact.exposure.get("internet_exposed"),
                        "user_count": fact.exposure.get("user_count"),
                        "owner_setup_pending": fact.exposure.get("owner_setup_pending"),
                    },
                }
                for fact in facts
            ],
            "decoys": list(decoys_by_client[cid]),
        }
    (out_path / "ground_truth.json").write_text(
        json.dumps(ground_truth, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return {
        "out_dir": str(out_path),
        "clients": len(client_ids),
        "patterns": dict(sorted(counters.items())),
        "products": dict(sorted(product_counts.items())),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate the synthetic Harbor & Pine agency.")
    parser.add_argument("--out-dir", default="data/agency")
    parser.add_argument("--seed", type=int, default=1712)
    args = parser.parse_args(argv)
    summary = generate(out_dir=args.out_dir, seed=args.seed)
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


