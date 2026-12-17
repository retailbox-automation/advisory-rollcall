"""Stack extraction + evidence verification tests — offline only (inline fictional docs, FakeNexus)."""

from datetime import date

from rollcall.extract import (
    build_messages,
    extract_client,
    fuzzy_alias_in,
    normalise,
    resolve_conflicts,
    verify,
)
from rollcall.models import Client, Doc, Evidence, StackFact
from rollcall.nexus import FakeNexus

NOTES_OCT = (
    "Brightline Dental — meeting notes 2026-10-01\n"
    "They asked about Flowise but we went with n8n.\n"
    "We installed n8n on our Hetzner box. Only Dana logs in.\n"
    "Dana said: \"it's been solid so far\".\n"
)
EMAIL_NOV = (
    "From: ops\n"
    "We bumped their n8n to v2.41.5 on Tuesday.\n"
    "The public webhook URL is live. 4 people edit workflows.\n"
)
COMPOSE_SEP = (
    "services:\n"
    "  n8n:\n"
    "    image: n8nio/n8n:2.38.1\n"
    "    # behind their VPN\n"
)
CHAT_NOV = "Quick chat: n8n is on 2.49.7 now after the upgrade. We never finished the owner setup.\n"


def make_client() -> Client:
    return Client(
        client_id="c001",
        name="Brightline Dental",
        docs=[
            Doc(doc_id="2026-10-01_notes.txt", date=date(2026, 10, 1), kind="notes", text=NOTES_OCT),
            Doc(doc_id="2026-11-20_email.txt", date=date(2026, 11, 20), kind="email", text=EMAIL_NOV),
            Doc(doc_id="2026-09-15_compose.txt", date=date(2026, 9, 15), kind="compose", text=COMPOSE_SEP),
            Doc(doc_id="2026-11-25_chat.txt", date=date(2026, 11, 25), kind="chat", text=CHAT_NOV),
        ],
    )


def fact_dict(**overrides):
    base = {
        "product": "n8n",
        "version": "2.41.5",
        "version_kind": "exact",
        "hosting": "ours",
        "host_label": "our Hetzner box",
        "exposure": {"internet_exposed": True, "user_count": None, "owner_setup_pending": None},
        "evidence": [{"doc_id": "2026-11-20_email.txt", "quote": "We bumped their n8n to v2.41.5 on Tuesday."}],
    }
    base.update(overrides)
    return base


# --- normalise -----------------------------------------------------------------------


def test_normalise_lowercases_collapses_whitespace_and_strips_quotes():
    assert normalise("  We   Bumped\n their `n8n`  ") == "we bumped their n8n"
    assert normalise('"n8nio/n8n:2.38.1"') == "n8nio/n8n:2.38.1"
    assert normalise("don’t") == "dont"
    assert normalise("") == ""


# --- build_messages ------------------------------------------------------------------


def test_build_messages_has_doc_blocks_catalog_and_rules():
    client = make_client()
    messages = build_messages(client)
    assert [m["role"] for m in messages] == ["system", "user"]
    system, user = messages[0]["content"], messages[1]["content"]

    assert "=== DOC 2026-10-01_notes.txt (2026-10-01) ===" in user
    assert "=== DOC 2026-11-20_email.txt (2026-11-20) ===" in user
    assert "=== DOC 2026-09-15_compose.txt (2026-09-15) ===" in user
    assert "image: n8nio/n8n:2.38.1" in user
    for key in ("n8n", "flowise", "directus", "nocodb", "budibase", "langflow"):
        assert key in user
    assert "n8nio/n8n" in user  # alias listed
    assert "noco db" in user  # alias listed
    assert '"facts"' in user
    # Rules: only catalog products, ignore decoys, newest wins, verbatim quote, exposure only when stated.
    assert "catalog" in system.lower()
    assert "decoy" in system.lower()
    assert "newest" in system.lower()
    assert "verbatim" in system.lower()
    assert "exposure" in system.lower()


def test_build_messages_has_hard_case_rules():
    system = build_messages(make_client())[0]["content"]
    assert "misspelled" in system.lower()
    assert "n8m" in system and "Flowwise" in system
    assert "our Hetzner box" in system and "our Zeabur project" in system
    assert "our Railway project" in system
    for label in ("n8n Cloud", "Directus Cloud", "NocoDB Cloud", "Budibase Cloud",
                  "FlowiseAI Cloud", "DataStax Langflow"):
        assert label in system
    assert "client's own machines" in system
    assert "Planned/future versions" in system and "rolled-back" in system


# --- verify: happy paths --------------------------------------------------------------


def test_verified_fact_with_exact_version():
    client = make_client()
    fact = verify(fact_dict(), client)
    assert fact.verified is True
    assert fact.rejected_reason is None
    assert fact.client_id == "c001"
    assert fact.product == "n8n"
    assert fact.version == "2.41.5"
    assert fact.version_kind == "exact"
    assert fact.hosting == "ours"
    assert fact.host_label == "our Hetzner box"
    assert fact.exposure.internet_exposed is True
    assert fact.exposure.user_count is None
    assert fact.evidence[0].quote == "We bumped their n8n to v2.41.5 on Tuesday."


def test_quote_matching_is_case_whitespace_and_quote_normalised():
    client = make_client()
    fact = verify(
        fact_dict(
            version=None,
            version_kind="unknown",
            evidence=[
                {
                    "doc_id": "2026-10-01_notes.txt",
                    "quote": "we installed N8N on our hetzner box.  only dana logs in.",
                }
            ],
        ),
        client,
    )
    assert fact.verified is True
    assert fact.version is None
    assert fact.version_kind == "unknown"


def test_version_with_leading_v_and_exposure_parsing():
    client = make_client()
    fact = verify(
        fact_dict(
            version="v2.49.7",
            evidence=[
                {
                    "doc_id": "2026-11-25_chat.txt",
                    "quote": "n8n is on 2.49.7 now after the upgrade. We never finished the owner setup.",
                }
            ],
            exposure={"internet_exposed": None, "user_count": "1", "owner_setup_pending": True},
        ),
        client,
    )
    assert fact.verified is True
    assert fact.version == "2.49.7"
    assert fact.version_kind == "exact"
    assert fact.exposure.user_count == 1
    assert fact.exposure.owner_setup_pending is True
    assert fact.exposure.internet_exposed is None


def test_misspelled_product_name_verifies_with_evidence_note():
    text = "Their n8m instance is on 2.41.5 and the nightly sync runs clean.\n"
    client = Client(
        client_id="h099",
        name="Hard Co",
        docs=[Doc(doc_id="2026-11-01_notes.txt", date=date(2026, 11, 1), kind="notes", text=text)],
    )
    fact = verify(
        {
            "product": "n8n",
            "version": "2.41.5",
            "version_kind": "exact",
            "hosting": "ours",
            "host_label": None,
            "evidence": [
                {
                    "doc_id": "2026-11-01_notes.txt",
                    "quote": "Their n8m instance is on 2.41.5 and the nightly sync runs clean.",
                }
            ],
        },
        client,
    )
    assert fact.verified is True
    assert fact.version == "2.41.5"
    assert fact.evidence[0].note == "product name misspelled in source"


def test_fuzzy_alias_in_matches_misspellings_only():
    assert fuzzy_alias_in("Their n8m instance is on 2.38.1", ["n8n"]) is True
    assert fuzzy_alias_in("Flowwise runs here", ["flowise"]) is True
    assert fuzzy_alias_in("Direktus is on 12.7.0", ["directus"]) is True
    assert fuzzy_alias_in("N8N is on 2.41.5", ["n8n"]) is True
    assert fuzzy_alias_in("nan is a word", ["n8n"]) is False
    assert fuzzy_alias_in("The Directory page", ["directus"]) is False
    assert fuzzy_alias_in("Flow is fine", ["flowise"]) is False
    assert fuzzy_alias_in("budget spreadsheet", ["budibase"]) is False


# --- verify: rejections --------------------------------------------------------------


def test_quote_not_in_doc_is_rejected():
    client = make_client()
    fact = verify(
        fact_dict(
            evidence=[
                {
                    "doc_id": "2026-11-20_email.txt",
                    "quote": "We upgraded n8n to version 2.41.5 last week.",
                }
            ]
        ),
        client,
    )
    assert fact.verified is False
    assert fact.rejected_reason == "product not in evidence"


def test_quote_in_wrong_doc_is_rejected():
    client = make_client()
    fact = verify(
        fact_dict(
            evidence=[
                {
                    "doc_id": "2026-10-01_notes.txt",
                    "quote": "We bumped their n8n to v2.41.5 on Tuesday.",
                }
            ]
        ),
        client,
    )
    assert fact.verified is False
    assert fact.rejected_reason == "product not in evidence"


def test_quote_about_another_product_is_rejected():
    client = make_client()
    fact = verify(
        fact_dict(
            product="flowise",
            version=None,
            version_kind="unknown",
            evidence=[
                {
                    "doc_id": "2026-10-01_notes.txt",
                    "quote": "They asked about Flowise but we went with n8n.",
                }
            ],
        ),
        client,
    )
    # The quote is verbatim and mentions Flowise, so it verifies; the decoy is the prompt's job to skip.
    assert fact.verified is True
    assert fact.product == "flowise"

    # But a quote that never mentions the product is rejected.
    rejected = verify(
        fact_dict(
            product="flowise",
            version=None,
            version_kind="unknown",
            evidence=[
                {
                    "doc_id": "2026-11-20_email.txt",
                    "quote": "We bumped their n8n to v2.41.5 on Tuesday.",
                }
            ],
        ),
        client,
    )
    assert rejected.verified is False
    assert rejected.rejected_reason == "product not in evidence"


def test_version_not_in_evidence_drops_version_and_keeps_fact():
    client = make_client()
    fact = verify(
        fact_dict(
            version="9.9.9",
            version_kind="exact",
            evidence=[
                {
                    "doc_id": "2026-11-20_email.txt",
                    "quote": "We bumped their n8n to v2.41.5 on Tuesday.",
                }
            ],
        ),
        client,
    )
    assert fact.product == "n8n"
    assert fact.version is None
    assert fact.version_kind == "unknown"
    assert fact.rejected_reason == "version not in evidence"
    assert fact.verified is True


def test_version_substring_is_not_enough():
    client = make_client()
    # "2.41" is not literally written in the doc (only "2.41.5" is).
    fact = verify(
        fact_dict(
            version="2.41",
            evidence=[
                {
                    "doc_id": "2026-11-20_email.txt",
                    "quote": "We bumped their n8n to v2.41.5 on Tuesday.",
                }
            ],
        ),
        client,
    )
    assert fact.version is None
    assert fact.rejected_reason == "version not in evidence"


def test_unknown_product_is_rejected():
    client = make_client()
    fact = verify(
        fact_dict(
            product="Zapier",
            version=None,
            version_kind="unknown",
            evidence=[
                {"doc_id": "2026-11-25_chat.txt", "quote": "We never finished the owner setup."}
            ],
        ),
        client,
    )
    assert fact.verified is False
    assert fact.rejected_reason == "unknown product"


# --- alias mapping -------------------------------------------------------------------


def test_docker_tag_alias_quote_maps_to_n8n_and_version():
    client = make_client()
    fact = verify(
        fact_dict(
            product="N8N",
            version="2.38.1",
            version_kind="docker_tag",
            hosting="client",
            evidence=[{"doc_id": "2026-09-15_compose.txt", "quote": "image: n8nio/n8n:2.38.1"}],
        ),
        client,
    )
    assert fact.verified is True
    assert fact.product == "n8n"
    assert fact.version == "2.38.1"
    assert fact.version_kind == "docker_tag"
    assert fact.hosting == "client"

    # Product given as an alias string and version given as a docker ref are normalised too.
    alias_fact = verify(
        fact_dict(
            product="n8nio/n8n",
            version="n8nio/n8n:2.38.1",
            version_kind="docker_tag",
            evidence=[{"doc_id": "2026-09-15_compose.txt", "quote": "image: n8nio/n8n:2.38.1"}],
        ),
        client,
    )
    assert alias_fact.product == "n8n"
    assert alias_fact.version == "2.38.1"
    assert alias_fact.verified is True


def test_decorated_product_name_maps_to_catalog_key():
    client = make_client()
    fact = verify(
        fact_dict(
            product="n8n (self-hosted)",
            version="2.41.5",
        ),
        client,
    )
    assert fact.product == "n8n"
    assert fact.verified is True


# --- conflicts -----------------------------------------------------------------------


def test_resolve_conflicts_newest_evidence_doc_wins():
    client = make_client()
    older = verify(
        fact_dict(
            version="2.38.1",
            version_kind="docker_tag",
            evidence=[{"doc_id": "2026-09-15_compose.txt", "quote": "image: n8nio/n8n:2.38.1"}],
        ),
        client,
    )
    newest = verify(
        fact_dict(
            version="2.49.7",
            evidence=[
                {
                    "doc_id": "2026-11-25_chat.txt",
                    "quote": "n8n is on 2.49.7 now after the upgrade.",
                }
            ],
        ),
        client,
    )
    middle = verify(fact_dict(), client)  # 2026-11-20

    for order in ([older, middle, newest], [newest, older, middle], [middle, newest, older]):
        resolved = resolve_conflicts(order)
        assert len(resolved) == 1
        assert resolved[0].version == "2.49.7"
        assert resolved[0].evidence[0].doc_id == "2026-11-25_chat.txt"


def test_resolve_conflicts_keeps_other_products_and_rejected_rows():
    client = make_client()
    n8n = verify(fact_dict(), client)
    n8n_old = verify(
        fact_dict(
            version="2.38.1",
            version_kind="docker_tag",
            evidence=[{"doc_id": "2026-09-15_compose.txt", "quote": "image: n8nio/n8n:2.38.1"}],
        ),
        client,
    )
    rejected = verify(fact_dict(product="zapier", version=None, version_kind="unknown"), client)
    flowise = verify(
        fact_dict(
            product="flowise",
            version=None,
            version_kind="unknown",
            evidence=[
                {
                    "doc_id": "2026-10-01_notes.txt",
                    "quote": "They asked about Flowise but we went with n8n.",
                }
            ],
        ),
        client,
    )
    resolved = resolve_conflicts([n8n_old, rejected, flowise, n8n])
    assert [f.product for f in resolved] == ["zapier", "flowise", "n8n"]
    assert resolved[-1].version == "2.41.5"
    assert resolved[0].verified is False


# --- extract_client with FakeNexus ---------------------------------------------------


async def test_extract_client_sets_client_id_and_served_model_and_keeps_rejections():
    client = make_client()
    payload = {
        "facts": [
            fact_dict(),  # verified n8n 2.41.5 (2026-11-20)
            fact_dict(
                version="2.38.1",
                version_kind="docker_tag",
                evidence=[{"doc_id": "2026-09-15_compose.txt", "quote": "image: n8nio/n8n:2.38.1"}],
            ),  # older conflict → dropped
            fact_dict(product="Zapier", version=None, version_kind="unknown"),  # unknown product
            fact_dict(
                product="n8n",
                version="9.9.9",
                evidence=[
                    {"doc_id": "2026-11-20_email.txt", "quote": "We bumped their n8n to v2.41.5 on Tuesday."}
                ],
            ),  # version dropped, older/duplicate
            fact_dict(
                product="flowise",
                version=None,
                version_kind="unknown",
                evidence=[
                    {
                        "doc_id": "2026-10-01_notes.txt",
                        "quote": "They asked about Flowise but we went with n8n.",
                    }
                ],
            ),
        ]
    }
    fake = FakeNexus({"extract": payload})
    facts = await extract_client(client, fake, run_id="run-42")

    assert all(f.client_id == "c001" for f in facts)
    assert all(f.served_model == "fake" for f in facts)

    n8n_facts = [f for f in facts if f.product == "n8n" and f.verified]
    assert len(n8n_facts) == 1
    assert n8n_facts[0].version == "2.41.5"

    rejected = [f for f in facts if not f.verified]
    assert len(rejected) == 1
    assert rejected[0].product == "Zapier"
    assert rejected[0].rejected_reason == "unknown product"

    assert any(f.product == "flowise" for f in facts)

    request = fake.requests[0]
    assert request["purpose"] == "extract"
    assert request["client_id"] == "c001"
    assert request["session_id"] == "run-42"
    assert request["run_id"] == "run-42"
    assert request["end_user_id"].startswith("client-")
    assert "Brightline" not in request["end_user_id"]
    assert len(fake.calls) == 1
    assert fake.calls[0].served_model == "fake"
    assert fake.calls[0].status == "ok"


async def test_extract_client_accepts_empty_or_malformed_facts():
    client = make_client()
    fake = FakeNexus({"extract": [{"facts": None}, {"facts": ["not a dict", 42]}, {"facts": []}]})
    assert await extract_client(client, fake) == []
    assert await extract_client(client, fake) == []
    assert await extract_client(client, fake) == []


def test_verify_accepts_stackfact_input():
    client = make_client()
    existing = StackFact(
        client_id="ignored",
        product="n8n",
        version="2.41.5",
        version_kind="exact",
        hosting="ours",
        evidence=[Evidence(doc_id="2026-11-20_email.txt", quote="We bumped their n8n to v2.41.5 on Tuesday.")],
    )
    verified = verify(existing, client)
    assert verified.verified is True
    assert verified.client_id == "c001"
    assert verified.version == "2.41.5"
