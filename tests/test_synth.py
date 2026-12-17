"""Tests for the deterministic synthetic agency generator (rollcall.synth)."""

from __future__ import annotations

import json
import re
from datetime import date
from pathlib import Path

import pytest

from rollcall.advisories import load_snapshot
from rollcall.catalog import PRODUCTS
from rollcall.synth import DEMO_HOSTS, PHRASE_BANKS, generate
from rollcall.versions import check, parse_version

REPO = Path(__file__).resolve().parents[1]
SNAPSHOT = REPO / "data" / "advisories-snapshot"

VALID_KINDS = {"notes", "email", "invoice", "compose", "chat"}
DOC_NAME_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})_(notes|email|invoice|compose|chat)\.txt$")
VERSION_TOKEN_RE = re.compile(r"\b\d+\.\d+\.\d+\b")
N8N_ADV_DATE = "2026-12-10"

REQUIRED_PATTERNS = [
    "exact_version_prose",
    "exact_version_prose_v",
    "docker_tag",
    "approximate_version",
    "unknown_implied",
    "conflicting_dates",
    "decoy",
    "hosting_ours",
    "hosting_client",
    "hosting_vendor_cloud",
    "exposure_one_user",
    "exposure_multi_user",
    "exposure_behind_vpn",
    "exposure_public_webhook",
    "exposure_owner_setup_pending",
]


@pytest.fixture(scope="module")
def agency(tmp_path_factory):
    out = tmp_path_factory.mktemp("agency")
    summary = generate(out_dir=out, seed=1712)
    gt = json.loads((out / "ground_truth.json").read_text(encoding="utf-8"))
    return out, summary, gt


def _client_dirs(out: Path) -> dict[str, Path]:
    return {p.name.split("_", 1)[0]: p for p in sorted(out.iterdir()) if p.is_dir()}


def _client_docs(client_dir: Path) -> list[Path]:
    return sorted(p for p in client_dir.iterdir() if p.suffix == ".txt")


def _client_text(client_dir: Path) -> str:
    return "\n".join(p.read_text(encoding="utf-8") for p in _client_docs(client_dir))


def _mentioned_products(text: str) -> set[str]:
    lower = text.lower()
    found = set()
    for key, product in PRODUCTS.items():
        names = {key, product.name, *product.aliases}
        if any(name.lower() in lower for name in names):
            found.add(key)
    return found


def test_deterministic(tmp_path):
    first, second = tmp_path / "a", tmp_path / "b"
    generate(out_dir=first, seed=1712)
    generate(out_dir=second, seed=1712)
    files_a = sorted(p.relative_to(first) for p in first.rglob("*") if p.is_file())
    files_b = sorted(p.relative_to(second) for p in second.rglob("*") if p.is_file())
    assert files_a == files_b
    assert files_a  # not empty
    for rel in files_a:
        assert (first / rel).read_bytes() == (second / rel).read_bytes()


def test_60_clients_and_docs(agency):
    out, summary, gt = agency
    dirs = _client_dirs(out)
    assert summary["clients"] == 60
    assert len(dirs) == 60
    assert sorted(gt) == [f"c{i:03d}" for i in range(1, 61)]
    assert sorted(dirs) == sorted(gt)

    kind_counts = {kind: 0 for kind in VALID_KINDS}
    for cid, cdir in sorted(dirs.items()):
        assert cdir.name.startswith(f"{cid}_")
        assert gt[cid]["name"]
        docs = _client_docs(cdir)
        assert 2 <= len(docs) <= 4, f"{cid} has {len(docs)} docs"
        for doc in docs:
            match = DOC_NAME_RE.match(doc.name)
            assert match, doc.name
            doc_date = date.fromisoformat(match.group(1))
            assert date(2026, 3, 1) <= doc_date <= date(2026, 12, 15)
            kind_counts[match.group(2)] += 1
            assert doc.read_text(encoding="utf-8").strip()
    # every document kind shows up plenty of times across the agency
    for kind, count in kind_counts.items():
        assert count >= 5, f"{kind} only appears {count} times"


def test_ground_truth_versions_appear_literally(agency):
    out, _summary, gt = agency
    dirs = _client_dirs(out)
    for cid, entry in sorted(gt.items()):
        text = _client_text(dirs[cid])
        for fact in entry["facts"]:
            if fact["version"] is not None:
                assert fact["version"] in text, f"{cid} {fact['product']} {fact['version']} not in docs"


def test_decoys_mentioned_but_not_in_facts(agency):
    out, _summary, gt = agency
    dirs = _client_dirs(out)
    decoy_total = 0
    for cid, entry in sorted(gt.items()):
        text = _client_text(dirs[cid])
        mentioned = _mentioned_products(text)
        fact_keys = {f["product"] for f in entry["facts"]}
        decoys = set(entry["decoys"])
        assert decoys.isdisjoint(fact_keys), f"{cid}: decoy also in facts"
        assert decoys <= mentioned, f"{cid}: decoy not mentioned in docs"
        assert mentioned - fact_keys == decoys, (
            f"{cid}: mentioned-not-in-facts {mentioned - fact_keys} != decoys {decoys}"
        )
        decoy_total += len(decoys)
    assert decoy_total >= 5


def test_messiness_pattern_counts(agency):
    _out, summary, _gt = agency
    patterns = summary["patterns"]
    for name in REQUIRED_PATTERNS:
        assert name in patterns, f"missing pattern counter {name}"
        assert patterns[name] >= 5, f"{name} only {patterns[name]}"


def test_product_mix(agency):
    _out, summary, gt = agency
    expected = {"n8n": 36, "flowise": 10, "directus": 8, "nocodb": 6, "budibase": 5, "langflow": 5}
    assert summary["products"] == expected

    counts = {key: 0 for key in expected}
    for entry in gt.values():
        assert 1 <= len(entry["facts"]) <= 3
        for fact in entry["facts"]:
            counts[fact["product"]] += 1
    assert counts == expected


def test_n8n_status_mix_against_snapshot(agency):
    _out, _summary, gt = agency
    advisories = [
        a for a in load_snapshot("n8n", dir=str(SNAPSHOT))
        if a.published_at.date().isoformat() == N8N_ADV_DATE
    ]
    assert len(advisories) == 8

    affected = patched = backport = unknown = cloud = 0
    fully_patched_versions: list[str] = []
    backport_versions: list[str] = []
    for entry in gt.values():
        n8n_facts = [f for f in entry["facts"] if f["product"] == "n8n"]
        if not n8n_facts:
            continue
        fact = n8n_facts[0]
        if fact["hosting"] == "vendor_cloud":
            cloud += 1
            assert fact["host_label"] == "n8n Cloud"
            continue
        if fact["version"] is None:
            unknown += 1
            continue
        results = {a.ghsa_id: check(fact["version"], a.ranges) for a in advisories}
        if any(r.vulnerable is True for r in results.values()):
            affected += 1
        if all(r.vulnerable is False for r in results.values()):
            patched += 1
            fully_patched_versions.append(fact["version"])
        hp6 = results["GHSA-2hp6-wg77-qcr7"]
        if hp6.vulnerable is False and "backport" in hp6.rule:
            backport += 1
            backport_versions.append(fact["version"])

    assert affected >= 12
    assert patched >= 3
    assert backport >= 3
    assert patched + backport >= 8
    assert unknown >= 10
    assert cloud == 3
    # at least three clients on 2.50.9 / 3.5.6 / 3.6.1 or newer
    assert sum(1 for v in fully_patched_versions if parse_version(v) >= parse_version("2.50.9")) >= 3
    assert {"2.41.5", "1.123.90"} & set(backport_versions)


def test_versions_exist_for_their_products(agency):
    _out, _summary, gt = agency
    snapshot_cache = {}
    for cid, entry in sorted(gt.items()):
        for fact in entry["facts"]:
            version = fact["version"]
            if version is None:
                continue
            parsed = parse_version(version)
            assert parsed is not None and not parsed.partial, f"{cid}: bad version {version}"
            product = fact["product"]
            if product not in snapshot_cache:
                snapshot_cache[product] = load_snapshot(product, dir=str(SNAPSHOT))
            advisories = snapshot_cache[product]
            assert advisories
            results = [check(version, a.ranges) for a in advisories]
            assert any(r.rule != "unparseable" for r in results), f"{cid}: {product} {version}"


def test_conflicting_dates_newest_doc_wins(agency):
    out, _summary, gt = agency
    dirs = _client_dirs(out)
    conflict_clients = 0
    for cid, entry in sorted(gt.items()):
        n8n = [f for f in entry["facts"] if f["product"] == "n8n"]
        if not n8n or n8n[0]["version"] is None:
            continue
        version = n8n[0]["version"]
        docs = []
        for doc in _client_docs(dirs[cid]):
            doc_date = date.fromisoformat(doc.name[:10])
            docs.append((doc_date, doc.read_text(encoding="utf-8")))
        docs.sort()
        mentioning = [(d, text) for d, text in docs if VERSION_TOKEN_RE.search(text)]
        if not mentioning:
            continue
        newest_date, newest_text = mentioning[-1]
        assert version in newest_text, f"{cid}: newest versioned doc lacks ground truth {version}"
        older_versions = {
            tok
            for d, text in mentioning
            if d < newest_date
            for tok in VERSION_TOKEN_RE.findall(text)
        }
        if older_versions and version not in older_versions:
            conflict_clients += 1
    assert conflict_clients >= 5


def test_special_demo_clients(agency):
    out, _summary, gt = agency
    dirs = _client_dirs(out)
    for cid, host in DEMO_HOSTS.items():
        entry = gt[cid]
        assert len(entry["facts"]) == 1
        fact = entry["facts"][0]
        assert fact["product"] == "n8n"
        assert fact["version"] is None
        assert fact["version_kind"] == "unknown"
        assert fact["hosting"] == "ours"
        assert fact["host_label"] == host
        cdir = dirs[cid]
        text = _client_text(cdir)
        assert host in text
        assert not VERSION_TOKEN_RE.search(text), f"{cid} contains a version string"
        assert "n8nio/n8n:" not in text
        # no n8n docker tag or prose version anywhere in these folders
        for doc in _client_docs(cdir):
            body = doc.read_text(encoding="utf-8")
            assert not re.search(r"n8n[:\s]+v?\d+\.\d+", body, re.IGNORECASE)

    # c058: owner setup never finished (in the notes)
    c058_notes = [p for p in _client_docs(dirs["c058"]) if p.name.endswith("_notes.txt")]
    assert c058_notes
    notes_text = c058_notes[0].read_text(encoding="utf-8").lower()
    assert "owner setup" in notes_text and "never finished" in notes_text
    assert gt["c058"]["facts"][0]["exposure"]["owner_setup_pending"] is True

    # c059: exactly one user
    fact59 = gt["c059"]["facts"][0]
    assert fact59["exposure"]["user_count"] == 1
    assert "only Priya logs in" in _client_text(dirs["c059"])

    # c060: four users
    fact60 = gt["c060"]["facts"][0]
    assert fact60["exposure"]["user_count"] == 4
    assert "4 people edit" in _client_text(dirs["c060"])


# --- natural, unambiguous documents -----------------------------------------


def _sentences(text: str) -> list[str]:
    return [s.strip() for s in re.split(r"\n+|(?<=[.!?])\s+", text) if s.strip()]


def _aliases(product_key: str) -> set[str]:
    product = PRODUCTS[product_key]
    return {product_key.lower(), product.name.lower(), *(a.lower() for a in product.aliases)}


def test_every_fact_sentence_names_its_product_and_version(agency):
    out, _summary, gt = agency
    dirs = _client_dirs(out)
    for cid, entry in sorted(gt.items()):
        sentences = _sentences(_client_text(dirs[cid]))
        for fact in entry["facts"]:
            aliases = _aliases(fact["product"])
            version = fact["version"]
            matching = [
                s for s in sentences
                if any(a in s.lower() for a in aliases)
                and (version is None or version in s)
            ]
            assert matching, (
                f"{cid} {fact['product']} version={version}: no sentence names the product"
                + (" and its version" if version else "")
            )


def test_every_fact_hosting_and_exposure_sentence_names_its_product(agency):
    out, _summary, gt = agency
    dirs = _client_dirs(out)
    for cid, entry in sorted(gt.items()):
        sentences = _sentences(_client_text(dirs[cid]))
        for fact in entry["facts"]:
            aliases = _aliases(fact["product"])
            labelled = [s for s in sentences if any(a in s.lower() for a in aliases)]

            def has(predicate) -> bool:
                return any(predicate(s.lower()) for s in labelled)

            assert has(lambda s: (fact["host_label"] or "").lower() in s), (
                f"{cid} {fact['product']}: host label {fact['host_label']} not in a product sentence"
            )
            exp = fact["exposure"]
            if exp["owner_setup_pending"]:
                assert has(lambda s: "owner setup" in s), f"{cid} {fact['product']}: owner setup ambiguous"
            if exp["internet_exposed"] is True:
                assert has(lambda s: "public" in s or "internet" in s), (
                    f"{cid} {fact['product']}: public exposure ambiguous"
                )
            elif exp["internet_exposed"] is False:
                assert has(lambda s: "vpn" in s), f"{cid} {fact['product']}: VPN exposure ambiguous"
            if exp["user_count"] == 1:
                assert has(lambda s: "logs in" in s), f"{cid} {fact['product']}: one-user exposure ambiguous"
            elif isinstance(exp["user_count"], int) and exp["user_count"] > 1:
                needle = f"{exp['user_count']} people edit"
                assert has(lambda s: needle in s), f"{cid} {fact['product']}: multi-user exposure ambiguous"


def test_no_bare_short_product_template_lines(agency):
    out, _summary, _gt = agency
    dirs = _client_dirs(out)
    all_aliases = sorted({a for key in PRODUCTS for a in _aliases(key)})
    for cid, cdir in sorted(dirs.items()):
        for doc in _client_docs(cdir):
            if "_compose." in doc.name:
                continue  # compose syntax (image:, env vars) is not prose
            for raw in doc.read_text(encoding="utf-8").splitlines():
                line = re.sub(r"^\s*[-*>]\s*", "", raw)
                line = re.sub(r"^\[\d{2}:\d{2}\]\s*\w+:\s*", "", line).strip()
                low = line.lower()
                if not any(alias in low for alias in all_aliases):
                    continue
                words = re.findall(r"\b\w+\b", line)
                assert len(words) >= 6, (
                    f"{cid}/{doc.name}: bare robotic product line ({len(words)} words): {raw!r}"
                )


def test_phrase_banks_are_varied_and_name_the_product():
    required = [
        "version", "docker_tag", "approximate", "implied",
        "hosting_ours", "hosting_client", "hosting_vendor_cloud",
        "exposure_one_user", "exposure_multi_user", "exposure_public",
        "exposure_vpn", "exposure_owner_setup", "decoy",
    ]
    for bank in required:
        templates = PHRASE_BANKS[bank]
        assert len(set(templates)) >= 8, f"{bank} has only {len(set(templates))} phrasings"
        for template in templates:
            assert "{disp}" in template or "{decoy}" in template, (
                f"{bank} template does not name its product: {template!r}"
            )


def test_some_docs_are_pure_noise(agency):
    out, _summary, _gt = agency
    pure = 0
    for _cid, cdir in _client_dirs(out).items():
        for doc in _client_docs(cdir):
            if not _mentioned_products(doc.read_text(encoding="utf-8")):
                pure += 1
    assert pure >= 5, f"only {pure} pure-noise documents"
