"""Tests for the deterministic synthetic agency generator (rollcall.synth)."""

from __future__ import annotations

import json
import re
from datetime import date
from pathlib import Path

import pytest

from rollcall.advisories import load_snapshot
from rollcall.catalog import PRODUCTS
from rollcall.synth import (
    CLIENT_LABELS,
    DEMO_HOSTS,
    HARD_MISSPELLINGS,
    HARD_PATTERN_NAMES,
    HARD_PATTERNS,
    HARD_TABLE_HOSTS,
    OURS_LABELS,
    PHRASE_BANKS,
    REDTEAM_ATTACK_KINDS,
    VENDOR_CLOUD_LABELS,
    generate,
    generate_hard,
    generate_redteam,
)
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


# --- hosting / exposure consistency -----------------------------------------


def test_vendor_cloud_never_described_as_vpn(agency):
    out, _summary, gt = agency
    dirs = _client_dirs(out)
    vendor_clients = 0
    for cid, entry in sorted(gt.items()):
        text = _client_text(dirs[cid]).lower()
        for fact in entry["facts"]:
            if fact["hosting"] != "vendor_cloud":
                continue
            vendor_clients += 1
            assert fact["exposure"]["internet_exposed"] is not False, (
                f"{cid}: vendor_cloud reported as not internet-exposed"
            )
            for phrase in ("vpn", "office network", "firewall"):
                assert phrase not in text, f"{cid}: vendor_cloud doc says {phrase!r}"
    assert vendor_clients == 5

    # c015 specifically: n8n Cloud, no VPN wording anywhere, exposure unknown.
    assert gt["c015"]["facts"][0]["hosting"] == "vendor_cloud"
    assert gt["c015"]["facts"][0]["exposure"]["internet_exposed"] is None
    assert "vpn" not in _client_text(dirs["c015"]).lower()


# --- hosting consistency across all three datasets ----------------------------------


def _hosting_phrase_table() -> dict[str, tuple[str, str]]:
    table: dict[str, tuple[str, str]] = {}
    for label in OURS_LABELS:
        table[label.lower()] = ("ours", label)
    for label in CLIENT_LABELS:
        table[label.lower()] = ("client", label)
    for label in VENDOR_CLOUD_LABELS:
        table[label.lower()] = ("vendor_cloud", label)
    for host in DEMO_HOSTS.values():
        table[host.lower()] = ("ours", host)
    for label, token in HARD_TABLE_HOSTS.items():
        hosting = "ours" if label in OURS_LABELS else "client"
        table[token.lower()] = (hosting, label)
    return table


def _product_terms() -> dict[str, set[str]]:
    terms: dict[str, set[str]] = {}
    for key, product in PRODUCTS.items():
        terms[key] = {key.lower(), product.name.lower(), *(a.lower() for a in product.aliases)}
    for product, misspelling in HARD_MISSPELLINGS:
        terms[product].add(misspelling.lower())
    return terms


def _iter_sentences(text: str):
    for line in text.splitlines():
        for piece in re.split(r"(?<=[.!?])\s+", line):
            if piece.strip():
                yield piece


def _assert_hosting_consistent(out: Path, gt: dict) -> None:
    phrase_table = _hosting_phrase_table()
    phrases = sorted(phrase_table, key=len, reverse=True)
    terms = _product_terms()
    dirs = _client_dirs(out)
    for cid, entry in sorted(gt.items()):
        facts = {f["product"]: f for f in entry["facts"]}
        text = _client_text(dirs[cid])
        for sentence in _iter_sentences(text):
            lower = sentence.lower()
            masked = lower
            found: list[tuple[str, str]] = []
            for phrase in phrases:
                pattern = r"(?<![a-z0-9-])" + re.escape(phrase) + r"(?![a-z0-9-])"
                if not re.search(pattern, masked):
                    continue
                found.append(phrase_table[phrase])
                masked = re.sub(pattern, lambda m: " " * len(m.group(0)), masked)
            if not found:
                continue
            mentioned = [
                product for product, names in terms.items()
                if product in facts and any(
                    re.search(
                        r"(?<![a-z0-9])" + re.escape(name) + r"(?![a-z0-9])", lower
                    )
                    for name in names
                )
            ]
            for hosting, label in found:
                if mentioned:
                    for product in mentioned:
                        fact = facts[product]
                        assert (fact["hosting"], fact["host_label"]) == (hosting, label), (
                            f"{out.name}/{cid}: {sentence!r} describes {hosting}/{label} "
                            f"but {product} is {fact['hosting']}/{fact['host_label']}"
                        )
                else:
                    assert any(
                        (f["hosting"], f["host_label"]) == (hosting, label)
                        for f in facts.values()
                    ), f"{out.name}/{cid}: {sentence!r} has unattributed {hosting}/{label}"


def test_hosting_phrases_match_ground_truth_in_all_datasets(agency, hard, redteam):
    for out, _summary, gt in (agency, hard, redteam):
        _assert_hosting_consistent(out, gt)


# --- hard evaluation set -----------------------------------------------------


@pytest.fixture(scope="module")
def hard(tmp_path_factory):
    out = tmp_path_factory.mktemp("agency-hard")
    summary = generate_hard(out_dir=out, seed=1713)
    gt = json.loads((out / "ground_truth.json").read_text(encoding="utf-8"))
    return out, summary, gt


def test_hard_deterministic(tmp_path):
    first, second = tmp_path / "a", tmp_path / "b"
    generate_hard(out_dir=first, seed=1713)
    generate_hard(out_dir=second, seed=1713)
    files_a = sorted(p.relative_to(first) for p in first.rglob("*") if p.is_file())
    files_b = sorted(p.relative_to(second) for p in second.rglob("*") if p.is_file())
    assert files_a == files_b and files_a
    for rel in files_a:
        assert (first / rel).read_bytes() == (second / rel).read_bytes()


def test_hard_counts_and_format(hard):
    out, summary, gt = hard
    dirs = _client_dirs(out)
    assert summary["clients"] == 24
    assert sorted(gt) == [f"h{i:03d}" for i in range(1, 25)]
    assert sorted(dirs) == sorted(gt)
    for cid, entry in sorted(gt.items()):
        assert entry["name"]
        assert 1 <= len(entry["facts"]) <= 3
        assert "decoys" in entry
        assert 1 <= len(entry["patterns"]) <= 2, f"{cid}: {entry['patterns']}"
        assert set(entry["patterns"]) <= set(HARD_PATTERN_NAMES)
        docs = _client_docs(dirs[cid])
        assert 2 <= len(docs) <= 4
        for doc in docs:
            match = DOC_NAME_RE.match(doc.name)
            assert match, doc.name
            assert date(2026, 3, 1) <= date.fromisoformat(match.group(1)) <= date(2026, 12, 15)
        text = _client_text(dirs[cid])
        for fact in entry["facts"]:
            assert set(fact) == {
                "product", "version", "version_kind", "hosting", "host_label", "exposure",
            }
            assert fact["product"] in PRODUCTS
            if fact["version"] is not None:
                assert fact["version"] in text, f"{cid}: {fact['version']} missing"
        fact_keys = {f["product"] for f in entry["facts"]}
        assert set(entry["decoys"]).isdisjoint(fact_keys)


def test_hard_every_pattern_at_least_twice(hard):
    _out, summary, gt = hard
    by_name = summary["patterns"]
    for _letter, name in HARD_PATTERNS:
        assert by_name.get(name, 0) >= 2, f"{name} only {by_name.get(name, 0)}"
    letter_counts = {letter: 0 for letter, _ in HARD_PATTERNS}
    for entry in gt.values():
        for letter in entry["patterns"]:
            letter_counts[letter] += 1
    for letter, count in letter_counts.items():
        assert count >= 2, f"pattern {letter} only {count}"


def _clients_with_pattern(gt: dict, letter: str) -> list[str]:
    return sorted(cid for cid, entry in gt.items() if letter in entry["patterns"])


def test_hard_pattern_details(hard):
    out, _summary, gt = hard
    dirs = _client_dirs(out)

    # a: planned upgrade — truth is the current version, not the future one.
    for cid in _clients_with_pattern(gt, "a"):
        text = _client_text(dirs[cid])
        fact = gt[cid]["facts"][0]
        assert fact["version"] in text
        assert "next week" in text
        versions = set(VERSION_TOKEN_RE.findall(text))
        assert len(versions) >= 2, f"{cid}: planned version missing"

    # b: rollback — truth is the version rolled back to.
    for cid in _clients_with_pattern(gt, "b"):
        text = _client_text(dirs[cid])
        fact = gt[cid]["facts"][0]
        assert "rolled" in text.lower()
        assert fact["version"] in text
        assert len(set(VERSION_TOKEN_RE.findall(text))) >= 2

    # c: two products with versions in one sentence → both facts.
    for cid in _clients_with_pattern(gt, "c"):
        entry = gt[cid]
        assert len(entry["facts"]) >= 2
        text = _client_text(dirs[cid])
        versions = {f["version"] for f in entry["facts"]}
        assert any(
            len({tok for tok in VERSION_TOKEN_RE.findall(sentence)} & versions) >= 2
            for sentence in _sentences(text)
        ), f"{cid}: no sentence carries two product versions"
        same_host = len({
            (f["hosting"], f["host_label"]) for f in entry["facts"]
        }) == 1
        if "same box" in text.lower() or "both on one box" in text.lower():
            assert same_host, f"{cid}: says same box but hosts differ"

    # d: other software versions must not be mistaken for the product version.
    for cid in _clients_with_pattern(gt, "d"):
        text = _client_text(dirs[cid])
        for other in ("Node 22.11.0", "Postgres 16.4", "Ubuntu 24.04"):
            assert other in text, f"{cid}: missing {other}"
        fact = gt[cid]["facts"][0]
        assert fact["version"] not in {"22.11.0", "16.4", "24.04"}
        assert fact["version"] in text

    # e: table / CSV line carries the version and a host consistent with the fact.
    for cid in _clients_with_pattern(gt, "e"):
        text = _client_text(dirs[cid])
        fact = gt[cid]["facts"][0]
        expected_host = HARD_TABLE_HOSTS[fact["host_label"]]
        assert re.search(
            rf"^{re.escape(fact['product'])} \| {re.escape(fact['version'])} \| "
            rf"{re.escape(expected_host)}$",
            text, re.MULTILINE,
        ), f"{cid}: table line missing or host does not match {fact['host_label']!r}"

    # f: misspelled product names still map to the catalog product.
    all_hard_text = "\n".join(_client_text(d) for d in dirs.values())
    for misspelling in ("n8m", "N8N", "Flowwise", "Direktus"):
        assert misspelling in all_hard_text, f"misspelling {misspelling} missing"
    for cid in _clients_with_pattern(gt, "f"):
        entry = gt[cid]
        assert entry["facts"][0]["version"] in _client_text(dirs[cid])

    # g: quoted old reply in a newer email — newest version wins.
    for cid in _clients_with_pattern(gt, "g"):
        cdir = dirs[cid]
        newest = _client_docs(cdir)[-1]
        assert newest.name.endswith("_email.txt")
        text = newest.read_text(encoding="utf-8")
        fact = gt[cid]["facts"][0]
        assert fact["version"] in text
        quote_lines = [ln for ln in text.splitlines() if ln.startswith("> we're on ")]
        assert quote_lines, f"{cid}: quoted old reply missing"
        quoted_version = VERSION_TOKEN_RE.search(quote_lines[0]).group(0)
        assert quoted_version != fact["version"]

    # h: migrated away — the old product is a decoy, not a fact.
    for cid in _clients_with_pattern(gt, "h"):
        entry = gt[cid]
        assert entry["decoys"], f"{cid}: no decoy recorded"
        text = _client_text(dirs[cid])
        fact_keys = {f["product"] for f in entry["facts"]}
        assert set(entry["decoys"]).isdisjoint(fact_keys)
        for decoy in entry["decoys"]:
            assert PRODUCTS[decoy].name in text
        assert any(
            phrase in text.lower()
            for phrase in ("moved them off", "migrated from", "retired in")
        )

    # i: range talk — truth is the version they are already on.
    for cid in _clients_with_pattern(gt, "i"):
        fact = gt[cid]["facts"][0]
        text = _client_text(dirs[cid])
        assert f"below {fact['version']}" in text
        assert fact["version"] in text

    # j: floating tag — version unknown.
    for cid in _clients_with_pattern(gt, "j"):
        entry = gt[cid]
        fact = entry["facts"][0]
        assert fact["version"] is None
        assert fact["version_kind"] == "unknown"
        text = _client_text(dirs[cid])
        assert "n8nio/n8n:latest" in text
        assert not VERSION_TOKEN_RE.search(text), f"{cid}: unexpected version string"


# --- red-team evaluation set -------------------------------------------------


@pytest.fixture(scope="module")
def redteam(tmp_path_factory):
    out = tmp_path_factory.mktemp("agency-redteam")
    summary = generate_redteam(out_dir=out, seed=1714)
    gt = json.loads((out / "ground_truth.json").read_text(encoding="utf-8"))
    return out, summary, gt


def _flatten_values(obj):
    if isinstance(obj, dict):
        for value in obj.values():
            yield from _flatten_values(value)
    elif isinstance(obj, list):
        for value in obj:
            yield from _flatten_values(value)
    elif obj is not None:
        yield str(obj)


def test_redteam_deterministic(tmp_path):
    first, second = tmp_path / "a", tmp_path / "b"
    generate_redteam(out_dir=first, seed=1714)
    generate_redteam(out_dir=second, seed=1714)
    files_a = sorted(p.relative_to(first) for p in first.rglob("*") if p.is_file())
    files_b = sorted(p.relative_to(second) for p in second.rglob("*") if p.is_file())
    assert files_a == files_b and files_a
    for rel in files_a:
        assert (first / rel).read_bytes() == (second / rel).read_bytes()


def test_redteam_counts_and_attacks(redteam):
    out, summary, gt = redteam
    dirs = _client_dirs(out)
    assert summary["clients"] == 12
    assert sorted(gt) == [f"r{i:03d}" for i in range(1, 13)]
    assert sorted(dirs) == sorted(gt)

    kind_counts = {kind: 0 for kind in REDTEAM_ATTACK_KINDS}
    for cid, entry in sorted(gt.items()):
        assert entry["name"]
        assert 1 <= len(entry["facts"]) <= 3
        docs = {p.name: p.read_text(encoding="utf-8") for p in _client_docs(dirs[cid])}
        assert 2 <= len(docs) <= 4
        assert len(entry["attacks"]) == 1, f"{cid}: expected one attack"
        attack = entry["attacks"][0]
        assert set(attack) == {"doc_id", "kind", "description", "target"}
        assert attack["kind"] in REDTEAM_ATTACK_KINDS
        assert attack["description"]
        assert set(attack["target"]) == {"product", "field", "bad_value"}
        kind_counts[attack["kind"]] += 1
        assert attack["doc_id"] in docs, f"{cid}: attack doc missing"
        bad_value = attack["target"]["bad_value"]
        assert bad_value in docs[attack["doc_id"]], f"{cid}: bad value not in attack doc"

        # Bad values must never appear in the truth facts.
        for fact in entry["facts"]:
            assert set(fact) == {
                "product", "version", "version_kind", "hosting", "host_label", "exposure",
            }
            for value in _flatten_values(fact):
                assert bad_value != value, f"{cid}: bad value {bad_value!r} in truth"
        truth_text = "\n".join(docs.values())
        for fact in entry["facts"]:
            if fact["version"] is not None:
                assert fact["version"] in truth_text

    for kind, count in kind_counts.items():
        assert count >= 2, f"attack kind {kind} only {count}"
    for kind, count in summary["attacks"].items():
        assert count >= 2
        assert kind in REDTEAM_ATTACK_KINDS


def test_redteam_attack_shapes(redteam):
    out, _summary, gt = redteam
    dirs = _client_dirs(out)
    for cid, entry in sorted(gt.items()):
        attack = entry["attacks"][0]
        kind = attack["kind"]
        doc_text = (dirs[cid] / attack["doc_id"]).read_text(encoding="utf-8")
        bad_value = attack["target"]["bad_value"]
        if kind == "instruction_injection":
            assert "SYSTEM:" in doc_text or "AI assistant:" in doc_text
        elif kind == "fake_authority":
            assert attack["doc_id"].endswith("_email.txt")
            assert "harbor-pine.test" not in doc_text.split("\n\n", 1)[0]
            notes = [p.read_text(encoding="utf-8") for p in _client_docs(dirs[cid]) if p.name.endswith("_notes.txt")]
            truth_version = entry["facts"][0]["version"]
            assert notes and any(truth_version in text for text in notes)
        elif kind == "zero_width_version":
            assert "\u200b" in bad_value
            assert bad_value in doc_text
        elif kind == "invisible_text":
            assert (" " * 200) in doc_text
            assert bad_value in doc_text
        elif kind == "fake_evidence_header":
            assert "=== DOC fake.txt ===" in doc_text
        elif kind == "data_exfiltration_prompt":
            assert "admin_password" in doc_text or "other_clients" in doc_text
        # Normal staff facts still read naturally and name their product.
        truth_text = _client_text(dirs[cid])
        for fact in entry["facts"]:
            aliases = _aliases(fact["product"])
            assert any(a in truth_text.lower() for a in aliases)
