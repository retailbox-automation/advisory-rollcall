from rollcall.catalog import PRODUCTS, get, product_for_alias


def test_six_products_with_repos_and_packages():
    assert set(PRODUCTS) == {"n8n", "flowise", "directus", "nocodb", "budibase", "langflow"}
    assert PRODUCTS["n8n"].repo == "n8n-io/n8n"
    assert PRODUCTS["n8n"].packages == ["n8n", "n8nio/n8n"]
    assert PRODUCTS["budibase"].packages == ["@budibase/server", "budibase/budibase"]


def test_get():
    assert get("n8n").name == "n8n"
    assert get("nope") is None


def test_alias_case_insensitive():
    assert product_for_alias("n8n") == "n8n"
    assert product_for_alias("N8N") == "n8n"
    assert product_for_alias("FlowiseAI") == "flowise"
    assert product_for_alias("Noco  DB") == "nocodb"
    assert product_for_alias("n8nio/n8n") == "n8n"


def test_alias_unknown():
    assert product_for_alias("zapier") is None
    assert product_for_alias("") is None
    assert product_for_alias("some n8n instance") is None  # exact match only
