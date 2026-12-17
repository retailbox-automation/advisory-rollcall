"""The tracked products (key, display name, aliases, repo, packages)."""

import re

from .models import Product

PRODUCTS: dict[str, Product] = {
    "n8n": Product(
        key="n8n",
        name="n8n",
        aliases=["n8n", "n8n.io", "n8nio/n8n"],
        repo="n8n-io/n8n",
        packages=["n8n", "n8nio/n8n"],
    ),
    "flowise": Product(
        key="flowise",
        name="Flowise",
        aliases=["flowise", "flowiseai"],
        repo="FlowiseAI/Flowise",
        packages=["flowise"],
    ),
    "directus": Product(
        key="directus",
        name="Directus",
        aliases=["directus"],
        repo="directus/directus",
        packages=["directus", "@directus/api"],
    ),
    "nocodb": Product(
        key="nocodb",
        name="NocoDB",
        aliases=["nocodb", "noco db"],
        repo="nocodb/nocodb",
        packages=["nocodb"],
    ),
    "budibase": Product(
        key="budibase",
        name="Budibase",
        aliases=["budibase"],
        repo="Budibase/budibase",
        packages=["@budibase/server", "budibase/budibase"],
    ),
    "langflow": Product(
        key="langflow",
        name="Langflow",
        aliases=["langflow"],
        repo="langflow-ai/langflow",
        packages=["langflow"],
    ),
}


def get(key: str) -> Product | None:
    """Return the Product for a catalog key, or None if unknown."""
    return PRODUCTS.get(key)


def _normalize(text: str) -> str:
    """Lowercase, strip and collapse internal whitespace so 'Noco  DB' == 'noco db'."""
    return re.sub(r"\s+", " ", text.strip().lower())


def product_for_alias(text: str) -> str | None:
    """Case-insensitive alias match: return the catalog key for a product mention, else None."""
    if not text:
        return None
    needle = _normalize(text)
    for product in PRODUCTS.values():
        candidates = [product.key, product.name, *product.aliases]
        if any(_normalize(c) == needle for c in candidates):
            return product.key
    return None
