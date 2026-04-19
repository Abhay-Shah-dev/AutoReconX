"""Rule-based CMS detection."""
from __future__ import annotations

from typing import Any

import requests

UA = "AutoReconX/1.0"

RULES: list[tuple[str, list[str]]] = [
    ("WordPress", ["wp-content", "wp-includes", "/wp-json/"]),
    ("Joomla", ["/administrator/", "Joomla!", "/components/com_"]),
    ("Drupal", ["/sites/default/", "Drupal.settings", "X-Generator: Drupal"]),
    ("Magento", ["/skin/frontend/", "Mage.Cookies", "Magento"]),
    ("Shopify", ["cdn.shopify.com", "Shopify.theme"]),
    ("Ghost", ["ghost.io", "content=\"Ghost"]),
    ("Wix", ["X-Wix-Request-Id", "static.wixstatic.com"]),
    ("Squarespace", ["static1.squarespace.com", "Squarespace"]),
]


def detect(domain: str, url_response: dict[str, Any] | None = None,
           timeout: int = 10) -> dict[str, str]:
    body = ""
    headers_blob = ""

    if url_response and url_response.get("ok"):
        body = url_response.get("body", "") or ""
        headers_blob = "\n".join(f"{k}: {v}" for k, v in
                                 (url_response.get("headers") or {}).items())
    else:
        for scheme in ("https", "http"):
            try:
                r = requests.get(f"{scheme}://{domain}", timeout=timeout,
                                 headers={"User-Agent": UA}, verify=False,
                                 allow_redirects=True)
                body = r.text or ""
                headers_blob = "\n".join(f"{k}: {v}" for k, v in r.headers.items())
                break
            except Exception:
                continue

    haystack = f"{headers_blob}\n{body}"

    for name, signatures in RULES:
        for sig in signatures:
            if sig.lower() in haystack.lower():
                return {"name": name, "evidence": sig}

    generator = ""
    for line in headers_blob.splitlines():
        if line.lower().startswith("x-generator:"):
            generator = line.split(":", 1)[1].strip()
            break
    if generator:
        return {"name": generator, "evidence": "X-Generator header"}

    return {"name": "Unknown", "evidence": ""}
