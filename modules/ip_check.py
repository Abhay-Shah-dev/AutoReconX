"""URL vs direct-IP accessibility comparison + server fingerprinting."""
from __future__ import annotations

import hashlib
import re
from typing import Any

import requests
from requests.exceptions import RequestException

UA = "AutoReconX/1.0 (+https://example.invalid)"


def _hash_body(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()


def _title(text: str) -> str:
    m = re.search(r"<title[^>]*>(.*?)</title>", text, re.IGNORECASE | re.DOTALL)
    return m.group(1).strip()[:200] if m else ""


def _fetch(url: str, host_header: str | None = None, timeout: int = 10,
           verify: bool = False) -> dict[str, Any]:
    headers = {"User-Agent": UA}
    if host_header:
        headers["Host"] = host_header
    try:
        r = requests.get(url, headers=headers, timeout=timeout, verify=verify,
                         allow_redirects=True)
        return {
            "ok": True,
            "status": r.status_code,
            "headers": dict(r.headers),
            "body": r.text or "",
            "final_url": r.url,
        }
    except RequestException as e:
        return {"ok": False, "error": str(e)}


def check_accessibility(domain: str, ip: str | None, timeout: int = 10) -> dict[str, Any]:
    """Compare fetching by domain vs by IP (with Host header)."""
    url_resp = _fetch(f"https://{domain}", timeout=timeout)
    if not url_resp["ok"]:
        url_resp = _fetch(f"http://{domain}", timeout=timeout)

    ip_resp: dict[str, Any] = {"ok": False, "error": "no IP"}
    if ip:
        ip_resp = _fetch(f"http://{ip}", host_header=domain, timeout=timeout)
        if not ip_resp["ok"]:
            ip_resp = _fetch(f"https://{ip}", host_header=domain, timeout=timeout)

    same = "n/a"
    accessible_via_ip = False
    if url_resp.get("ok") and ip_resp.get("ok"):
        same_hash = _hash_body(url_resp["body"]) == _hash_body(ip_resp["body"])
        same_title = _title(url_resp["body"]) == _title(ip_resp["body"])
        same = "yes" if (same_hash or same_title) else "no"
        accessible_via_ip = ip_resp.get("status", 0) < 500 and (same_hash or same_title)

    verdict = "Accessible via IP" if accessible_via_ip else "Not accessible via IP"

    return {
        "url_status": url_resp.get("status") if url_resp.get("ok") else url_resp.get("error"),
        "ip_status": ip_resp.get("status") if ip_resp.get("ok") else ip_resp.get("error"),
        "same_content": same,
        "accessible_via_ip": accessible_via_ip,
        "verdict": verdict,
        "_url_response": url_resp,  # internal, used by other modules
        "_ip_response": ip_resp,
    }


def detect_server(url_response: dict[str, Any]) -> dict[str, str]:
    if not url_response or not url_response.get("ok"):
        return {"server": "Unknown", "powered_by": "Unknown"}
    headers = {k.lower(): v for k, v in (url_response.get("headers") or {}).items()}
    return {
        "server": headers.get("server", "Unknown"),
        "powered_by": headers.get("x-powered-by", "Unknown"),
    }
