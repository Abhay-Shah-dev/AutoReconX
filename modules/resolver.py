"""DNS resolution helpers."""
from __future__ import annotations

import socket
from typing import Any


def resolve(domain: str) -> dict[str, Any]:
    """Resolve a domain to one or more IPv4 addresses."""
    try:
        infos = socket.getaddrinfo(domain, None)
        ips = sorted({info[4][0] for info in infos if ":" not in info[4][0]})
        if not ips:
            ips = sorted({info[4][0] for info in infos})
        return {"domain": domain, "ips": ips, "error": None}
    except socket.gaierror as e:
        return {"domain": domain, "ips": [], "error": f"DNS error: {e}"}
    except Exception as e:  # pragma: no cover
        return {"domain": domain, "ips": [], "error": f"Unexpected: {e}"}
