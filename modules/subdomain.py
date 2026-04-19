"""Subdomain enumeration: Sublist3r if available, else multithreaded brute-force."""
from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

DEFAULT_WORDLIST = [
    "www", "mail", "ftp", "webmail", "smtp", "pop", "pop3", "imap", "ns1", "ns2",
    "ns3", "dns", "dns1", "dns2", "admin", "administrator", "blog", "dev",
    "developer", "staging", "stage", "test", "testing", "qa", "uat", "preprod",
    "beta", "alpha", "demo", "sandbox", "api", "api1", "api2", "apiv1", "apiv2",
    "app", "apps", "mobile", "m", "static", "cdn", "img", "images", "media",
    "assets", "files", "download", "downloads", "upload", "uploads", "secure",
    "vpn", "remote", "portal", "intranet", "extranet", "internal", "external",
    "shop", "store", "cart", "checkout", "pay", "payment", "billing", "support",
    "help", "helpdesk", "kb", "wiki", "docs", "doc", "status", "stats",
    "analytics", "metrics", "monitor", "monitoring", "grafana", "kibana",
    "jenkins", "git", "gitlab", "svn", "ci", "cd", "build", "deploy", "jira",
    "confluence", "redmine", "bug", "bugs", "tracker", "auth", "sso", "login",
    "register", "account", "accounts", "user", "users", "my", "me", "client",
    "customer", "partner", "partners", "vendor", "owa", "exchange", "mx",
    "mx1", "mx2", "mta", "relay", "smtp1", "smtp2", "ldap", "radius", "ftp2",
    "sftp", "ssh", "vps", "host", "host1", "host2", "server", "server1",
    "node1", "node2", "db", "db1", "db2", "database", "mysql", "postgres",
    "redis", "mongo", "es", "elastic", "search", "old", "new", "v1", "v2",
    "legacy", "static1", "static2", "static3", "cdn1", "cdn2", "edge",
]


def _resolve(name: str) -> str | None:
    try:
        socket.gethostbyname(name)
        return name
    except Exception:
        return None


def _bruteforce(domain: str, wordlist: list[str], threads: int = 50,
                progress_cb=None) -> list[str]:
    found: list[str] = []
    candidates = [f"{w}.{domain}" for w in wordlist]
    with ThreadPoolExecutor(max_workers=threads) as ex:
        futures = {ex.submit(_resolve, c): c for c in candidates}
        for fut in as_completed(futures):
            res = fut.result()
            if res:
                found.append(res)
            if progress_cb:
                progress_cb(1)
    return sorted(set(found))


def _try_sublist3r(domain: str) -> list[str] | None:
    try:
        import sublist3r  # type: ignore
    except Exception:
        return None
    try:
        subs = sublist3r.main(
            domain, 40, savefile=None, ports=None, silent=True,
            verbose=False, enable_bruteforce=False, engines=None,
        )
        return sorted({s.strip().lower() for s in (subs or []) if s.strip()})
    except Exception:
        return None


def enumerate_subdomains(domain: str, *, threads: int = 50,
                         wordlist: list[str] | None = None,
                         use_sublist3r: bool = True,
                         progress_cb=None) -> dict[str, Any]:
    if use_sublist3r:
        subs = _try_sublist3r(domain)
        if subs is not None:
            return {"source": "sublist3r", "found": subs, "error": None}

    wl = wordlist or DEFAULT_WORDLIST
    found = _bruteforce(domain, wl, threads=threads, progress_cb=progress_cb)
    return {"source": "wordlist-bruteforce", "found": found, "error": None}
