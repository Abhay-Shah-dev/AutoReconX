"""Port scanning: prefers nmap, falls back to a Python socket scanner."""
from __future__ import annotations

import re
import shutil
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

# Common service hints for fallback scanner
COMMON_SERVICES: dict[int, str] = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    80: "http", 110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios-ssn",
    143: "imap", 161: "snmp", 389: "ldap", 443: "https", 445: "microsoft-ds",
    465: "smtps", 587: "submission", 631: "ipp", 636: "ldaps", 873: "rsync",
    993: "imaps", 995: "pop3s", 1433: "ms-sql", 1521: "oracle", 1723: "pptp",
    2049: "nfs", 2082: "cpanel", 2083: "cpanel-ssl", 2375: "docker",
    2376: "docker-tls", 3000: "http-alt", 3306: "mysql", 3389: "ms-wbt-server",
    5000: "http-alt", 5432: "postgresql", 5601: "kibana", 5672: "amqp",
    5900: "vnc", 5985: "winrm", 6379: "redis", 7001: "weblogic",
    8000: "http-alt", 8008: "http-alt", 8080: "http-proxy", 8081: "http-alt",
    8443: "https-alt", 8888: "http-alt", 9000: "http-alt", 9090: "http-alt",
    9200: "elasticsearch", 9300: "elasticsearch", 11211: "memcached",
    27017: "mongodb", 5984: "couchdb",
}

DEFAULT_FALLBACK_PORTS = sorted(COMMON_SERVICES.keys())


def _nmap_available() -> bool:
    return shutil.which("nmap") is not None


def _scan_with_nmap(target: str, top: int = 1000, timeout: int = 180) -> dict[str, Any]:
    cmd = ["nmap", "-Pn", "-T4", "--top-ports", str(top), "-sV", target]
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, check=False
        )
    except subprocess.TimeoutExpired:
        return {"scanner": "nmap", "open": [], "error": "nmap timed out"}
    except FileNotFoundError:
        return {"scanner": "nmap", "open": [], "error": "nmap not installed"}

    open_ports: list[dict[str, Any]] = []
    line_re = re.compile(
        r"^(\d+)/(tcp|udp)\s+open\s+(\S+)(?:\s+(.*))?$", re.IGNORECASE
    )
    for line in proc.stdout.splitlines():
        m = line_re.match(line.strip())
        if m:
            open_ports.append({
                "port": int(m.group(1)),
                "proto": m.group(2),
                "service": m.group(3),
                "version": (m.group(4) or "").strip(),
            })

    return {"scanner": "nmap", "open": open_ports, "error": None}


def _scan_one(host: str, port: int, timeout: float) -> dict[str, Any] | None:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            if s.connect_ex((host, port)) == 0:
                return {
                    "port": port,
                    "proto": "tcp",
                    "service": COMMON_SERVICES.get(port, ""),
                    "version": "",
                }
    except Exception:
        return None
    return None


def _scan_with_sockets(target: str, ports: list[int], threads: int = 100,
                       timeout: float = 1.0,
                       progress_cb=None) -> dict[str, Any]:
    open_ports: list[dict[str, Any]] = []
    try:
        host = socket.gethostbyname(target)
    except Exception as e:
        return {"scanner": "socket", "open": [], "error": f"DNS failure: {e}"}

    with ThreadPoolExecutor(max_workers=threads) as ex:
        futures = {ex.submit(_scan_one, host, p, timeout): p for p in ports}
        for fut in as_completed(futures):
            res = fut.result()
            if res:
                open_ports.append(res)
            if progress_cb:
                progress_cb(1)

    open_ports.sort(key=lambda x: x["port"])
    return {"scanner": "socket", "open": open_ports, "error": None}


def scan(target: str, *, prefer_nmap: bool = True, top: int = 1000,
         threads: int = 100, timeout: float = 1.0,
         progress_cb=None) -> dict[str, Any]:
    """Scan ports on `target`. Uses nmap if available, otherwise Python sockets.

    If nmap runs but finds zero open ports (common when SYN scans are blocked
    by the local network), automatically retry with the TCP-connect socket
    scanner so the user still gets useful results.
    """
    if prefer_nmap and _nmap_available():
        result = _scan_with_nmap(target, top=top)
        if result.get("open"):
            return result
        # nmap found nothing or errored — try the connect() fallback too.
        fallback = _scan_with_sockets(
            target, DEFAULT_FALLBACK_PORTS, threads=threads,
            timeout=timeout, progress_cb=progress_cb,
        )
        if fallback.get("open"):
            fallback["scanner"] = "nmap+socket-fallback"
            return fallback
        # Prefer nmap's reported error/empty result if both came up empty.
        return result if not result.get("error") else fallback

    return _scan_with_sockets(
        target, DEFAULT_FALLBACK_PORTS, threads=threads,
        timeout=timeout, progress_cb=progress_cb,
    )

