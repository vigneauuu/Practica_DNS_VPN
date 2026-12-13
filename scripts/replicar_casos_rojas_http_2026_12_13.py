#!/usr/bin/env python3
"""Comprobación en capa HTTP/HTTPS y TLS de las 9 URL educativas de Rojas et al. (2025).

Se ejecuta con Python del sistema (librería `requests`, igual que dnstest.py) sobre
conectividad residencial abierta SIN filtro PDNS parental, comparando:
1) Llamada idéntica a test_http_access(url) de dnstest.py: requests.get(url, timeout=6)
   con User-Agent por defecto de python-requests (2 rondas).
2) Una solicitud HTTPS GET simple con cabecera User-Agent de navegador estándar (timeout=12)
   para observar código HTTP, cabeceras de servidor/WAF y título HTML sin eludir desafíos.
3) Verificación directa de certificado TLS (sujeto/emisor/SAN/vigencia) en puerto 443.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import socket
import ssl
import time
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "results" / "replica-rojas-2026-12-13"
OUT_DIR.mkdir(parents=True, exist_ok=True)

URLS = [
    ("https://www.columbia.edu", "www.columbia.edu", "rojas_edu_blocked", True),
    ("https://www.uchicago.edu", "www.uchicago.edu", "rojas_edu_blocked", True),
    ("https://www.berkeley.edu", "www.berkeley.edu", "rojas_edu_blocked", False),
    ("https://ethz.ch/en.html", "ethz.ch", "rojas_edu_blocked", False),
    ("https://www.futurelearn.com", "www.futurelearn.com", "rojas_edu_blocked", False),
    ("https://alison.com", "alison.com", "rojas_edu_blocked", False),
    ("https://www.noaa.gov", "www.noaa.gov", "rojas_edu_blocked", False),
    ("https://www.jstor.org", "www.jstor.org", "rojas_edu_blocked", False),
    ("https://www.loc.gov", "www.loc.gov", "rojas_edu_blocked", False),
    # 3 sample EDU_SITES that were OK in Rojas's CSV + example.com
    ("https://www.harvard.edu", "www.harvard.edu", "rojas_edu_ok_muestra", False),
    ("https://www.mit.edu", "www.mit.edu", "rojas_edu_ok_muestra", False),
    ("https://www.stanford.edu", "www.stanford.edu", "rojas_edu_ok_muestra", False),
    ("https://example.com", "example.com", "control_positivo", False),
]

BROWSER_HEADERS = {
    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}

WAF_HEADER_KEYS = (
    "server", "via", "cf-ray", "cf-mitigated", "x-akamai-transformed",
    "x-sucuri-id", "x-cdn", "x-cache", "x-pantheon-styx-hostname",
    "x-served-by", "x-datadome", "x-px-blocked", "x-amz-cf-id", "location",
)


def utcnow() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def extract_title(html: str) -> str | None:
    m = re.search(r"<title[^>]*>(.*?)</title>", html[:100000], re.I | re.S)
    if not m:
        return None
    return re.sub(r"\s+", " ", m.group(1)).strip()[:160]


def rojas_label(status_code: int | None, err: str | None) -> str:
    if err is not None or status_code is None:
        return "Blocked or Timeout"
    if status_code < 400:
        return "OK"
    return f"Blocked (HTTP {status_code})"


def check_tls_cert(host: str) -> dict:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, 443), timeout=8) as sock:
            peer_ip = sock.getpeername()[0]
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                subj = dict(x[0] for x in cert.get("subject", ()))
                issuer = dict(x[0] for x in cert.get("issuer", ()))
                sans = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
                return {
                    "ok": True,
                    "peer_ip": peer_ip,
                    "tls_version": ssock.version(),
                    "subject_cn": subj.get("commonName"),
                    "subject_org": subj.get("organizationName"),
                    "issuer_org": issuer.get("organizationName"),
                    "not_after": cert.get("notAfter"),
                    "san_sample": sans[:8],
                    "san_count": len(sans),
                }
    except Exception as exc:
        return {"ok": False, "error": type(exc).__name__, "detail": str(exc)[:200]}


def probe_http(url: str, *, headers: dict | None, timeout: float) -> dict:
    t0 = time.monotonic()
    rec = {"utc": utcnow(), "url": url, "timeout_s": timeout, "custom_headers": bool(headers)}
    try:
        r = requests.get(url, headers=headers, timeout=timeout)
        elapsed_ms = round((time.monotonic() - t0) * 1000, 1)
        hdrs = {k: r.headers.get(k) for k in WAF_HEADER_KEYS if r.headers.get(k)}
        rec.update(
            status_code=r.status_code,
            final_url=r.url,
            redirect_chain=[h.status_code for h in r.history],
            elapsed_ms=elapsed_ms,
            content_type=r.headers.get("content-type"),
            headers_subset=hdrs,
            title=extract_title(r.text),
            error=None,
            rojas_dnstest_label=rojas_label(r.status_code, None),
        )
    except requests.exceptions.RequestException as exc:
        elapsed_ms = round((time.monotonic() - t0) * 1000, 1)
        rec.update(
            status_code=None,
            final_url=None,
            redirect_chain=[],
            elapsed_ms=elapsed_ms,
            content_type=None,
            headers_subset={},
            title=None,
            error=type(exc).__name__,
            error_detail=str(exc)[:240],
            rojas_dnstest_label=rojas_label(None, type(exc).__name__),
        )
    return rec


def main():
    started = utcnow()
    print(f"[{started}] Comprobando capa HTTP/HTTPS (requests {requests.__version__}) y TLS sobre enlace abierto sin filtro...")
    results = []
    for url, host, group, named in URLS:
        print(f"  -> {url}")
        tls_info = check_tls_cert(host)
        r_default_1 = probe_http(url, headers=None, timeout=6)
        time.sleep(0.5)
        r_default_2 = probe_http(url, headers=None, timeout=6)
        time.sleep(0.5)
        r_browser = probe_http(url, headers=BROWSER_HEADERS, timeout=12)
        entry = {
            "url": url,
            "domain": host,
            "group": group,
            "named_in_paper": named,
            "tls": tls_info,
            "rojas_exact_r1": r_default_1,
            "rojas_exact_r2": r_default_2,
            "browser_ua_check": r_browser,
        }
        results.append(entry)
        print(
            f"     Rojas-R1: {r_default_1['rojas_dnstest_label']:22s} ({r_default_1['elapsed_ms']}ms) | "
            f"Rojas-R2: {r_default_2['rojas_dnstest_label']:22s} | "
            f"BrowserUA: HTTP {r_browser['status_code']} ({r_browser['error']}) | "
            f"Title: {r_browser['title']} | TLS CN={tls_info.get('subject_cn')} Org={tls_info.get('subject_org')}"
        )

    out_path = OUT_DIR / "http_tls_replica_2026_12_13.json"
    payload = {
        "started_utc": started,
        "finished_utc": utcnow(),
        "requests_version": requests.__version__,
        "dns_context": "Conexión residencial abierta (ISP AS265675, sin filtro PDNS parental activo)",
        "results": results,
    }
    out_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"\nGuardado en {out_path} (SHA-256: {hashlib.sha256(out_path.read_bytes()).hexdigest()})")


if __name__ == "__main__":
    main()
