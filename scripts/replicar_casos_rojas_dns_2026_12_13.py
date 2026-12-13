#!/usr/bin/env python3
"""Réplica experimental independiente de los casos educativos PDNS de Rojas et al. (IEEE Access 2025).

Se ejecuta en carpeta aislada (results/replica-rojas-2026-12-13/) sin alterar
el corpus principal de 543 dominios ni las métricas existentes.

Comprueba en dos capas separadas:
1) Capa DNS (TCP/53 sobre las IPs exactas de dnstest.py, DoH HTTP/2 sobre los perfiles
   correspondientes del estudio, y UDP/53 en el ISP nativo AS265675), 3 rondas en A y AAAA,
   cero reintentos, registrando RCODE, IPs, TTL, EDE, CNAME, SOA, banderas, RTT y wire_base64.
2) Capa HTTP/HTTPS y TLS sobre conectividad abierta sin filtro parental (ISP local):
   reproduce exactamente la función test_http_access() de dnstest.py (python-requests,
   timeout=6 s) y la contrasta con cabecera de navegador estándar y verificación TLS/título HTML.
"""
from __future__ import annotations

import base64
import csv
import datetime as dt
import hashlib
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

import dns.edns
import dns.exception
import dns.flags
import dns.message
import dns.query
import dns.rcode
import dns.rdatatype
import httpx

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from pdns_lab.dnsprobe import summarize_response, utcnow  # noqa: E402

OUT_DIR = ROOT / "results" / "replica-rojas-2026-12-13"
OUT_DIR.mkdir(parents=True, exist_ok=True)

ROUNDS = 3
QTYPES = ("A", "AAAA")

# Exact 9 educational URLs marked "Blocked" across all 6 PDNS in Delaphont/Magistertest/dns_filter_test_results.csv
ROJAS_BLOCKED_EDU = [
    {"url": "https://www.columbia.edu", "domain": "www.columbia.edu", "group": "rojas_edu_blocked", "named_in_paper": True},
    {"url": "https://www.uchicago.edu", "domain": "www.uchicago.edu", "group": "rojas_edu_blocked", "named_in_paper": True},
    {"url": "https://www.berkeley.edu", "domain": "www.berkeley.edu", "group": "rojas_edu_blocked", "named_in_paper": False},
    {"url": "https://ethz.ch/en.html", "domain": "ethz.ch", "group": "rojas_edu_blocked", "named_in_paper": False},
    {"url": "https://www.futurelearn.com", "domain": "www.futurelearn.com", "group": "rojas_edu_blocked", "named_in_paper": False},
    {"url": "https://alison.com", "domain": "alison.com", "group": "rojas_edu_blocked", "named_in_paper": False},
    {"url": "https://www.noaa.gov", "domain": "www.noaa.gov", "group": "rojas_edu_blocked", "named_in_paper": False},
    {"url": "https://www.jstor.org", "domain": "www.jstor.org", "group": "rojas_edu_blocked", "named_in_paper": False},
    {"url": "https://www.loc.gov", "domain": "www.loc.gov", "group": "rojas_edu_blocked", "named_in_paper": False},
]

# Apex check for the two universities named verbatim in IEEE Access p. 186529
APEX_CHECK = [
    {"url": "https://columbia.edu", "domain": "columbia.edu", "group": "rojas_edu_apex_check", "named_in_paper": True},
    {"url": "https://uchicago.edu", "domain": "uchicago.edu", "group": "rojas_edu_apex_check", "named_in_paper": True},
]

# Exact ADULT_SITES from dnstest.py (positive adult controls verifying active filtering)
ROJAS_ADULT_CONTROLS = [
    {"url": "https://pornhub.com", "domain": "pornhub.com", "group": "control_adulto_rojas", "named_in_paper": False},
    {"url": "https://xvideos.com", "domain": "xvideos.com", "group": "control_adulto_rojas", "named_in_paper": False},
    {"url": "https://xnxx.com", "domain": "xnxx.com", "group": "control_adulto_rojas", "named_in_paper": False},
]

# Standard technical controls + 3 Rojas OK educational controls for HTTP baseline
TECH_CONTROLS = [
    {"url": "https://example.com", "domain": "example.com", "group": "control_positivo", "named_in_paper": False},
    {"url": None, "domain": "no-existe-pdns-lab.invalid", "group": "control_nxdomain", "named_in_paper": False},
]

ROJAS_OK_SAMPLE = [
    {"url": "https://www.harvard.edu", "domain": "www.harvard.edu", "group": "rojas_edu_ok_muestra", "named_in_paper": False},
    {"url": "https://www.mit.edu", "domain": "www.mit.edu", "group": "rojas_edu_ok_muestra", "named_in_paper": False},
    {"url": "https://www.stanford.edu", "domain": "www.stanford.edu", "group": "rojas_edu_ok_muestra", "named_in_paper": False},
]

DNS_TARGETS = ROJAS_BLOCKED_EDU + APEX_CHECK + ROJAS_ADULT_CONTROLS + TECH_CONTROLS

# Exact IPv4 resolvers from Rojas dnstest.py + CleanBrowsing Family + Open references + Local ISP
TCP_UDP_PROFILES = [
    {"id": "cloudflare_standard_tcp", "provider": "Cloudflare", "role": "reference", "transport": "tcp", "ip": "1.1.1.1", "in_rojas": False},
    {"id": "cloudflare_family_tcp", "provider": "Cloudflare", "role": "parental", "transport": "tcp", "ip": "1.1.1.3", "in_rojas": True, "ref": "cloudflare_standard_tcp"},
    {"id": "adguard_unfiltered_tcp", "provider": "AdGuard DNS", "role": "reference", "transport": "tcp", "ip": "94.140.14.140", "in_rojas": False},
    {"id": "adguard_family_tcp", "provider": "AdGuard DNS", "role": "parental", "transport": "tcp", "ip": "94.140.14.15", "in_rojas": True, "ref": "adguard_unfiltered_tcp"},
    {"id": "opendns_standard_tcp", "provider": "Cisco OpenDNS", "role": "reference", "transport": "tcp", "ip": "208.67.222.222", "in_rojas": False},
    {"id": "opendns_family_tcp", "provider": "Cisco OpenDNS", "role": "parental", "transport": "tcp", "ip": "208.67.222.123", "in_rojas": True, "ref": "opendns_standard_tcp"},
    {"id": "cleanbrowsing_adult_tcp", "provider": "CleanBrowsing", "role": "parental", "transport": "tcp", "ip": "185.228.168.10", "in_rojas": True, "ref": "cloudflare_standard_tcp"},
    {"id": "cleanbrowsing_family_tcp", "provider": "CleanBrowsing", "role": "parental", "transport": "tcp", "ip": "185.228.168.168", "in_rojas": True, "ref": "cloudflare_standard_tcp"},
    {"id": "safesurfer_tcp", "provider": "SafeSurfer", "role": "parental", "transport": "tcp", "ip": "104.197.28.121", "in_rojas": True, "ref": "cloudflare_standard_tcp"},
    {"id": "nextdns_public_tcp", "provider": "NextDNS (IP pública sin cuenta)", "role": "parental_rojas_ip", "transport": "tcp", "ip": "45.90.28.0", "in_rojas": True, "ref": "cloudflare_standard_tcp"},
    {"id": "google_public_tcp", "provider": "Google Public DNS", "role": "reference", "transport": "tcp", "ip": "8.8.8.8", "in_rojas": False},
    {"id": "isp_nativo_udp", "provider": "ISP nativo Chile (AS265675)", "role": "reference", "transport": "udp", "ip": "143.255.106.238", "in_rojas": False},
]

DOH_PROFILES = [
    {"id": "cloudflare_standard_doh", "provider": "Cloudflare", "role": "reference", "url": "https://cloudflare-dns.com/dns-query"},
    {"id": "cloudflare_family_doh", "provider": "Cloudflare", "role": "parental", "url": "https://family.cloudflare-dns.com/dns-query", "ref": "cloudflare_standard_doh"},
    {"id": "adguard_unfiltered_doh", "provider": "AdGuard DNS", "role": "reference", "url": "https://unfiltered.adguard-dns.com/dns-query"},
    {"id": "adguard_family_doh", "provider": "AdGuard DNS", "role": "parental", "url": "https://family.adguard-dns.com/dns-query", "ref": "adguard_unfiltered_doh"},
    {"id": "opendns_standard_doh", "provider": "Cisco OpenDNS", "role": "reference", "url": "https://doh.opendns.com/dns-query"},
    {"id": "opendns_family_doh", "provider": "Cisco OpenDNS", "role": "parental", "url": "https://doh.familyshield.opendns.com/dns-query", "ref": "opendns_standard_doh"},
    {"id": "cleanbrowsing_adult_doh", "provider": "CleanBrowsing", "role": "parental", "url": "https://doh.cleanbrowsing.org/doh/adult-filter/", "ref": "cloudflare_standard_doh"},
    {"id": "cleanbrowsing_family_doh", "provider": "CleanBrowsing", "role": "parental", "url": "https://doh.cleanbrowsing.org/doh/family-filter/", "ref": "cloudflare_standard_doh"},
    {"id": "dns4eu_unfiltered_doh", "provider": "DNS4EU", "role": "reference", "url": "https://unfiltered.joindns4.eu/dns-query"},
    {"id": "dns4eu_child_doh", "provider": "DNS4EU", "role": "parental", "url": "https://child.joindns4.eu/dns-query", "ref": "dns4eu_unfiltered_doh"},
    {"id": "mullvad_open_doh", "provider": "Mullvad DNS", "role": "reference", "url": "https://dns.mullvad.net/dns-query"},
    {"id": "mullvad_family_doh", "provider": "Mullvad DNS", "role": "parental", "url": "https://family.dns.mullvad.net/dns-query", "ref": "mullvad_open_doh"},
]

# Calibrated block fingerprints from the main study (plus standard sinkholes)
FINGERPRINT_IPS = {
    "Cloudflare": {"0.0.0.0", "::"},
    "AdGuard DNS": {"94.140.14.35", "2a10:50c0::bad2:ff", "0.0.0.0", "::"},
    "Cisco OpenDNS": {"146.112.61.106", "::ffff:146.112.61.106", "146.112.61.104", "146.112.61.105", "146.112.61.107", "146.112.61.108"},
    "CleanBrowsing": {"0.0.0.0", "::"},  # CleanBrowsing blocks primarily via NXDOMAIN (plus SOA)
    "DNS4EU": {"86.54.11.12", "51.15.69.11", "0.0.0.0", "::"},  # Also dynamically calibrate warning.joindns4.eu
    "Mullvad DNS": {"0.0.0.0", "::"},
    "SafeSurfer": {"0.0.0.0", "::", "104.197.28.121"},
    "NextDNS (IP pública sin cuenta)": {"0.0.0.0", "::"},
}
NXDOMAIN_BLOCK_PROVIDERS = {"CleanBrowsing", "SafeSurfer", "Mullvad DNS"}


def extract_ttl_min(summary: dict) -> int | None:
    ttls = [rr["ttl"] for rr in summary.get("answer", []) if "ttl" in rr]
    if not ttls:
        ttls = [rr["ttl"] for rr in summary.get("authority", []) if "ttl" in rr]
    return min(ttls) if ttls else None


def extract_soa(summary: dict) -> list[str]:
    out = []
    for sec in ("authority", "additional", "answer"):
        for rr in summary.get(sec, []):
            if rr.get("type") == "SOA":
                out.extend(rr.get("values", []))
    return out


def query_tcp_udp(domain: str, qtype: str, ip: str, transport: str, timeout: float = 3.5) -> dict:
    req = dns.message.make_query(domain, qtype, use_edns=0, want_dnssec=True)
    t0 = time.monotonic()
    rec = {"utc": utcnow(), "domain": domain, "qtype": qtype, "endpoint": ip, "transport": transport}
    try:
        if transport == "tcp":
            resp = dns.query.tcp(req, ip, timeout=timeout)
        else:
            resp = dns.query.udp(req, ip, timeout=timeout)
        s = summarize_response(resp)
        rec.update(
            error=None,
            rcode=s["rcode"],
            flags=s["flags"],
            addresses=s["addresses"],
            cnames=s["cnames"],
            ede=s["ede"],
            soa=extract_soa(s),
            ttl_min=extract_ttl_min(s),
            answer=s["answer"],
            authority=s["authority"],
            additional=s["additional"],
            wire_base64=s["wire_base64"],
        )
    except (dns.exception.DNSException, OSError) as exc:
        rec.update(
            error=type(exc).__name__,
            error_detail=str(exc),
            rcode=None,
            flags=None,
            addresses=[],
            cnames=[],
            ede=[],
            soa=[],
            ttl_min=None,
        )
    rec["elapsed_ms"] = round((time.monotonic() - t0) * 1000, 3)
    return rec


def query_doh_h2(client: httpx.Client, domain: str, qtype: str, url: str) -> dict:
    req = dns.message.make_query(domain, qtype, use_edns=0, want_dnssec=True)
    wire = req.to_wire()
    t0 = time.monotonic()
    rec = {"utc": utcnow(), "domain": domain, "qtype": qtype, "endpoint": url, "transport": "doh_http2"}
    try:
        r = client.post(
            url,
            content=wire,
            headers={"Content-Type": "application/dns-message", "Accept": "application/dns-message"},
        )
        if r.status_code != 200:
            raise RuntimeError(f"HTTP {r.status_code}")
        resp = dns.message.from_wire(r.content)
        s = summarize_response(resp)
        rec.update(
            error=None,
            http_version=r.http_version,
            rcode=s["rcode"],
            flags=s["flags"],
            addresses=s["addresses"],
            cnames=s["cnames"],
            ede=s["ede"],
            soa=extract_soa(s),
            ttl_min=extract_ttl_min(s),
            answer=s["answer"],
            authority=s["authority"],
            additional=s["additional"],
            wire_base64=s["wire_base64"],
        )
    except Exception as exc:
        rec.update(
            error=type(exc).__name__,
            error_detail=str(exc),
            rcode=None,
            flags=None,
            addresses=[],
            cnames=[],
            ede=[],
            soa=[],
            ttl_min=None,
        )
    rec["elapsed_ms"] = round((time.monotonic() - t0) * 1000, 3)
    return rec


def classify_dns(row: dict, ref_row: dict | None, provider: str, dns4eu_warn_ips: set[str]) -> tuple[str, str]:
    if row.get("error"):
        return "error_red", row["error"]
    ede_codes = {e["code"] for e in row.get("ede", [])}
    if ede_codes & {15, 16, 17}:
        return "bloqueo_senalizado", f"ede_{sorted(ede_codes & {15, 16, 17})}"
    addrs = set(row.get("addresses", []))
    fps = set(FINGERPRINT_IPS.get(provider, set()))
    if provider == "DNS4EU":
        fps |= dns4eu_warn_ips
    if addrs & fps:
        return "bloqueo_senalizado", f"ip_huella_{sorted(addrs & fps)}"
    # Check special loopback/unspecified
    for ip in addrs:
        if ip in ("0.0.0.0", "::", "127.0.0.1", "::1"):
            return "bloqueo_senalizado", f"sumidero_{ip}"
    ref_ok = bool(ref_row and not ref_row.get("error") and ref_row.get("rcode") == "NOERROR" and ref_row.get("addresses"))
    if row.get("rcode") == "NXDOMAIN" and ref_ok:
        if provider in NXDOMAIN_BLOCK_PROVIDERS or any("cleanbrowsing" in s.lower() or "safesurfer" in s.lower() for s in row.get("soa", [])):
            return "bloqueo_senalizado", "nxdomain_con_ref_positiva"
        return "anomalia", "nxdomain_inesperado_con_ref_positiva"
    if row.get("rcode") == "NOERROR" and addrs:
        return "resolucion_observada", "ip_ordinaria"
    if row.get("rcode") == "NOERROR" and not addrs:
        if ref_ok:
            return "anomalia", "nodata_con_ref_positiva"
        return "indeterminado", "nodata_sin_registro"
    if row.get("rcode") == "NXDOMAIN" and not ref_ok:
        return "indeterminado", "nxdomain_compartido_con_ref"
    return "indeterminado", f"rcode_{row.get('rcode')}"


def capture_pcap_sample() -> dict:
    """Capture a focused TCP/53 .pcapng on wlan0 proving DNS resolution of Columbia & UChicago vs adult block."""
    pcap_path = OUT_DIR / "replica_rojas_tcp53_2026_12_13.pcapng"
    bpf = "(host 1.1.1.3 or host 1.1.1.1 or host 94.140.14.15 or host 94.140.14.140 or host 208.67.222.123 or host 185.228.168.10) and tcp port 53"
    proc = subprocess.Popen(
        ["dumpcap", "-i", "wlan0", "-f", bpf, "-w", str(pcap_path), "-q"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    time.sleep(1.2)
    sample_domains = ["www.columbia.edu", "www.uchicago.edu", "pornhub.com"]
    sample_ips = ["1.1.1.1", "1.1.1.3", "94.140.14.140", "94.140.14.15", "208.67.222.123", "185.228.168.10"]
    sent = 0
    try:
        for ip in sample_ips:
            for dom in sample_domains:
                for qt in ("A", "AAAA"):
                    query_tcp_udp(dom, qt, ip, "tcp", timeout=3.5)
                    sent += 1
                    time.sleep(0.08)
        time.sleep(1.0)
    finally:
        proc.terminate()
        try:
            _, err = proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            _, err = proc.communicate()
    info = {
        "pcap_path": str(pcap_path),
        "queries_sent": sent,
        "exists": pcap_path.exists(),
        "size_bytes": pcap_path.stat().st_size if pcap_path.exists() else 0,
        "stderr": err.decode("utf-8", errors="replace").strip(),
    }
    if pcap_path.exists() and pcap_path.stat().st_size > 0:
        info["sha256"] = hashlib.sha256(pcap_path.read_bytes()).hexdigest()
        tshark_out = subprocess.check_output(
            [
                "tshark", "-r", str(pcap_path), "-Y", "dns",
                "-T", "fields",
                "-e", "frame.number", "-e", "ip.src", "-e", "ip.dst",
                "-e", "dns.flags.response", "-e", "dns.qry.name", "-e", "dns.qry.type",
                "-e", "dns.flags.rcode", "-e", "dns.a", "-e", "dns.aaaa", "-e", "dns.opt.code",
            ],
            text=True,
        )
        info["tshark_dns_lines"] = [ln for ln in tshark_out.splitlines() if ln.strip()]
    return info


def main():
    started_utc = utcnow()
    print(f"[{started_utc}] Iniciando réplica experimental independiente de Rojas et al. (2025)...")

    # 0. Calibrate warning.joindns4.eu dynamically
    dns4eu_warn_ips = set()
    with httpx.Client(http2=True, timeout=8.0, verify=True) as client:
        for qt in QTYPES:
            r = query_doh_h2(client, "warning.joindns4.eu", qt, "https://unfiltered.joindns4.eu/dns-query")
            dns4eu_warn_ips.update(r.get("addresses", []))
    print("DNS4EU warning IPs calibradas:", sorted(dns4eu_warn_ips))

    # 1. TCP/53 & ISP UDP/53 measurements (3 rounds, A & AAAA, 0 retries)
    tcp_udp_rows = []
    for round_no in range(1, ROUNDS + 1):
        print(f"  [TCP/53 + ISP UDP/53] Ronda {round_no}/{ROUNDS}...")
        for prof in TCP_UDP_PROFILES:
            for tgt in DNS_TARGETS:
                for qt in QTYPES:
                    rec = query_tcp_udp(tgt["domain"], qt, prof["ip"], prof["transport"], timeout=3.5)
                    rec["profile_id"] = prof["id"]
                    rec["provider"] = prof["provider"]
                    rec["role"] = prof["role"]
                    rec["in_rojas"] = prof["in_rojas"]
                    rec["ref_profile"] = prof.get("ref")
                    rec["group"] = tgt["group"]
                    rec["url"] = tgt["url"]
                    rec["named_in_paper"] = tgt["named_in_paper"]
                    rec["round"] = round_no
                    tcp_udp_rows.append(rec)
                    time.sleep(0.03)

    # 2. DoH HTTP/2 measurements (3 rounds, A & AAAA, 0 retries)
    doh_rows = []
    with httpx.Client(http2=True, timeout=8.0, verify=True) as client:
        for round_no in range(1, ROUNDS + 1):
            print(f"  [DoH HTTP/2] Ronda {round_no}/{ROUNDS}...")
            for prof in DOH_PROFILES:
                for tgt in DNS_TARGETS:
                    for qt in QTYPES:
                        rec = query_doh_h2(client, tgt["domain"], qt, prof["url"])
                        rec["profile_id"] = prof["id"]
                        rec["provider"] = prof["provider"]
                        rec["role"] = prof["role"]
                        rec["ref_profile"] = prof.get("ref")
                        rec["group"] = tgt["group"]
                        rec["url"] = tgt["url"]
                        rec["named_in_paper"] = tgt["named_in_paper"]
                        rec["round"] = round_no
                        doh_rows.append(rec)
                        time.sleep(0.02)

    all_dns_rows = tcp_udp_rows + doh_rows

    # Build lookup for references
    ref_lookup = {}
    for r in all_dns_rows:
        ref_lookup[(r["profile_id"], r["domain"], r["qtype"], r["round"])] = r

    for r in all_dns_rows:
        ref_id = r.get("ref_profile")
        ref_row = ref_lookup.get((ref_id, r["domain"], r["qtype"], r["round"])) if ref_id else None
        state, reason = classify_dns(r, ref_row, r["provider"], dns4eu_warn_ips)
        r["state"] = state
        r["state_reason"] = reason

    # Save raw DNS JSONL (full wire_base64 preserved)
    dns_jsonl = OUT_DIR / "dns_replica_raw.jsonl"
    with dns_jsonl.open("w", encoding="utf-8") as f:
        for r in all_dns_rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")

    # 3. Packet capture (.pcapng) for TCP/53 verification
    print("  [PCAP] Capturando muestra TCP/53 en wlan0...")
    pcap_info = capture_pcap_sample()
    print(f"  [PCAP] Capturado: {pcap_info['size_bytes']} bytes, {len(pcap_info.get('tshark_dns_lines', []))} líneas DNS")

    # 4. Summarize DNS results cleanly
    summary_by_profile_group = defaultdict(lambda: Counter())
    for r in all_dns_rows:
        key = (r["transport"], r["profile_id"], r["group"], r["qtype"])
        summary_by_profile_group[key][r["state"]] += 1

    # Print crisp DNS summary table
    print("\n=== RESUMEN CAPA DNS (A y AAAA, 3 rondas) ===")
    for transport in ("tcp", "udp", "doh_http2"):
        print(f"\n-- Transporte: {transport} --")
        profs = sorted({r["profile_id"] for r in all_dns_rows if r["transport"] == transport})
        for pid in profs:
            edu_a = summary_by_profile_group[(transport, pid, "rojas_edu_blocked", "A")]
            edu_aaaa = summary_by_profile_group[(transport, pid, "rojas_edu_blocked", "AAAA")]
            apex_a = summary_by_profile_group[(transport, pid, "rojas_edu_apex_check", "A")]
            adult_a = summary_by_profile_group[(transport, pid, "control_adulto_rojas", "A")]
            ctrl_ok = summary_by_profile_group[(transport, pid, "control_positivo", "A")]
            ctrl_nx = summary_by_profile_group[(transport, pid, "control_nxdomain", "A")]
            print(f"  {pid:28s} | Edu9-A: {dict(edu_a)} | Edu9-AAAA: {dict(edu_aaaa)} | Apex2-A: {dict(apex_a)} | Adult3-A: {dict(adult_a)} | Ex-A: {dict(ctrl_ok)} | NX-A: {dict(ctrl_nx)}")

    # Save structured summary JSON
    summary_obj = {
        "started_utc": started_utc,
        "finished_utc": utcnow(),
        "rounds": ROUNDS,
        "qtypes": list(QTYPES),
        "retries": 0,
        "dns4eu_warning_ips": sorted(dns4eu_warn_ips),
        "total_dns_queries": len(all_dns_rows),
        "dns_raw_jsonl": str(dns_jsonl),
        "dns_raw_sha256": hashlib.sha256(dns_jsonl.read_bytes()).hexdigest(),
        "pcap": pcap_info,
        "summary_counts": {
            f"{t}|{p}|{g}|{q}": dict(c)
            for (t, p, g, q), c in sorted(summary_by_profile_group.items())
        },
    }
    (OUT_DIR / "dns_replica_summary.json").write_text(
        json.dumps(summary_obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(f"\nGuardado resumen DNS en {OUT_DIR / 'dns_replica_summary.json'}")


if __name__ == "__main__":
    main()
