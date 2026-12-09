#!/usr/bin/env python3
"""Mide el resolutor DNS nativo del ISP residencial chileno (143.255.106.238, AS265675)
y captura paquetes reales de red (.pcapng via dumpcap) para los patrones PDNS y la
pérdida selectiva en UDP/53."""

from __future__ import annotations

import concurrent.futures
import csv
import json
import socket
import ssl
import subprocess
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import dns.edns
import dns.flags
import dns.message
import dns.query
import dns.rcode
import dns.rdatatype
import httpx

ROOT = Path(__file__).resolve().parents[1]
DATASET = ROOT / "dataset" / "benchmark-pdns-2026-11-26.csv"
EV_DIR = ROOT / "docs" / "evidencia"
PCAP_DIR = EV_DIR / "pcaps"
PCAP_DIR.mkdir(parents=True, exist_ok=True)

ISP_IP = "143.255.106.238"
ISP_HOSTNAME = "resolver.artectelecom.net"
ISP_ASN = "AS265675"
ISP_ORG = "ARTEC TELECOMUNICACIONES LIMITADA"

DOMAINS_24 = [
    "pornhub.com", "xvideos.com", "xnxx.com", "stripchat.com", "www.pornzog.com", "www.txxx.com",
    "lat.betano.com", "coolbet.com", "jugabet.cl", "rojabet.cl", "latamwinonline.com", "www.nayafacil-903.com",
    "ruger.com", "sigsauer.com", "smith-wesson.com", "glock.com",
    "usm.cl", "www.uach.cl", "fairfield.edu", "madisoncollege.edu",
    "example.com", "no-existe-pdns-lab.invalid", "nudity.testcategory.com", "malware.testcategory.com",
]


def query_dns_once(
    domain: str,
    qtype: str,
    server: str,
    transport: str,
    timeout: float = 2.5,
    sni: str | None = None,
) -> dict[str, Any]:
    q = dns.message.make_query(domain, qtype, use_edns=True, want_dnssec=True)
    t0 = time.monotonic()
    try:
        if transport == "udp":
            resp = dns.query.udp(q, server, timeout=timeout)
        elif transport == "tcp":
            resp = dns.query.tcp(q, server, timeout=timeout)
        elif transport == "dot":
            resp = dns.query.tls(q, server, timeout=timeout, server_hostname=sni or server)
        else:
            raise ValueError(transport)
        rtt_ms = round((time.monotonic() - t0) * 1000.0, 2)
        rdtype = dns.rdatatype.from_text(qtype)
        addrs = []
        cnames = []
        ttls = []
        for rrset in resp.answer:
            for item in rrset:
                if rrset.rdtype == rdtype:
                    addrs.append(str(item))
                    ttls.append(rrset.ttl)
                elif rrset.rdtype == dns.rdatatype.CNAME:
                    cnames.append(str(item))
        ede_codes = []
        for opt in resp.options:
            if opt.otype == dns.edns.OptionType.EDE:
                ede_codes.append({"code": int(opt.code), "text": getattr(opt, "text", "") or ""})
        return {
            "ok": True,
            "rcode": dns.rcode.to_text(resp.rcode()),
            "answers": addrs,
            "cnames": cnames,
            "min_ttl": min(ttls) if ttls else None,
            "flags": {
                "AD": bool(resp.flags & dns.flags.AD),
                "TC": bool(resp.flags & dns.flags.TC),
                "RA": bool(resp.flags & dns.flags.RA),
            },
            "ede": ede_codes,
            "rtt_ms": rtt_ms,
            "error": None,
            "wire_len": len(resp.to_wire()),
        }
    except Exception as exc:
        rtt_ms = round((time.monotonic() - t0) * 1000.0, 2)
        return {
            "ok": False,
            "rcode": None,
            "answers": [],
            "cnames": [],
            "min_ttl": None,
            "flags": {},
            "ede": [],
            "rtt_ms": rtt_ms,
            "error": f"{type(exc).__name__}: {exc}",
            "wire_len": 0,
        }


def classify_isp(res: dict[str, Any]) -> str:
    if not res["ok"]:
        return "error_red"
    if res["rcode"] == "SERVFAIL":
        return "indeterminado"
    if res["rcode"] == "NXDOMAIN":
        return "nxdomain"
    if res["rcode"] == "NOERROR":
        if not res["answers"]:
            return "nodata"
        bad = {"0.0.0.0", "::", "127.0.0.1", "::1"}
        if any(ip in bad for ip in res["answers"]):
            return "bloqueo_senalizado"
        return "resolucion_observada"
    return "indeterminado"


def probe_isp_doh() -> dict[str, Any]:
    url = f"https://{ISP_HOSTNAME}/dns-query"
    q = dns.message.make_query("example.com", "A", use_edns=True)
    try:
        with httpx.Client(http2=True, timeout=4.0, verify=True) as client:
            r = client.post(
                url,
                content=q.to_wire(),
                headers={"Content-Type": "application/dns-message", "Accept": "application/dns-message"},
            )
            return {"url": url, "supported": r.status_code == 200, "status_code": r.status_code}
    except Exception as exc:
        return {"url": url, "supported": False, "error": f"{type(exc).__name__}: {exc}"}


def measure_isp_native() -> dict[str, Any]:
    rows = list(csv.DictReader(DATASET.open(encoding="utf-8")))
    print(f"[ISP] Measuring {len(rows)} domains x 2 rounds x (A, AAAA) on {ISP_IP} (UDP/53)...", flush=True)
    t_start = time.monotonic()
    rtts_a, rtts_aaaa = [], []
    errors = 0
    ad_true_a = 0
    per_domain: dict[str, dict[str, list[dict[str, Any]]]] = defaultdict(lambda: {"A": [], "AAAA": []})

    round_starts = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        for rnd in (1, 2):
            round_starts.append(time.monotonic())
            for rr in ("A", "AAAA"):
                doms = [r["domain"] for r in rows]
                results = list(ex.map(lambda d: query_dns_once(d, rr, ISP_IP, "udp", timeout=2.5), doms))
                for dom, res in zip(doms, results):
                    per_domain[dom][rr].append(res)
                    if not res["ok"]:
                        errors += 1
                    else:
                        if rr == "A":
                            rtts_a.append(res["rtt_ms"])
                            if res["flags"].get("AD"):
                                ad_true_a += 1
                        else:
                            rtts_aaaa.append(res["rtt_ms"])
            if rnd == 1:
                time.sleep(2.0)

    delta_t = round(round_starts[1] - round_starts[0], 1)

    by_group = {"A": defaultdict(Counter), "AAAA": defaultdict(Counter)}
    consistent_counts = {"A": 0, "AAAA": 0}
    total_eval = 0
    subtel_detail = []

    for r in rows:
        dom = r["domain"]
        grp = r["group"]
        if grp == "control":
            continue
        total_eval += 1
        for rr in ("A", "AAAA"):
            s1 = classify_isp(per_domain[dom][rr][0])
            s2 = classify_isp(per_domain[dom][rr][1])
            if s1 == s2:
                consistent_counts[rr] += 1
                state = s1
            else:
                state = "inconsistente"
            by_group[rr][grp][state] += 1
            if grp == "apuestas_subtel" and rr == "A":
                subtel_detail.append({
                    "domain": dom,
                    "state": state,
                    "r1_rcode": per_domain[dom]["A"][0]["rcode"],
                    "r1_ips": per_domain[dom]["A"][0]["answers"][:3],
                    "r2_rcode": per_domain[dom]["A"][1]["rcode"],
                    "r2_ips": per_domain[dom]["A"][1]["answers"][:3],
                })

    # Also measure 24-domain parity subset over UDP/53, TCP/53, and DoT/853
    doms_24 = DOMAINS_24
    parity_24 = {}
    for tr in ("udp", "tcp", "dot"):
        ok_cnt = 0
        tr_rtts = []
        states_map = {}
        for rnd in (1, 2):
            for rr in ("A", "AAAA"):
                for dom in doms_24:
                    res = query_dns_once(dom, rr, ISP_IP, tr, timeout=3.5 if tr == "dot" else 2.5, sni=ISP_HOSTNAME)
                    if res["ok"]:
                        ok_cnt += 1
                        tr_rtts.append(res["rtt_ms"])
                    states_map[(dom, rr, rnd)] = classify_isp(res)
        tr_rtts.sort()
        parity_24[tr] = {
            "queries": len(doms_24) * 4,
            "ok": ok_cnt,
            "median_rtt_ms": tr_rtts[len(tr_rtts) // 2] if tr_rtts else None,
            "states": {f"{k[0]}|{k[1]}|{k[2]}": v for k, v in states_map.items()},
        }

    # Exact parity UDP vs TCP and TCP vs DoT
    def calc_parity(a: dict[str, str], b: dict[str, str]) -> dict[str, int]:
        both = [k for k in a if a[k] != "error_red" and b[k] != "error_red"]
        match = sum(1 for k in both if a[k] == b[k])
        return {"matched": match, "compared": len(both)}

    p_udp_tcp = calc_parity(parity_24["udp"]["states"], parity_24["tcp"]["states"])
    p_tcp_dot = calc_parity(parity_24["tcp"]["states"], parity_24["dot"]["states"])
    p_udp_dot = calc_parity(parity_24["udp"]["states"], parity_24["dot"]["states"])

    # Drop verbose state dicts from parity summary to keep JSON compact
    for tr in parity_24:
        del parity_24[tr]["states"]

    doh_probe = probe_isp_doh()
    rtts_a.sort()
    rtts_aaaa.sort()

    summary = {
        "fecha_utc": datetime.now(timezone.utc).isoformat(),
        "isp_asn": ISP_ASN,
        "isp_org": ISP_ORG,
        "isp_resolver_ip": ISP_IP,
        "isp_resolver_hostname": ISP_HOSTNAME,
        "dot_tls_cert_cn": ISP_HOSTNAME,
        "doh_probe": doh_probe,
        "dnssec_ad_flag_observed_A": ad_true_a,
        "total_domains_including_controls": len(rows),
        "eval_domains_count": total_eval,
        "total_queries_udp53": len(rows) * 4,
        "errors_udp53": errors,
        "inter_round_delta_s": delta_t,
        "median_rtt_A_ms": rtts_a[len(rtts_a) // 2] if rtts_a else None,
        "median_rtt_AAAA_ms": rtts_aaaa[len(rtts_aaaa) // 2] if rtts_aaaa else None,
        "consistency_A_pct": round(consistent_counts["A"] / total_eval * 100.0, 2),
        "consistency_AAAA_pct": round(consistent_counts["AAAA"] / total_eval * 100.0, 2),
        "summary_by_group": {
            rr: {grp: dict(cnt) for grp, cnt in by_group[rr].items()}
            for rr in ("A", "AAAA")
        },
        "subtel_42_detail_A": subtel_detail,
        "parity_24_domains": parity_24,
        "parity_exact": {
            "udp_vs_tcp": p_udp_tcp,
            "tcp_vs_dot": p_tcp_dot,
            "udp_vs_dot": p_udp_dot,
        },
        "elapsed_s": round(time.monotonic() - t_start, 1),
    }
    out_path = EV_DIR / "isp-nativo-chile-2026-12-09.json"
    out_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[ISP] Saved {out_path} in {summary['elapsed_s']}s; errors={errors}, subtel blocked={sum(1 for x in subtel_detail if x['state'] != 'resolucion_observada')}/42", flush=True)
    return summary


def capture_pcaps_and_dissect() -> dict[str, Any]:
    print("[PCAP] Capturing live UDP/53 selective loss + TCP/53 recovery via dumpcap...", flush=True)
    pcap1 = PCAP_DIR / "udp53_perdida_selectiva_y_tcp53_2026_12_09.pcapng"
    pcap2 = PCAP_DIR / "patrones_bloqueo_pdns_2026_12_09.pcapng"

    # Capture 1: UDP/53 to 1.1.1.1, ISP 143.255.106.238, and 1.1.1.3 (waiting 10s after query to prove zero late reply!), then TCP/53 to 1.1.1.3
    flt1 = f"(host 1.1.1.1 or host 1.1.1.3 or host {ISP_IP}) and port 53"
    proc1 = subprocess.Popen(
        ["/usr/bin/dumpcap", "-q", "-i", "wlan0", "-f", flt1, "-w", str(pcap1)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    time.sleep(1.2)
    c1_results = {}
    try:
        c1_results["udp_1_1_1_1_pornhub"] = query_dns_once("pornhub.com", "A", "1.1.1.1", "udp", timeout=2.5)
        c1_results["udp_isp_juegalo"] = query_dns_once("juegalo.com", "A", ISP_IP, "udp", timeout=2.5)
        c1_results["udp_1_1_1_3_pornhub"] = query_dns_once("pornhub.com", "A", "1.1.1.3", "udp", timeout=2.5)
        # Wait extra 8 seconds (10.5s total after query!) to rule out delayed UDP reply
        time.sleep(8.0)
        c1_results["tcp_1_1_1_3_pornhub"] = query_dns_once("pornhub.com", "A", "1.1.1.3", "tcp", timeout=2.5)
        time.sleep(1.0)
    finally:
        proc1.terminate()
        proc1.wait(timeout=5)

    # Dissect pcap1 with tshark
    tshark1 = subprocess.check_output(
        ["tshark", "-r", str(pcap1), "-Y", "dns", "-T", "fields",
         "-e", "frame.time_relative", "-e", "ip.src", "-e", "ip.dst", "-e", "ip.proto",
         "-e", "dns.flags.response", "-e", "dns.qry.name", "-e", "dns.flags.rcode",
         "-e", "dns.a", "-e", "_ws.col.Info"],
        text=True,
    )

    # Capture 2: All 6 observed PDNS blocking patterns + normal resolution (TCP/53 + DoT/853)
    print("[PCAP] Capturing live PDNS blocking patterns via dumpcap...", flush=True)
    targets = [
        ("normal_cf_std_A", "pornhub.com", "A", "1.1.1.1", "tcp", None),
        ("cf_fam_A", "pornhub.com", "A", "1.1.1.3", "tcp", None),
        ("cf_fam_AAAA", "pornhub.com", "AAAA", "1.1.1.3", "tcp", None),
        ("adguard_fam_A", "pornhub.com", "A", "94.140.14.15", "tcp", None),
        ("adguard_fam_AAAA", "pornhub.com", "AAAA", "94.140.14.15", "tcp", None),
        ("cleanbrowsing_fam_A", "pornhub.com", "A", "185.228.168.168", "tcp", None),
        ("controld_fam_A", "pornhub.com", "A", "76.76.2.4", "tcp", None),
        ("controld_fam_AAAA", "pornhub.com", "AAAA", "76.76.2.4", "tcp", None),
        ("opendns_fs_A", "pornhub.com", "A", "208.67.222.123", "tcp", None),
        ("opendns_fs_AAAA", "pornhub.com", "AAAA", "208.67.222.123", "tcp", None),
        ("mullvad_fam_dot_A", "pornhub.com", "A", "194.242.2.6", "dot", "family.dns.mullvad.net"),
        ("dns4eu_child_dot_A", "pornhub.com", "A", "86.54.11.12", "dot", "child.joindns4.eu"),
        ("dns4eu_child_dot_AAAA", "pornhub.com", "AAAA", "86.54.11.12", "dot", "child.joindns4.eu"),
        ("isp_nativo_dot_juegalo", "juegalo.com", "A", ISP_IP, "dot", ISP_HOSTNAME),
    ]
    hosts = sorted({t[3] for t in targets})
    flt2 = "(" + " or ".join(f"host {h}" for h in hosts) + ") and (port 53 or port 853)"
    proc2 = subprocess.Popen(
        ["/usr/bin/dumpcap", "-q", "-i", "wlan0", "-f", flt2, "-w", str(pcap2)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    time.sleep(1.2)
    c2_results = {}
    try:
        for label, dom, rr, srv, tr, sni in targets:
            c2_results[label] = query_dns_once(dom, rr, srv, tr, timeout=3.5, sni=sni)
        time.sleep(1.0)
    finally:
        proc2.terminate()
        proc2.wait(timeout=5)

    tshark2 = subprocess.check_output(
        ["tshark", "-r", str(pcap2), "-Y", "dns", "-T", "fields",
         "-e", "frame.time_relative", "-e", "ip.src", "-e", "ip.dst",
         "-e", "dns.flags.response", "-e", "dns.qry.name", "-e", "dns.qry.type",
         "-e", "dns.flags.rcode", "-e", "dns.a", "-e", "dns.aaaa", "-e", "_ws.col.Info"],
        text=True,
    )
    tshark2_tls = subprocess.check_output(
        ["tshark", "-r", str(pcap2), "-Y", "tls.handshake.type == 1", "-T", "fields",
         "-e", "ip.dst", "-e", "tcp.dstport", "-e", "tls.handshake.extensions_server_name"],
        text=True,
    )

    out = {
        "fecha_utc": datetime.now(timezone.utc).isoformat(),
        "pcap_udp_selective_loss": str(pcap1.relative_to(ROOT)),
        "pcap_udp_size_bytes": pcap1.stat().st_size,
        "pcap_patterns": str(pcap2.relative_to(ROOT)),
        "pcap_patterns_size_bytes": pcap2.stat().st_size,
        "udp_selective_loss_queries": c1_results,
        "udp_selective_loss_tshark_dns": [l for l in tshark1.splitlines() if l.strip()],
        "patterns_queries": c2_results,
        "patterns_tshark_dns": [l for l in tshark2.splitlines() if l.strip()],
        "patterns_tshark_dot_sni": [l for l in tshark2_tls.splitlines() if l.strip()],
    }
    out_path = EV_DIR / "patrones-paquetes-dns-2026-12-09.json"
    out_path.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[PCAP] Saved {out_path} ({pcap1.name}={pcap1.stat().st_size}B, {pcap2.name}={pcap2.stat().st_size}B)", flush=True)
    return out


if __name__ == "__main__":
    measure_isp_native()
    capture_pcaps_and_dissect()
