#!/usr/bin/env python3
"""Extrae el detalle por ASN y resolutor DNS de los 194 registros OONI en Chile
(sep-nov 2026) y genera el archivo de 42 URLs de Subtel + enlace OONI Run."""

from __future__ import annotations

import csv
import json
import urllib.parse
import urllib.request
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EV_DIR = ROOT / "docs" / "evidencia"
DATASET = ROOT / "dataset" / "benchmark-pdns-2026-11-26.csv"

ASN_NAMES_CL = {
    "AS7418": "Telefónica Chile S.A. (Movistar)",
    "AS14117": "Telefónica del Sur S.A. (Telsur)",
    "AS22047": "VTR Banda Ancha S.A.",
    "AS27651": "Entel Chile S.A.",
    "AS27901": "Pacífico Cable SpA (Mundo)",
    "AS264827": "Wircom S.p.A.",
    "AS272105": "Mevatel Limitada",
}

HITS = [
    ("juegalo.com", "apuestas_subtel", "https://juegalo.com/"),
    ("pornhub.com", "adultos_ue", "https://www.pornhub.com/"),
    ("xnxx.com", "adultos_ue", "https://www.xnxx.com/"),
    ("xvideos.com", "adultos_ue", "https://www.xvideos.com/"),
]


def fetch_json(url: str, timeout: int = 20) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": "pdns-lab/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main() -> None:
    per_domain = {}
    global_asn = defaultdict(lambda: {
        "org": "",
        "juegalo_total": 0, "juegalo_anom": 0, "juegalo_ok": 0,
        "adult_total": 0, "adult_anom": 0, "adult_ok": 0,
        "resolver_asns": Counter(),
        "juegalo_block_ips": Counter(),
        "adult_block_ips": Counter(),
    })

    for dom, cat, url_in in HITS:
        api = (
            "https://api.ooni.io/api/v1/measurements?probe_cc=CL&test_name=web_connectivity"
            f"&since=2026-09-01&until=2026-11-26&input={urllib.parse.quote(url_in, safe='')}&limit=50"
        )
        res = fetch_json(api).get("results", [])
        by_asn = defaultdict(lambda: {"total": 0, "ok": 0, "anomaly": 0, "failure": 0, "blocking_types": Counter()})
        raw_samples = []

        # Inspect ALL 44 juegalo records and all anomalies + 1 sample per ASN for adult sites
        seen_ok_asn = set()
        for r in res:
            asn = r["probe_asn"]
            st = by_asn[asn]
            st["total"] += 1
            g = global_asn[asn]
            g["org"] = ASN_NAMES_CL.get(asn, asn)
            is_anom = bool(r.get("anomaly"))
            is_fail = bool(r.get("failure"))
            if is_fail:
                st["failure"] += 1
            elif is_anom:
                st["anomaly"] += 1
            else:
                st["ok"] += 1

            if dom == "juegalo.com":
                g["juegalo_total"] += 1
                g["juegalo_anom" if is_anom else "juegalo_ok"] += 1
            else:
                g["adult_total"] += 1
                g["adult_anom" if is_anom else "adult_ok"] += 1

            bt = (r.get("scores", {}).get("analysis", {}) or {}).get("blocking_type")
            if bt:
                st["blocking_types"][bt] += 1

            need_raw = (dom == "juegalo.com") or is_anom or (asn not in seen_ok_asn)
            if need_raw:
                if not is_anom:
                    seen_ok_asn.add(asn)
                uid = r["measurement_uid"]
                try:
                    m = fetch_json(f"https://api.ooni.io/api/v1/raw_measurement?measurement_uid={uid}", timeout=15)
                    tk = m.get("test_keys", {})
                    rasn = f"{m.get('resolver_asn') or 'unknown'} ({m.get('resolver_network_name') or 'n/d'})"
                    g["resolver_asns"][rasn] += 1
                    ips = []
                    fail_dns = None
                    for q in (tk.get("queries") or []):
                        if dom.split(".")[0] in (q.get("hostname") or ""):
                            if q.get("failure"):
                                fail_dns = q.get("failure")
                            for a in (q.get("answers") or []):
                                ip = a.get("ipv4") or a.get("ipv6")
                                if ip:
                                    ips.append(ip)
                    if is_anom:
                        target_cnt = g["juegalo_block_ips"] if dom == "juegalo.com" else g["adult_block_ips"]
                        if ips:
                            for ip in sorted(set(ips)):
                                target_cnt[ip] += 1
                        elif fail_dns:
                            target_cnt[f"fail:{fail_dns}"] += 1
                    raw_samples.append({
                        "uid": uid,
                        "probe_asn": asn,
                        "probe_net": m.get("probe_network_name"),
                        "resolver_asn": m.get("resolver_asn"),
                        "resolver_net": m.get("resolver_network_name"),
                        "anomaly": is_anom,
                        "blocking": tk.get("blocking"),
                        "dns_consistency": tk.get("dns_consistency"),
                        "ips": sorted(set(ips))[:4],
                        "dns_failure": fail_dns,
                    })
                except Exception as exc:
                    raw_samples.append({"uid": uid, "probe_asn": asn, "error": str(exc)})

        per_domain[dom] = {
            "category": cat,
            "input": url_in,
            "total": len(res),
            "by_asn": {
                a: {
                    "org": ASN_NAMES_CL.get(a, a),
                    "total": v["total"], "ok": v["ok"], "anomaly": v["anomaly"],
                    "failure": v["failure"], "blocking_types": dict(v["blocking_types"]),
                }
                for a, v in sorted(by_asn.items())
            },
            "raw_inspected_count": len(raw_samples),
            "raw_samples": raw_samples,
        }

    # Build clean 42-URL Subtel list for OONI Run
    subtel_doms = [
        r["domain"] for r in csv.DictReader(DATASET.open(encoding="utf-8"))
        if r["group"] == "apuestas_subtel"
    ]
    subtel_urls = [f"https://{d}/" for d in subtel_doms]
    (ROOT / "dataset" / "subtel-42-urls-ooni.txt").write_text("\n".join(subtel_urls) + "\n", encoding="utf-8")

    # Legacy OONI Run v1 deep link (compatible with OONI Probe mobile/desktop import)
    ta_json = json.dumps({"urls": subtel_urls}, separators=(",", ":"))
    ooni_run_v1 = (
        "https://run.ooni.io/nettest?tn=web_connectivity&mv=1.2.0&ta="
        + urllib.parse.quote(ta_json, safe="")
    )

    out = {
        "fecha_utc": datetime.now(timezone.utc).isoformat(),
        "window": "2026-09-01..2026-11-26",
        "probe_cc": "CL",
        "confirmed_national_note": "1 registro confirmado a nivel nacional en sep-nov 2026 correspondió a https://www.walmart.com/ en AS27901 por huella de portal/redirección (no parental ni Subtel).",
        "asn_summary": {
            a: {
                "org": v["org"],
                "juegalo_total": v["juegalo_total"],
                "juegalo_anom": v["juegalo_anom"],
                "juegalo_ok": v["juegalo_ok"],
                "adult_total": v["adult_total"],
                "adult_anom": v["adult_anom"],
                "adult_ok": v["adult_ok"],
                "resolver_asns": dict(v["resolver_asns"]),
                "juegalo_block_ips": dict(v["juegalo_block_ips"]),
                "adult_block_ips": dict(v["adult_block_ips"]),
            }
            for a, v in sorted(global_asn.items())
        },
        "per_domain": per_domain,
        "subtel_42_urls_file": "dataset/subtel-42-urls-ooni.txt",
        "subtel_42_count": len(subtel_urls),
        "ooni_run_v1_link": ooni_run_v1,
        "ooni_run_v2_portal": "https://run.ooni.org/",
    }
    out_path = EV_DIR / "ooni-chile-detalle-asn-2026-12-09.json"
    out_path.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[OONI] Saved {out_path}; {len(global_asn)} ASNs detailed; 42 URLs saved.")
    for a, v in sorted(out["asn_summary"].items()):
        print(f"  {a:9s} ({v['org']}): juegalo {v['juegalo_anom']}/{v['juegalo_total']} anom | adult {v['adult_anom']}/{v['adult_total']} anom | res={list(v['resolver_asns'].keys())[:3]} | blk={v['juegalo_block_ips'] or v['adult_block_ips']}")


if __name__ == "__main__":
    main()
