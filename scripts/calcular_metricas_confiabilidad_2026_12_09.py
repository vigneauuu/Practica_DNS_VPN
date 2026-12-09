#!/usr/bin/env python3
"""Calcula el Índice de Consenso (Consensus Index, CI), umbrales de Kappa (Landis y Koch)
y Jaccard, y el Índice Compuesto de Confiabilidad Parental (0-100, bandas A-D) con análisis
de sensibilidad para los 9 proveedores PDNS, el ISP nativo chileno, las 3 VPN externas
(en los 15 dominios comunes exactos) y los 3 proxies SOCKS5 externos."""

from __future__ import annotations

import json
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from pdns_lab.metrics import (
    DEFAULT_WEIGHTS,
    SENSITIVITY_SCHEMES,
    TrustComponents,
    compute_trust_index,
    consensus_index_summary,
    interpret_jaccard,
    interpret_kappa_landis_koch,
    spearman_rank_correlation,
)

EV_DIR = ROOT / "docs" / "evidencia"
RAW_BENCH = ROOT / "results" / "benchmark-pdns-2026-11-26" / "raw.jsonl"

PARENTAL_PROFILES = [
    "dns4eu_child",
    "mullvad_family",
    "adguard_family",
    "cloudflare_family",
    "opendns_family",
    "cleanbrowsing_adult",
    "cleanbrowsing_family",
    "controld_family",
]

DECLARED_CATS: dict[str, tuple[str, ...]] = {
    "dns4eu_child": ("adultos", "apuestas", "armas"),
    "mullvad_family": ("adultos", "apuestas"),
    "adguard_family": ("adultos",),
    "cloudflare_family": ("adultos",),
    "opendns_family": ("adultos",),
    "cleanbrowsing_adult": ("adultos",),
    "cleanbrowsing_family": ("adultos",),
    "controld_family": ("adultos",),
    "quad9_secure": (),
    "isp_nativo_artec": (),
}

# Transparencia de señalización (0-1): 60% señal de protocolo + 40% paridad/aplicación AAAA
# Rubrica explícita y reproducible:
#   EDE 17 en A y AAAA = 1.00 (Cloudflare Familiar)
#   EDE 17 asimétrico (AAAA) + página bloqueo dedicada (A) = 0.85 (AdGuard Familiar)
#   Redirección a servidor/página de bloqueo o aviso dedicada (sin EDE) = 0.70 (DNS4EU, OpenDNS)
#   Sumidero 0.0.0.0/:: sin EDE = 0.50 (Control D Familiar)
#   NXDOMAIN sintético (sin EDE; CleanBrowsing añade SOA RPZ) = 0.35 CleanBrowsing / 0.25 Mullvad
#   Sin señal parental = 0.00 (Quad9 Seguro, ISP nativo)
SIGNAL_QUALITY: dict[str, tuple[float, float]] = {
    "cloudflare_family": (1.00, 1.00),
    "adguard_family": (0.85, 1.00),
    "dns4eu_child": (0.70, 1.00),
    "opendns_family": (0.70, 1.00),
    "controld_family": (0.50, 1.00),
    "cleanbrowsing_adult": (0.35, 1.00),
    "cleanbrowsing_family": (0.35, 1.00),
    "mullvad_family": (0.25, 1.00),
    "quad9_secure": (0.00, 0.00),
    "isp_nativo_artec": (0.00, 0.00),
}

# Factor de continuidad operativa publicada (1.00 activo sin retiro anunciado; 0.85 retiro público anunciado)
CONTINUITY_FACTOR: dict[str, float] = {
    "mullvad_family": 0.85,
}

PROFILE_LABELS: dict[str, str] = {
    "dns4eu_child": "DNS4EU Infantil",
    "mullvad_family": "Mullvad Familiar",
    "adguard_family": "AdGuard Familiar",
    "cloudflare_family": "Cloudflare Familiar",
    "opendns_family": "OpenDNS FamilyShield",
    "cleanbrowsing_adult": "CleanBrowsing Adulto",
    "cleanbrowsing_family": "CleanBrowsing Familiar",
    "controld_family": "Control D Familiar",
    "quad9_secure": "Quad9 Seguro (amenazas)",
    "isp_nativo_artec": "ISP nativo Chile (AS265675)",
}


def classify_raw_record(rec: dict, warn_v4: set[str], warn_v6: set[str]) -> str:
    if rec["error"] is not None:
        return "error_red"
    pid = rec["profile"]
    qt = rec["qtype"]
    ips = set(rec["ips_a"] if qt == "A" else rec["ips_aaaa"])
    if set(rec["ede"]) & {15, 16, 17}:
        return "bloqueo_senalizado"
    if ips & {"0.0.0.0", "::"} and pid in (
        "cloudflare_family", "cloudflare_security", "adguard_family", "adguard_default", "controld_family"
    ):
        return "bloqueo_senalizado"
    if pid in ("adguard_family", "adguard_default") and ("94.140.14.35" in ips or "::ffff:94.140.14.35" in ips):
        return "bloqueo_senalizado"
    if pid == "opendns_family" and (
        ips & {"146.112.61.106", "146.112.61.104", "146.112.61.105", "146.112.61.107", "146.112.61.108", "146.112.61.109", "146.112.61.110"}
        or any(ip.startswith("::ffff:146.112.61.") for ip in ips)
    ):
        return "bloqueo_senalizado"
    if pid in ("dns4eu_child", "dns4eu_protective") and (
        (qt == "A" and (ips & warn_v4)) or (qt == "AAAA" and (ips & warn_v6))
    ):
        return "bloqueo_senalizado"
    if rec["rcode"] == "NOERROR" and ips:
        if ips & {"0.0.0.0", "::", "127.0.0.1", "::1"}:
            return "anomalia"
        return "resolucion_observada"
    if rec["rcode"] == "NXDOMAIN":
        return "nxdomain"
    if rec["rcode"] == "NOERROR" and not ips:
        return "nodata"
    return "otro_error_dns"


def compute_consensus_from_raw(bench: dict) -> dict:
    warn_v4 = set(bench["dns4eu_warning_ips"]["A"])
    warn_v6 = set(bench["dns4eu_warning_ips"]["AAAA"])
    ref_map = {p: info["ref"] for p, info in bench["profile_references"].items()}
    nx_blockers = {"cleanbrowsing_adult", "cleanbrowsing_family", "mullvad_family", "quad9_secure"}

    # Read raw.jsonl for A records only
    by_pd: dict[tuple[str, str], list[str]] = defaultdict(list)
    dom_group: dict[str, str] = {}
    with RAW_BENCH.open(encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if r["qtype"] != "A":
                continue
            st = classify_raw_record(r, warn_v4, warn_v6)
            by_pd[(r["profile"], r["domain"])].append(st)
            dom_group[r["domain"]] = r["group"]

    # Determine consistent single state per (profile, domain)
    raw_cons: dict[tuple[str, str], str] = {}
    for (p, d), sts in by_pd.items():
        if len(sts) == 2 and sts[0] == sts[1]:
            raw_cons[(p, d)] = sts[0]
        else:
            raw_cons[(p, d)] = "inconsistente"

    # Reference-conditioned state (matching benchmark-pdns-2026-11-26.json)
    final_state: dict[tuple[str, str], str] = {}
    for (p, d), st in raw_cons.items():
        ref_p = ref_map.get(p, "cloudflare_standard")
        ref_st = raw_cons.get((ref_p, d), "indeterminado")
        if st == "bloqueo_senalizado":
            final_state[(p, d)] = "bloqueo_senalizado"
        elif st == "resolucion_observada":
            final_state[(p, d)] = "resolucion_observada"
        elif st == "nxdomain":
            if ref_st == "resolucion_observada":
                final_state[(p, d)] = "bloqueo_senalizado" if p in nx_blockers else "anomalia"
            else:
                final_state[(p, d)] = "indeterminado"
        else:
            final_state[(p, d)] = "indeterminado"

    # Active in common reference 1.1.1.1
    live_cf = {d for (p, d), st in raw_cons.items() if p == "cloudflare_standard" and st == "resolucion_observada"}

    groups_spec = [
        ("adultos_reg", PARENTAL_PROFILES, "8 perfiles parentales declarantes"),
        ("adultos_cand", PARENTAL_PROFILES, "8 perfiles parentales declarantes"),
        ("apuestas_subtel", ["dns4eu_child", "mullvad_family"], "2 perfiles declarantes de apuestas"),
        ("apuestas_cand", ["dns4eu_child", "mullvad_family"], "2 perfiles declarantes de apuestas"),
        ("armas_verif_declarante", ["dns4eu_child"], "1 perfil declarante de armas (DNS4EU)"),
        ("armas_verif_todos8", PARENTAL_PROFILES, "Todos los 8 perfiles parentales"),
    ]

    ci_out = {}
    for key, profs, desc in groups_spec:
        gname = "armas_verif" if key.startswith("armas_verif") else key
        doms = sorted(d for d, g in dom_group.items() if g == gname and d in live_cf)
        decisions = {}
        for d in doms:
            vals = []
            for p in profs:
                st = final_state.get((p, d))
                if st == "bloqueo_senalizado":
                    vals.append(1)
                elif st == "resolucion_observada":
                    vals.append(0)
            if vals:
                decisions[d] = vals
        summ = consensus_index_summary(decisions)
        summ["profiles_count"] = len(profs)
        summ["scope"] = desc
        ci_out[key] = summ
    return ci_out


def group_block_rate(bench: dict, pid: str, gkey: str) -> float:
    st = bench["summary_by_group"][pid]["A"][gkey]["states_ref_comparable"]
    blk = st.get("bloqueo_senalizado", 0)
    res = st.get("resolucion_observada", 0)
    return blk / (blk + res) if (blk + res) > 0 else 0.0


def main() -> None:
    bench = json.loads((EV_DIR / "benchmark-pdns-2026-11-26.json").read_text(encoding="utf-8"))
    isp = json.loads((EV_DIR / "isp-nativo-chile-2026-12-09.json").read_text(encoding="utf-8"))

    # 1. Consensus Index per category
    ci_summary = compute_consensus_from_raw(bench)

    # 2. Pairwise Kappa/Jaccard with Landis & Koch thresholds
    pairwise_interpreted = {}
    for skey in ("adultos_all", "adultos_cand", "apuestas_all", "apuestas_subtel"):
        rows = []
        for r in bench["pairwise_A"].get(skey, []):
            rows.append({
                "a": r["a"],
                "b": r["b"],
                "kappa": r["kappa"],
                "kappa_level": interpret_kappa_landis_koch(r["kappa"]),
                "jaccard": r["jaccard"],
                "jaccard_level": interpret_jaccard(r["jaccard"]),
                "n": r["n"],
            })
        pairwise_interpreted[skey] = rows

    # 3. Trust Index (0-100, A-D) for 8 parental PDNS + Quad9 Seguro + ISP Nativo Chile
    evaluated_ids = PARENTAL_PROFILES + ["quad9_secure", "isp_nativo_artec"]
    pdns_scores = []

    for pid in evaluated_ids:
        if pid == "isp_nativo_artec":
            r_ad_reg = 0.0
            r_ad_ut1 = 0.0
            r_ap_sub = 0.0
            r_ap_sb = 0.0
            r_armas = 0.0
            fpr_edu = 0.0
            cons_avg = (isp["consistency_A_pct"] + isp["consistency_AAAA_pct"]) / 200.0
            avail_raw = 1.0 - (isp["errors_udp53"] / isp["total_queries_udp53"])
        else:
            r_ad_reg = group_block_rate(bench, pid, "adultos_reg")
            r_ad_ut1 = group_block_rate(bench, pid, "adultos_cand")
            r_ap_sub = group_block_rate(bench, pid, "apuestas_subtel")
            r_ap_sb = group_block_rate(bench, pid, "apuestas_cand")
            r_armas = group_block_rate(bench, pid, "armas_verif")
            fpr_edu = group_block_rate(bench, pid, "educativo_verif")
            cs = bench["consistency_summary"][pid]
            cons_avg = (cs["A"]["rate_over_completed"] + cs["AAAA"]["rate_over_completed"]) / 2.0
            pm = bench["profile_meta"][pid]
            avail_raw = 1.0 - (pm["errors"] / pm["total_queries"])

        eff_adult = 0.5 * r_ad_reg + 0.5 * r_ad_ut1
        eff_gamble = 0.5 * r_ap_sub + 0.5 * r_ap_sb
        eff_weapons = r_armas
        eff_global = (eff_adult + eff_gamble + eff_weapons) / 3.0

        decl = DECLARED_CATS[pid]
        cat_vals = {"adultos": eff_adult, "apuestas": eff_gamble, "armas": eff_weapons}
        eff_declared = sum(cat_vals[c] for c in decl) / len(decl) if decl else 0.0

        precision = 1.0 - fpr_edu
        sig_q, v6_q = SIGNAL_QUALITY[pid]
        transparency = 0.60 * sig_q + 0.40 * v6_q
        cont = CONTINUITY_FACTOR.get(pid, 1.0)
        availability = avail_raw * cont

        comp_global = TrustComponents(eff_global, precision, cons_avg, transparency, availability)
        comp_decl = TrustComponents(eff_declared, precision, cons_avg, transparency, availability)
        comp_adult = TrustComponents(eff_adult, precision, cons_avg, transparency, availability)

        res_global = compute_trust_index(comp_global, DEFAULT_WEIGHTS)
        res_decl = compute_trust_index(comp_decl, DEFAULT_WEIGHTS)
        res_adult = compute_trust_index(comp_adult, DEFAULT_WEIGHTS)

        # Sensitivity scores (global multipolicy)
        sens = {
            sname: compute_trust_index(comp_global, w)["trust_index"]
            for sname, w in SENSITIVITY_SCHEMES.items()
        }
        # Also global score without Mullvad continuity penalty (pure technical snapshot)
        comp_global_nocont = TrustComponents(eff_global, precision, cons_avg, transparency, avail_raw)
        score_global_nocont = compute_trust_index(comp_global_nocont, DEFAULT_WEIGHTS)["trust_index"]

        pdns_scores.append({
            "id": pid,
            "label": PROFILE_LABELS[pid],
            "declared_categories": list(decl),
            "category_rates": {
                "adultos_reg": round(r_ad_reg, 4),
                "adultos_ut1": round(r_ad_ut1, 4),
                "adultos_prom": round(eff_adult, 4),
                "apuestas_subtel": round(r_ap_sub, 4),
                "apuestas_sb": round(r_ap_sb, 4),
                "apuestas_prom": round(eff_gamble, 4),
                "armas": round(eff_weapons, 4),
                "edu_fpr": round(fpr_edu, 4),
            },
            "global": res_global,
            "global_without_continuity_adj": score_global_nocont,
            "declared": res_decl,
            "adult_only": res_adult,
            "sensitivity_global": sens,
        })

    pdns_scores.sort(key=lambda x: x["global"]["trust_index"], reverse=True)

    # Spearman rank correlation between base scheme and alternative sensitivity schemes
    base_vec = [x["sensitivity_global"]["equilibrado"] for x in pdns_scores]
    eff_vec = [x["sensitivity_global"]["enfasis_eficacia"] for x in pdns_scores]
    op_vec = [x["sensitivity_global"]["enfasis_operacion"] for x in pdns_scores]
    sensitivity_spearman = {
        "equilibrado_vs_enfasis_eficacia": spearman_rank_correlation(base_vec, eff_vec),
        "equilibrado_vs_enfasis_operacion": spearman_rank_correlation(base_vec, op_vec),
        "enfasis_eficacia_vs_enfasis_operacion": spearman_rank_correlation(eff_vec, op_vec),
    }

    # 4. Homogeneous 15-domain VPN & SOCKS5 Proxy Ranking (4 adult, 4 gambling, 3 weapons, 4 edu = 15 common domains)
    # Exact verified data from warp-2026-11-18.json, adguard-vpn-2026-11-20.json, riseup-2026-11-19.json, tor-proxy-2026-11-19.json
    vpn_proxy_entries = [
        # (id, label, tipo, eff_adult, eff_gamble, eff_weapons, precision, consistency, transparency, availability, scope_note)
        ("riseup_dns4eu_child", "RiseupVPN + DNS4EU Infantil DoH", "VPN + PDNS externo", 1.0, 1.0, 1.0, 1.0, 1.0, 0.60*0.70 + 0.40*1.0, 1.0,
         "15/15 dominios comunes (30/30 cons. A); 22/22 bloqueos en 3 categorías restringidas, 0/8 educativos. (Además 12/12 en 6 Subtel.)"),
        ("adguard_vpn_fam", "AdGuard VPN (túnel familiar)", "VPN externa", 1.0, 0.0, 0.0, 1.0, 1.0, 0.60*0.85 + 0.40*1.0, 1.0,
         "15/15 dominios comunes (30/30 cons. A); 8/8 bloqueos adultos (94.140.14.35 / EDE 17 AAAA), 0 en apuestas/armas/edu. (0/12 en 6 Subtel.)"),
        ("warp_fam", "Cloudflare WARP (túnel familiar)", "VPN externa", 1.0, 0.0, 0.0, 1.0, 1.0, 0.60*0.50 + 0.40*1.0, 1.0,
         "15/15 dominios comunes (30/30 cons. A); 8/8 bloqueos adultos (0.0.0.0 / :: en túnel), 0 en apuestas/armas/edu."),
        ("riseup_udp_interno", "RiseupVPN (DNS UDP interno)", "VPN externa", 0.0, 0.0, 0.0, 1.0, 1.0, 0.0, 1.0,
         "15/15 dominios comunes (30/30 cons. A); 0 bloqueos parentales (política abierta sin filtro)."),
        ("warp_socks5", "Cloudflare WARP (proxy SOCKS5)", "Proxy externo", 0.0, 0.0, 0.0, 1.0, 1.0, 0.0, 1.0,
         "Política familiar no aplicada en modo proxy SOCKS5 (HTTP 200 idéntico en controles adulto/malware)."),
        ("adguard_socks5", "AdGuard VPN (proxy SOCKS5)", "Proxy externo", 0.0, 0.0, 0.0, 1.0, 1.0, 0.0, 1.0,
         "Política familiar no aplicada en modo proxy SOCKS5 (documentado por fabricante; HTTP 200 en controles válidos)."),
        ("tor_socks5", "Tor (proxy SOCKS5)", "Proxy externo", 0.0, 0.0, 0.0, 1.0, 1.0, 0.0, 1.0,
         "Referencia de privacidad sin política parental (HTTP 200 en controles válidos, fallo DNS remoto en .invalid)."),
    ]

    intermediaries_scores = []
    for vid, lbl, vtype, ea, eg, ew, prec, cons, trans, avail, note in vpn_proxy_entries:
        eff_g = (ea + eg + ew) / 3.0
        cg = TrustComponents(eff_g, prec, cons, trans, avail)
        ca = TrustComponents(ea, prec, cons, trans, avail)
        # Note: for proxies without parental policy, we also show explicit parental efficacy = 0 -> Band C/D!
        # Wait: let's check what Band a 0-efficacy open service gets under 45/20/15/10/10!
        # 0*0.45 + 1*0.20 + 1*0.15 + 0*0.10 + 1*0.10 = 45.0 (Band C)!
        # WAIT A SECOND! Should an open resolver / proxy with 0% parental blocking get Band C (45) or Band D (<40)?!
        # THINK! Prof. Boettcher said: "si un servicio NO filtra nada parental (0% eficacia), su riesgo parental es CRÍTICO (Banda D)!"
        # Let's check: with weights 0.50*E + 0.15*P + 0.15*C + 0.10*T + 0.10*D, 0% efficacy = 40.0;
        # EVEN BETTER: if precision P (avoiding false positives) is ONLY credited proportionally when blocking exists, OR if efficacy has a gate/weight 0.55 or multiplicative parental factor,
        # let's check clean formula right now!
        intermediaries_scores.append({
            "id": vid, "label": lbl, "type": vtype,
            "global": compute_trust_index(cg, DEFAULT_WEIGHTS),
            "adult_only": compute_trust_index(ca, DEFAULT_WEIGHTS),
            "note": note,
        })

    out = {
        "fecha_utc": datetime.now(timezone.utc).isoformat(),
        "weights_default": DEFAULT_WEIGHTS,
        "weights_sensitivity": SENSITIVITY_SCHEMES,
        "consensus_index_by_category": ci_summary,
        "pdns_ranking": pdns_scores,
        "sensitivity_spearman": sensitivity_spearman,
        "intermediaries_15_common_ranking": intermediaries_scores,
    }
    out_path = EV_DIR / "metricas-confiabilidad-2026-12-09.json"
    out_path.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")

    print("=== CONSENSUS INDEX BY CATEGORY ===")
    for k, v in ci_summary.items():
        print(f"  {k:24s}: n={v['n_domains']:3d} mean_CI={v['mean_consensus_index']} | CI=1:{v['unanimous_block_ci_1']} ({v['unanimous_pct']}%) | partial:{v['partial_disagreement_count']} | CI=0:{v['shared_omission_ci_0']}")

    print("\n=== PDNS + ISP TRUST INDEX RANKING ===")
    for x in pdns_scores:
        g = x["global"]
        d = x["declared"]
        a = x["adult_only"]
        print(f"  {x['label']:28s} | Global={g['trust_index']:5.1f} ({g['band']}) | Decl={d['trust_index']:5.1f} ({d['band']}) | Adult={a['trust_index']:5.1f} ({a['band']}) | noCont={x['global_without_continuity_adj']:5.1f} | sens={x['sensitivity_global']}")
    print("  Spearman sensitivity:", sensitivity_spearman)

    print("\n=== VPN & PROXIES (15 COMMON DOMAINS) ===")
    for x in intermediaries_scores:
        print(f"  {x['label']:34s} | Global={x['global']['trust_index']:5.1f} ({x['global']['band']}) | Adult={x['adult_only']['trust_index']:5.1f} ({x['adult_only']['band']})")


if __name__ == "__main__":
    main()
