#!/usr/bin/env python3
"""Generador unificado y determinista de las 8 figuras estadísticas del informe final (25-11-2026).

Paleta única apta para impresión y daltonismo, vocabulario uniforme de estados DNS,
sin títulos incrustados redundantes (los títulos van en los pies de figura de LaTeX)
y con etiquetas legibles sobre fondo blanco cuando se superponen a barras.
"""
from __future__ import annotations

import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import matplotlib.ticker as mticker
import numpy as np

ROOT = Path(__file__).resolve().parent.parent
EV_DIR = ROOT / "docs" / "evidencia"
FIG_DIR = ROOT / "docs" / "informe" / "figuras"

# Paleta académica unificada
C_BLOCK = "#6A3D9A"    # Morado oscuro: Bloqueo señalizado
C_ALLOW = "#1F78B4"    # Azul acero: Resolución observada / Acceso normal
C_OMIT = "#E66101"     # Ámbar: Sin señal en categoría declarada / Anomalía
C_NODATA = "#BDBDBD"   # Gris neutro: Sin referencia / Indeterminado
C_ERR = "#CA0020"      # Rojo carmesí: Error de red / Fallo
C_OK = "#1B7837"       # Verde bosque: Verificado / Disponible


from decimal import Decimal, ROUND_HALF_UP

def fmt_es(val: float, dec: int = 1) -> str:
    """Formatea un número flotante con redondeo half-up y coma decimal en español."""
    q = Decimal("1") if dec == 0 else Decimal("1." + "0" * dec)
    d = Decimal(str(val)).quantize(q, rounding=ROUND_HALF_UP)
    return format(d, f".{dec}f").replace(".", ",")

plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "font.size": 8.5,
    "axes.titlesize": 9.5,
    "axes.titleweight": "bold",
    "axes.labelsize": 8.5,
    "xtick.labelsize": 8.0,
    "ytick.labelsize": 8.0,
    "legend.fontsize": 7.8,
    "axes.spines.top": False,
    "axes.spines.right": False,
    "axes.edgecolor": "#444444",
    "axes.linewidth": 0.7,
    "pdf.fonttype": 42,
    "ps.fonttype": 42,
})

LABELS_PROFILE = {
    "cloudflare_standard": "Cloudflare Estándar",
    "cloudflare_security": "Cloudflare Seguridad",
    "cloudflare_family": "Cloudflare Familiar",
    "google_public": "Google Public DNS",
    "quad9_reference": "Quad9 Sin bloqueo",
    "quad9_unfiltered": "Quad9 Sin bloqueo",
    "quad9_secure": "Quad9 Seguro",
    "adguard_open": "AdGuard Sin filtro",
    "adguard_unfiltered": "AdGuard Sin filtro",
    "adguard_default": "AdGuard Predet.",
    "adguard_family": "AdGuard Familiar",
    "cleanbrowsing_adult": "CleanBrowsing Adulto",
    "cleanbrowsing_family": "CleanBrowsing Familiar",
    "controld_open": "Control D Sin filtro",
    "controld_family": "Control D Familiar",
    "opendns_standard": "OpenDNS Estándar",
    "opendns_family": "OpenDNS FamilyShield",
    "mullvad_open": "Mullvad Sin filtro",
    "mullvad_family": "Mullvad Familiar",
    "dns4eu_unfiltered": "DNS4EU Sin filtro",
    "dns4eu_protective": "DNS4EU Protector",
    "dns4eu_child": "DNS4EU Infantil",
}


def fig4_tcp_reclasificado() -> None:
    """14 perfiles TCP/53 reclasificados con huellas verificadas por proveedor (50 dominios, 3 rondas)."""
    data = json.loads((EV_DIR / "reclasificacion-ampliacion-tcp-2026-11-25.json").read_text())
    order = [
        "cloudflare_standard", "cloudflare_security", "cloudflare_family",
        "google_public", "quad9_reference", "quad9_secure",
        "adguard_open", "adguard_family",
        "cleanbrowsing_adult", "cleanbrowsing_family",
        "controld_open", "controld_family",
        "opendns_standard", "opendns_family",
    ]
    labels = [LABELS_PROFILE[p] for p in order]
    y = np.arange(len(order))

    fig, axes = plt.subplots(1, 2, figsize=(8.2, 4.7), sharey=True)
    for ax, qt in zip(axes, ("A", "AAAA")):
        res = [data["per_profile"][p]["counts"][qt]["ALL"].get("resolucion_observada", 0) for p in order]
        blk = [data["per_profile"][p]["counts"][qt]["ALL"].get("bloqueo_senalizado", 0) for p in order]
        ind = [data["per_profile"][p]["counts"][qt]["ALL"].get("indeterminado", 0) for p in order]
        err = [data["per_profile"][p]["counts"][qt]["ALL"].get("error_red", 0) for p in order]

        b1 = np.array(res)
        b2 = np.array(blk)
        b3 = np.array(ind)
        b4 = np.array(err)

        ax.barh(y, b1, color=C_ALLOW, height=0.68, label="Resolución observada")
        ax.barh(y, b2, left=b1, color=C_BLOCK, height=0.68, label="Bloqueo señalizado (huella verificada)")
        ax.barh(y, b3, left=b1 + b2, color=C_NODATA, height=0.68, label="Indeterminado (sin IPv6 / sin ref.)")
        ax.barh(y, b4, left=b1 + b2 + b3, color=C_ERR, height=0.68, label="Sin respuesta en ventana (tiempo agotado)")

        for i in range(len(order)):
            if b2[i] > 0:
                ax.text(b1[i] + b2[i] / 2, y[i], f"{b2[i]}", ha="center", va="center",
                        fontsize=7.2, fontweight="bold", color="white")
            if b4[i] > 0:
                ax.text(152, y[i], f"{b4[i]} s/r", ha="left", va="center", fontsize=6.8, color=C_ERR, fontweight="bold")

        ax.set_title(f"Registros {qt} (n = 150 obs./perfil)", pad=6)
        ax.set_xlabel("Observaciones (50 dominios × 3 rondas)")
        ax.set_xlim(0, 166 if qt == "A" else 163)
        ax.set_xticks([0, 30, 60, 90, 120, 150])
        ax.grid(axis="x", linestyle=":", alpha=0.5)

    axes[0].set_yticks(y)
    axes[0].set_yticklabels(labels)
    axes[0].invert_yaxis()
    handles, leg_labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, leg_labels, loc="lower center", ncol=2, frameon=False, bbox_to_anchor=(0.55, -0.02))
    fig.tight_layout(rect=[0, 0.08, 1, 1])
    fig.savefig(FIG_DIR / "fig4_tcp_reclasificado.pdf", bbox_inches="tight")
    plt.close(fig)


def fig5_cobertura_pares_reclasificado() -> None:
    """Distribución de cobertura comparable entre los 91 pares TCP/53 tras reclasificación (sin zona vacía)."""
    data = json.loads((EV_DIR / "reclasificacion-ampliacion-tcp-2026-11-25.json").read_text())
    cov_a = {int(k): v for k, v in data["coverage_91_pairs_post_calibration"]["A"].items()}
    cov_aaaa = {int(k): v for k, v in data["coverage_91_pairs_post_calibration"]["AAAA"].items()}

    fig, axes = plt.subplots(1, 2, figsize=(7.6, 2.7), sharey=True)
    for ax, cov, title, color, xlim in [
        (axes[0], cov_a, "Registros A (91 pares)", C_ALLOW, (47.5, 51.0)),
        (axes[1], cov_aaaa, "Registros AAAA (91 pares)", C_BLOCK, (9.5, 15.5)),
    ]:
        xs = sorted(cov.keys())
        ys = [cov[k] for k in xs]
        bars = ax.bar(xs, ys, width=0.55, color=color, edgecolor="#333333", linewidth=0.5)
        for rect, val in zip(bars, ys):
            ax.text(rect.get_x() + rect.get_width() / 2, val + 2.0, f"{val} pares\n({fmt_es(val/91*100, 1)} %)",
                    ha="center", va="bottom", fontsize=7.6, fontweight="bold")
        ax.set_title(title, pad=6)
        ax.set_xlabel("Dominios consistentes comparables por par (de 50)")
        ax.set_xlim(*xlim)
        ax.set_xticks(range(int(xlim[0] + 0.5), int(xlim[1]) + 1))
        ax.set_ylim(0, 102)
        ax.grid(axis="y", linestyle=":", alpha=0.5)
    axes[0].set_ylabel("Número de pares de perfiles")
    fig.tight_layout()
    fig.savefig(FIG_DIR / "fig5_cobertura_pares_reclasificado.pdf", bbox_inches="tight")
    plt.close(fig)


def fig6_benchmark_9_proveedores() -> None:
    """Comparación unificada de 8 perfiles parentales, Quad9 Seguro e ISP nativo chileno (AS265675) en A."""
    ev = json.loads((EV_DIR / "benchmark-pdns-2026-11-26.json").read_text())
    isp = json.loads((EV_DIR / "isp-nativo-chile-2026-12-09.json").read_text())
    live_g = ev["live_by_group_cf_std_A"]
    cnt_g = ev["group_counts"]
    profiles = [
        "dns4eu_child", "mullvad_family", "adguard_family", "cloudflare_family",
        "opendns_family", "cleanbrowsing_adult", "cleanbrowsing_family", "controld_family",
        "quad9_secure", "isp_nativo_artec",
    ]
    labels_ext = dict(LABELS_PROFILE, isp_nativo_artec="ISP nativo Chile (AS265675)")
    groups = [
        ("adultos_reg", f"Adulto reg.\n(UE/Ofcom, n={cnt_g['adultos_reg']})"),
        ("adultos_cand", f"Adulto UT1 A–Z\n({live_g.get('adultos_cand', 0)}/{cnt_g['adultos_cand']} act.)"),
        ("apuestas_subtel", f"Apuestas Subtel\n(Chile, n={cnt_g['apuestas_subtel']})"),
        ("apuestas_cand", f"Apuestas SB A–Z\n({live_g.get('apuestas_cand', 0)}/{cnt_g['apuestas_cand']} act.)"),
        ("armas_verif", f"Fabr. de armas\n(oficiales, n={cnt_g['armas_verif']})"),
        ("educativo_verif", f"Educativo\n(univ., n={cnt_g['educativo_verif']})"),
    ]
    mat = np.zeros((len(profiles), len(groups)))
    ann = [["" for _ in groups] for _ in profiles]

    for i, pid in enumerate(profiles):
        for j, (gkey, _) in enumerate(groups):
            if pid == "isp_nativo_artec":
                st = isp["summary_by_group"]["A"][gkey]
                blk = st.get("bloqueo_senalizado", 0)
                res = st.get("resolucion_observada", 0)
            else:
                info = ev["summary_by_group"][pid]["A"][gkey]
                st = info["states_ref_comparable"]
                blk = st.get("bloqueo_senalizado", 0)
                res = st.get("resolucion_observada", 0)
            denom = blk + res
            pct = (blk / denom * 100.0) if denom > 0 else 0.0
            mat[i, j] = pct
            ann[i][j] = f"{fmt_es(pct, 1)} %\n({blk}/{denom})" if denom > 0 else "s/ref"

    fig, ax = plt.subplots(figsize=(9.3, 5.05))
    im = ax.imshow(mat, cmap="PuBu", vmin=0, vmax=100, aspect="auto")

    for i in range(len(profiles)):
        for j in range(len(groups)):
            val = mat[i, j]
            txt_color = "white" if val >= 55 else "#111111"
            ax.text(j, i, ann[i][j], ha="center", va="center", fontsize=7.9,
                    fontweight="bold" if val > 0 else "normal", color=txt_color)

    ax.set_xticks(np.arange(len(groups)))
    ax.set_xticklabels([g[1] for g in groups], fontsize=7.8)
    ax.set_yticks(np.arange(len(profiles)))
    ax.set_yticklabels([labels_ext[p] for p in profiles], fontsize=8.3)
    # Thin white grid lines between cells
    ax.set_xticks(np.arange(-0.5, len(groups), 1), minor=True)
    ax.set_yticks(np.arange(-0.5, len(profiles), 1), minor=True)
    ax.grid(which="minor", color="white", linestyle="-", linewidth=1.2)
    ax.tick_params(which="minor", bottom=False, left=False)
    for sp in ax.spines.values():
        sp.set_visible(False)

    cbar = fig.colorbar(im, ax=ax, fraction=0.025, pad=0.02)
    cbar.set_label("Proporción bloqueada en registros A (%)", fontsize=8.0)
    fig.tight_layout()
    fig.savefig(FIG_DIR / "fig6_benchmark_9_proveedores.pdf", bbox_inches="tight")
    plt.close(fig)


def fig7_matrices_kappa_jaccard() -> None:
    """Matrices pareadas de Cohen's Kappa (triángulo superior) y Jaccard (triángulo inferior) separadas por categoría."""
    ev = json.loads((EV_DIR / "benchmark-pdns-2026-11-26.json").read_text())
    parental = [
        "cloudflare_family", "adguard_family", "cleanbrowsing_adult", "cleanbrowsing_family",
        "controld_family", "opendns_family", "mullvad_family", "dns4eu_child",
    ]
    short = ["CF Fam", "AG Fam", "CB Adu", "CB Fam", "CD Fam", "OD Fam", "MV Fam", "D4 Inf"]
    n = len(parental)
    idx = {p: i for i, p in enumerate(parental)}

    fig, axes = plt.subplots(1, 2, figsize=(8.9, 4.3))
    panels = [
        ("adultos_all", "Contenido adulto (reg. + UT1 A–Z, A)"),
        ("apuestas_all", "Apuestas (Subtel + SB A–Z, A)"),
    ]

    for ax, (skey, title) in zip(axes, panels):
        mat = np.full((n, n), np.nan)
        for row in ev["pairwise_A"][skey]:
            i, j = idx[row["a"]], idx[row["b"]]
            # Upper triangle (i < j): Cohen's Kappa; Lower triangle (j > i): Jaccard
            if i > j:
                i, j = j, i
            mat[i, j] = row["kappa"] if row["kappa"] is not None else np.nan
            mat[j, i] = row["jaccard"] if row["jaccard"] is not None else np.nan

        masked = np.ma.masked_invalid(mat)
        cmap = plt.cm.YlGnBu.copy()
        cmap.set_bad(color="#EFEFEF")
        im = ax.imshow(masked, cmap=cmap, vmin=0, vmax=1, aspect="equal")

        for r in range(n):
            for c in range(n):
                if r == c:
                    ax.text(c, r, "—", ha="center", va="center", fontsize=8.4, color="#666666")
                else:
                    v = mat[r, c]
                    if np.isnan(v):
                        ax.text(c, r, "n/d", ha="center", va="center", fontsize=7.2, color="#777777")
                    else:
                        txt_c = "white" if v >= 0.58 else "#111111"
                        ax.text(c, r, fmt_es(v, 2), ha="center", va="center", fontsize=7.6,
                                fontweight="bold" if v >= 0.5 else "normal", color=txt_c)

        ax.set_title(title, pad=8, fontsize=9.2)
        ax.set_xticks(range(n))
        ax.set_xticklabels(short, rotation=38, ha="right", fontsize=8.2)
        ax.set_yticks(range(n))
        ax.set_yticklabels(short, fontsize=8.2)
        ax.set_xticks(np.arange(-0.5, n, 1), minor=True)
        ax.set_yticks(np.arange(-0.5, n, 1), minor=True)
        ax.grid(which="minor", color="white", linewidth=1.0)
        ax.tick_params(which="minor", bottom=False, left=False)
        for sp in ax.spines.values():
            sp.set_visible(False)

    axes[0].set_xlabel("Triáng. sup.: Kappa (κ) | Triáng. inf.: Jaccard (J)")
    axes[1].set_xlabel("Triáng. sup.: Kappa (κ) | Triáng. inf.: Jaccard (J)")
    cbar = fig.colorbar(im, ax=axes.ravel().tolist(), fraction=0.02, pad=0.025)
    cbar.set_ticks([0.0, 0.2, 0.4, 0.6, 0.8, 1.0])
    cbar.ax.yaxis.set_major_formatter(mticker.FuncFormatter(lambda x, pos: fmt_es(x, 1)))
    cbar.set_label("Valor del índice (escala 0,0 a 1,0; valores < 0 al mínimo)", fontsize=7.6)
    fig.savefig(FIG_DIR / "fig7_matrices_kappa_jaccard.pdf", bbox_inches="tight")
    plt.close(fig)


def fig8_transportes_4_capas() -> None:
    """Disponibilidad y paridad de filtrado entre UDP/53, TCP/53 (ambos a 2,5 s), DoH y DoT/853,
    incluyendo el resolutor nativo del ISP chileno (AS265675)."""
    ev = json.loads((EV_DIR / "transportes-udp-tcp-doh-dot-2026-11-25.json").read_text())
    isp = json.loads((EV_DIR / "isp-nativo-chile-2026-12-09.json").read_text())
    order = [
        "cloudflare_standard", "cloudflare_family", "google_public",
        "quad9_unfiltered", "quad9_secure",
        "adguard_unfiltered", "adguard_family",
        "cleanbrowsing_family", "controld_family", "opendns_family",
        "mullvad_family", "dns4eu_child",
        "isp_nativo_artec",
    ]
    labels_ext = dict(LABELS_PROFILE)
    labels_ext["isp_nativo_artec"] = "ISP nativo (AS265675)"
    transports = [
        ("udp53", "UDP/53\n2,5 s · n=24*"),
        ("tcp53", "TCP/53\n2,5 s · n=96"),
        ("doh", "DoH\n443 · n=96"),
        ("dot853", "DoT\n853 · n=96"),
    ]
    mat = np.full((len(order), len(transports)), np.nan)
    ann = [["" for _ in transports] for _ in order]

    for i, pid in enumerate(order):
        if pid == "isp_nativo_artec":
            p24 = isp["parity_24_domains"]
            for j, (tkey, ikey) in enumerate([("udp53", "udp"), ("tcp53", "tcp"), ("doh", None), ("dot853", "dot")]):
                if ikey is None:
                    mat[i, j] = -2.0  # sonda puntual n=1 (color diferenciado)
                    ann[i][j] = "HTTP 200\n(sonda n=1)"
                else:
                    ok = p24[ikey]["ok"]
                    tot = p24[ikey]["queries"]
                    pct = ok / tot * 100.0
                    mat[i, j] = pct
                    ms = p24[ikey]["median_rtt_ms"]
                    ann[i][j] = f"{pct:.0f} %\n({fmt_es(ms, 1)} ms)"
            continue
        tmap = ev["availability_by_profile_transport"].get(pid, {})
        for j, (tkey, _) in enumerate(transports):
            if tkey not in tmap:
                ann[i][j] = "N/A"
            else:
                ok = tmap[tkey]["ok"]
                tot = ok + tmap[tkey]["err"]
                pct = ok / tot * 100.0 if tot else 0.0
                mat[i, j] = pct
                ms = tmap[tkey]["ms_median"]
                if ok > 0 and ms is not None:
                    ms_str = fmt_es(ms, 1) if ms < 100 else f"{int(ms + 0.5)}"
                    ann[i][j] = f"{pct:.0f} %\n({ms_str} ms)"
                else:
                    ann[i][j] = "0 %\n(sin resp.)"

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(8.6, 4.55), gridspec_kw={"width_ratios": [1.45, 1.0]})

    # Panel A: Availability matrix with clean discrete-feeling colormap
    disp = np.where(mat < 0, np.nan, mat)
    cmap = plt.cm.RdYlGn.copy()
    cmap.set_bad(color="#E6E6E6")
    ax1.imshow(np.ma.masked_invalid(disp), cmap=cmap, vmin=0, vmax=100, aspect="auto")
    from matplotlib.patches import Rectangle
    for i in range(len(order)):
        for j in range(len(transports)):
            txt = ann[i][j]
            val = mat[i, j]
            if val == -2.0:
                ax1.add_patch(Rectangle((j - 0.5, i - 0.5), 1.0, 1.0, facecolor="#2B6CB0", edgecolor="white", linewidth=1.2, zorder=2))
                tc = "white"
                fw = "bold"
            elif np.isnan(val) or val < 0:
                tc = "#555555"
                fw = "normal"
            elif val >= 80 or val == 0:
                tc = "white"
                fw = "bold"
            else:
                tc = "#111111"
                fw = "bold"
            ax1.text(j, i, txt, ha="center", va="center", fontsize=6.8, fontweight=fw, color=tc, zorder=3)

    ax1.set_title("A. Disponibilidad y mediana RTT por transporte", pad=6)
    ax1.set_xticks(range(len(transports)))
    ax1.set_xticklabels([t[1] for t in transports], fontsize=7.3)
    ax1.set_yticks(range(len(order)))
    ax1.set_yticklabels([labels_ext[p] for p in order], fontsize=7.7)
    ax1.set_xticks(np.arange(-0.5, len(transports), 1), minor=True)
    ax1.set_yticks(np.arange(-0.5, len(order), 1), minor=True)
    ax1.grid(which="minor", color="white", linewidth=1.2)
    ax1.tick_params(which="minor", bottom=False, left=False)
    for sp in ax1.spines.values():
        sp.set_visible(False)

    # Panel B: Cross-transport blocking/response parity bar chart
    pair_items = [
        ("udp53_vs_tcp53", "UDP/53 frente a TCP/53\n(3 PDNS sin filtro parental)"),
        ("tcp53_vs_doh", "TCP/53 frente a DoH\n(10 perfiles PDNS)"),
        ("tcp53_vs_dot853", "TCP/53 frente a DoT/853\n(10 perfiles PDNS)"),
        ("doh_vs_dot853", "DoH frente a DoT/853\n(12 perfiles PDNS)"),
        ("isp_udp_tcp_dot", "ISP nativo: UDP/TCP/DoT\n(AS265675, sin filtro)"),
    ]
    yp = np.arange(len(pair_items))
    vals = []
    labs = []
    for pk, plab in pair_items:
        if pk == "isp_udp_tcp_dot":
            m_i = isp["parity_exact"]["udp_vs_dot"]["matched"]
            c_i = isp["parity_exact"]["udp_vs_dot"]["compared"]
            pct = m_i / c_i * 100.0
            vals.append(pct)
            labs.append(f"{m_i}/{c_i} ({fmt_es(pct, 1)} %)")
            continue
        pv = ev["transport_parity"][pk]
        pct = pv["matched"] / pv["compared"] * 100.0 if pv["compared"] else 0.0
        vals.append(pct)
        m_s = f"{pv['matched']:,}".replace(",", ".")
        c_s = f"{pv['compared']:,}".replace(",", ".")
        labs.append(f"{m_s}/{c_s} ({fmt_es(pct, 1)} %)")

    bars = ax2.barh(yp, vals, height=0.52, color=C_OK, alpha=0.88)
    for rect, ltxt in zip(bars, labs):
        ax2.text(50, rect.get_y() + rect.get_height() / 2, ltxt,
                 ha="center", va="center", fontsize=7.9, fontweight="bold", color="white")
    ax2.set_yticks(yp)
    ax2.set_yticklabels([p[1] for p in pair_items], fontsize=7.8)
    ax2.set_xlim(0, 108)
    ax2.set_xticks([0, 25, 50, 75, 100])
    ax2.set_xlabel("Paridad exacta de clasificación (%)")
    ax2.set_title("B. Paridad pareada entre transportes", pad=6)
    ax2.grid(axis="x", linestyle=":", alpha=0.5)
    ax2.invert_yaxis()

    fig.tight_layout()
    fig.savefig(FIG_DIR / "fig8_transportes_4_capas.pdf", bbox_inches="tight")
    plt.close(fig)


def fig9_vpn_proxy_laboratorio() -> None:
    """Controles causales de laboratorio (OpenVPN + proxy HTTP) con la paleta unificada."""
    ev = json.loads((EV_DIR / "ampliacion-2026-11-18.json").read_text())
    vpn = ev["vpn_local"]
    px = ev["proxy_local"]

    conds = [("directa", "Directa"), ("sin_filtro", "Regla desactivada"), ("con_filtro", "Regla activada")]
    y = np.arange(len(conds))

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(8.0, 2.65), sharey=True)
    # VPN DNS
    v_allow = [vpn["directa"]["resolucion_observada"], vpn["vpn_sin_filtro"]["resolucion_observada"], vpn["vpn_con_filtro"]["resolucion_observada"]]
    v_block = [vpn["directa"].get("bloqueo_senalizado", 0), vpn["vpn_sin_filtro"].get("bloqueo_senalizado", 0), vpn["vpn_con_filtro"].get("bloqueo_senalizado", 0)]
    ax1.barh(y, v_allow, height=0.55, color=C_ALLOW, label="Resolución DNS / HTTP 200")
    ax1.barh(y, v_block, left=v_allow, height=0.55, color=C_BLOCK, label="Bloqueo señalizado (huella)")
    for i in range(len(conds)):
        if v_allow[i] > 0:
            ax1.text(v_allow[i] / 2, y[i], f"{v_allow[i]}", ha="center", va="center", color="white", fontweight="bold", fontsize=8.0)
        if v_block[i] > 0:
            ax1.text(v_allow[i] + v_block[i] / 2, y[i], f"{v_block[i]}", ha="center", va="center", color="white", fontweight="bold", fontsize=8.0)
    ax1.set_title("OpenVPN (DNS, n = 24 obs./condición)", pad=6)
    ax1.set_xlabel("Consultas DNS (A y AAAA)")
    ax1.set_xlim(0, 26)
    ax1.set_xticks([0, 6, 12, 18, 24])
    ax1.grid(axis="x", linestyle=":", alpha=0.5)
    ax1.invert_yaxis()

    # HTTP Proxy
    p_allow = [px["directa"]["respuesta_http_observada"], px["proxy_sin_filtro"]["respuesta_http_observada"], px["proxy_con_filtro"]["respuesta_http_observada"]]
    p_block = [px["directa"].get("bloqueo_senalizado", 0), px["proxy_sin_filtro"].get("bloqueo_senalizado", 0), px["proxy_con_filtro"].get("bloqueo_senalizado", 0)]
    ax2.barh(y, p_allow, height=0.55, color=C_ALLOW)
    ax2.barh(y, p_block, left=p_allow, height=0.55, color=C_BLOCK)
    for i in range(len(conds)):
        if p_allow[i] > 0:
            ax2.text(p_allow[i] / 2, y[i], f"{p_allow[i]}", ha="center", va="center", color="white", fontweight="bold", fontsize=8.0)
        if p_block[i] > 0:
            ax2.text(p_allow[i] + p_block[i] / 2, y[i], f"{p_block[i]}", ha="center", va="center", color="white", fontweight="bold", fontsize=8.0)
    ax2.set_title("Proxy HTTP local (n = 12 sol./condición)", pad=6)
    ax2.set_xlabel("Solicitudes HTTP")
    ax2.set_xlim(0, 13.5)
    ax2.set_xticks([0, 3, 6, 9, 12])
    ax2.grid(axis="x", linestyle=":", alpha=0.5)

    ax1.set_yticks(y)
    ax1.set_yticklabels([c[1] for c in conds])
    handles, labels = ax1.get_legend_handles_labels()
    fig.legend(handles, labels, loc="lower center", ncol=2, frameon=False, bbox_to_anchor=(0.55, -0.04))
    fig.tight_layout(rect=[0, 0.10, 1, 1])
    fig.savefig(FIG_DIR / "fig9_vpn_proxy_laboratorio.pdf", bbox_inches="tight")
    plt.close(fig)


def fig10_vpn_proxies_externos() -> None:
    """Comparación homogénea sobre los mismos 15 dominios comunes (n=30 consultas en A)
    de los tres túneles VPN externos (WARP, AdGuard VPN y RiseupVPN)."""
    fig, ax1 = plt.subplots(figsize=(8.4, 3.45))
    # Subconjunto estrictamente común de 15 dominios (4 adultos, 4 apuestas, 3 armas, 4 educativos; 2 rondas = 30 consultas A)
    rows_a = [
        ("WARP · túnel sin filtro", 0, 30, 0),
        ("WARP · túnel familiar", 8, 22, 0),
        ("AdGuard VPN · túnel sin filtro", 0, 29, 1),
        ("AdGuard VPN · túnel familiar", 8, 22, 0),
        ("RiseupVPN · DNS interno UDP", 0, 30, 0),
        ("RiseupVPN · DNS4EU Sin filtro DoH", 0, 30, 0),
        ("RiseupVPN · DNS4EU Infantil DoH", 22, 8, 0),
    ]
    y1 = np.arange(len(rows_a))
    blk = np.array([r[1] for r in rows_a], dtype=float)
    alw = np.array([r[2] for r in rows_a], dtype=float)
    err = np.array([r[3] for r in rows_a], dtype=float)
    tot = blk + alw + err
    blk_p = blk / tot * 100.0
    alw_p = alw / tot * 100.0
    err_p = err / tot * 100.0

    ax1.barh(y1, blk_p, height=0.62, color=C_BLOCK, label="Bloqueo señalizado (adulto / política DNS4EU)")
    ax1.barh(y1, alw_p, left=blk_p, height=0.62, color=C_ALLOW, label="Resolución observada (permitido o sin filtro)")
    ax1.barh(y1, err_p, left=blk_p + alw_p, height=0.62, color=C_ERR, label="Sin respuesta en ventana (1/30 en armas)")

    for i in range(len(rows_a)):
        if blk[i] > 0:
            ax1.text(blk_p[i] / 2, y1[i], f"{int(blk[i])} ({fmt_es(blk_p[i], 1)} %)",
                     ha="center", va="center", color="white", fontweight="bold", fontsize=7.8)
        if alw[i] > 0:
            ax1.text(blk_p[i] + alw_p[i] / 2, y1[i], f"{int(alw[i])} ({fmt_es(alw_p[i], 1)} %)",
                     ha="center", va="center", color="white", fontweight="bold", fontsize=7.8)
        if err[i] > 0:
            ax1.text(101.2, y1[i], f"{int(err[i])} sin resp. ({fmt_es(err_p[i], 1)} %)",
                     ha="left", va="center", color=C_ERR, fontweight="bold", fontsize=7.3)

    ax1.set_yticks(y1)
    ax1.set_yticklabels([r[0] for r in rows_a], fontsize=8.2)
    ax1.set_xlabel("Proporción de consultas DNS en registro A (%, 15 dominios comunes × 2 rondas, n = 30 por condición)")
    ax1.set_xlim(0, 115)
    ax1.set_xticks([0, 20, 40, 60, 80, 100])
    ax1.grid(axis="x", linestyle=":", alpha=0.5)
    ax1.invert_yaxis()
    ax1.legend(loc="upper center", bbox_to_anchor=(0.45, -0.22), ncol=2, frameon=False, fontsize=7.8)

    fig.tight_layout()
    fig.savefig(FIG_DIR / "fig10_vpn_proxies_externos.pdf", bbox_inches="tight")
    plt.close(fig)


def fig11_ooni_chile() -> None:
    """Contraste externo OONI Web Connectivity en Chile (Panel A por dominio; Panel B bloqueo Subtel por ASN)."""
    ev = json.loads((EV_DIR / "ooni-chile-2026-11-25.json").read_text())
    asn_ev = json.loads((EV_DIR / "ooni-chile-detalle-asn-2026-12-09.json").read_text())
    hits = ev["hits_detail"]
    order_doms = ["juegalo.com", "pornhub.com", "xnxx.com", "xvideos.com"]
    hmap = {h["domain"]: h for h in hits}
    labels = [
        "juegalo.com\n(Apuestas · Subtel)",
        "pornhub.com\n(Adulto · UE DSA)",
        "xnxx.com\n(Adulto · UE DSA)",
        "xvideos.com\n(Adulto · UE DSA)",
    ]
    anom = np.array([hmap[d]["anomalies_sep_nov_2026"] for d in order_doms])
    tot = np.array([hmap[d]["count_sep_nov_2026"] for d in order_doms])
    ok = tot - anom
    anom_pct = anom / tot * 100.0
    ok_pct = ok / tot * 100.0

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(9.6, 3.25), gridspec_kw={"width_ratios": [1.05, 1.15]})

    # Panel A: By domain
    y1 = np.arange(len(order_doms))
    ax1.barh(y1, anom_pct, height=0.56, color=C_OMIT, label="Anomalía reportada en OONI")
    ax1.barh(y1, ok_pct, left=anom_pct, height=0.56, color=C_ALLOW, label="Sin anomalía (ok)")
    for i in range(len(order_doms)):
        if anom_pct[i] >= 14:
            ax1.text(anom_pct[i] / 2, y1[i], f"{anom[i]}/{tot[i]} ({fmt_es(anom_pct[i], 1)} %)",
                     ha="center", va="center", color="white", fontweight="bold", fontsize=7.3)
        else:
            ax1.text(anom_pct[i] + 1.5, y1[i], f"{anom[i]} anom.", ha="left", va="center",
                     color=C_OMIT, fontweight="bold", fontsize=6.7,
                     bbox=dict(boxstyle="round,pad=0.10", fc="white", ec="none", alpha=0.88))
        if ok_pct[i] >= 16:
            ax1.text(anom_pct[i] + ok_pct[i] / 2, y1[i], f"{ok[i]}/{tot[i]}",
                     ha="center", va="center", color="white", fontweight="bold", fontsize=7.3)
    ax1.set_yticks(y1)
    ax1.set_yticklabels(labels, fontsize=7.5)
    ax1.set_xlim(0, 100)
    ax1.set_xticks([0, 25, 50, 75, 100])
    ax1.set_xlabel("Proporción de mediciones OONI (%)")
    ax1.set_title("A. Agregado nacional por dominio (7 ASN)", pad=7, fontsize=8.6)
    ax1.grid(axis="x", linestyle=":", alpha=0.5)
    ax1.invert_yaxis()

    # Panel B: Subtel (juegalo.com) anomaly rate by Chilean ASN + measured AS265675
    asum = asn_ev["asn_summary"]
    asn_rows = [
        ("Telsur (AS14117)", asum["AS14117"]["juegalo_anom"], asum["AS14117"]["juegalo_total"]),
        ("Mundo (AS27901)", asum["AS27901"]["juegalo_anom"], asum["AS27901"]["juegalo_total"]),
        ("VTR (AS22047)", asum["AS22047"]["juegalo_anom"], asum["AS22047"]["juegalo_total"]),
        ("Movistar (AS7418)", asum["AS7418"]["juegalo_anom"], asum["AS7418"]["juegalo_total"]),
        ("Wircom (AS264827)", asum["AS264827"]["juegalo_anom"], asum["AS264827"]["juegalo_total"]),
        ("Mevatel (AS272105)", asum["AS272105"]["juegalo_anom"], asum["AS272105"]["juegalo_total"]),
        ("Entel* (AS27651)", asum["AS27651"]["juegalo_anom"], asum["AS27651"]["juegalo_total"]),
        ("ISP medido Artec (AS265675)", 0, 42),
    ]
    y2 = np.arange(len(asn_rows))
    a_p = np.array([r[1] / r[2] * 100.0 for r in asn_rows])
    o_p = 100.0 - a_p
    ax2.barh(y2, a_p, height=0.62, color=C_OMIT)
    ax2.barh(y2, o_p, left=a_p, height=0.62, color=C_ALLOW)
    for i, (lbl, na, nt) in enumerate(asn_rows):
        pct = na / nt * 100.0
        tag = f"{na}/{nt} ({fmt_es(pct, 1)} %)" if na > 0 else f"0/{nt} (0,0 %)"
        if na > 0:
            ax2.text(min(a_p[i] / 2, 46), y2[i], tag, ha="center", va="center", color="white", fontweight="bold", fontsize=7.0)
        else:
            ax2.text(50, y2[i], tag + (" Subtel" if nt == 42 else ""), ha="center", va="center", color="white", fontweight="bold", fontsize=7.0)
    ax2.set_yticks(y2)
    ax2.set_yticklabels([r[0] for r in asn_rows], fontsize=7.4)
    ax2.set_xlim(0, 100)
    ax2.set_xticks([0, 25, 50, 75, 100])
    ax2.set_xlabel("Anomalías en apuestas Subtel (%)")
    ax2.set_title("B. Cumplimiento Subtel por operador en Chile", pad=7, fontsize=8.6)
    ax2.grid(axis="x", linestyle=":", alpha=0.5)
    ax2.invert_yaxis()

    handles, leg_labels = ax1.get_legend_handles_labels()
    fig.legend(handles, leg_labels, loc="lower center", ncol=2, frameon=False, bbox_to_anchor=(0.52, -0.05), fontsize=7.8)
    fig.tight_layout(rect=[0, 0.05, 1, 1])
    fig.savefig(FIG_DIR / "fig11_ooni_chile.pdf", bbox_inches="tight")
    plt.close(fig)


def fig12_indice_confiabilidad_bandas() -> None:
    """Ranking por Índice Compuesto de Confiabilidad Parental (0-100, bandas A-D)
    para PDNS + ISP nativo chileno (Panel A, 543 dom.) y túneles VPN (Panel B, 15 dom. comunes, escala separada)."""
    ev = json.loads((EV_DIR / "metricas-confiabilidad-2026-12-09.json").read_text())
    pdns = ev["pdns_ranking"]
    vpns = ev["vpn_15_common_ranking"]

    band_colors = {
        "A": "#1B9E77",
        "B": "#2B6CB0",
        "C": "#D95F02",
        "D": "#C53030",
    }

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.3, 4.65), gridspec_kw={"width_ratios": [1.10, 1.0]})

    def shade_bands(ax):
        ax.axvspan(0, 40, color="#FEE2E2", alpha=0.45, zorder=0)
        ax.axvspan(40, 60, color="#FFEDD5", alpha=0.45, zorder=0)
        ax.axvspan(60, 80, color="#DBEAFE", alpha=0.45, zorder=0)
        ax.axvspan(80, 100, color="#D1FAE5", alpha=0.50, zorder=0)
        for bx in (40, 60, 80):
            ax.axvline(bx, color="#888888", linestyle="--", linewidth=0.7, alpha=0.7, zorder=1)
        ax.text(20, -0.78, "Banda D\n(crítico)", ha="center", va="bottom", fontsize=6.0, color="#991B1B", fontweight="bold")
        ax.text(50, -0.78, "Banda C\n(alto)", ha="center", va="bottom", fontsize=6.0, color="#9A3412", fontweight="bold")
        ax.text(70, -0.78, "Banda B\n(mod.)", ha="center", va="bottom", fontsize=6.0, color="#1E40AF", fontweight="bold")
        ax.text(90, -0.78, "Banda A\n(bajo)", ha="center", va="bottom", fontsize=6.0, color="#065F46", fontweight="bold")

    # Panel A: PDNS + ISP Nativo (543 domains)
    shade_bands(ax1)
    y1 = np.arange(len(pdns))
    g_vals = [x["global"]["trust_index"] for x in pdns]
    g_bands = [x["global"]["band"] for x in pdns]
    a_vals = [x["adult_only"]["trust_index"] for x in pdns]
    cols1 = [band_colors[b] for b in g_bands]

    ax1.barh(y1, g_vals, height=0.58, color=cols1, alpha=0.88, zorder=2)
    ax1.scatter(a_vals, y1, marker="D", s=34, color="#111111", facecolor="white", linewidth=1.4, zorder=4)
    for i, (gv, gb, av) in enumerate(zip(g_vals, g_bands, a_vals)):
        pad_r = 4.2 if abs(av - gv) < 5.0 else 1.8
        ax1.text(gv - pad_r, y1[i], f"{fmt_es(gv, 1)} ({gb})",
                 ha="right", va="center", color="white", fontweight="bold", fontsize=7.0, zorder=3)
        if abs(av - gv) >= 5.0:
            ax1.plot([gv, av], [y1[i], y1[i]], color="#333333", linewidth=0.9, linestyle=":", zorder=2)

    lbls1 = [x["label"] + ("*" if x["id"] == "mullvad_family" else "") for x in pdns]
    ax1.set_yticks(y1)
    ax1.set_yticklabels(lbls1, fontsize=7.5)
    ax1.set_xlim(0, 106)
    ax1.set_ylim(len(pdns) - 0.35, -1.55)
    ax1.set_xticks([0, 20, 40, 60, 80, 100])
    ax1.set_xlabel("Índice de Confiabilidad Parental (0–100; 543 dominios)")
    ax1.set_title("A. Servicios PDNS públicos e ISP nativo chileno", pad=10, fontsize=8.8)

    # Panel B: VPN Tunnels ONLY (15 common domains, separate non-comparable scope)
    shade_bands(ax2)
    y2 = np.arange(len(vpns))
    g2 = [x["global"]["trust_index"] for x in vpns]
    b2 = [x["global"]["band"] for x in vpns]
    a2 = [x["adult_only"]["trust_index"] for x in vpns]
    cols2 = [band_colors[b] for b in b2]

    ax2.barh(y2, g2, height=0.46, color=cols2, alpha=0.88, zorder=2)
    ax2.scatter(a2, y2, marker="D", s=36, color="#111111", facecolor="white", linewidth=1.4, zorder=4)
    for i, (gv, gb, av) in enumerate(zip(g2, b2, a2)):
        pad_r = 4.2 if abs(av - gv) < 5.0 else 1.8
        ax2.text(gv - pad_r, y2[i], f"{fmt_es(gv, 1)} ({gb})",
                 ha="right", va="center", color="white", fontweight="bold", fontsize=7.2, zorder=3)
        if abs(av - gv) >= 5.0:
            ax2.plot([gv, av], [y2[i], y2[i]], color="#333333", linewidth=0.9, linestyle=":", zorder=2)

    ax2.set_yticks(y2)
    ax2.set_yticklabels([x["label"] for x in vpns], fontsize=7.6)
    ax2.set_xlim(0, 106)
    ax2.set_ylim(len(vpns) + 1.25, -1.30)
    ax2.set_xticks([0, 20, 40, 60, 80, 100])
    ax2.set_xlabel("Índice en 15 dominios comunes (escala separada, sin UT1)")
    ax2.set_title("B. Túneles VPN externos (15 dom. comunes)", pad=10, fontsize=8.8)

    # Clean box for SOCKS5 proxies without fabricated composite score
    ax2.text(
        50, len(vpns) + 0.42,
        "Proxies SOCKS5 externos (WARP, AdGuard VPN, Tor):\n"
        "0 % bloqueo parental en 4 controles HTTPS → Banda D (riesgo crítico).\n"
        "No se asigna puntaje compuesto (sin pruebas educativas ni A/AAAA).",
        ha="center", va="center", fontsize=6.7, color="#7F1D1D",
        bbox=dict(boxstyle="round,pad=0.42", facecolor="#FEF2F2", edgecolor="#DC2626", linewidth=0.8),
        zorder=5,
    )

    from matplotlib.patches import Patch
    legend_handles = [
        Patch(facecolor="#4A5568", alpha=0.88, label="Barras: Global (3 categorías parentales, color por banda A–D)"),
        plt.Line2D([0], [0], marker="D", color="w", markerfacecolor="white", markeredgecolor="#111111",
                   markeredgewidth=1.4, markersize=6, label="Rombo: Evaluación solo contenido adulto"),
    ]
    fig.legend(handles=legend_handles, loc="lower center", ncol=2, frameon=False, bbox_to_anchor=(0.54, -0.05), fontsize=7.8)
    fig.tight_layout(rect=[0, 0.04, 1, 1])
    fig.savefig(FIG_DIR / "fig12_indice_confiabilidad_bandas.pdf", bbox_inches="tight")
    plt.close(fig)


def fig13_mecanismos_bloqueo_pdns() -> None:
    """Distribución de mecanismos de reescritura DNS y adopción de señalización EDE/SOA
    entre los ocho perfiles parentales evaluados (contraste con taxonomía de Liu et al.)."""
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(9.2, 3.05))

    # Panel A: Mecanismos primarios de reescritura en los 8 perfiles parentales vs Liu et al.
    mech_labels = [
        "Página o servidor de aviso\n(AdGuard, OpenDNS, DNS4EU)",
        "NXDOMAIN sintético\n(CleanBrowsing ×2, Mullvad)",
        "Sumidero 0.0.0.0 / ::\n(Cloudflare, Control D)",
        "127.0.0.1 / REFUSED / CNAME\n(en taxonomía de Liu et al.)",
    ]
    mech_counts = [3, 3, 2, 0]
    mech_colors = [C_ALLOW, C_OMIT, C_BLOCK, C_NODATA]
    y1 = np.arange(len(mech_labels))
    ax1.barh(y1, mech_counts, height=0.58, color=mech_colors, alpha=0.90)
    for i, c in enumerate(mech_counts):
        pct = c / 8.0 * 100.0
        txt = f"{c}/8 ({fmt_es(pct, 1)} %)"
        ax1.text(c + 0.10, y1[i], txt, ha="left", va="center", fontsize=7.8, fontweight="bold",
                 color="#333333" if c > 0 else "#666666")
    ax1.set_yticks(y1)
    ax1.set_yticklabels(mech_labels, fontsize=7.5)
    ax1.set_xlim(0, 4.65)
    ax1.set_xticks([0, 1, 2, 3, 4])
    ax1.set_xlabel("Número de perfiles parentales (n = 8)")
    ax1.set_title("A. Mecanismo de reescritura DNS", pad=7, fontsize=8.8)
    ax1.grid(axis="x", linestyle=":", alpha=0.5)
    ax1.invert_yaxis()

    # Panel B: Adopción de EDE 17 (RFC 8914) y huellas SOA/RPZ en capturas
    sig_labels = [
        "Sin EDE ni huella SOA\n(Control D, OpenDNS, Mullvad, DNS4EU)",
        "Sin EDE, con huella SOA RPZ\n(CleanBrowsing Adulto y Familiar)",
        "EDE 17 explícito en A y AAAA\n(Cloudflare Familiar)",
        "EDE 17 asimétrico (solo AAAA + SOA)\n(AdGuard Familiar)",
    ]
    sig_counts = [4, 2, 1, 1]
    sig_colors = [C_ERR, C_OMIT, C_OK, C_ALLOW]
    y2 = np.arange(len(sig_labels))
    ax2.barh(y2, sig_counts, height=0.58, color=sig_colors, alpha=0.90)
    for i, c in enumerate(sig_counts):
        pct = c / 8.0 * 100.0
        ax2.text(c + 0.10, y2[i], f"{c}/8 ({fmt_es(pct, 1)} %)", ha="left", va="center",
                 fontsize=7.8, fontweight="bold", color="#333333")
    ax2.set_yticks(y2)
    ax2.set_yticklabels(sig_labels, fontsize=7.5)
    ax2.set_xlim(0, 5.8)
    ax2.set_xticks([0, 1, 2, 3, 4, 5])
    ax2.set_xlabel("Número de perfiles parentales (n = 8)")
    ax2.set_title("B. Transparencia EDE 17 y huellas SOA", pad=7, fontsize=8.8)
    ax2.grid(axis="x", linestyle=":", alpha=0.5)
    ax2.invert_yaxis()

    fig.tight_layout()
    fig.savefig(FIG_DIR / "fig13_mecanismos_bloqueo_pdns.pdf", bbox_inches="tight")
    plt.close(fig)


def fig14_captura_patrones_dns() -> None:
    """Disección visual de paquetes DNS reales extraídos de patrones_bloqueo_pdns_2026_12_09.pcapng:
    respuesta ordinaria frente a tres mecanismos de bloqueo (sumidero + EDE 17, NODATA + SOA + EDE 17 y NXDOMAIN + SOA RPZ)."""
    from matplotlib.patches import FancyBboxPatch

    fig, axes = plt.subplots(2, 2, figsize=(9.8, 4.75))
    cards = [
        (
            "A. Respuesta ordinaria · Cloudflare Estándar (1.1.1.1)",
            "Trama #5 (124 B) · TCP/53 · TxID 0xe52f · pornhub.com (A)",
            "#1B9E77", "#ECFDF5",
            [
                ("Encabezado:", "Flags 0x8180 (NOERROR) · Ans: 1 · Auth: 0 · Add: 1", "#111827"),
                ("Answer RR:", "pornhub.com  IN A  66.254.114.41  (TTL 14.400 s)", "#065F46"),
                ("Authority:", "(vacía; resolución autoritativa normal)", "#4B5563"),
                ("OPT / EDE:", "EDNS(0) sin opción EDE (sin señal de filtrado)", "#4B5563"),
            ],
        ),
        (
            "B. Sumidero + EDE 17 · Cloudflare Familiar (1.1.1.3)",
            "Trama #15 (130 B) · TCP/53 · TxID 0xc857 · pornhub.com (A)",
            "#6A3D9A", "#F5F3FF",
            [
                ("Encabezado:", "Flags 0x8180 (NOERROR) · Ans: 1 · Auth: 0 · Add: 1", "#111827"),
                ("Answer RR:", "pornhub.com  IN A  0.0.0.0  (TTL 60 s; :: en AAAA)", "#5B21B6"),
                ("Authority:", "(vacía; corte limpio sin alerta TLS de página)", "#4B5563"),
                ("OPT / EDE:", "Code 15 = EDE 17 (Filtered) · Len 2 B · EXTRA-TEXT: 0 B", "#991B1B"),
            ],
        ),
        (
            "C. Bloqueo AAAA + SOA · AdGuard Familiar (94.140.14.15)",
            "Trama #46 (195 B) · TCP/53 · TxID 0x3429 · pornhub.com (AAAA)",
            "#2B6CB0", "#EFF6FF",
            [
                ("Encabezado:", "Flags 0x8180 (NOERROR) · Ans: 0 (NODATA) · Auth: 1", "#111827"),
                ("Answer RR:", "(vacía en AAAA; en A devuelve página 94.140.14.35)", "#1E40AF"),
                ("Authority:", "SOA fake-for-negative-caching.adguard.com (TTL 3.600 s)", "#1E3A8A"),
                ("OPT / EDE:", "Code 15 = EDE 17 (Filtered) · Len 2 B · EXTRA-TEXT: 0 B", "#991B1B"),
            ],
        ),
        (
            "D. NXDOMAIN + RPZ · CleanBrowsing Familiar (185.228.168.168)",
            "Trama #57 (182 B) · TCP/53 · TxID 0xafdf · pornhub.com (A)",
            "#D95F02", "#FFF7ED",
            [
                ("Encabezado:", "Flags 0x8183 (RCODE 3: NXDOMAIN) · Ans: 0 · Auth: 1", "#9A3412"),
                ("Answer RR:", "(vacía; indistinguible de inexistencia sin referencia)", "#4B5563"),
                ("Authority:", "SOA cleanbrowsing.rpz.noc.org (TTL 3.600 s)", "#9A3412"),
                ("OPT / EDE:", "EDNS(0) sin opción EDE (sin código 17 ni categoría)", "#991B1B"),
            ],
        ),
    ]

    for ax, (title, sub, border_c, bg_c, rows) in zip(axes.flat, cards):
        ax.set_xlim(0, 10)
        ax.set_ylim(0, 6.4)
        ax.axis("off")
        box = FancyBboxPatch((0.1, 0.15), 9.8, 6.1, boxstyle="round,pad=0.12,rounding_size=0.18",
                             facecolor="white", edgecolor=border_c, linewidth=1.35)
        ax.add_patch(box)
        hdr = FancyBboxPatch((0.1, 4.75), 9.8, 1.50, boxstyle="round,pad=0.12,rounding_size=0.18",
                             facecolor=bg_c, edgecolor=border_c, linewidth=1.1)
        ax.add_patch(hdr)
        ax.text(0.35, 5.78, title, fontsize=7.6, fontweight="bold", color=border_c, va="center")
        ax.text(0.35, 5.12, sub, fontsize=6.6, family="monospace", color="#374151", va="center")

        y_positions = [4.05, 3.00, 1.95, 0.88]
        for (k, v, vc), yp in zip(rows, y_positions):
            ax.text(0.35, yp, k, fontsize=6.9, fontweight="bold", color="#374151", va="center")
            ax.text(2.15, yp, v, fontsize=6.6, family="monospace", color=vc, va="center",
                    fontweight="bold" if vc != "#4B5563" else "normal")
            if yp > 1.0:
                ax.plot([0.35, 9.65], [yp - 0.52, yp - 0.52], color="#E5E7EB", linewidth=0.6)

    fig.tight_layout(pad=0.6)
    fig.savefig(FIG_DIR / "fig14_captura_patrones_dns.pdf", bbox_inches="tight")
    plt.close(fig)


def fig15_captura_udp_tcp_pcap() -> None:
    """Evidencia visual de captura de paquetes reales (udp53_perdida_selectiva_y_tcp53_2026_12_09.pcapng):
    lista de tramas DNS y línea temporal mostrando 10,5 s sin retorno en UDP/53 hacia 1.1.1.3 frente a 4,6 ms en TCP/53."""
    from matplotlib.patches import FancyBboxPatch

    fig, (ax_top, ax_bot) = plt.subplots(2, 1, figsize=(9.6, 4.15), gridspec_kw={"height_ratios": [1.55, 1.0]})

    # Top panel: Crisp Wireshark-style packet table directly from the .pcapng capture
    ax_top.set_xlim(0, 100)
    ax_top.set_ylim(0, 8.8)
    ax_top.axis("off")
    ax_top.set_title("A. Tramas DNS reales capturadas en la interfaz de red (udp53_perdida_selectiva_y_tcp53_2026_12_09.pcapng)",
                     loc="left", fontsize=8.3, fontweight="bold", pad=4, color="#1F2937")

    cols = [(1, "Trama"), (7, "Tiempo (s)"), (17, "Origen → Destino"), (45, "Transp."), (54, "Consulta / Respuesta DNS observada")]
    hdr = FancyBboxPatch((0.3, 7.55), 99.4, 1.0, boxstyle="square,pad=0", facecolor="#1E3A5F", edgecolor="#1E3A5F")
    ax_top.add_patch(hdr)
    for cx, ct in cols:
        ax_top.text(cx, 8.05, ct, fontsize=7.0, fontweight="bold", color="white", va="center")

    rows = [
        ("#1", "0,000", "192.168.100.67 → 1.1.1.1", "UDP/53", "Query 0x234c  A pornhub.com  OPT", "#F9FAFB", "#111827"),
        ("#2", "0,004", "1.1.1.1 → 192.168.100.67", "UDP/53", "Resp. 0x234c  NOERROR  A 66.254.114.41  (3,8 ms)", "#ECFDF5", "#065F46"),
        ("#3", "0,006", "192.168.100.67 → 143.255.106.238", "UDP/53", "Query 0x02d1  A juegalo.com  OPT  (ISP nativo CL)", "#F9FAFB", "#111827"),
        ("#4", "0,009", "143.255.106.238 → 192.168.100.67", "UDP/53", "Resp. 0x02d1  NOERROR  A 104.21.6.117, 172.67.134.209 (3,1 ms)", "#ECFDF5", "#065F46"),
        ("#5", "0,010", "192.168.100.67 → 1.1.1.3", "UDP/53", "Query 0xd7a0  A pornhub.com  → SIN PAQUETE DE RETORNO (10,5 s)", "#FEF2F2", "#991B1B"),
        ("#9", "10,518", "192.168.100.67 → 1.1.1.3", "TCP/53", "Query 0x23ae  A pornhub.com  OPT  (tras handshake TCP #6–#8)", "#F9FAFB", "#111827"),
        ("#10", "10,523", "1.1.1.3 → 192.168.100.67", "TCP/53", "Resp. 0x23ae  NOERROR  A 0.0.0.0 + EDE 17 (Filtered) (4,6 ms)", "#F5F3FF", "#5B21B6"),
    ]
    for idx, (fr, tm, sd, pr, info, bg, fg) in enumerate(rows):
        yb = 6.50 - idx * 1.03
        rect = FancyBboxPatch((0.3, yb), 99.4, 0.96, boxstyle="square,pad=0", facecolor=bg, edgecolor="#E5E7EB", linewidth=0.6)
        ax_top.add_patch(rect)
        fw = "bold" if fr in ("#5", "#10") else "normal"
        ax_top.text(1, yb + 0.48, fr, fontsize=6.8, family="monospace", fontweight="bold", color=fg, va="center")
        ax_top.text(7, yb + 0.48, tm, fontsize=6.8, family="monospace", color=fg, va="center")
        ax_top.text(17, yb + 0.48, sd, fontsize=6.5, family="monospace", color=fg, va="center")
        ax_top.text(45, yb + 0.48, pr, fontsize=6.8, family="monospace", fontweight="bold", color=fg, va="center")
        ax_top.text(54, yb + 0.48, info, fontsize=6.5, family="monospace", fontweight=fw, color=fg, va="center")

    # Bottom panel: Timeline visualizing the 10.5s silent gap (>4x the 2.5s timeout)
    ax_bot.set_title("B. Línea temporal del silencio en UDP/53 frente al límite de espera (2,5 s) y la respuesta inmediata por TCP/53",
                     loc="left", fontsize=8.3, fontweight="bold", pad=5, color="#1F2937")
    ax_bot.axvspan(0.01, 2.51, color="#FEF3C7", alpha=0.65, label="Ventana de espera configurada (2,5 s)")
    ax_bot.axvspan(2.51, 10.518, color="#FEE2E2", alpha=0.55, label="Espera adicional sin retorno tardío (8,0 s extra)")
    ax_bot.axvline(0.01, color="#DC2626", linewidth=1.6, linestyle="-")
    ax_bot.axvline(2.51, color="#D97706", linewidth=1.2, linestyle="--")
    ax_bot.axvline(10.518, color="#5B21B6", linewidth=1.6, linestyle="-")

    ax_bot.annotate("Tramas #1–#4 (UDP OK)\n+ #5 UDP → 1.1.1.3",
                    xy=(0.05, 0.72), xytext=(0.32, 0.72), fontsize=6.5, fontweight="bold", color="#111827",
                    arrowprops=dict(arrowstyle="->", color="#374151", lw=0.9))
    ax_bot.text(6.15, 0.52, "10,50 s de silencio absoluto (>4× límite de 2,5 s)\nCero datagramas UDP de retorno desde 1.1.1.3",
                ha="center", va="center", fontsize=7.3, fontweight="bold", color="#991B1B",
                bbox=dict(boxstyle="round,pad=0.35", facecolor="white", edgecolor="#DC2626", linewidth=0.9))
    ax_bot.annotate("Tramas #9–#10\nTCP/53 → 1.1.1.3\n0.0.0.0 + EDE 17\n(4,6 ms)",
                    xy=(10.518, 0.50), xytext=(9.32, 0.16), fontsize=6.6, fontweight="bold", color="#5B21B6",
                    ha="center", arrowprops=dict(arrowstyle="->", color="#5B21B6", lw=1.0))

    ax_bot.set_xlim(-0.2, 11.2)
    ax_bot.set_ylim(0, 1.05)
    ax_bot.set_yticks([])
    ax_bot.set_xticks([0, 2.5, 5.0, 7.5, 10.0, 10.5])
    ax_bot.set_xticklabels(["0,0 s", "2,5 s\n(límite)", "5,0 s", "7,5 s", "10,0 s", "10,5 s"])
    ax_bot.set_xlabel("Tiempo transcurrido desde el inicio de la captura (s)", labelpad=4)
    ax_bot.legend(loc="upper center", ncol=2, frameon=False, bbox_to_anchor=(0.50, -0.48), fontsize=7.3)
    for sp in ("top", "right", "left"):
        ax_bot.spines[sp].set_visible(False)

    fig.tight_layout(h_pad=0.9)
    fig.savefig(FIG_DIR / "fig15_captura_udp_tcp_pcap.pdf", bbox_inches="tight")
    plt.close(fig)


def main() -> None:
    FIG_DIR.mkdir(parents=True, exist_ok=True)
    fig4_tcp_reclasificado()
    fig5_cobertura_pares_reclasificado()
    fig6_benchmark_9_proveedores()
    fig7_matrices_kappa_jaccard()
    fig8_transportes_4_capas()
    fig9_vpn_proxy_laboratorio()
    fig10_vpn_proxies_externos()
    fig11_ooni_chile()
    fig12_indice_confiabilidad_bandas()
    fig13_mecanismos_bloqueo_pdns()
    fig14_captura_patrones_dns()
    fig15_captura_udp_tcp_pcap()
    print("ALL 12 UNIFIED FIGURES GENERATED SUCCESSFULLY!")


if __name__ == "__main__":
    main()
