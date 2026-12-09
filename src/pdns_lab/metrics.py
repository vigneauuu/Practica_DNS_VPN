"""Métricas de interpretación de acuerdo, índice de consenso (Consensus Index)
e índice compuesto de confiabilidad de filtrado parental (0 a 100, bandas A-D)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Mapping, Sequence


DEFAULT_WEIGHTS: dict[str, float] = {
    "efficacy": 0.55,
    "precision": 0.15,
    "consistency": 0.10,
    "transparency": 0.10,
    "availability": 0.10,
}

SENSITIVITY_SCHEMES: dict[str, dict[str, float]] = {
    "equilibrado": DEFAULT_WEIGHTS,
    "enfasis_eficacia": {
        "efficacy": 0.65,
        "precision": 0.15,
        "consistency": 0.08,
        "transparency": 0.07,
        "availability": 0.05,
    },
    "enfasis_operacion": {
        "efficacy": 0.45,
        "precision": 0.15,
        "consistency": 0.15,
        "transparency": 0.15,
        "availability": 0.10,
    },
}


def interpret_kappa_landis_koch(kappa: float | None) -> str:
    """Escala estándar de Landis y Koch (1977) para el coeficiente Kappa de Cohen."""
    if kappa is None:
        return "indefinido"
    if kappa < 0.0:
        return "sin_acuerdo"
    if kappa <= 0.20:
        return "leve"
    if kappa <= 0.40:
        return "aceptable"
    if kappa <= 0.60:
        return "moderado"
    if kappa <= 0.80:
        return "sustancial"
    return "casi_perfecto"


def interpret_jaccard(jaccard: float | None) -> str:
    """Umbrales operativos para similitud de Jaccard sobre conjuntos de bloqueos."""
    if jaccard is None:
        return "indefinido"
    if jaccard < 0.20:
        return "muy_baja"
    if jaccard < 0.40:
        return "baja"
    if jaccard < 0.60:
        return "moderada"
    if jaccard < 0.80:
        return "alta"
    return "muy_alta"


def trust_band(score: float) -> tuple[str, str]:
    """Clasifica un puntaje de confiabilidad (0-100) en cuatro bandas A-D y nivel de riesgo."""
    if score < 0.0 or score > 100.0:
        raise ValueError(f"El puntaje debe estar entre 0 y 100, recibido: {score}")
    if score >= 80.0:
        return "A", "Alto (riesgo bajo)"
    if score >= 60.0:
        return "B", "Moderado-alto (riesgo moderado)"
    if score >= 40.0:
        return "C", "Limitado (riesgo alto)"
    return "D", "Insuficiente (riesgo crítico)"


def consensus_index_summary(domain_decisions: Mapping[str, Sequence[int]]) -> dict[str, object]:
    """Calcula el Índice de Consenso (Consensus Index, CI_d = k_d / M) por dominio
    y su distribución agregada dentro de una categoría.

    `domain_decisions`: mapeo dominio -> lista binaria (1 = bloqueo señalizado, 0 = resolución observada)
    únicamente sobre perfiles que declaran filtrar la categoría y entregaron estado comparable.
    """
    per_domain: dict[str, float] = {}
    unanimous_block = 0
    majority_block = 0
    minority_block = 0
    shared_omission = 0

    for dom, vals in domain_decisions.items():
        if not vals:
            continue
        ci = sum(1 for v in vals if v == 1) / len(vals)
        per_domain[dom] = round(ci, 4)
        if ci == 1.0:
            unanimous_block += 1
        elif ci >= 0.5:
            majority_block += 1
        elif ci > 0.0:
            minority_block += 1
        else:
            shared_omission += 1

    n = len(per_domain)
    mean_ci = round(sum(per_domain.values()) / n, 4) if n else None
    return {
        "n_domains": n,
        "mean_consensus_index": mean_ci,
        "unanimous_block_ci_1": unanimous_block,
        "majority_block_ci_ge_05": majority_block,
        "minority_block_ci_gt_0": minority_block,
        "shared_omission_ci_0": shared_omission,
        "unanimous_pct": round(unanimous_block / n * 100.0, 1) if n else None,
        "shared_omission_pct": round(shared_omission / n * 100.0, 1) if n else None,
        "partial_disagreement_count": majority_block + minority_block,
        "partial_disagreement_pct": round((majority_block + minority_block) / n * 100.0, 1) if n else None,
    }


@dataclass(frozen=True)
class TrustComponents:
    """Cinco dimensiones normalizadas en [0, 1] del Índice de Confiabilidad Parental."""
    efficacy: float
    precision: float
    consistency: float
    transparency: float
    availability: float

    def validate(self) -> None:
        for name in ("efficacy", "precision", "consistency", "transparency", "availability"):
            val = getattr(self, name)
            if not (0.0 <= val <= 1.0):
                raise ValueError(f"Componente {name} fuera de [0, 1]: {val}")


def compute_trust_index(
    components: TrustComponents,
    weights: Mapping[str, float] = DEFAULT_WEIGHTS,
) -> dict[str, object]:
    """Calcula el Índice Compuesto de Confiabilidad Parental (0-100) y su banda A-D."""
    components.validate()
    total_w = sum(weights.values())
    if abs(total_w - 1.0) > 1e-6:
        raise ValueError(f"Los pesos deben sumar 1.0, suma actual: {total_w}")

    raw = (
        weights["efficacy"] * components.efficacy
        + weights["precision"] * components.precision
        + weights["consistency"] * components.consistency
        + weights["transparency"] * components.transparency
        + weights["availability"] * components.availability
    )
    score = round(raw * 100.0, 1)
    band, label = trust_band(score)
    risk_score = round(100.0 - score, 1)
    return {
        "trust_index": score,
        "risk_index": risk_score,
        "band": band,
        "band_label": label,
        "components": {
            "efficacy": round(components.efficacy, 4),
            "precision": round(components.precision, 4),
            "consistency": round(components.consistency, 4),
            "transparency": round(components.transparency, 4),
            "availability": round(components.availability, 4),
        },
    }


def _ranks(values: Sequence[float]) -> list[float]:
    indexed = sorted(enumerate(values), key=lambda x: x[1], reverse=True)
    ranks = [0.0] * len(values)
    i = 0
    while i < len(indexed):
        j = i
        while j + 1 < len(indexed) and indexed[j + 1][1] == indexed[i][1]:
            j += 1
        avg_rank = (i + j) / 2.0 + 1.0
        for k in range(i, j + 1):
            ranks[indexed[k][0]] = avg_rank
        i = j + 1
    return ranks


def spearman_rank_correlation(xs: Sequence[float], ys: Sequence[float]) -> float | None:
    """Correlación de rangos de Spearman para validar estabilidad del ordenamiento."""
    if len(xs) != len(ys) or len(xs) < 2:
        return None
    rx, ry = _ranks(xs), _ranks(ys)
    mx = sum(rx) / len(rx)
    my = sum(ry) / len(ry)
    num = sum((a - mx) * (b - my) for a, b in zip(rx, ry))
    den_x = sum((a - mx) ** 2 for a in rx) ** 0.5
    den_y = sum((b - my) ** 2 for b in ry) ** 0.5
    if den_x == 0 or den_y == 0:
        return None
    return round(num / (den_x * den_y), 4)
