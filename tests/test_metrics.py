"""Pruebas unitarias para el módulo de métricas, Consensus Index y Trust Index."""

import pytest

from pdns_lab.metrics import (
    DEFAULT_WEIGHTS,
    TrustComponents,
    compute_trust_index,
    consensus_index_summary,
    interpret_jaccard,
    interpret_kappa_landis_koch,
    spearman_rank_correlation,
    trust_band,
)


def test_landis_koch_thresholds():
    assert interpret_kappa_landis_koch(None) == "indefinido"
    assert interpret_kappa_landis_koch(-0.05) == "sin_acuerdo"
    assert interpret_kappa_landis_koch(0.0) == "leve"
    assert interpret_kappa_landis_koch(0.20) == "leve"
    assert interpret_kappa_landis_koch(0.35) == "aceptable"
    assert interpret_kappa_landis_koch(0.55) == "moderado"
    assert interpret_kappa_landis_koch(0.75) == "sustancial"
    assert interpret_kappa_landis_koch(0.90) == "casi_perfecto"


def test_jaccard_thresholds():
    assert interpret_jaccard(None) == "indefinido"
    assert interpret_jaccard(0.05) == "muy_baja"
    assert interpret_jaccard(0.33) == "baja"
    assert interpret_jaccard(0.50) == "moderada"
    assert interpret_jaccard(0.74) == "alta"
    assert interpret_jaccard(0.99) == "muy_alta"


def test_trust_band_boundaries():
    assert trust_band(100.0)[0] == "A"
    assert trust_band(80.0)[0] == "A"
    assert trust_band(79.9)[0] == "B"
    assert trust_band(60.0)[0] == "B"
    assert trust_band(59.9)[0] == "C"
    assert trust_band(40.0)[0] == "C"
    assert trust_band(39.9)[0] == "D"
    assert trust_band(0.0)[0] == "D"
    with pytest.raises(ValueError):
        trust_band(101.0)


def test_consensus_index_summary():
    decisions = {
        "a.test": [1, 1, 1, 1],  # CI = 1.0 (unanimous)
        "b.test": [1, 1, 1, 0],  # CI = 0.75 (majority)
        "c.test": [1, 0, 0, 0],  # CI = 0.25 (minority)
        "d.test": [0, 0, 0, 0],  # CI = 0.0 (shared omission)
    }
    res = consensus_index_summary(decisions)
    assert res["n_domains"] == 4
    assert res["mean_consensus_index"] == 0.5
    assert res["unanimous_block_ci_1"] == 1
    assert res["majority_block_ci_ge_05"] == 1
    assert res["minority_block_ci_gt_0"] == 1
    assert res["shared_omission_ci_0"] == 1
    assert res["partial_disagreement_count"] == 2


def test_compute_trust_index_and_validation():
    perfect = TrustComponents(1.0, 1.0, 1.0, 1.0, 1.0)
    res = compute_trust_index(perfect)
    assert res["trust_index"] == 100.0
    assert res["risk_index"] == 0.0
    assert res["band"] == "A"

    zero_eff = TrustComponents(0.0, 1.0, 1.0, 0.0, 1.0)
    res2 = compute_trust_index(zero_eff)
    assert res2["trust_index"] == 35.0
    assert res2["band"] == "D"

    with pytest.raises(ValueError):
        compute_trust_index(TrustComponents(1.2, 1.0, 1.0, 1.0, 1.0))

    bad_w = dict(DEFAULT_WEIGHTS, efficacy=0.9)
    with pytest.raises(ValueError):
        compute_trust_index(perfect, weights=bad_w)


def test_spearman_rank_correlation():
    assert spearman_rank_correlation([90, 70, 50, 30], [88, 65, 48, 20]) == 1.0
    assert spearman_rank_correlation([90, 70, 50, 30], [20, 48, 65, 88]) == -1.0
    assert spearman_rank_correlation([10], [10]) is None
