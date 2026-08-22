from src.predict import model_status, predict_url


def test_predict_returns_expected_shape():
    result = predict_url("https://example.com", include_reputation=False)
    for key in (
        "label",
        "model_prob",
        "vt",
        "safe_score",
        "features",
        "model_available",
    ):
        assert key in result
    assert result["label"] in ("Phishing", "Legitimate")
    assert 0 <= result["safe_score"] <= 100


def test_model_status_reports_when_missing():
    status = model_status()
    assert "loaded" in status


def test_well_known_domain_is_whitelisted():
    """
    Bare root domains (no path) are a shape the URL-structure-only model has
    weak signal on - well-known global sites (google.com, microsoft.com, etc.)
    must resolve to Legitimate via the allowlist regardless of what the model
    alone would guess. See data/whitelist.txt.
    """
    result = predict_url("microsoft.com", include_reputation=False)
    assert result["label"] == "Legitimate"
    assert result["safe_score"] == 100.0
