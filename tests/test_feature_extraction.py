from src.feature_extraction import extract_basic_features


def test_https_detected():
    feats = extract_basic_features("https://example.com/login")
    assert feats["https"] == 1
    assert feats["contains_login"] == 1


def test_http_not_https():
    feats = extract_basic_features("http://example.com")
    assert feats["https"] == 0


def test_ip_host_detected():
    feats = extract_basic_features("http://192.168.1.1/verify")
    assert feats["has_ip"] == 1
    assert feats["contains_verify"] == 1


def test_registered_domain_extraction():
    feats = extract_basic_features("https://accounts.google.com/signin")
    assert feats["registered_domain"] == "google.com"
    assert feats["subdomain"] == "accounts"


def test_shortener_flagged():
    feats = extract_basic_features("https://bit.ly/abc123")
    assert feats["is_shortened"] == 1


def test_high_risk_tld_flagged():
    feats = extract_basic_features("http://free-domain.tk")
    assert feats["is_high_risk_tld"] == 1


def test_common_tld_not_flagged_as_risky():
    feats = extract_basic_features("https://someones-portfolio.dev")
    assert feats["is_high_risk_tld"] == 0


def test_typosquat_of_microsoft_detected():
    feats = extract_basic_features("http://rnicrosoft.com")
    assert feats["is_likely_typosquat"] == 1


def test_typosquat_of_gmail_detected():
    feats = extract_basic_features("http://grnail.com")
    assert feats["is_likely_typosquat"] == 1


def test_real_microsoft_not_flagged_as_typosquat():
    feats = extract_basic_features("https://microsoft.com")
    assert feats["is_likely_typosquat"] == 0


def test_free_hosting_platform_flagged():
    feats = extract_basic_features("https://random-name-123.framer.app")
    assert feats["on_free_hosting_platform"] == 1


def test_normal_domain_not_flagged_as_free_hosting():
    feats = extract_basic_features("https://github.com/anthropics/claude")
    assert feats["on_free_hosting_platform"] == 0
