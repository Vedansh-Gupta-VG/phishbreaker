from src.security import is_url_safe_to_fetch, normalize_url


def test_normalize_adds_scheme():
    # https, not http: most legitimate sites serve over HTTPS today, so
    # defaulting a scheme-less input to http was silently making it look
    # insecure to the model even when the real site uses https.
    assert normalize_url("example.com").startswith("https://")


def test_public_url_is_safe():
    safe, reason = is_url_safe_to_fetch("https://example.com")
    assert safe is True
    assert reason is None


def test_localhost_blocked():
    safe, reason = is_url_safe_to_fetch("http://localhost:5000/admin")
    assert safe is False


def test_loopback_ip_blocked():
    safe, reason = is_url_safe_to_fetch("http://127.0.0.1/secret")
    assert safe is False


def test_private_ip_blocked():
    safe, reason = is_url_safe_to_fetch("http://192.168.1.1/")
    assert safe is False


def test_cloud_metadata_ip_blocked():
    safe, reason = is_url_safe_to_fetch("http://169.254.169.254/latest/meta-data/")
    assert safe is False


def test_domain_not_dns_checked_by_default():
    """
    By default (check_dns=False, matching the app's default INCLUDE_NETWORK_FEATURES=false),
    we never resolve the hostname's DNS ourselves - we only forward the URL to VirusTotal.
    A domain must never be blocked just because local DNS resolution behaves oddly
    (e.g. antivirus/VPN DNS interception returning a private address for a real domain).
    """
    safe, reason = is_url_safe_to_fetch("https://github.com/anthropics/claude")
    assert safe is True
    assert reason is None
