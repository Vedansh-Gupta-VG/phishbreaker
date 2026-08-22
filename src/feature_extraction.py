import math
import re
from urllib.parse import urlparse

import tldextract

from src.utils import get_domain_age, get_http_headers, get_ssl_info, safe_dns_lookup

# Use tldextract's bundled snapshot only - never fetch the public suffix list
# over the network at runtime (avoids startup slowdowns/failures in sandboxed
# or offline deployment environments).
_tld_extractor = tldextract.TLDExtract(suffix_list_urls=())

IP_REGEX = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "goo.gl",
    "t.co",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "adf.ly",
    "shorte.st",
    "cutt.ly",
    "rebrand.ly",
}

HIGH_RISK_TLDS = {
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "xyz",
    "top",
    "work",
    "click",
    "link",
    "loan",
    "win",
    "review",
    "racing",
    "party",
    "download",
    "stream",
    "bid",
    "men",
    "date",
    "faith",
    "science",
    "accountant",
    "cricket",
}


FREE_HOSTING_PLATFORMS = {
    "framer.app",
    "framer.website",
    "framer.wiki",
    "framer.ai",
    "weebly.com",
    "weeblysite.com",
    "wixsite.com",
    "duckdns.org",
    "github.io",
    "netlify.app",
    "vercel.app",
    "herokuapp.com",
    "blogspot.com",
    "firebaseapp.com",
    "glitch.me",
    "repl.co",
    "pages.dev",
    "ngrok.io",
    "000webhostapp.com",
    "square.site",
    "carrd.co",
    "webflow.io",
    "typedream.app",
    "notion.site",
    "sites.google.com",
}
SUSPICIOUS_KEYWORDS = (
    "login",
    "secure",
    "update",
    "pay",
    "account",
    "verify",
    "bank",
    "confirm",
    "signin",
    "webscr",
    "wallet",
    "invoice",
    "reset",
)


KNOWN_BRANDS = {
    "google",
    "youtube",
    "facebook",
    "microsoft",
    "apple",
    "amazon",
    "wikipedia",
    "instagram",
    "twitter",
    "linkedin",
    "github",
    "reddit",
    "netflix",
    "yahoo",
    "bing",
    "outlook",
    "gmail",
    "whatsapp",
    "tiktok",
    "pinterest",
    "spotify",
    "dropbox",
    "adobe",
    "salesforce",
    "zoom",
    "slack",
    "paypal",
    "ebay",
    "stackoverflow",
    "wordpress",
    "medium",
    "quora",
    "cloudflare",
    "mozilla",
    "npmjs",
    "docker",
    "gitlab",
    "bitbucket",
    "atlassian",
    "notion",
    "figma",
    "canva",
    "airbnb",
    "uber",
    "booking",
    "tripadvisor",
    "nytimes",
    "bbc",
    "cnn",
    "imdb",
    "twitch",
    "discord",
    "telegram",
    "signal",
    "protonmail",
    "icloud",
    "samsung",
    "intel",
    "nvidia",
    "oracle",
    "ibm",
    "sap",
    "cisco",
    "vmware",
    "anthropic",
    "openai",
    "claude",
    "chatgpt",
    "huggingface",
    "kaggle",
    "coursera",
    "udemy",
    "chase",
    "wellsfargo",
    "bankofamerica",
    "citibank",
    "hsbc",
    "americanexpress",
    "venmo",
    "stripe",
    "coinbase",
    "binance",
}


def _levenshtein(a: str, b: str) -> int:
    """Plain edit distance, no external dependency needed - domain labels
    are short (a handful of chars) so an O(n*m) table is trivially fast."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i] + [0] * len(b)
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr[j] = min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost)
        prev = curr
    return prev[-1]


def brand_typosquat_signal(domain_label: str) -> tuple[int, int]:
    """
    Returns (is_likely_typosquat, min_distance_to_known_brand).
    Flags domains that are close (1-2 edit distance) to a known brand's core
    name but not an exact match - e.g. "rnicrosoft" vs "microsoft" (distance 2,
    r+n substituted for m), "gogle" vs "google" (distance 1).
    """
    domain_label = (domain_label or "").lower()
    if not domain_label or domain_label in KNOWN_BRANDS:
        return 0, 99  # exact match to a real brand - not a typosquat
    best = 99
    for brand in KNOWN_BRANDS:
        # skip brands wildly different in length - cheap pre-filter
        if abs(len(domain_label) - len(brand)) > 3:
            continue
        d = _levenshtein(domain_label, brand)
        best = min(best, d)
    is_typosquat = 1 if best <= 2 else 0
    return is_typosquat, best


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def extract_basic_features(url: str) -> dict:
    url = url or ""
    try:
        parsed = urlparse(url if "://" in url else "https://" + url)
        netloc = parsed.netloc or ""
        path = parsed.path or ""
        query = parsed.query or ""
    except ValueError:
        parsed = None
        netloc = ""
        path = ""
        query = ""

    extracted = _tld_extractor(url)
    subdomain = extracted.subdomain or ""
    suffix = extracted.suffix or ""
    if hasattr(extracted, "top_domain_under_public_suffix"):
        registered_domain = extracted.top_domain_under_public_suffix
    else:
        import warnings
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            registered_domain = extracted.registered_domain
    
    if not registered_domain:
        registered_domain = parsed.netloc if parsed else ""

    host_for_ip_check = netloc.split(":")[0]
    lower_url = url.lower()

    domain_label = registered_domain.split(".")[0] if registered_domain else ""
    is_typosquat, brand_distance = brand_typosquat_signal(domain_label)
    on_free_host = 1 if registered_domain.lower() in FREE_HOSTING_PLATFORMS else 0
    subdomain_entropy = round(_shannon_entropy(subdomain), 3) if subdomain else 0.0

    features = {
        # raw identifiers - dropped before feeding the model, used for
        # whitelist checks / logging
        "domain": netloc,
        "registered_domain": registered_domain,
        "subdomain": subdomain,
        # structural
        "url_length": len(url),
        "num_dots": url.count("."),
        "num_hyphens": url.count("-"),
        "num_underscores": url.count("_"),
        "num_slashes": url.count("/"),
        "num_digits": sum(c.isdigit() for c in url),
        "num_subdirs": path.count("/"),
        "num_params": query.count("="),
        "num_fragments": url.count("#"),
        "num_at_symbols": url.count("@"),
        "num_subdomains": len(subdomain.split(".")) if subdomain else 0,
        "path_length": len(path),
        "query_length": len(query),
        "hostname_length": len(netloc),
        "url_entropy": round(_shannon_entropy(url), 3),
        # security-relevant
        "https": 1 if parsed is not None and parsed.scheme == "https" else 0,
        "has_ip": 1 if IP_REGEX.match(host_for_ip_check) else 0,
        "has_port": 1 if ":" in netloc else 0,
        "is_shortened": 1 if registered_domain.lower() in SHORTENER_DOMAINS else 0,
        "is_high_risk_tld": 1 if (suffix or "").lower() in HIGH_RISK_TLDS else 0,
        "is_likely_typosquat": is_typosquat,
        "brand_edit_distance": min(brand_distance, 6),
        "on_free_hosting_platform": on_free_host,
        "subdomain_entropy": subdomain_entropy,
        "double_slash_redirect": 1 if path.count("//") > 0 else 0,
        # keyword heuristics
        **{f"contains_{kw}": int(kw in lower_url) for kw in SUSPICIOUS_KEYWORDS},
    }
    return features


def extract_network_features(url: str) -> dict:
    """
    DNS/WHOIS/SSL/HTTP features. Slower (real network calls) - only used when
    include_network=True, e.g. for the web UI's "deep scan" or offline analysis,
    not for bulk training.
    """
    parsed = urlparse(url if "://" in url else "https://" + url)
    domain = parsed.netloc

    net_features = {
        "dns_ttl": None,
        "dns_resolves": 0,
        "domain_age": None,
        "ssl_days_left": None,
        "ssl_issuer": None,
        "redirects": None,
        "has_csp": None,
        "server": None,
    }

    ttl, resolves = safe_dns_lookup(domain)
    net_features["dns_ttl"] = ttl
    net_features["dns_resolves"] = 1 if resolves else 0

    net_features["domain_age"] = get_domain_age(domain)

    ssl_info = get_ssl_info(domain)
    if ssl_info:
        net_features["ssl_days_left"] = ssl_info.get("days_left")
        net_features["ssl_issuer"] = ssl_info.get("issued_by")

    headers = get_http_headers(url)
    if headers:
        net_features["redirects"] = headers.get("redirects")
        net_features["has_csp"] = 1 if headers.get("has_csp") else 0
        net_features["server"] = headers.get("server")

    return net_features


def extract_features(url: str, include_network: bool = False) -> dict:
    basic = extract_basic_features(url)
    if include_network:
        return {**basic, **extract_network_features(url)}
    return basic
