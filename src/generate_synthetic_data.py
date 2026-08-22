"""
Generates a small synthetic dataset shaped like the real PhishTank +
legitimate-URL dataset, so the full train -> predict pipeline can be
smoke-tested without live internet access.

This is NOT a substitute for real training data. Swap this out for
`src/fetch_phishtank.py` output (or another real dataset) before you
trust the model's predictions or cite its metrics anywhere.
"""

import os
import random

import pandas as pd

random.seed(42)

LEGIT_DOMAINS = [
    "google.com",
    "wikipedia.org",
    "github.com",
    "amazon.com",
    "microsoft.com",
    "apple.com",
    "nytimes.com",
    "bbc.co.uk",
    "stackoverflow.com",
    "reddit.com",
    "linkedin.com",
    "spotify.com",
    "netflix.com",
    "dropbox.com",
    "medium.com",
    "cloudflare.com",
    "mozilla.org",
    "python.org",
    "npmjs.com",
    "wordpress.com",
]
LEGIT_PATHS = [
    "",
    "/about",
    "/products",
    "/blog/post-1",
    "/docs",
    "/search?q=test",
    "/user/settings",
]

PHISH_KEYWORDS = [
    "login",
    "secure",
    "update",
    "verify",
    "account",
    "signin",
    "confirm",
    "wallet",
]
PHISH_BRANDS = [
    "paypa1",
    "amaz0n-support",
    "app1e-id",
    "faceb00k-security",
    "bank0famerica",
    "netfliix",
]
PHISH_TLDS = [".tk", ".ml", ".ga", ".cf", ".ru", ".xyz", ".top"]


def make_legit_url():
    domain = random.choice(LEGIT_DOMAINS)
    path = random.choice(LEGIT_PATHS)
    return f"https://{domain}{path}"


def make_phish_url():
    brand = random.choice(PHISH_BRANDS)
    kw = random.choice(PHISH_KEYWORDS)
    tld = random.choice(PHISH_TLDS)
    suffix = random.choice(["", "-" + str(random.randint(1, 999))])
    style = random.choice(["subdomain", "path", "ip"])
    if style == "subdomain":
        return f"http://{kw}{suffix}.{brand}{tld}/{kw}"
    if style == "ip":
        ip = ".".join(str(random.randint(1, 254)) for _ in range(4))
        return f"http://{ip}/{brand}/{kw}{suffix}"
    return f"http://{brand}{tld}/{kw}/{kw}{suffix}.php"


def create_dataset(
    n_per_class: int = 600, out_path: str = "data/raw/phishtank_dataset.csv"
):
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    rows = []
    for _ in range(n_per_class):
        rows.append({"url": make_legit_url(), "type": "benign"})
        rows.append({"url": make_phish_url(), "type": "phishing"})
    df = pd.DataFrame(rows).sample(frac=1, random_state=42).reset_index(drop=True)
    df.to_csv(out_path, index=False)
    print(
        f"Synthetic dataset written to {out_path} ({len(df)} rows, {n_per_class} per class)"
    )


if __name__ == "__main__":
    create_dataset()
