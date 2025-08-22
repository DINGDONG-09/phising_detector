# features.py
import math, re
from urllib.parse import urlparse
import tldextract

SUSPICIOUS_WORDS = [
    "login", "verify", "update", "secure", "account",
    "bank", "confirm", "signin", "password", "scanner"
]

SUSPICIOUS_TLDS = {"zip", "xyz", "top", "click", "work", "country", "gq", "ml", "cf"}

def has_ip(host: str) -> bool:
    return bool(re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host))

def shannon_entropy(s: str) -> float:
    if not s: return 0.0
    from collections import Counter
    c, n = Counter(s), len(s)
    return -sum((v/n)*math.log2(v/n) for v in c.values())

def url_to_features(url: str):
    p = urlparse(url if isinstance(url, str) else "")
    ext = tldextract.extract(url)
    host, path, query, scheme = p.hostname or "", p.path or "", p.query or "", (p.scheme or "").lower()
    tld = (ext.suffix or "").split(".")[-1] if ext.suffix else ""

    url_len      = len(url)
    host_len     = len(host)
    path_len     = len(path)
    num_digits   = sum(ch.isdigit() for ch in url)
    num_dashes   = url.count("-")
    num_dots     = url.count(".")
    num_special  = sum(ch in "@%?&=+#$!:;" for ch in url)

    uses_https   = 1 if scheme == "https" else 0
    at_symbol    = 1 if "@" in url else 0
    dbl_slash    = 1 if "//" in path.strip("/") else 0
    is_ip_host   = 1 if has_ip(host) else 0
    tld_sus      = 1 if tld in SUSPICIOUS_TLDS else 0

    # Only look at path+query for suspicious words
    u_l = (path + ("?" + query if query else "")).lower()
    word_hits = sum(1 for w in SUSPICIOUS_WORDS if w in u_l)

    subdomain_depth = len([p for p in ext.subdomain.split(".") if p]) if ext.subdomain else 0
    path_entropy = shannon_entropy(path)
    host_entropy = shannon_entropy(host)

    return [
        url_len, host_len, path_len, num_digits, num_dashes, num_dots,
        num_special, uses_https, at_symbol, dbl_slash, is_ip_host,
        tld_sus, word_hits, subdomain_depth, path_entropy, host_entropy
    ]
