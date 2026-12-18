import ipaddress
import re
import socket
import ssl
from urllib.parse import urlparse

import dns.resolver
import requests
import whois

SUSPICIOUS_URL_KEYWORDS = [
    "login",
    "verify",
    "update",
    "secure",
    "account",
    "banking",
    "signin",
    "confirm",
    "invoice",
    "bonus",
    "free",
    "wallet",
]

RISKY_TLDS = {
    "xyz",
    "top",
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "click",
    "link",
    "work",
    "support",
    "rest",
    "zip",
    "mov",
}

SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "cutt.ly",
    "rb.gy",
}


def _query_dns(domain: str, rdtype: str):
    try:
        answers = dns.resolver.resolve(domain, rdtype, lifetime=3)
        vals = [r.to_text().strip('"') for r in answers]
        return vals if vals else None
    except Exception:
        return None


def _get_ssl_info(hostname: str):
    ctx = ssl.create_default_context()
    try:
        with ctx.wrap_socket(socket.socket(socket.AF_INET), server_hostname=hostname) as sock:
            sock.settimeout(4)
            sock.connect((hostname, 443))
            cert = sock.getpeercert()
            issuer_parts = []
            for tup in cert.get("issuer", ()):
                for k, v in tup:
                    issuer_parts.append(f"('{k}', '{v}')")
            issuer_str = f"(({', '.join(issuer_parts)}))" if issuer_parts else None
            return {
                "issuer": issuer_str,
                "valid_from": cert.get("notBefore"),
                "valid_until": cert.get("notAfter"),
                "tls_version": sock.version(),
            }
    except Exception:
        return {}


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _add_signal(indicators: list, breakdown: list, label: str, points: int):
    indicators.append(label)
    breakdown.append({"label": label, "points": points})
    return points


def scan_url(raw_url: str) -> dict:
    url = raw_url.strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    path_and_query = f"{parsed.path}?{parsed.query}".lower()
    parts = [p for p in host.split(".") if p]
    subdomain = ".".join(parts[:-2]) if len(parts) > 2 else ""
    tld = parts[-1] if len(parts) > 1 else ""
    port_display = str(parsed.port) if parsed.port else "Default"

    details = {
        "Protocol": parsed.scheme or "unknown",
        "Domain": host,
        "Port": port_display,
        "Subdomain": subdomain,
        "TLD": tld,
        "URL Length": str(len(url)),
    }

    try:
        details["IP Address"] = socket.gethostbyname(host)
    except Exception:
        pass

    for rtype, label in [("A", "DNS A"), ("AAAA", "DNS AAAA"), ("CNAME", "DNS CNAME")]:
        res = _query_dns(host, rtype)
        if res:
            details[label] = str(res)

    try:
        w = whois.whois(host)
        if w.registrar:
            details["Registrar"] = str(w.registrar)
        if w.creation_date:
            details["Creation Date"] = str(w.creation_date)
        if w.expiration_date:
            details["Expiry Date"] = str(w.expiration_date)
        if w.name_servers:
            details["Name Servers"] = str(w.name_servers)
    except Exception:
        pass

    ssl_info = _get_ssl_info(host)
    if ssl_info.get("issuer"):
        details["SSL Issuer"] = ssl_info["issuer"]
    if ssl_info.get("valid_from"):
        details["SSL Valid From"] = ssl_info["valid_from"]
    if ssl_info.get("valid_until"):
        details["SSL Valid Until"] = ssl_info["valid_until"]
    if ssl_info.get("tls_version"):
        details["TLS Version"] = ssl_info["tls_version"]

    headers_lower = {}
    http_reachable = False
    try:
        r = requests.get(url, timeout=6, allow_redirects=True, headers={"User-Agent": "Mozilla/5.0"})
        http_reachable = True
        details["HTTP Status"] = str(r.status_code)
        details["Final URL"] = r.url
        details["Redirect Count"] = str(len(r.history))
        if r.headers.get("Server"):
            details["Server"] = r.headers.get("Server")
        if r.headers.get("Content-Type"):
            details["Content Type"] = r.headers.get("Content-Type")
        headers_lower = {k.lower(): v for k, v in r.headers.items()}
    except Exception:
        pass

    hsts = "Present" if "strict-transport-security" in headers_lower else "Missing"
    csp = "Present" if "content-security-policy" in headers_lower else "Missing"
    xfo = "Present" if "x-frame-options" in headers_lower else "Missing"
    xcto = "Present" if "x-content-type-options" in headers_lower else "Missing"

    details["Strict-Transport-Security"] = hsts
    details["Content-Security-Policy"] = csp
    details["X-Frame-Options"] = xfo
    details["X-Content-Type-Options"] = xcto

    indicators = []
    score_breakdown = []
    risk_score = 0

    if _is_ip(host):
        risk_score += _add_signal(indicators, score_breakdown, "URL uses direct IP address instead of domain name", 35)
    if "xn--" in host:
        risk_score += _add_signal(indicators, score_breakdown, "Punycode/IDN domain detected (possible homograph attack)", 30)
    if "@" in url:
        risk_score += _add_signal(indicators, score_breakdown, "URL contains '@' symbol (possible host confusion)", 30)
    if parsed.scheme != "https":
        risk_score += _add_signal(indicators, score_breakdown, "Connection is not using HTTPS", 25)
    elif not ssl_info.get("issuer"):
        risk_score += _add_signal(indicators, score_breakdown, "SSL certificate could not be verified", 25)
    if tld in RISKY_TLDS:
        risk_score += _add_signal(indicators, score_breakdown, f"High-risk or commonly abused TLD (.{tld})", 25)
    if host in SHORTENER_DOMAINS:
        risk_score += _add_signal(indicators, score_breakdown, f"URL shortener domain detected ({host})", 20)

    matched_kw = [kw for kw in SUSPICIOUS_URL_KEYWORDS if kw in path_and_query or kw in host]
    if matched_kw:
        pts = min(30, 15 * len(matched_kw))
        risk_score += _add_signal(indicators, score_breakdown, f"Suspicious keywords in URL: {', '.join(matched_kw[:4])}", pts)

    if "-" in host and host.count("-") >= 2:
        risk_score += _add_signal(indicators, score_breakdown, "Multiple hyphens in domain name (common in lookalike domains)", 20)
    if len(parts) >= 4:
        risk_score += _add_signal(indicators, score_breakdown, "Excessive subdomains in URL", 15)
    if len(url) > 75:
        risk_score += _add_signal(indicators, score_breakdown, "Unusually long URL", 10)
    if not http_reachable and "IP Address" not in details:
        risk_score += _add_signal(indicators, score_breakdown, "Domain does not resolve or respond (possible inactive/fake domain)", 20)
    if hsts == "Missing":
        risk_score += _add_signal(indicators, score_breakdown, "HSTS header missing", 5)
    if csp == "Missing":
        risk_score += _add_signal(indicators, score_breakdown, "CSP header missing", 5)

    risk_score = min(risk_score, 100)
    if risk_score >= 60:
        verdict = "Phishing"
        recommendation = "Phishing — Block domain, do not visit links, and escalate to SOC."
    elif risk_score >= 25:
        verdict = "Suspicious"
        recommendation = "Suspicious — Quarantine or verify via official source before visiting."
    else:
        verdict = "Low Risk"
        recommendation = "Safe / Low Risk — No major phishing indicators detected."

    return {
        "risk_score": risk_score,
        "verdict": verdict,
        "recommendation": recommendation,
        "details": details,
        "indicators": indicators,
        "score_breakdown": score_breakdown,
    }
