import re
import ipaddress
from urllib.parse import urlparse

SUSPICIOUS_KEYWORDS = [
    "login", "verify", "account", "update",
    "secure", "banking", "password", "signin",
    "confirm", "wallet", "free", "gift"
]

SHORTENERS = [
    "bit.ly", "tinyurl.com", "t.co",
    "goo.gl", "ow.ly", "is.gd"
]


def analyze_url(url):

    score = 0
    reasons = []

    url = url.strip()

    if not url:
        return 0, ["Empty URL"]

    # Add default scheme if missing
    if not re.match(r"^https?://", url, re.I):
        url = "http://" + url
        score += 1
        reasons.append("URL has no explicit scheme")

    try:
        parsed = urlparse(url)
        hostname = parsed.hostname

        if not hostname:
            return 100, ["Invalid URL: hostname missing"]

        # Check HTTPS
        if parsed.scheme.lower() != "https":
            score += 1
            reasons.append("Not using HTTPS")

        # Check IP address
        try:
            ipaddress.ip_address(hostname)
            score += 3
            reasons.append("Uses an IP address instead of a domain")
        except ValueError:
            pass

        # Check suspicious keywords
        for word in SUSPICIOUS_KEYWORDS:
            if word in url.lower():
                score += 1
                reasons.append("Suspicious keyword: " + word)

        # Check @ symbol
        if "@" in url:
            score += 3
            reasons.append("Contains @ symbol")

        # Check URL length
        if len(url) > 75:
            score += 1
            reasons.append("Unusually long URL")

        # Check excessive subdomains
        if len(hostname.split(".")) > 3:
            score += 2
            reasons.append("Too many subdomains")

        # Check multiple hyphens
        if hostname.count("-") >= 2:
            score += 1
            reasons.append("Multiple hyphens in domain")

        # Check punycode
        if "xn--" in hostname.lower():
            score += 2
            reasons.append("Punycode domain detected")

        # Check URL shorteners
        if hostname.lower() in SHORTENERS:
            score += 2
            reasons.append("URL shortener detected")

        return score, reasons

    except Exception:
        return 100, ["Could not parse URL"]


def main():

    print("=" * 50)
    print("          PHISHING URL DETECTOR")
    print("=" * 50)

    url = input("\nEnter URL to scan: ")

    score, reasons = analyze_url(url)

    print("\n" + "=" * 50)
    print("                SCAN REPORT")
    print("=" * 50)

    print("Risk Score:", score)

    if score >= 5:
        print("Result: HIGH RISK - Suspicious URL")
    elif score >= 2:
        print("Result: MEDIUM RISK - Check Carefully")
    else:
        print("Result: LOW RISK - No obvious warning signs")

    print("\nDetection Details:")

    if reasons:
        for reason in reasons:
            print("[!] ", reason)
    else:
        print("[+] No suspicious patterns detected")

    print("\nNote: This is an educational rule-based tool.")
    print("It cannot guarantee that a URL is safe.")

    print("=" * 50)


if __name__ == "__main__":
    main()
    
