
from urllib.parse import urlparse
import ipaddress
import re


SUSPICIOUS_WORDS = [
    "login", "verify", "update", "secure",
    "account", "password", "banking",
    "confirm", "wallet", "signin"
]

SHORTENERS = [
    "bit.ly", "tinyurl.com", "t.co",
    "is.gd", "cutt.ly", "ow.ly"
]


def invalid_result(message):
    return {
        "score": 0,
        "status": "Invalid",
        "findings": [message]
    }


def validate_hostname(hostname):
    """Validate an IP address or a domain-style hostname."""

    if not hostname:
        return False, None

    hostname = hostname.rstrip(".")

    # Check whether hostname is an IP address.
    try:
        return True, ipaddress.ip_address(hostname)
    except ValueError:
        pass

    # Convert international domain names into ASCII.
    try:
        ascii_hostname = hostname.encode("idna").decode("ascii")
    except UnicodeError:
        return False, None

    if len(ascii_hostname) > 253:
        return False, None

    labels = ascii_hostname.split(".")

    for label in labels:
        if (
            not label
            or len(label) > 63
            or not re.fullmatch(
                r"[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?",
                label
            )
        ):
            return False, None

    return True, None


def analyze_url(url):

    if not isinstance(url, str):
        return invalid_result("The URL must be provided as text.")

    url = url.strip()

    if not url:
        return invalid_result("No URL was provided.")

    # Reject control characters and embedded whitespace.
    if any(ord(char) < 32 or ord(char) == 127 for char in url):
        return invalid_result("The URL contains invalid characters.")

    if any(char.isspace() for char in url):
        return invalid_result("The URL contains unexpected whitespace.")

    if "\\" in url:
        return invalid_result("The URL contains an invalid backslash.")

    # Add HTTPS when the user does not provide a protocol.
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "https://" + url

    try:
        parsed = urlparse(url)

        # Only HTTP and HTTPS URLs are supported.
        if parsed.scheme.lower() not in ("http", "https"):
            return invalid_result("Only HTTP and HTTPS URLs are supported.")

        hostname = parsed.hostname

        # Accessing port can raise ValueError for malformed ports.
        port = parsed.port

    except ValueError:
        return invalid_result("The URL format or port number is invalid.")

    if not hostname:
        return invalid_result("The URL does not contain a valid hostname.")

    valid_hostname, ip_address = validate_hostname(hostname)

    if not valid_hostname:
        return invalid_result("The hostname format is invalid.")

    score = 0
    findings = []

    hostname = hostname.lower().rstrip(".")

    # 1. HTTP protocol check.
    if parsed.scheme.lower() == "http":
        score += 15
        findings.append(
            "The URL uses HTTP instead of HTTPS."
        )

    # 2. IP address check.
    if ip_address is not None:
        score += 25
        findings.append(
            "The hostname is an IP address instead of a domain name."
        )

        if not ip_address.is_global:
            score += 10
            findings.append(
                "The IP address is not publicly routable."
            )

    # 3. URL length check.
    if len(url) > 100:
        score += 10
        findings.append(
            "The URL is unusually long."
        )

    # 4. Subdomain check.
    if ip_address is None and hostname.count(".") >= 4:
        score += 10
        findings.append(
            "The hostname contains many subdomains."
        )

    # 5. Credentials inside URL.
    if parsed.username is not None or parsed.password is not None:
        score += 20
        findings.append(
            "The URL contains embedded username or password information."
        )

    # 6. URL shortener check.
    if hostname in SHORTENERS:
        score += 20
        findings.append(
            "The URL uses a known link-shortening service."
        )

    # 7. Suspicious keyword check.
    lowered_url = url.lower()

    matched_words = [
        word for word in SUSPICIOUS_WORDS
        if word in lowered_url
    ]

    if matched_words:
        score += min(len(matched_words) * 5, 20)

        findings.append(
            "Potentially suspicious keywords found: "
            + ", ".join(matched_words)
        )

    # 8. Multiple protocol patterns.
    if re.search(r"https?://.*https?://", url, re.IGNORECASE):
        score += 15
        findings.append(
            "The URL contains multiple protocol patterns."
        )

    # 9. Unusual port check.
    if port is not None and port not in (80, 443):
        score += 5
        findings.append(
            "The URL uses a non-standard web port."
        )

    # Keep score within 0–100.
    score = min(score, 100)

    if not findings:
        findings.append(
            "No obvious suspicious URL patterns were detected."
        )

    # Risk classification.
    if score >= 60:
        status = "High Risk"
    elif score >= 30:
        status = "Suspicious"
    else:
        status = "Lower Risk"

    return {
        "url": url,
        "score": score,
        "status": status,
        "findings": findings
    }
