
import re
from urllib.parse import urlparse


URGENT_WORDS = [
    "urgent",
    "immediately",
    "act now",
    "suspended",
    "limited time",
    "expires today",
    "verify now",
    "account blocked"
]

SENSITIVE_WORDS = [
    "password",
    "otp",
    "pin",
    "credit card",
    "bank details",
    "login credentials",
    "cvv"
]

REWARD_WORDS = [
    "you won",
    "prize",
    "free gift",
    "lottery",
    "claim reward",
    "congratulations"
]

SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "cutt.ly",
    "ow.ly"
}


def invalid_result(message):
    return {
        "score": 0,
        "status": "Invalid",
        "findings": [message]
    }


def find_matches(text, words):
    """Find complete keyword or phrase matches."""

    matches = []

    for word in words:
        pattern = r"(?<!\w)" + re.escape(word) + r"(?!\w)"

        if re.search(pattern, text, re.IGNORECASE):
            matches.append(word)

    return matches


def extract_urls(text):
    """Extract HTTP and HTTPS URLs from email content."""

    return re.findall(
        r"https?://[^\s<>\"']+",
        text,
        flags=re.IGNORECASE
    )


def analyze_email(email_text):

    if not isinstance(email_text, str):
        return invalid_result("Email content must be provided as text.")

    email_text = email_text.strip()

    if not email_text:
        return invalid_result("No email content was provided.")

    if len(email_text) > 100000:
        return invalid_result(
            "Email content is too large to analyze."
        )

    text = email_text.lower()

    score = 0
    findings = []

    # 1. Urgency detection
    urgent_matches = find_matches(text, URGENT_WORDS)

    if urgent_matches:
        score += 20

        findings.append(
            "Urgent or pressure-based language detected: "
            + ", ".join(urgent_matches)
        )

    # 2. Sensitive information detection
    sensitive_matches = find_matches(text, SENSITIVE_WORDS)

    if sensitive_matches:
        score += 25

        findings.append(
            "Sensitive information-related terms detected: "
            + ", ".join(sensitive_matches)
        )

    # 3. Reward and prize detection
    reward_matches = find_matches(text, REWARD_WORDS)

    if reward_matches:
        score += 15

        findings.append(
            "Unexpected reward or prize-related language detected: "
            + ", ".join(reward_matches)
        )

    # 4. URL detection
    links = extract_urls(email_text)

    if links:
        score += min(len(links) * 10, 20)

        findings.append(
            f"{len(links)} URL(s) detected. "
            "Check the destination carefully before opening."
        )

    # 5. Shortened URL detection
    shortened_links = []

    for link in links:
        try:
            hostname = urlparse(link).hostname

            if hostname:
                hostname = hostname.lower().rstrip(".")

                if hostname in SHORTENERS:
                    shortened_links.append(hostname)

        except ValueError:
            continue

    if shortened_links:
        score += 15

        findings.append(
            "URL shortening services detected: "
            + ", ".join(sorted(set(shortened_links)))
        )

    # 6. Authentication information targeting
    authentication_words = {
        "otp",
        "password",
        "pin",
        "login credentials"
    }

    targeted_words = [
        word for word in sensitive_matches
        if word in authentication_words
    ]

    if targeted_words:
        score += 10

        findings.append(
            "The email may be targeting authentication information."
        )

    # 7. Suspicious email attachment language
    attachment_words = [
        "open the attachment",
        "download the attachment",
        "enable macros",
        "attached invoice",
        "attached document"
    ]

    attachment_matches = find_matches(
        text,
        attachment_words
    )

    if attachment_matches:
        score += 10

        findings.append(
            "Potentially risky attachment-related instructions detected: "
            + ", ".join(attachment_matches)
        )

    # Keep score within 0–100.
    score = min(score, 100)

    # Risk classification
    if score >= 60:
        status = "High Risk"
    elif score >= 30:
        status = "Suspicious"
    else:
        status = "Lower Risk"

    if not findings:
        findings.append(
            "No obvious phishing indicators were detected."
        )

    return {
        "score": score,
        "status": status,
        "findings": findings
    }
