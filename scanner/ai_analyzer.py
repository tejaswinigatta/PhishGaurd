
def explain_analysis(result, analysis_type="URL"):

    if not isinstance(result, dict) or not result:
        return {
            "title": "No analysis available",
            "explanation": "Run a URL or email analysis first.",
            "recommendations": [
                "Submit content to an analyzer before requesting an explanation."
            ]
        }

    # Safely read the analysis result.
    try:
        score = int(result.get("score", 0))
    except (ValueError, TypeError):
        score = 0

    score = max(0, min(score, 100))

    status = result.get("status", "Unknown")
    findings = result.get("findings", [])

    if not isinstance(findings, list):
        findings = []

    analysis_type = str(analysis_type).strip().upper()

    if analysis_type not in ("URL", "EMAIL"):
        analysis_type = "URL"

    # Generate explanation based on risk score.
    if status == "Invalid":
        explanation = (
            "The submitted content could not be analyzed because "
            "it did not pass the input validation checks."
        )

        recommendations = [
            "Check the submitted content.",
            "Provide a valid URL or non-empty email message.",
            "Submit the corrected content for analysis."
        ]

    elif score >= 60:
        explanation = (
            f"The {analysis_type.lower()} analysis detected multiple "
            "warning signs. These characteristics are commonly associated "
            "with phishing attempts. Treat the content as high risk "
            "until it has been independently verified."
        )

        recommendations = [
            "Do not click suspicious links or download unexpected attachments.",
            "Never share passwords, OTPs, PINs or banking information.",
            "Verify the sender or website using an independently obtained official contact.",
            "Report the suspicious content to your organization's security team."
        ]

    elif score >= 30:
        explanation = (
            f"The {analysis_type.lower()} analysis detected some suspicious "
            "characteristics. These indicators do not prove malicious intent, "
            "but additional verification is recommended before interacting "
            "with the content."
        )

        recommendations = [
            "Carefully verify the sender and destination website.",
            "Avoid entering personal or financial information.",
            "Do not trust unexpected requests without independent verification.",
            "Check suspicious links before visiting them."
        ]

    else:
        explanation = (
            f"The {analysis_type.lower()} analysis detected relatively few "
            "suspicious patterns. However, phishing content can avoid "
            "basic detection rules, so this result does not establish "
            "that the content is safe."
        )

        recommendations = [
            "Continue checking the sender and website authenticity.",
            "Avoid sharing sensitive information through unexpected requests.",
            "Use official websites or applications for important transactions.",
            "Remain cautious with unexpected links and attachments."
        ]

    # Add findings-based context.
    if findings:
        findings_summary = (
            f"The analyzer identified {len(findings)} finding(s). "
            "Review them individually to understand the detected warning signs."
        )
    else:
        findings_summary = (
            "No specific warning signs were recorded by the analyzer."
        )

    return {
        "title": f"{analysis_type} Analysis Explanation",
        "explanation": explanation,
        "findings_summary": findings_summary,
        "status": status,
        "score": score,
        "findings": findings,
        "recommendations": recommendations
    }
