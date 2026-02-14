from utils.reporting.vulnerability import Vulnerability

RISK_MAP = {
    "High": "High",
    "Medium": "Medium",
    "Low": "Low",
    "Informational": "Low"
}

def zap_alert_to_vulnerability(alert):
    """
    Convert a single ZAP alert dict into a Vulnerability object
    """

    name = alert.get("alert", "ZAP Finding")
    severity = RISK_MAP.get(alert.get("risk", "Low"), "Low")

    description = (
        f"{alert.get('description', '')}\n\n"
        f"URL: {alert.get('url', '')}\n"
        f"Parameter: {alert.get('param', 'N/A')}\n"
        f"Confidence: {alert.get('confidence', 'N/A')}"
    )

    impact = alert.get("confidence", "Unknown")
    mitigation = alert.get("solution", "Refer to OWASP documentation")

    return Vulnerability(
        name=name,
        severity=severity,
        description=description,
        impact=impact,
        mitigation=mitigation
    )
