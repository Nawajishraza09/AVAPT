from datetime import datetime

def build_html_report(target, vulnerabilities):
    rows = ""

    for v in vulnerabilities:
        if hasattr(v, "__dict__"):
            name = v.name
            severity = v.severity
            description = v.description
            impact = v.impact
            mitigation = v.mitigation
        else:
            name = v.get("name", "Unknown")
            severity = v.get("severity", "Low")
            description = v.get("description", "")
            impact = v.get("impact", "")
            mitigation = v.get("mitigation", "")

        rows += f"""
        <tr>
            <td>{v.name}</td>
            <td class="{v.severity.lower()}">{v.severity}</td>
            <td>{v.description}</td>
            <td>{v.impact}</td>
            <td>{v.mitigation}</td>
        </tr>
        """

    return f"""
    <html>
    <head>
        <style>
            body {{ font-family: Arial; padding: 20px; }}
            table {{ width: 100%; border-collapse: collapse; }}
            th, td {{ border: 1px solid #ccc; padding: 10px; }}
            th {{ background: #333; color: white; }}
            .high {{ background: #ffcccc; }}
            .medium {{ background: #fff0b3; }}
            .low {{ background: #e6ffe6; }}
        </style>
    </head>
    <body>
        <h1>Web Application Vulnerabilities Report</h1>
        <p><b>Target:</b> {target}</p>
        <p><b>Date:</b> {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</p>

        <table>
            <tr>
                <th>Vulnerability</th>
                <th>Severity</th>
                <th>Description</th>
                <th>Impact</th>
                <th>Mitigation</th>
            </tr>
            {rows or "<tr><td colspan='5'>No vulnerabilities found</td></tr>"}
        </table>
    </body>
    </html>
    """
