import os
from datetime import datetime

REPORT_DIR = "reports"

def save_report(html):
    os.makedirs(REPORT_DIR, exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"report_{timestamp}.html"
    path = os.path.join(REPORT_DIR, filename)

    with open(path, "w", encoding="utf-8") as f:
        f.write(html)

    return path

def list_reports():
    if not os.path.exists(REPORT_DIR):
        return []
    return sorted(os.listdir(REPORT_DIR), reverse=True)
