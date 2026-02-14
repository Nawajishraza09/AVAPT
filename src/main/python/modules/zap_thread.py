from PyQt5.QtCore import QThread, pyqtSignal
from modules.zap_scanner import run_zap_scan
from parser.zap_parser import zap_alert_to_vulnerability

class ZAPThread(QThread):
    output_signal = pyqtSignal(str)
    finished_signal = pyqtSignal()
    vuln_signal = pyqtSignal(object)

    def __init__(self, target_url):
        super().__init__()
        self.target_url = target_url

    def run(self):
        alerts = run_zap_scan(self.target_url)

        if not alerts:
            self.output_signal.emit("✅ No vulnerabilities found by ZAP.")
        else:
            for alert in alerts:
                vuln = zap_alert_to_vulnerability(alert)

                self.vuln_signal.emit(vuln)   # structured
                self.output_signal.emit(
                    f"⚠ {vuln.name} ({vuln.severity})\n"
                    f"URL: {alert.get('url', '')}\n"
                )
        self.finished_signal.emit()
