from PyQt5.QtCore import QThread, pyqtSignal
from modules.zap_scanner import run_zap_scan

class ZAPThread(QThread):
    output_signal = pyqtSignal(str)
    finished_signal = pyqtSignal()

    def __init__(self, target_url):
        super().__init__()
        self.target_url = target_url

    def run(self):
        alerts = run_zap_scan(self.target_url)

        if not alerts:
            self.output_signal.emit("✅ No vulnerabilities found by ZAP.")
        else:
            for alert in alerts:
                msg = (
                    f"\n⚠ Vulnerability: {alert['alert']}\n"
                    f"Risk Level: {alert['risk']}\n"
                    f"URL: {alert['url']}\n"
                    f"Description: {alert['description']}\n"
                    f"Solution: {alert['solution']}\n"
                    "----------------------------------------"
                )
                self.output_signal.emit(msg)

        self.finished_signal.emit()
