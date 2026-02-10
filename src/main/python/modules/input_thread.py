from PyQt5.QtCore import QThread, pyqtSignal
from modules.input_tester import test_input_fields
from utils.reporting.vulnerability import Vulnerability

class InputTestThread(QThread):
    output_signal = pyqtSignal(str)
    finished_signal = pyqtSignal()
    vuln_signal = pyqtSignal(object)

    def __init__(self, target_url):
        super().__init__()
        self.target_url = target_url

    def run(self):
        results = test_input_fields(self.target_url)

        for result in results:
            self.output_signal.emit(result)

            # Convert findings into Vulnerability objects
            if result.startswith("⚠ Reflected input detected"):
                vuln = Vulnerability(
                    name="Reflected Input Vulnerability",
                    severity="Medium",
                    description="User-supplied input is reflected in the response without proper sanitization.",
                    impact="May lead to XSS or injection attacks.",
                    mitigation="Validate and sanitize all user input. Use output encoding."
                )
                self.vuln_signal.emit(vuln)

        self.finished_signal.emit()
