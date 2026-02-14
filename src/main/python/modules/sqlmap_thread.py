from PyQt5.QtCore import QThread, pyqtSignal
from modules.sqlmap_scanner import run_sqlmap
from parser.sqlmap_parser import parse_sqlmap_output, sqlmap_findings_to_vulns

class SQLMapThread(QThread):
    output_signal = pyqtSignal(str)
    finished_signal = pyqtSignal()
    vuln_signal = pyqtSignal(object)

    def __init__(self, target_url):
        super().__init__()
        self.target_url = target_url

    def run(self):
        output_lines = []

        for line in run_sqlmap(self.target_url):
            output_lines.append(line)
            self.output_signal.emit(line)

        findings = parse_sqlmap_output(output_lines)
        vulns = sqlmap_findings_to_vulns(findings)

        for vuln in vulns:
            self.vuln_signal.emit(vuln)
            self.output_signal.emit(f"[VULN] {vuln.description}")
        self.finished_signal.emit()
