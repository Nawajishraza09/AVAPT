from PyQt5.QtCore import QThread, pyqtSignal
from modules.sqlmap_scanner import run_sqlmap

class SQLMapThread(QThread):
    output_signal = pyqtSignal(str)
    finished_signal = pyqtSignal()

    def __init__(self, target_url):
        super().__init__()
        self.target_url = target_url

    def run(self):
        for output in run_sqlmap(self.target_url):
            self.output_signal.emit(output)

        self.finished_signal.emit()
