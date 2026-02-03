from PyQt5.QtCore import QThread, pyqtSignal
from modules.input_tester import test_input_fields

class InputTestThread(QThread):
    output_signal = pyqtSignal(str)
    finished_signal = pyqtSignal()

    def __init__(self, target_url):
        super().__init__()
        self.target_url = target_url

    def run(self):
        results = test_input_fields(self.target_url)

        for result in results:
            self.output_signal.emit(result)

        self.finished_signal.emit()
