from PyQt5.QtWidgets import (
    QMainWindow, QLabel, QWidget, QVBoxLayout, QHBoxLayout,
    QLineEdit, QPushButton, QTextEdit,QSplitter, QToolBar,
    QListWidget, QTabWidget, QAction, QApplication
)
from PyQt5.QtCore import Qt, QUrl
from PyQt5.QtGui import QFont

from PyQt5.QtWebEngineWidgets import QWebEngineView, QWebEngineSettings

import os

from modules.sqlmap_thread import SQLMapThread
from modules.zap_thread import ZAPThread
from modules.input_thread import InputTestThread

from utils.reporting.report_builder import build_html_report
from utils.reporting.report_store import save_report
from utils.reporting.report_store import list_reports
from utils.reporting.vulnerability import Vulnerability

class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()

        self.setWindowTitle("WAVS - Web Application Vulnerabilities Scanner")
        self.resize(1400,800)

        self._create_menu()
        self._create_main_layout()

        profile = self.browser.page().profile()
        profile.setHttpUserAgent(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/120.0.0.0 Safari/537.36"
        )

        self.refresh_reports()

        self.cookie_store = self.browser.page().profile().cookieStore()
        self.cookie_store.cookieAdded.connect(self.on_cookie_added)

        self.scanning = False

        self.current_vulnerabilities = []
        self._sqlmap_detected = False

    # ---------------- MENU BAR ----------------
    def _create_menu(self):
        menubar = self.menuBar()

        file_menu = menubar.addMenu("File")
        exit_action = QAction("Exit", self)
        exit_action.triggered.connect(self.close)
        file_menu.addAction(exit_action)

        view_menu = menubar.addMenu("View")
        self.light_action = QAction("Light Mode", self, checkable=True)
        self.dark_action = QAction("Dark Mode", self, checkable=True)

        self.light_action.setChecked(True)

        self.light_action.triggered.connect(self.set_light_mode)
        self.dark_action.triggered.connect(self.set_dark_mode)

        view_menu.addAction(self.light_action)
        view_menu.addAction(self.dark_action)

        menubar.addMenu("Tools")
        menubar.addMenu("Help")

    # ---------------- MAIN UI ----------------
    def _create_main_layout(self):
        central_widget = QWidget()
        self.setCentralWidget(central_widget)

        main_layout = QVBoxLayout()

        # --- Top control bar ---
        top_bar = QHBoxLayout()

        self.url_label = QLabel("Target URL:")
        self.url_input = QLineEdit()
        self.url_input.setPlaceholderText("Enter Target URL (e.g., http://testphp.vulnweb.com)")
        self.url_input.setMinimumHeight(30)

        self.start_btn = QPushButton("Start Scan")
        self.start_btn.clicked.connect(self.start_scan)

        self.reset_btn = QPushButton("Reset Scan")
        self.reset_btn.clicked.connect(self.reset_scan)

        self.report_btn = QPushButton("Generate Report")
        self.report_btn.clicked.connect(self.generate_report)

        top_bar.addWidget(self.url_label)
        top_bar.addWidget(self.url_input)
        top_bar.addWidget(self.start_btn)
        top_bar.addWidget(self.reset_btn)
        top_bar.addWidget(self.report_btn)

        # --- Tabs ---
        self.tabs = QTabWidget()
        self.tabs.addTab(self.sql_tab(), "SQL Injection")
        self.tabs.addTab(self.xss_tab(), "XSS / CSRF")
        self.tabs.addTab(self.input_tab(), "Input Validation")
        self.tabs.addTab(self.report_tab(), "Reports")

        main_layout.addLayout(top_bar)
        main_layout.addWidget(self.tabs)

        central_widget.setLayout(main_layout)

    # ---------------- TAB CREATORS ----------------
    def sql_tab(self):
        self.sql_output = QTextEdit()
        self.sql_output.setReadOnly(True)
        self.sql_output.setFont(QFont("Consolas", 12))

        layout = QVBoxLayout()
        layout.addWidget(self.sql_output)

        widget = QWidget()
        widget.setLayout(layout)
        return widget

    def xss_tab(self):
        self.xss_output = QTextEdit()
        self.xss_output.setReadOnly(True)
        self.xss_output.setFont(QFont("Consolas", 12))

        layout = QVBoxLayout()
        layout.addWidget(self.xss_output)

        widget = QWidget()
        widget.setLayout(layout)
        return widget

    def input_tab(self):
        splitter = QSplitter(Qt.Vertical)

        # -------------- Browser Toolbar -----------------
        browser_toolbar = QToolBar()
        browser_toolbar.setMovable(False)

        back_btn = QPushButton("⬅")
        forward_btn = QPushButton("➡")
        reload_btn = QPushButton("🔄")
        home_btn = QPushButton("🏠")
        source_btn = QPushButton("📄")
        form_btn = QPushButton("🧪 Forms")
        highlight_btn = QPushButton("🎯 Inputs")

        self.lock_label = QLabel("🔓")
        self.lock_label.setFixedWidth(25)

        self.browser_url = QLineEdit()
        self.browser_url.setPlaceholderText("Enter URL or search...")
        self.browser_url.setMinimumHeight(28)

        browser_toolbar.addWidget(back_btn)
        browser_toolbar.addWidget(forward_btn)
        browser_toolbar.addWidget(reload_btn)
        browser_toolbar.addWidget(home_btn)
        browser_toolbar.addWidget(self.lock_label)
        browser_toolbar.addWidget(self.browser_url)
        browser_toolbar.addWidget(source_btn)
        browser_toolbar.addWidget(form_btn)
        browser_toolbar.addWidget(highlight_btn)

        # ---------------- Web Engine -----------------
        self.browser = QWebEngineView()
        self.browser.setUrl(QUrl("about:blank"))

        settings = self.browser.settings()
        settings.setAttribute(QWebEngineSettings.JavascriptEnabled, True)
        settings.setAttribute(QWebEngineSettings.LocalStorageEnabled, True)
        settings.setAttribute(QWebEngineSettings.WebGLEnabled, True)
        settings.setAttribute(QWebEngineSettings.Accelerated2dCanvasEnabled, True)

        # ---------------- Output Console ----------------
        self.input_output = QTextEdit()
        self.input_output.setReadOnly(True)
        self.input_output.setFont(QFont("Consolas", 12))
        self.input_output.setPlaceholderText("Input validation scan output...")

        # ---------------- Connections ------------------
        back_btn.clicked.connect(self.browser.back)
        forward_btn.clicked.connect(self.browser.forward)
        reload_btn.clicked.connect(self.browser.reload)
        home_btn.clicked.connect(lambda: self.browser.setUrl(QUrl("about:blank")))
        source_btn.clicked.connect(self.show_page_source)
        form_btn.clicked.connect(self.discover_forms)
        highlight_btn.clicked.connect(self.highlight_inputs)

        self.browser_url.returnPressed.connect(self.load_browser_url)
        self.browser.urlChanged.connect(self.update_browser_url)
        self.browser.urlChanged.connect(self.update_https_lock)

        # --------------- Layout -----------------
        top_widget = QWidget()
        top_layout = QVBoxLayout()
        top_layout.setContentsMargins(0, 0, 0, 0)
        top_layout.addWidget(browser_toolbar)
        top_layout.addWidget(self.browser)
        top_widget.setLayout(top_layout)

        splitter.addWidget(top_widget)
        splitter.addWidget(self.input_output)
        splitter.setSizes([700, 300])

        widget = QWidget()
        layout = QVBoxLayout()
        layout.addWidget(splitter)
        widget.setLayout(layout)

        return widget

    def update_https_lock(self, qurl):
        if qurl.scheme() == "https":
            self.lock_label.setText("🔒")
            self.lock_label.setToolTip("Secure HTTPS connection")
        else:
            self.lock_label.setText("🔓")
            self.lock_label.setToolTip("Not secure")

    def load_browser_url(self):
        text = self.browser_url.text().strip()

        if " " in text or "." not in text:
            search_url = "https://www.google.com/search?q=" + text.replace(" ", "+")
            self.browser.setUrl(QUrl(search_url))
            return

        if not text.startswith(("http://", "https://")):
            text = "http://" + text

        self.browser.setUrl(QUrl(text))

    def update_browser_url(self, qurl):
        self.browser_url.setText(qurl.toString())

    def show_page_source(self):
        self.browser.page().toHtml(self.display_source)

    def display_source(self, html):
        self.input_output.clear()
        self.input_output.append(html)

    def on_cookie_added(self, cookie):
        cookie_info = (
            f"Cookie: {cookie.name().data().decode()} = "
            f"{cookie.value().data().decode()}"
        )
        self.input_output.append(cookie_info)

    def discover_forms(self):
        js = """
        (function() {
            let forms = document.getElementsByTagName('form');
            let result = "Forms found: " + forms.length + "\\n";

            for (let i = 0; i < forms.length; i++) {
                result += "Form " + (i+1) + ": " + forms[i].action + "\\n";
            }
            return result;
        })();
        """
        self.browser.page().runJavaScript(js, self.input_output.append)

    def highlight_inputs(self):
        js = """
        (function() {
            const inputs = document.querySelectorAll('input, textarea, select');
            inputs.forEach(el => {
                el.style.border = '2px solid red';
                el.style.backgroundColor = '#fff5f5';
            });
            return inputs.length + " input fields highlighted";
        })();
        """
        self.browser.page().runJavaScript(js, self.input_output.append)

    def set_browser_enabled(self, enabled):
        self.browser.setEnabled(enabled)
        self.browser_url.setEnabled(enabled)

    def report_tab(self):
        splitter = QSplitter(Qt.Horizontal)

        # --- Report List ---
        self.report_list = QListWidget()
        self.report_list.itemClicked.connect(self.open_report)

        # --- Report Viewer ---
        self.report_viewer = QWebEngineView()
        self.report_viewer.setHtml("<h3>Select a report to view</h3>")

        splitter.addWidget(self.report_list)
        splitter.addWidget(self.report_viewer)
        splitter.setSizes([200, 800])

        widget = QWidget()
        layout = QVBoxLayout()
        layout.addWidget(splitter)
        widget.setLayout(layout)

        return widget

    # ---------------- THEMES ----------------
    def set_light_mode(self):
        self.dark_action.setChecked(False)
        QApplication.instance().setStyleSheet("")

    def set_dark_mode(self):
        self.light_action.setChecked(False)
        QApplication.instance().setStyleSheet("""
            QMainWindow {
                background-color: #2b2b2b;
            }
            QLabel, QLineEdit, QTextEdit {
                color: #ffffff;
                background-color: #3c3f41;
            }
            QPushButton {
                background-color: #555555;
                color: white;
                padding: 6px;
            }
            QTabWidget::pane {
                border: 1px solid #444444;
            }
        """)

    # ---------------- Button On Clicked Scan ----------------
    def start_scan(self):
        self.sql_output.clear()
        self.xss_output.clear()
        self.input_output.clear()
        target = self.url_input.text().strip()

        current_tab = self.tabs.currentIndex()

        if not target:
            if current_tab == 0:
                self.sql_output.append("! Please enter a valid target URL.")
            elif current_tab == 1:
                self.xss_output.append("! Please enter a valid target URL.")
            elif current_tab == 2:
                self.input_output.append("! Please enter a valid target URL.")
            return

        if current_tab == 0:
            self.sql_output.append("[+] Starting SQL Injection scan...\n")
            self.start_sqlmap_scan(target)
        elif current_tab == 1:
            self.xss_output.append("[+] Starting OWASP ZAP scan...\n")
            self.start_zap_scan(target)
        elif current_tab == 2:
            # Load site in embedded browser
            self.input_output.append("[+] Starting input field testing...\n")
            self.browser.setUrl(QUrl(target))
            self.start_input_test(target)

    def start_sqlmap_scan(self, target):
        self.scanning = True
        self.set_browser_enabled(False)

        self.sql_thread = SQLMapThread(target)

        self.sql_thread.output_signal.connect(self.update_output)
        self.sql_thread.finished_signal.connect(self.sqlmap_finished)

        self.sql_thread.start()

    def sqlmap_finished(self):
        self.scanning = False
        self.set_browser_enabled(True)

        self.sql_output.append("\n[+] SQL Injection scan completed.")

    def start_zap_scan(self, target):
        self.scanning = True
        self.set_browser_enabled(False)

        self.zap_thread = ZAPThread(target)

        self.zap_thread.output_signal.connect(self.update_output)
        self.zap_thread.finished_signal.connect(self.zap_finished)

        self.zap_thread.start()

    def zap_finished(self):
        self.scanning = False
        self.set_browser_enabled(True)

        self.xss_output.append("\n[+] OWASP ZAP scan completed.")
    
    def start_input_test(self, target):
        self.scanning = True
        self.set_browser_enabled(False)

        self.input_thread = InputTestThread(target)

        self.input_thread.output_signal.connect(self.update_output)
        self.input_thread.finished_signal.connect(self.input_test_finished)

        self.input_thread.start()
    
    def input_test_finished(self):
        self.scanning = False
        self.set_browser_enabled(True)

        self.input_output.append("\n[+] Input field testing completed.")

    def update_output(self, text):
        current_tab = self.tabs.currentIndex()

        # ---------- SQLMap detection ----------
        if current_tab == 0:
            if "Parameter:" in text and "GET" in text:
                self._sqlmap_detected = True

                vuln = Vulnerability(
                    name="SQL Injection",
                    severity="High",
                    description=text.strip(),
                    impact="Allows attackers to manipulate database queries",
                    mitigation="Use prepared statements and input validation"
                )
                self.current_vulnerabilities.append(vuln)

            self.sql_output.append(text)

        # ---------- ZAP ----------
        elif current_tab == 1:
            if "Vulnerability:" in text:
                vuln = Vulnerability(
                    name="ZAP Finding",
                    severity="Medium",
                    description=text,
                    impact="Potential web vulnerability",
                    mitigation="Review ZAP recommendations"
                )
                self.current_vulnerabilities.append(vuln)

         # ---------- Input Validation ----------
        elif current_tab == 2:
            if "⚠" in text:
                vuln = Vulnerability(
                    name="Input Validation Issue",
                    severity="Medium",
                    description=text,
                    impact="Reflected input may indicate XSS or SQLi",
                    mitigation="Sanitize and validate all user input"
                )
                self.current_vulnerabilities.append(vuln)

            self.input_output.append(text)

    # ---------------- Report Generation ----------------
    def generate_report(self):
        if not self.current_vulnerabilities:
            self.sql_output.append("ℹ No vulnerabilities to include in report.") or \
            self.xss_output.append("ℹ No vulnerabilities to include in report.") or \
            self.input_output.append("ℹ No vulnerabilities to include in report.")
            return

        html = build_html_report(
            self.url_input.text(),
            self.current_vulnerabilities
        )

        path = save_report(html)
        self.refresh_reports()

        self.sql_output.append(f"✅ Report generated: {path}") or \
        self.xss_output.append(f"✅ Report generated: {path}") or \
        self.input_output.append(f"✅ Report generated: {path}")

    # ---------------- Report Refresing ----------------
    def refresh_reports(self):
        self.report_list.clear()
        for report in list_reports():
            self.report_list.addItem(report)

    # ---------------- Report Opening ----------------
    def open_report(self, item):
        report_path = os.path.abspath(f"reports/{item.text()}")
        self.report_viewer.setUrl(QUrl.fromLocalFile(report_path))

    # ---------------- Reset Scan ----------------------
    def reset_scan(self):
        self.report_data = ""
        self.current_vulnerabilities = []

        if hasattr(self, "sql_output"):
           self.sql_output.clear()
        if hasattr(self, "xss_output"):
           self.xss_output.clear()
        if hasattr(self, "input_output"):
           self.input_output.clear()
