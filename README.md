# 🛡️ Web Application Vulnerability Scanner
An Integrated GUI-Based Automated Vulnerability Assessment and Penetration Testing Framework.
It integrates popular open-source security tools into a single, user-friendly desktop application for identifying common web application vulnerabilities.
The tool focuses on SQL Injection, XSS, CSRF, and Input Validation testing, with automated scanning and professional report generation.

# 🚀 Features
1. Modern GUI (PyQt5)
- Full-screen, resizable desktop application
- Tab-based interface:
      SQL Injection
      XSS / CSRF
      Input Validation
      Reports

- Start / Stop scan controls
- Responsive UI (no freezing during scans)

2. SQL Injection Testing
- Integrated SQLMap
- Real-time scan output inside the application
- Non-blocking execution using background threads

3. XSS & CSRF Testing
- Integrated OWASP ZAP (Daemon Mode)
- Automatic ZAP daemon detection
- Auto-start of ZAP if not running
- Scan progress displayed line-by-line inside the GUI

4. Input Validation Testing
- Embedded browser inside the application
- Manual testing of form inputs
- Live scan output console

5. Embedded Web Browser
- Built using PyQtWebEngine
- Target website loads inside the app
- No need for external browsers during testing

6. Professional Report Generation
- HTML report generation
- Vulnerability details:
      Description
      Severity
      Impact
      Mitigation strategies
- Reports stored locally
- Reports viewable inside the app (no external browser)

# 🧰 Software/Libraries
| Category         | Technology              |
| ---------------- | ----------------------- |
| Language         | Python 3                |
| GUI Framework    | PyQt5                   |
| Embedded Browser | PyQtWebEngine           |
| Build System     | fman build system (fbs) |
| SQL Injection    | SQLMap                  |
| XSS / CSRF       | OWASP ZAP               |
| Reporting        | HTML                    |
| OS               | Windows 10              |

# ⚙️ Installation & Setup
1️⃣ Prerequisites
- Python 3.9+
- Java (JDK 11 or later)
- OWASP ZAP installed
- SQLMap installed and accessible in PATH
- verify:
      python --version
      java -version
      zap.bat -version
      sqlmap --version

2️⃣ Clone the Repository
- git clone https://github.com/Nawajishraza09/Web-Vulnerability-Scanner.git
- cd Web-Vulnerability-Scanner

3️⃣ Install Dependencies
- pip install -r requirements.txt

4️⃣ Run the Application (fbs)
- Before running the program please view the path for both SQLMap and ZAP, and ZAP must be running in daemon mode "zap.bat -daemon -port -8090 apikey=your_zap_apikey"
- fbs run, for more detail of "fman build system" please visite this site for reference:
      https://build-system.fman.io/,
      https://github.com/mherrmann/fbs-tutorial

# 📄 Reports
- Reports are generated in HTML format
- Stored locally inside the project
- Accessible from the Reports tab
- Can be viewed directly within the application

# ⚠️ Disclaimer
- This tool is developed strictly for educational and ethical purposes.
- Use only on applications you own or have explicit permission to test.
- Unauthorized scanning of systems is illegal.
- The developer is not responsible for misuse of this tool.

# 🎓 Academic Use

- This project is suitable for:
     Final-year major project,
     Cybersecurity / Information Security coursework,
     Demonstration of VAPT concepts,
     Secure software development studies.

# 📌 Future Enhancements
- Authentication testing
- API security testing
- CVSS-based severity scoring
- PDF report generation

# ⭐ Acknowledgements
- OWASP Foundation
- SQLMap Developers
- fman Build System
- Open-source security community
