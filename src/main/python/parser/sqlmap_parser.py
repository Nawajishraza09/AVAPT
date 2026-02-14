class SQLMapFinding:
    def __init__(self):
        self.parameter = None
        self.method = None
        self.types = []
        self.payloads = []
        self.dbms = None

    def is_valid(self):
        return self.parameter is not None and len(self.types) > 0

import re
from parser.sqlmap_parser import SQLMapFinding
from utils.reporting.vulnerability import Vulnerability

def parse_sqlmap_output(lines):
    findings = []
    current = None

    for line in lines:
        line = line.strip()

        # Start of a vulnerability block
        if line.startswith("Parameter:"):
            if current and current.is_valid():
                findings.append(current)

            current = SQLMapFinding()

            # Example: Parameter: cat (GET)
            match = re.search(r"Parameter:\s+(\w+)\s+\((\w+)\)", line)
            if match:
                current.parameter = match.group(1)
                current.method = match.group(2)

        elif current:
            if line.startswith("Type:"):
                current.types.append(line.replace("Type:", "").strip())

            elif line.startswith("Payload:"):
                current.payloads.append(line.replace("Payload:", "").strip())

            elif "back-end DBMS" in line:
                current.dbms = line.split(":")[-1].strip()

    if current and current.is_valid():
        findings.append(current)

    return findings

def sqlmap_findings_to_vulns(findings):
    vulns = []

    for f in findings:
        description = (
            f"SQL Injection detected on parameter '{f.parameter}' "
            f"via {', '.join(f.types)}"
        )

        vuln = Vulnerability(
            name="SQL Injection",
            severity="High",
            description=description,
            impact="Attacker can manipulate backend database queries",
            mitigation="Use prepared statements and parameterized queries"
        )

        vulns.append(vuln)

    return vulns
