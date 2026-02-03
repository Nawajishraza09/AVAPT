import subprocess
import os

SQLMAP_PATH = os.getenv("SQLMAP_PATH", "C:/Tools/sqlmap-master/sqlmap.py")

def run_sqlmap(target_url):
    """
    Runs SQLMap against the given target URL
    """

    command = [
        "python",
        SQLMAP_PATH,
        "-u", target_url,
        "--batch",
        "--level=2",
        "--risk=2"
    ]

    try:
        process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1
        )

        for line in process.stdout:
            yield line.rstrip()

        for line in process.stderr:
            yield "[ERROR] " + line.rstrip()

        process.wait()
        yield f"[+] SQLMap exited with code {process.returncode}"

    except Exception as e:
        yield f"[FATAL] SQLMap execution failed: {str(e)}"

