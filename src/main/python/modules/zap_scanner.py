from zapv2 import ZAPv2
import time
import os

ZAP_PROXY = os.getenv("ZAP_PROXY", "http://127.0.0.1:8090")
ZAP_API_KEY = os.getenv("ZAP_API_KEY", "uasua7bodoildho7snn7a1n6d7")

zap = ZAPv2(
    apikey=ZAP_API_KEY,
    proxies={
        'http': ZAP_PROXY,
        'https': ZAP_PROXY
    }
)

def run_zap_scan(target_url):
    """
    Runs OWASP ZAP spider + active scan
    """
    try:
        zap.core.version
    except Exception:
        return [{
            "alert": "ZAP is not running",
            "risk": "High",
            "url": target_url,
            "description": "OWASP ZAP is not reachable on the configured proxy.",
            "solution": "Start ZAP and ensure API access is enabled."
        }]

    zap.urlopen(target_url)
    time.sleep(2)

    spider_id = zap.spider.scan(target_url)
    while int(zap.spider.status(spider_id)) < 100:
        time.sleep(2)

    scan_id = zap.ascan.scan(target_url)
    while int(zap.ascan.status(scan_id)) < 100:
        time.sleep(5)

    return zap.core.alerts(baseurl=target_url)