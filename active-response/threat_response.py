#!/usr/bin/env python3

import sys
import json
import requests
import subprocess
import logging
from datetime import datetime

# ─── Configuration ────────────────────────────────────────────
ABUSEIPDB_KEY = "YOUR_ABUSEIPDB_API_KEY_HERE"
VT_KEY        = "YOUR_VIRUSTOTAL_API_KEY_HERE"
LOG_FILE      = "/var/ossec/logs/active-responses-custom.log"
BLOCK_THRESHOLD = 50  # block if AbuseIPDB score > 50

# Never block these IPs
WHITELIST = [
    "127.0.0.1",
    "10.0.2.2",       # VirtualBox NAT gateway
    "10.0.2.4",       # Wazuh Manager itself
]

# ─── Logging Setup ────────────────────────────────────────────
logging.basicConfig(
    filename=LOG_FILE,
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s"
)

# ─── Read Wazuh Alert ─────────────────────────────────────────
def read_alert():
    try:
        raw = sys.stdin.readline()
        alert = json.loads(raw)
        return alert
    except Exception as e:
        logging.error(f"Failed to parse alert: {e}")
        sys.exit(1)

# ─── Extract Source IP ────────────────────────────────────────
def get_src_ip(alert):
    try:
        return alert["parameters"]["alert"]["data"]["srcip"]
    except KeyError:
        logging.warning("No srcip found in alert")
        return None

# ─── AbuseIPDB Check ──────────────────────────────────────────
def check_abuseipdb(ip):
    try:
        url = "https://api.abuseipdb.com/api/v2/check"
        headers = {"Key": ABUSEIPDB_KEY, "Accept": "application/json"}
        params = {"ipAddress": ip, "maxAgeInDays": 90}
        r = requests.get(url, headers=headers, params=params, timeout=10)
        data = r.json()["data"]
        score = data["abuseConfidenceScore"]
        country = data.get("countryCode", "Unknown")
        logging.info(f"AbuseIPDB | IP: {ip} | Score: {score} | Country: {country}")
        return score
    except Exception as e:
        logging.error(f"AbuseIPDB check failed: {e}")
        return 0

# ─── VirusTotal Check ─────────────────────────────────────────
def check_virustotal(ip):
    try:
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
        headers = {"x-apikey": VT_KEY}
        r = requests.get(url, headers=headers, timeout=10)
        if r.status_code != 200:
            logging.info(f"VirusTotal | IP: {ip} | Not found or private IP (status {r.status_code})")
            return 0
        stats = r.json()["data"]["attributes"]["last_analysis_stats"]
        malicious = stats.get("malicious", 0)
        logging.info(f"VirusTotal | IP: {ip} | Malicious engines: {malicious}")
        return malicious
    except Exception as e:
        logging.error(f"VirusTotal check failed: {e}")
        return 0

# ─── Block IP via UFW ─────────────────────────────────────────
def block_ip(ip):
    try:
        subprocess.run(
            ["ufw", "deny", "from", ip, "to", "any"],
            check=True
        )
        logging.info(f"BLOCKED | IP: {ip} | UFW rule added")
    except subprocess.CalledProcessError as e:
        logging.error(f"UFW block failed for {ip}: {e}")

# ─── Main Logic ───────────────────────────────────────────────
def main():
    alert = read_alert()
    src_ip = get_src_ip(alert)

    if not src_ip:
        sys.exit(0)

    if src_ip in WHITELIST:
        logging.info(f"WHITELISTED | IP: {src_ip} | Skipping")
        sys.exit(0)

    logging.info(f"Processing alert for IP: {src_ip}")

    abuse_score = check_abuseipdb(src_ip)
    vt_hits     = check_virustotal(src_ip)

    if abuse_score > BLOCK_THRESHOLD or vt_hits > 2:
        block_ip(src_ip)
    else:
        logging.info(f"ALLOWED | IP: {src_ip} | Score too low to block")

if __name__ == "__main__":
    main()
