# Wazuh-Based Automated Threat Response Pipeline

A mini-SOAR (Security Orchestration, Automation and Response) pipeline I built as a final-year cybersecurity project. It detects SSH brute-force attacks using Wazuh, enriches the attacking IP with threat intelligence from AbuseIPDB and VirusTotal, and automatically blocks it using UFW if the threat score is high enough.

## Why I built this

Most student Wazuh projects stop at "I installed Wazuh and it detected an attack." I wanted to go further — detection → enrichment → automated response → audit logging. That's closer to how an actual SOC workflow operates, not just a monitoring dashboard.

## Architecture

```
Kali (attacker, 10.0.2.15)
        │  SSH brute-force (hydra)
        ▼
Ubuntu (Wazuh Manager, 10.0.2.4)
        │
        ├─ Wazuh analyzes /var/log/auth.log → fires rule 5758
        │  ("Maximum authentication attempts exceeded")
        │
        ├─ Active Response triggers threat_response.py
        │
        ├─ Script queries AbuseIPDB + VirusTotal for IP reputation
        │
        ├─ If score crosses threshold → UFW blocks the IP
        │
        └─ Every decision logged to active-responses-custom.log
```

## Lab setup

- **Ubuntu Server 22.04** — Wazuh Manager + Indexer + Dashboard (all-in-one)
- **Kali Linux** — Wazuh agent + attacker machine (dual role, since my laptop only has 8GB RAM and couldn't run three full VMs comfortably)
- Both VMs on a VirtualBox NAT Network so they could reach each other
- Attack simulated with `hydra` doing an SSH brute-force against the Ubuntu box

## What's in this repo

```
active-response/threat_response.py    → the core detection-response script
config/ossec_active_response_snippet.xml → the config block to add to ossec.conf
reports/generate_report.py            → parses the log and prints a summary
sample-logs/active-responses-custom.log → real log output from a test run
```

## How it works

1. Wazuh watches `/var/log/auth.log` for SSH auth failures.
2. Rule `5758` ("Maximum authentication attempts exceeded") fires once per brute-force burst — I deliberately didn't use the broader auth-failure rules because those fire on every single attempt and flood the log with duplicate triggers.
3. Wazuh's active-response system runs `threat_response.py`, feeding it the alert as JSON via stdin.
4. The script pulls the source IP, checks it against AbuseIPDB (confidence score) and VirusTotal (malicious engine count).
5. If AbuseIPDB score > 50 or VirusTotal flags it on 2+ engines, it runs `ufw deny from <ip>`.
6. Every decision — blocked, allowed, whitelisted, or errored — gets logged with a timestamp.
7. `generate_report.py` reads that log and prints a quick audit summary.

## What actually went wrong (and how I fixed it)

This is the part I think matters most for an interview — the project worked eventually, but getting there involved real debugging, not just following a tutorial:

- **Dashboard showed nothing even though detection clearly worked.** I confirmed via `alerts.json` that Wazuh was generating correct alerts with proper MITRE ATT&CK tagging, but the dashboard stayed empty. Traced it to a missing component — **Filebeat was never installed**, so alerts never made it from the manager into the Wazuh Indexer. Installed it, configured the certs and keystore, and the alerts showed up immediately (423 docs confirmed on the first sync).
- **Indexer authentication kept failing.** After regenerating indexer passwords with `wazuh-passwords-tool.sh`, the manager's keystore credentials needed updating too (`wazuh-keystore`), otherwise the indexer-connector kept retrying and failing silently in the logs.
- **VirusTotal returned `'data'` key errors.** Turned out the free-tier API returns a different response shape for IPs it has no history on (which is expected for private IPs like `10.0.2.15`). Added a status-code check so this fails gracefully instead of throwing.
- **VirusTotal also hit rate limits (429) during sustained attack testing** — free tier only allows 4 requests/minute, and the script was firing on every burst. Documented this as a known limitation rather than over-engineering a fix for a demo project.

## Testing it

I ran `hydra` against the Ubuntu VM's SSH port from Kali for about 30 seconds. Confirmed working by:
- Watching `active-responses-custom.log` populate in real time with AbuseIPDB/VirusTotal lookups
- Temporarily lowering the block threshold to force a block, then confirming with `ufw status numbered` that Kali's IP (`10.0.2.15`) was actually denied
- Removing the test block afterward and restoring the real threshold (50)

## Limitations / what I'd improve with more time

- VirusTotal free tier rate limiting means high-volume attacks could miss some lookups — a production version would need request throttling or caching
- Currently single-host (manager monitoring its own SSH logs); a more realistic SOC setup would have the agent on a separate monitored host reporting to the manager
- No Slack/email notification yet — planned but not implemented in this version
