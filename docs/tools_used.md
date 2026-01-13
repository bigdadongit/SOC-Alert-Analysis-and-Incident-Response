Tools Commonly Used in SOC (Overview for Interns)

This is an intern-level summary of tools you may encounter.

1) SIEM (e.g., Splunk)
- Purpose: Centralize logs, search, and alerting.
- Use: Run searches, create dashboards, and investigate alerts.

2) Email Gateway / MTA (e.g., Proofpoint, Mimecast)
- Purpose: Filter spam/phishing, quarantine messages.
- Use: Quarantine suspicious messages, retrieve headers for analysis.

3) Firewall / NGFW (e.g., Palo Alto, Cisco ASA)
- Purpose: Perimeter control and connection logging.
- Use: Block malicious IPs, inspect connection patterns.

4) Endpoint Detection (EDR) (e.g., CrowdStrike, Carbon Black)
- Purpose: Endpoint telemetry and response actions.
- Use: Check for suspicious processes, isolate hosts.

5) Threat Intelligence (TI) Feeds
- Purpose: Enrich alerts with reputation data.
- Use: Determine if an IP/domain is known malicious.

6) Network tools (e.g., Zeek, Wireshark)
- Purpose: Deep packet analysis and network session reconstruction.
- Use: Investigate suspicious network traffic.

7) Automation (Python, SHELL)
- Purpose: Fast triage and repetitive tasks.
- Use: Simple scripts to detect brute force or check IPs (see `automation/`).

General advice:
- Learn how to gather and preserve evidence safely.
- Use playbooks and checklists; they reduce mistakes under pressure.
