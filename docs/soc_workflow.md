SOC Workflow (Intern-friendly)

This document describes a simplified SOC triage and incident response workflow useful for interns.

1) Alert Triage
- Receive alert from SIEM / user report.
- Validate: Is the alert legitimate? Check logs and look for enrichment (IP, user, host).
- Determine severity and assign ticket.

2) Initial Investigation
- Collect the relevant logs: auth, firewall, web proxy, email gateway, endpoint telemetry.
- Build a timeline: what happened, when, and which assets/users were involved.

3) Containment
- Short-term: block IPs, quarantine emails, or isolate hosts.
- Preserve evidence (copy logs, capture network/session data).

4) Eradication & Recovery
- Remove malware, change credentials, patch vulnerable systems, restore from clean backups.
- Validate systems are back to known-good state.

5) Post-Incident
- Document findings in an incident report.
- Map to MITRE ATT&CK techniques.
- Update detection rules and playbooks.
- Conduct lessons learned and awareness if needed.

Tips for interns:
- Keep notes and timelines; your documentation is the most important artifact.
- When in doubt, ask a more senior analyst before taking disruptive actions.
- Automate repetitive checks (e.g., IP lookups) but always verify automated results.
