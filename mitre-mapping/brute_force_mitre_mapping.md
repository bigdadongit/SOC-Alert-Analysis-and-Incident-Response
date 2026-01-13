Brute Force Incident — MITRE ATT&CK Mapping

High-level: Brute force or credential stuffing aims to gain access by trying many username/password combos.

Mapped techniques:
- T1110 — Brute Force
  - Description: Adversaries may attempt to brute force credentials against remote services (e.g., SSH, RDP).
  - Evidence: `logs/auth.log` contains repeated "Failed password" entries from the same external IPs, and `logs/firewall.log` shows many blocked attempts.

Sub-techniques:
- T1110.001 — Password Guessing
- T1110.002 — Password Spraying

Detection guidance:
- Detect repeated failed authentication attempts clustered in time from same source IP.
- Alert on successful login following many failures for the same account or from same IP.

Mitigation guidance:
- Enforce strong password policies, MFA, and account lockout thresholds.
- Limit access via IP allowlists, use jump hosts, and disable root login over SSH.
- Monitor and block suspicious IPs at the perimeter.
