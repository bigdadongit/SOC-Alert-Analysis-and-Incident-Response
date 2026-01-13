Brute Force Incident Report (Intern-level)

Summary:
Multiple failed SSH authentication attempts were observed from external IP `198.51.100.23` targeting our webserver and other public-facing hosts on 2026-01-14. Some attempts also observed from `203.0.113.46` and `203.0.113.45`.

Scope:
- Targeted public SSH service on host `22.0.0.10` and others.
- No confirmed successful unauthorized SSH sessions to public hosts in logs provided. One internal successful login (10.0.1.15) is unrelated.

Timeline:
- 08:11:59: Firewall logged repeated BLOCK events for 198.51.100.23 targeting port 22.
- 08:12:01 - 08:12:15: `auth.log` shows repeated Failed password entries for invalid users and root.
- 09:00:00: Firewall observed other blocked RDP brute attempts from 203.0.113.55.

Detection & Analysis:
- Correlated firewall block logs with `auth.log` failed attempts.
- Attack pattern resembles automated credential stuffing.
- No post-compromise activity detected in sudo logs or accepted SSH events (for public hosts) in the provided sample.

Containment:
- Blocked offending IPs at edge firewall and added to internal denylist (198.51.100.23, 203.0.113.46, 203.0.113.45).
- Confirmed that no known credentials were used to access public services.

Eradication & Recovery:
- Ensure SSH is configured to use key-based auth for servers, limit root login, and use fail2ban or equivalent.
- Rotate credentials if any accounts correlated to these attacks show abnormal login patterns.

Lessons Learned & Recommendations:
- Implement geo-blocking for countries with no business need to access SSH.
- Enforce Multi-Factor Authentication for remote access where possible.
- Deploy automated blocking and notification for repeated failed authentications (threshold tuning in SIEM).

Attachments:
- `logs/auth.log` and `logs/firewall.log`
- `automation/brute_force_detector.py` script used to detect repeated failures
- MITRE mapping: `mitre-mapping/brute_force_mitre_mapping.md`
