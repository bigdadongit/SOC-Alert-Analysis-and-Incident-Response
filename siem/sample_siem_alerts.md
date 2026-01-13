Sample SIEM Alerts

Alert: Multiple Failed SSH Logins
- Time: 2026-01-14T08:12:00Z
- Src IP: 198.51.100.23
- Count: 6 failed attempts (within 3 minutes)
- Severity: High
- Analyst notes: IP is external and repeated failures target "invalid user" and "root". Recommended to block at the firewall and open an incident.

Alert: Successful Login After Multiple Failures
- Time: 2026-01-14T08:12:10Z
- Src IP: 10.0.1.15
- Details: Accepted password for user jdoe after unrelated failed attempts.
- Severity: Medium
- Analyst notes: Successful login is from internal IP (10.0.1.15). Confirm that this is a legitimate user and that the earlier failures were unrelated. If suspicious, reset credentials.

Alert: Phishing Email Detected
- Time: 2026-01-14T07:55:00Z
- From: support@secure-payments.example.com
- To: jdoe@example.com
- Subject: Urgent: Verify Your Account Now
- Severity: Medium
- Analyst notes: URL contains look-alike host (verify-account.example.com). Recommend user education and quarantine message.

Alert: Firewall Block Storm
- Time: 2026-01-14T08:11:59Z - 2026-01-14T09:00:00Z
- Src IP: 198.51.100.23 (and others)
- Count: Multiple blocks for SSH/RDP
- Severity: High
- Analyst notes: Correlates with auth log brute-force attempts. Block and escalate if targeting critical assets.
