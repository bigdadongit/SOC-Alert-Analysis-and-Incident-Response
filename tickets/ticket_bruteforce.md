Ticket: Brute Force / Multiple Failed SSH Attempts

Title: Repeated SSH failed logins detected from external IP(s) — block and investigate

Priority: High
Assigned to: SOC Tier 1 / Network team

Description:
Multiple failed SSH authentication attempts observed from 198.51.100.23 and others. Firewall is already blocking some connections. See `logs/auth.log` and `logs/firewall.log`.

Actions taken:
- Temporarily blocked offending IPs at edge firewall.
- Checked for any successful logins from those IPs — none found in sample.

Next steps:
- Add permanent deny rules for confirmed malicious IPs.
- Review SSH hardening (disable root, use keys, MFA where possible).
- Consider geo-blocking and rate limiting.

Closure criteria:
- No further attempts from blocked IPs and SSH service shows normal behavior.
