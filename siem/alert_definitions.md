SIEM Alert Definitions (Splunk-like)

Each rule includes a simple description, a Splunk-like search, and recommended severity. These are intern-level examples and simplified for learning.

1) Multiple Failed SSH Logins (Brute Force)
- Description: Detects many failed SSH authentication attempts from the same source IP over a short time window.
- Example Splunk search:
  index=linux_auth sourcetype=sshd "Failed password" | stats count by src_ip | where count >= 5
- Recommended Severity: High
- Reason: Common sign of credential stuffing or brute-force attempts against SSH.

2) Successful Login After Multiple Failures
- Description: A successful SSH login from an IP that had multiple recent failures (possible compromised credentials or attacker succeeded).
- Example Splunk search:
  index=linux_auth sourcetype=sshd ("Accepted password" OR "Failed password") | transaction src_ip maxspan=10m | search eventcount>3 AND "Accepted password"
- Recommended Severity: Critical
- Reason: Indicates potential account compromise.

3) Suspicious Phishing Email (External Link + Spoofed Header)
- Description: Email with external 'From' domain that doesn't match display name and contains suspicious URL patterns.
- Example Splunk search (email logs):
  index=email sourcetype=mailheader From=* | search Subject="Verify Your Account" OR url="*verify-account*" | table _time, From, To, Subject, url
- Recommended Severity: Medium
- Reason: User-targeted phishing attempts often use look-alike domains.

4) Firewall High Rate of Blocks from Single IP
- Description: Firewall reporting many blocked connections from a single external IP.
- Example Splunk search:
  index=firewall action=BLOCK | stats count by src_ip | where count > 10
- Recommended Severity: High
- Reason: Potential scanner, botnet, or targeted attack.

5) Unusual Admin Command Execution
- Description: High-risk commands run via sudo or remote sessions.
- Example Splunk search:
  index=syslog sudo | search COMMAND="/bin/ps aux" OR COMMAND="/usr/bin/netstat" | table _time, user, host, COMMAND
- Recommended Severity: Medium to High (context dependent)
- Reason: May indicate post-compromise activity.

Notes for interns:
- Tune thresholds for your environment.
- Enrich alerts with GeoIP, DNS, and asset owner information when possible.
- Always capture evidence (raw events, timeline) before taking containment actions.
