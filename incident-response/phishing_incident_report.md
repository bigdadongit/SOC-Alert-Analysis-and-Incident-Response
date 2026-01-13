Phishing Incident Report (Intern-level)

Summary:
On 2026-01-14 at ~07:55 EST a phishing email was reported/observed sent to `jdoe@example.com`. The message contained a suspicious external URL that used a look-alike domain to request credential verification.

Scope:
- A single user received the email. No credential submission has been observed in logs.
- No lateral movement or host compromise detected.

Timeline:
- 07:55:00: Email delivered to jdoe@example.com (see headers in `logs/phishing_email_sample.eml`).
- 07:56:00: User reported the email to SOC (or automated detection flagged the message).
- 08:10:00: Analyst examined message, determined malicious link and look-alike domain.

Detection & Analysis:
- Observed suspicious URL: `secure-payments.example.verify-account.example.com` — look-alike crafted subdomain.
- Sender display name: "Important Support" but email domain differs from official vendor domains.
- No evidence of user clicking link based on proxy logs (if available).

Containment:
- Quarantined similar messages in mail gateway for other recipients.
- Blocked the malicious URL at web-proxy/URL filtering layer.

Eradication & Recovery:
- No credentials exposed; no remediation required for endpoints beyond user education.
- Recommended to reset passwords if user reports clicking the link or entering credentials.

Lessons Learned & Recommendations:
- Add a mail rule to flag similar domain patterns (verify-* and look-alike TLDs).
- Run a phishing awareness blast for users.
- Add the malicious URL to web-proxy denylist and block at the firewall if outbound calls are seen.

Attachments:
- `logs/phishing_email_sample.eml` (message headers and body)
- SIEM alert reference: `siem/sample_siem_alerts.md`
