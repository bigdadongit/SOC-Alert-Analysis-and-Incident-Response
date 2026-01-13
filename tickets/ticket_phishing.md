Ticket: Phishing Report

Title: Phishing email reported by user jdoe@example.com — potential credential harvesting

Priority: Medium
Assigned to: SOC Tier 1

Description:
User reported suspicious email with subject "Urgent: Verify Your Account Now". Contains external link with look-alike domain. See attached evidence: `logs/phishing_email_sample.eml`.

Actions taken:
- Quarantined similar messages.
- Blocked URL at web proxy.
- Informed user and recommended not to click or enter credentials.

Next steps:
- Search for other recipients and quarantine messages.
- Add malicious domain to denylist.
- Monitor web-proxy for clicks and follow up if any user clicked link.

Closure criteria:
- All similar messages quarantined and blocked, no credential submissions detected, user educated.
