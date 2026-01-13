Phishing Incident — MITRE ATT&CK Mapping

High-level: Phishing is an initial access technique where adversaries use emails to trick users into giving up credentials or executing malicious content.

Mapped techniques:
- T1566 — Phishing
  - Description: Adversaries may send malicious links in email to collect credentials or drive users to malware.
  - Evidence: The sample email (`logs/phishing_email_sample.eml`) contains a link with a look-alike domain and an urgent call-to-action.

Sub-techniques and related IDs to consider:
- T1566.001 — Spearphishing Attachment (if email had malicious attachments)
- T1566.002 — Spearphishing Link (this example) — user-directed link to credential harvest

Detection guidance:
- Monitor mail logs for external domains with display names imitating trusted vendors.
- Look for URLs with long subdomain chains and provider-detection indicating look-alike domains.
- Correlate web proxy clicks and inbound email to identify users who clicked the link.

Mitigation guidance:
- Block known malicious domains and denylist the URL at web proxy.
- Security awareness training and phishing simulations.
- Use email authentication (SPF, DKIM, DMARC) enforcement and bannering for external senders.
