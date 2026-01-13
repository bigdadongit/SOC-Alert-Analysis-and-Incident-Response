# SOC Shift Handover Notes

**Date**: January 14, 2026  
**Shift**: Day Shift (08:00 - 16:00)  
**Analyst**: Jane Doe (Tier 1)  
**Next Shift**: Night Shift (16:00 - 00:00) - Analyst: John Smith

---

## Executive Summary

- **Total Alerts Reviewed**: 187
- **Incidents Created**: 3 (1 High, 2 Medium)
- **Incidents Closed**: 5
- **Open Incidents Requiring Attention**: 2
- **System Status**: All systems operational
- **Notable Events**: Brute force attack detected and mitigated

---

## Open Incidents (Requires Handoff)

### Incident #INC-2026-0142 - PRIORITY: HIGH
**Title**: Suspected Phishing Campaign Targeting Finance Department  
**Status**: In Progress  
**Opened**: January 14, 2026 @ 09:15 AM  
**Assigned To**: Tier 2 (Escalated from Jane Doe)

**Summary**:
- 15 employees in Finance received phishing emails claiming to be from CEO
- 3 users clicked links, 1 user entered credentials
- Email headers show SPF/DKIM/DMARC failures
- Sender domain: `ceo-urgent-notice[.]com` (registered Jan 13, 2026)

**Actions Taken**:
- Quarantined all 15 emails across organization
- Blocked sender domain at email gateway
- Notified Finance manager via phone
- Forced password reset for user who entered credentials (fsmith@company.com)
- Escalated to Tier 2 for credential monitoring and endpoint scan

**Next Steps for Night Shift**:
- Monitor fsmith's account for suspicious authentication attempts
- Check for email forwarding rules or mailbox delegation changes
- Review EDR logs on fsmith's workstation (WIN-FIN-012)
- Follow up with Tier 2 if additional compromised accounts detected
- Expected resolution: January 15, 2026 by 10:00 AM

**IoCs Collected**:
- Domain: `ceo-urgent-notice[.]com` (blocked)
- Sender IP: 198.51.100.23 (blocked at firewall)
- File Hash (attachment): `d41d8cd98f00b204e9800998ecf8427e` (benign decoy doc)

---

### Incident #INC-2026-0145 - PRIORITY: MEDIUM
**Title**: Unusual Outbound Traffic from Marketing Workstation  
**Status**: In Progress  
**Opened**: January 14, 2026 @ 14:30 PM  
**Assigned To**: Jane Doe (Tier 1)

**Summary**:
- Marketing workstation (WIN-MKT-045) generated 2.5GB outbound traffic to unknown IP
- Destination IP: 203.0.113.89 (Unknown reputation, no TI matches)
- User: mjohnson@company.com (Marketing Coordinator)
- Traffic occurred during working hours (11:00 AM - 2:00 PM)

**Actions Taken**:
- Contacted user via Slack - user confirms uploading marketing videos to new cloud vendor
- Verified vendor legitimacy: "CloudShare Pro" (recently approved by IT)
- Reviewed EDR logs - no malware or suspicious processes detected
- Confirmed destination IP belongs to CloudShare Pro infrastructure

**Next Steps for Night Shift**:
- Close incident as **False Positive - Legitimate Business Activity**
- Add CloudShare Pro IP ranges to whitelist to prevent future alerts
- Document in asset management system that Marketing uses CloudShare Pro
- No further action required unless additional suspicious activity detected

**Notes**: User provided invoice and IT approval email. Confirmed legitimate.

---

## Closed Incidents (Completed This Shift)

### Incident #INC-2026-0138 - Brute Force Attack (CLOSED)
- **Status**: Resolved
- **Resolution**: Blocked source IP (198.51.100.23), locked targeted accounts
- **Details**: 12 failed SSH login attempts against web-server-01, followed by successful login
- **Root Cause**: Weak password on legacy service account
- **Remediation**: Password reset, MFA enforced, account scheduled for decommission

### Incident #INC-2026-0139 - Failed Antivirus Update (CLOSED)
- **Status**: Resolved
- **Resolution**: False positive - AV update server temporarily unavailable
- **Details**: 45 workstations failed to update AV signatures at 10:00 AM
- **Remediation**: Contacted AV vendor, confirmed scheduled maintenance. Updates resumed at 11:30 AM

### Incident #INC-2026-0140 - Suspicious PowerShell Execution (CLOSED)
- **Status**: Resolved - False Positive
- **Resolution**: Confirmed legitimate IT automation script
- **Details**: PowerShell script triggered EDR alert on domain controller
- **Remediation**: Verified with IT team - script is authorized patching automation. Added to whitelist.

### Incident #INC-2026-0141 - Unauthorized USB Device (CLOSED)
- **Status**: Resolved
- **Resolution**: User educated on policy
- **Details**: DLP alert for USB drive connected to HR workstation
- **Remediation**: Verified no data exfiltration occurred. User reminded of USB policy.

### Incident #INC-2026-0143 - Failed Login Alerts (CLOSED)
- **Status**: Resolved - False Positive
- **Resolution**: User forgot password after returning from vacation
- **Details**: 8 failed login attempts from internal IP (10.0.5.42)
- **Remediation**: IT help desk reset password. User authenticated successfully.

---

## Notable Events & Observations

### Security Alerts Breakdown (08:00 - 16:00)
- **Critical**: 3 (all investigated, 1 true positive)
- **High**: 15 (12 investigated, 3 pending Tier 2 review)
- **Medium**: 89 (all investigated, 85 closed, 4 in progress)
- **Low**: 80 (all investigated, 78 closed, 2 informational)

### Threat Intelligence Updates
- **New IoC**: Ransomware group "LockBit 3.0" targeting healthcare sector
  - No indicators detected in our environment
  - Added IoCs to SIEM watchlist
- **CVE Alert**: CVE-2026-12345 (Critical Apache vulnerability)
  - IT team notified for emergency patching
  - No exploitation detected

### System Status
- **SIEM**: Operational (Splunk @ 92% license usage - monitor closely)
- **EDR**: Operational (CrowdStrike - all endpoints reporting)
- **Email Gateway**: Operational (Proofpoint - 245 emails quarantined today)
- **Firewall**: Operational (Palo Alto - 12 blocked IPs today)
- **VPN**: Operational (peak usage: 350 concurrent connections)

### Team Notes
- **Training**: Reminder - MITRE ATT&CK workshop scheduled for January 20
- **Vacation**: Analyst Sarah Lee on PTO January 15-19 (coverage confirmed)
- **On-Call**: Tier 2 escalation contact tonight: Tom Wilson (555-0123)

---

## Watch List (Potential Issues)

1. **Monitoring Required**: User fsmith@company.com (phishing victim)
   - Watch for: unusual login locations, email forwarding rules, privilege changes
   - Duration: 48 hours
   - Alert if: any authentication from non-corporate IPs

2. **Patch Status**: 15 servers pending critical Apache patch (CVE-2026-12345)
   - IT estimates patching completion by January 15, 2026
   - Monitor for exploitation attempts (SIEM rule enabled)

3. **License Alert**: Splunk nearing daily license limit (92% usage)
   - If exceeded, will stop indexing new logs
   - Escalate to SOC manager if >95%

---

## Recommendations for Next Shift

1. **Priority 1**: Monitor phishing incident (INC-2026-0142)
   - Check for additional phishing emails every 2 hours
   - Review authentication logs for fsmith@company.com

2. **Priority 2**: Close marketing traffic incident (INC-2026-0145)
   - Verify whitelist update
   - Document closure

3. **Routine Tasks**: 
   - Review SIEM dashboard every hour
   - Check EDR alerts queue (currently 3 pending)
   - Follow up on high-severity alerts from Tier 2

4. **Communication**:
   - If brute force activity resumes on 198.51.100.23, escalate immediately
   - Contact on-call manager if critical incident arises: Alex Johnson (555-0199)

---

## Questions / Concerns for Management

1. **False Positive Rate**: Today's FPR was 28% (53 false positives out of 187 alerts)
   - Suggest tuning session for failed login alerts (34 FPs today)

2. **Staffing**: Shift was busy (187 alerts in 8 hours = 23 alerts/hour)
   - Consider adding analyst during peak hours (10 AM - 2 PM)

3. **Tool Request**: Email header analysis is manual and time-consuming
   - Recommend automated header parsing integration with email gateway

---

## Shift Transition Checklist

- [x] Reviewed all open incidents
- [x] Documented handoff details for high-priority incidents
- [x] Updated incident ticket notes
- [x] Checked system health (SIEM, EDR, Email Gateway, Firewall)
- [x] Reviewed watch list
- [x] Confirmed on-call contacts for night shift
- [x] Sent handover email to night shift analyst (John Smith)
- [x] Briefed John Smith verbally on phishing incident (5-minute call)

---

## Contact Information

**Day Shift Analyst (if questions arise)**:  
Jane Doe - jane.doe@company.com - 555-0100 (available until 17:00)

**Tier 2 Escalation**:  
Tom Wilson - tom.wilson@company.com - 555-0123 (on-call until 00:00)

**SOC Manager**:  
Alex Johnson - alex.johnson@company.com - 555-0199 (emergency only)

---

**Handover Completed**: January 14, 2026 @ 15:55  
**Acknowledged By**: John Smith (Night Shift Analyst) @ 16:00

---

## Template Instructions (For Future Use)

When completing shift handover notes:

1. **Be Concise But Complete**: Include enough detail for next shift to continue work
2. **Prioritize**: List most critical items first
3. **Action-Oriented**: Clearly state what next shift should do
4. **Include IoCs**: Document all indicators of compromise
5. **System Status**: Always check and report system health
6. **Watch Lists**: Flag accounts, IPs, or systems requiring monitoring
7. **Verbal Handoff**: Always do a 5-minute call/in-person handoff for critical incidents
8. **Update Tickets**: Ensure all incidents have updated notes before handoff

**Good Handoff = Seamless 24x7 SOC Operations**
