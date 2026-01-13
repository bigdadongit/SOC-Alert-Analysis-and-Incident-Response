# SIEM Correlation Rules

## Overview

Correlation rules combine multiple security events to identify patterns that indicate real threats, reducing false positives and improving alert quality. Single events might be benign, but when correlated, they reveal malicious activity.

## Why Correlation Matters

- **Reduce Noise**: Filter out isolated anomalies that aren't threats
- **Increase Accuracy**: Multiple data points increase confidence
- **Detect Complex Attacks**: Multi-stage attacks require event chaining
- **Context-Aware Alerting**: Understand the "story" behind security events

## Correlation Concepts

### Time Window
Events must occur within a specific timeframe to be correlated.
- Example: 5 failed logins within 10 minutes

### Threshold-Based
Trigger alerts when a count exceeds a defined limit.
- Example: More than 10 failed logins from a single IP

### Sequence-Based
Events must occur in a specific order.
- Example: Failed logins → Successful login → Privilege escalation

### Geolocation-Based
Impossible travel or unusual geographic patterns.
- Example: Login from US, then China 30 minutes later

---

## Correlation Rule Examples

### Rule 1: Brute Force Attack Detection

**Description**: Detect brute-force attempts by correlating multiple failed login attempts followed by a successful login.

**Logic**:
1. Detect 5+ failed login attempts from the same source IP within 10 minutes
2. Check if a successful login follows within the next 5 minutes
3. If both conditions are met → Trigger HIGH severity alert

**Conceptual Splunk Query**:
```spl
index=auth sourcetype=linux_secure "Failed password"
| stats count as failed_attempts by src_ip, user
| where failed_attempts >= 5
| join src_ip [
    search index=auth sourcetype=linux_secure "Accepted password"
    | stats count as successful_logins by src_ip, user
  ]
| where successful_logins > 0
| eval severity="HIGH"
| eval description="Brute force attack detected - Multiple failed logins followed by success"
| table _time, src_ip, user, failed_attempts, successful_logins, severity, description
```

**MITRE ATT&CK Mapping**: T1110 (Brute Force)

**Recommended Action**: 
- Lock the affected account immediately
- Review access logs for lateral movement
- Block source IP at firewall
- Enable MFA on the account

---

### Rule 2: Phishing Email + Credential Use

**Description**: Correlate a phishing email delivery with a credential login attempt shortly after, indicating potential compromise.

**Logic**:
1. Detect phishing email delivered to user (SPF/DKIM fail or malicious attachment)
2. Within 2 hours, detect login attempt from unusual location or new device
3. If both occur → Trigger CRITICAL severity alert

**Conceptual Splunk Query**:
```spl
index=email sourcetype=email_gateway (action="delivered" OR action="quarantined")
| eval is_phishing=if(match(subject, "(?i)(urgent|verify|suspended|click here)") OR spf_result="fail", 1, 0)
| where is_phishing=1
| table _time, recipient, sender, subject, spf_result
| join type=inner recipient [
    search index=auth sourcetype=vpn_logs OR sourcetype=azure_ad earliest=-2h
    | eval login_time=_time
    | stats first(login_time) as login_time, values(src_ip) as login_ip by recipient
  ]
| eval time_diff=login_time - _time
| where time_diff > 0 AND time_diff < 7200
| eval severity="CRITICAL"
| eval description="Phishing email followed by suspicious login"
| table recipient, sender, subject, login_ip, time_diff, severity
```

**MITRE ATT&CK Mapping**: 
- T1566.001 (Phishing: Spearphishing Attachment)
- T1078 (Valid Accounts)

**Recommended Action**:
- Isolate user account immediately
- Force password reset
- Review email for malicious links/attachments
- Check for email forwarding rules
- Scan endpoint for malware

---

### Rule 3: Lateral Movement Detection

**Description**: Detect lateral movement by correlating successful login with admin tool usage (PsExec, WMI, RDP) on multiple hosts.

**Logic**:
1. User logs into workstation A
2. Within 30 minutes, same user account is used to access 3+ other workstations
3. Tools like PsExec, WMI, or RDP are detected
4. If pattern matches → Trigger HIGH severity alert

**Conceptual Splunk Query**:
```spl
index=windows sourcetype=WinEventLog:Security EventCode=4624
| stats dc(dest_host) as host_count, values(dest_host) as hosts by user, src_ip
| where host_count >= 3
| join user [
    search index=windows (EventCode=4688 OR EventCode=4689)
    (process_name="psexec.exe" OR process_name="wmic.exe" OR process_name="mstsc.exe")
    | stats count as admin_tool_usage by user
  ]
| eval severity="HIGH"
| eval description="Potential lateral movement - Multiple host access with admin tools"
| table user, src_ip, host_count, hosts, admin_tool_usage, severity
```

**MITRE ATT&CK Mapping**: 
- T1021.001 (Remote Services: Remote Desktop Protocol)
- T1021.002 (Remote Services: SMB/Windows Admin Shares)
- T1047 (Windows Management Instrumentation)

**Recommended Action**:
- Isolate affected hosts
- Review user account for compromise
- Check for persistence mechanisms
- Analyze command history and processes

---

### Rule 4: Data Exfiltration Detection

**Description**: Correlate large file uploads to cloud storage or external IPs after privilege escalation.

**Logic**:
1. Detect privilege escalation event (sudo, UAC bypass)
2. Within 1 hour, detect large data transfer to external IP or cloud service
3. Volume exceeds 100MB
4. If both occur → Trigger CRITICAL severity alert

**Conceptual Splunk Query**:
```spl
index=linux sourcetype=linux_secure ("sudo" OR "su root")
| eval priv_esc_time=_time
| table priv_esc_time, user, host
| join user host [
    search index=firewall dest_port=443 OR dest_port=80
    | stats sum(bytes_out) as total_bytes_out by user, host, dest_ip
    | where total_bytes_out > 104857600
  ]
| eval time_diff=_time - priv_esc_time
| where time_diff > 0 AND time_diff < 3600
| eval severity="CRITICAL"
| eval description="Potential data exfiltration - Privilege escalation followed by large outbound transfer"
| table user, host, dest_ip, total_bytes_out, severity
```

**MITRE ATT&CK Mapping**:
- T1078 (Valid Accounts)
- T1048 (Exfiltration Over Alternative Protocol)
- T1567 (Exfiltration Over Web Service)

**Recommended Action**:
- Block outbound connection immediately
- Capture network traffic for forensics
- Identify data accessed by user
- Initiate incident response process

---

### Rule 5: Impossible Travel

**Description**: Detect when a user logs in from two geographic locations that are impossible to travel between in the time elapsed.

**Logic**:
1. User logs in from Location A (e.g., New York)
2. Within 1 hour, same user logs in from Location B (e.g., Tokyo)
3. Distance exceeds what's physically possible
4. Trigger HIGH severity alert

**Conceptual Splunk Query**:
```spl
index=auth sourcetype=vpn_logs OR sourcetype=azure_ad
| iplocation src_ip
| sort user, _time
| streamstats current=f last(_time) as prev_time, last(City) as prev_city, last(Country) as prev_country by user
| eval time_diff=_time - prev_time
| eval is_impossible=if(City!=prev_city AND time_diff < 3600, 1, 0)
| where is_impossible=1
| eval severity="HIGH"
| eval description="Impossible travel detected - User logged in from two distant locations"
| table _time, user, prev_city, prev_country, City, Country, time_diff, severity
```

**MITRE ATT&CK Mapping**: T1078 (Valid Accounts)

**Recommended Action**:
- Lock user account
- Contact user to verify legitimate activity
- Force password reset
- Review session logs for anomalies

---

### Rule 6: Ransomware Behavioral Detection

**Description**: Detect ransomware by correlating rapid file modifications, encryption-related process names, and ransom note creation.

**Logic**:
1. Detect process creating 100+ files in 5 minutes
2. File extensions include `.encrypted`, `.locked`, `.crypt`
3. Process name contains `encrypt`, `ransom`, or similar keywords
4. Ransom note file created (e.g., `README.txt`, `HOW_TO_DECRYPT.html`)
5. Trigger CRITICAL severity alert

**Conceptual Splunk Query**:
```spl
index=windows sourcetype=WinEventLog:Security EventCode=4663
| stats count as file_operations, dc(file_path) as unique_files by host, process_name
| where unique_files > 100
| join host [
    search index=windows sourcetype=WinEventLog:Security EventCode=4663
    (file_path="*README.txt" OR file_path="*HOW_TO_DECRYPT*" OR file_path="*.encrypted")
    | stats values(file_path) as ransom_indicators by host
  ]
| eval severity="CRITICAL"
| eval description="Ransomware detected - Rapid file encryption and ransom note"
| table host, process_name, unique_files, ransom_indicators, severity
```

**MITRE ATT&CK Mapping**: 
- T1486 (Data Encrypted for Impact)
- T1490 (Inhibit System Recovery)

**Recommended Action**:
- Isolate host immediately from network
- Do NOT power off (preserves memory for forensics)
- Identify patient zero and lateral spread
- Restore from clean backups
- Engage incident response team

---

## Correlation Rule Development Best Practices

1. **Start Simple**: Begin with two-event correlations before adding complexity
2. **Tune Thresholds**: Adjust counts and time windows to reduce false positives
3. **Test with Historical Data**: Run rules against past logs to validate
4. **Document Assumptions**: Explain why events are correlated
5. **Map to MITRE ATT&CK**: Always link rules to tactics and techniques
6. **Assign Severity Appropriately**: Not everything is critical
7. **Include Context**: Add user, host, and geographic data
8. **Review Regularly**: Attack patterns evolve; update rules quarterly

## Common Pitfalls

- **Over-Correlation**: Too many conditions = missed detections
- **Under-Correlation**: Too few conditions = alert fatigue
- **Ignoring Baselines**: Normal user behavior varies; establish baselines first
- **Static Time Windows**: Different environments need different timings
- **Lack of Testing**: Always validate rules before deploying to production

## Integration with SOAR

Modern SIEM correlation rules should trigger automated playbooks in SOAR platforms:

```
Correlation Rule Triggered
         ↓
SOAR Playbook Initiated
         ↓
1. Enrich with Threat Intel
2. Check User Risk Score
3. Query EDR for Host Status
4. Create Incident Ticket
5. Notify On-Call Analyst
```

## Metrics for Correlation Effectiveness

- **Alert Accuracy**: % of correlated alerts that are true positives
- **Detection Rate**: % of attacks caught by correlation rules
- **Time to Detect (TTD)**: How quickly correlations identify threats
- **False Positive Rate**: % of correlated alerts that are benign
- **Coverage**: % of MITRE ATT&CK techniques covered by rules

## Conclusion

Effective correlation rules transform a SIEM from a log storage system into an intelligent threat detection platform. By chaining events together, SOC analysts gain:
- Fewer false positives
- Higher confidence alerts
- Faster incident detection
- Better understanding of attack chains

**Next Steps**:
1. Review your organization's most common attack vectors
2. Map them to multi-event patterns
3. Write correlation rules using your SIEM's query language
4. Test, tune, and deploy
5. Monitor effectiveness and iterate
