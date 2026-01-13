# Threat Intelligence in SOC Operations

## Overview

Threat Intelligence (TI) is critical for SOC analysts to make informed decisions about security alerts. It provides context about adversaries, their tactics, techniques, and procedures (TTPs), and indicators of compromise (IoCs).

## Why Threat Intelligence Matters

1. **Prioritization**: Not all alerts are equal. TI helps identify which threats pose the highest risk.
2. **Context**: Understanding whether an IP is associated with known threat actors aids in investigation.
3. **Speed**: Pre-enriched data reduces time spent on manual research (MTTD and MTTR).
4. **Proactive Defense**: TI feeds allow blocking known-bad indicators before they cause damage.

## Types of Threat Intelligence

### Strategic TI
- High-level trends and threat landscape analysis
- Used by leadership for risk management decisions
- Example: "Ransomware attacks on healthcare increased 40% in Q4"

### Tactical TI
- TTPs of threat actors mapped to MITRE ATT&CK
- Helps SOC analysts understand attack methods
- Example: "APT28 uses spear-phishing with malicious Office macros"

### Operational TI
- Details about specific campaigns and threat actors
- Includes attribution and motivation
- Example: "FIN7 is actively targeting financial institutions with Carbanak malware"

### Technical TI
- IoCs: IPs, domains, file hashes, URLs
- Directly actionable for blocking and detection
- Example: "IP 198.51.100.23 is a known C2 server for Emotet botnet"

## Threat Intelligence Sources

### Free/Open Source
- **AlienVault OTX** - Community-driven threat intelligence
- **MISP** (Malware Information Sharing Platform)
- **Abuse.ch** - Malware tracking (URLhaus, Feodotracker)
- **VirusTotal** - File and URL analysis
- **Talos Intelligence** - Cisco's threat research

### Commercial
- **Recorded Future** - Comprehensive TI platform
- **CrowdStrike Falcon Intelligence** - Advanced threat research
- **Palo Alto Unit 42** - Threat intelligence and research
- **Mandiant Threat Intelligence** - APT tracking and analysis

### Government Sources
- **US-CERT** - Alerts and advisories
- **CISA** - Critical infrastructure protection
- **FBI IC3** - Cybercrime reports

## TI Enrichment Workflow in SOC

```
┌─────────────────┐
│  Alert Trigger  │
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│ Extract IoCs    │ ← IPs, domains, hashes, URLs
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│ Query TI Feeds  │ ← Automated enrichment
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│ Classify Threat │ ← Malicious, Suspicious, Benign
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│ Prioritize &    │
│ Assign Severity │
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│ Investigate &   │
│ Respond         │
└─────────────────┘
```

## Example: IP Reputation Check

When a brute-force alert triggers for IP `198.51.100.23`, the SOC analyst runs:

```bash
python ip_reputation_check.py 198.51.100.23
```

**Output:**
```
THREAT INTELLIGENCE REPORT
IP Address:        198.51.100.23
Reputation:        MALICIOUS
Confidence:        HIGH
Severity:          HIGH
Category:          scanner, brute-force
First Seen:        2025-12-15
Last Seen:         2026-01-14
Threat Actor:      APT-SIM-001
Tags:              ssh-bruteforce, web-scanner, botnet

Recommended Action:
  Block immediately and investigate affected systems
```

**Decision:** Analyst escalates to Tier 2 and blocks the IP at the firewall.

## Key Metrics for TI Program

- **Coverage**: % of alerts enriched with TI
- **Accuracy**: False positive rate from TI-flagged IoCs
- **Timeliness**: Lag time between IoC publication and ingestion
- **Actionability**: % of TI that leads to blocking/detection rules

## Best Practices

1. **Automate Enrichment**: Integrate TI feeds with SIEM/SOAR platforms
2. **Validate Sources**: Not all TI is accurate; cross-reference multiple feeds
3. **Age IoCs Out**: Old indicators lose relevance; set TTL policies
4. **Share Intelligence**: Participate in ISACs (Information Sharing and Analysis Centers)
5. **Document Findings**: Maintain a knowledge base of threat actors targeting your org

## Integration with MITRE ATT&CK

Map TI-enriched alerts to MITRE ATT&CK techniques:

| IoC Type | Example | MITRE Technique |
|----------|---------|-----------------|
| Brute-force IP | 198.51.100.23 | T1110 - Brute Force |
| Phishing domain | evil-paypal.com | T1566 - Phishing |
| Malware hash | abc123... | T1059 - Command and Scripting Interpreter |
| C2 server | 203.0.113.46 | T1071 - Application Layer Protocol |

## Limitations of Threat Intelligence

- **False Positives**: Legitimate services can be flagged (e.g., VPNs, cloud IPs)
- **Attribution Difficulty**: Threat actors use shared infrastructure
- **Lag Time**: Zero-day attacks won't have IoCs in feeds
- **Cost**: Premium TI feeds can be expensive for small organizations

## Conclusion

Threat intelligence transforms raw security alerts into actionable insights. By enriching IoCs with context, SOC analysts can:
- Respond faster (reduce MTTR)
- Prioritize critical threats
- Improve detection engineering
- Build organizational threat awareness

**Next Steps for SOC Analysts:**
1. Familiarize yourself with free TI platforms (AlienVault OTX, VirusTotal)
2. Practice manual enrichment using OSINT tools
3. Learn to write detection rules based on TI reports
4. Participate in threat intelligence sharing communities
