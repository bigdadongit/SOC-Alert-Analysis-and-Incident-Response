# SOC Metrics and Key Performance Indicators (KPIs)

## Overview

SOC metrics measure the effectiveness, efficiency, and maturity of security operations. They help leadership make data-driven decisions, justify budgets, and identify areas for improvement.

---

## Core SOC Metrics

### 1. Mean Time to Detect (MTTD)

**Definition**: Average time from when an attack occurs to when it is detected.

**Formula**: `MTTD = Total time to detect all incidents / Number of incidents`

**Importance**: 
- Faster detection reduces attacker dwell time
- Industry average: 207 days (Mandiant M-Trends 2023)
- Best-in-class: <24 hours

**Example Calculation**:
```
Incident 1: Attack on Jan 1, Detected Jan 3 = 2 days (2,880 minutes)
Incident 2: Attack on Jan 5, Detected Jan 5 = 0 days (60 minutes)
Incident 3: Attack on Jan 10, Detected Jan 12 = 2 days (2,880 minutes)

MTTD = (2,880 + 60 + 2,880) / 3 = 1,940 minutes ≈ 32 hours
```

**Target**: <1 hour for critical alerts, <4 hours for high-severity alerts

**Improvement Strategies**:
- Deploy advanced detection tools (EDR, NDR, UEBA)
- Improve SIEM correlation rules
- Enhance threat intelligence integration
- Implement automated triage

---

### 2. Mean Time to Respond (MTTR)

**Definition**: Average time from detection to containment/resolution.

**Formula**: `MTTR = Total time to respond to all incidents / Number of incidents`

**Importance**:
- Faster response limits damage and data loss
- Regulatory requirements (PCI-DSS, GDPR) mandate timely response
- Industry average: 73 days (Mandiant M-Trends 2023)

**Example Calculation**:
```
Incident 1: Detected 10:00 AM, Contained 11:30 AM = 90 minutes
Incident 2: Detected 2:00 PM, Contained 6:00 PM = 240 minutes
Incident 3: Detected 9:00 AM, Contained 9:45 AM = 45 minutes

MTTR = (90 + 240 + 45) / 3 = 125 minutes ≈ 2 hours
```

**Target**: <2 hours for critical incidents, <8 hours for high-severity

**Improvement Strategies**:
- Implement SOAR for automated response
- Develop incident playbooks
- Conduct tabletop exercises
- Pre-authorize containment actions

---

### 3. Mean Time to Acknowledge (MTTA)

**Definition**: Average time from alert generation to analyst acknowledgment.

**Formula**: `MTTA = Total time to acknowledge all alerts / Number of alerts`

**Importance**:
- Measures alert visibility and on-call effectiveness
- High MTTA indicates alert fatigue or staffing issues

**Example Calculation**:
```
Alert 1: Triggered 10:00 AM, Acknowledged 10:05 AM = 5 minutes
Alert 2: Triggered 2:00 PM, Acknowledged 2:45 PM = 45 minutes
Alert 3: Triggered 9:00 PM, Acknowledged 9:02 PM = 2 minutes

MTTA = (5 + 45 + 2) / 3 = 17.3 minutes
```

**Target**: <15 minutes for critical, <30 minutes for high-severity

**Improvement Strategies**:
- Optimize alert routing and escalation
- Reduce false positives
- Improve on-call schedules
- Implement alert prioritization

---

### 4. Alert Volume

**Definition**: Total number of security alerts generated per day/week/month.

**Importance**:
- Too many alerts = analyst fatigue
- Too few alerts = blind spots in detection

**Example Data**:
```
Week 1: 1,250 alerts
Week 2: 1,180 alerts
Week 3: 1,340 alerts
Week 4: 1,220 alerts

Average weekly volume: 1,247 alerts
Average daily volume: 178 alerts
```

**Target**: Depends on SOC size, but aim for <200 alerts/day for a 3-person team

**Improvement Strategies**:
- Tune detection rules to reduce false positives
- Aggregate similar alerts
- Implement alert correlation
- Use risk-based alerting

---

### 5. False Positive Rate (FPR)

**Definition**: Percentage of alerts that are not actual security incidents.

**Formula**: `FPR = (False Positives / Total Alerts) × 100`

**Importance**:
- High FPR wastes analyst time
- Leads to alert fatigue and missed true positives
- Industry average: 25-30% (some sources report >50%)

**Example Calculation**:
```
Total Alerts in January: 5,340
False Positives: 1,335
True Positives: 4,005

FPR = (1,335 / 5,340) × 100 = 25%
```

**Target**: <10% false positive rate

**Improvement Strategies**:
- Continuous rule tuning
- Implement whitelisting/baselining
- Use machine learning for anomaly detection
- Gather analyst feedback on false positives

---

### 6. True Positive Rate (TPR)

**Definition**: Percentage of alerts that are actual security incidents.

**Formula**: `TPR = (True Positives / Total Alerts) × 100`

**Importance**:
- Measures detection accuracy
- High TPR indicates effective detection engineering

**Example Calculation**:
```
Total Alerts: 5,340
True Positives: 4,005

TPR = (4,005 / 5,340) × 100 = 75%
```

**Target**: >90% true positive rate

---

### 7. Alert Closure Rate

**Definition**: Percentage of alerts investigated and closed within SLA.

**Formula**: `Closure Rate = (Closed Alerts / Total Alerts) × 100`

**Importance**:
- Indicates SOC capacity and efficiency
- Low closure rate suggests understaffing or process issues

**Example Calculation**:
```
Total Alerts in Week 1: 1,250
Closed Alerts: 1,180
Open/In-Progress: 70

Closure Rate = (1,180 / 1,250) × 100 = 94.4%
```

**Target**: >95% weekly closure rate

---

### 8. Incident Escalation Rate

**Definition**: Percentage of alerts escalated to Tier 2 or Incident Response.

**Formula**: `Escalation Rate = (Escalated Incidents / Total Incidents) × 100`

**Importance**:
- High escalation rate may indicate Tier 1 skill gaps
- Low escalation rate may indicate missed critical incidents

**Example Calculation**:
```
Total Incidents: 150
Escalated to Tier 2: 30

Escalation Rate = (30 / 150) × 100 = 20%
```

**Target**: 15-25% escalation rate (healthy range)

---

### 9. Dwell Time

**Definition**: Time an attacker remains undetected in the environment.

**Formula**: `Dwell Time = Detection Date - Initial Compromise Date`

**Importance**:
- Shorter dwell time limits damage
- Global average: 16 days (Mandiant M-Trends 2023)

**Example**:
```
Ransomware Attack:
- Initial Compromise: January 1, 2026 (phishing email)
- Detection: January 14, 2026 (ransomware deployment)
- Dwell Time: 13 days
```

**Target**: <24 hours for modern SOCs

---

### 10. Coverage Rate

**Definition**: Percentage of network assets monitored by security tools.

**Formula**: `Coverage = (Monitored Assets / Total Assets) × 100`

**Importance**:
- Blind spots allow undetected attacks
- Essential for compliance

**Example Calculation**:
```
Total Assets: 1,000 (servers, workstations, network devices)
Assets with EDR: 950
Assets with Network Monitoring: 980
Assets with Log Collection: 920

Average Coverage = ((950 + 980 + 920) / 3) / 1,000 × 100 = 95%
```

**Target**: >98% coverage

---

## Advanced SOC Metrics

### 11. Security Incidents Per 1,000 Users

**Formula**: `(Total Incidents / Total Users) × 1,000`

**Use Case**: Benchmark against industry peers

**Example**:
```
Company with 5,000 employees
50 security incidents in Q1

Incident Rate = (50 / 5,000) × 1,000 = 10 incidents per 1,000 users
```

**Industry Benchmark**: 8-12 incidents per 1,000 users/quarter

---

### 12. Cost Per Incident

**Formula**: `Total SOC Costs / Number of Incidents`

**Importance**: Justifies SOC budget and identifies cost-saving opportunities

**Example Calculation**:
```
Annual SOC Budget: $1,200,000
Annual Incidents Handled: 600

Cost Per Incident = $1,200,000 / 600 = $2,000
```

**Industry Benchmark**: $1,500 - $3,000 per incident

---

### 13. Alert-to-Incident Ratio

**Formula**: `Total Alerts / Confirmed Incidents`

**Importance**: Measures noise vs. signal

**Example**:
```
Total Alerts in Month: 6,400
Confirmed Incidents: 80

Alert-to-Incident Ratio = 6,400 / 80 = 80:1
```

**Target**: <50:1 (lower is better)

---

### 14. Threat Detection Coverage (MITRE ATT&CK)

**Definition**: Percentage of MITRE ATT&CK techniques your SOC can detect.

**Formula**: `(Covered Techniques / Total Relevant Techniques) × 100`

**Example**:
```
MITRE ATT&CK Enterprise: 193 techniques
SOC Detection Coverage: 145 techniques

Coverage = (145 / 193) × 100 = 75%
```

**Target**: >80% coverage of relevant techniques

**Tool**: MITRE ATT&CK Navigator

---

## SOC Maturity Model

### Level 1: Reactive
- MTTD: >7 days
- MTTR: >7 days
- FPR: >50%
- Manual processes

### Level 2: Defined
- MTTD: 1-7 days
- MTTR: 1-7 days
- FPR: 30-50%
- Basic automation

### Level 3: Integrated
- MTTD: <24 hours
- MTTR: <24 hours
- FPR: 10-30%
- SIEM + SOAR integration

### Level 4: Optimized
- MTTD: <1 hour
- MTTR: <2 hours
- FPR: <10%
- AI/ML-driven detection

### Level 5: Predictive
- Proactive threat hunting
- Continuous improvement
- Industry-leading metrics
- Threat intelligence-driven

---

## Sample SOC Dashboard

```
┌─────────────────────────────────────────────────────────────┐
│                  SOC METRICS DASHBOARD                      │
│                      January 2026                           │
├─────────────────────────────────────────────────────────────┤
│                                                             │
│  Detection & Response                                       │
│  ├─ MTTD:  1.2 hours  ✅ (Target: <2 hours)               │
│  ├─ MTTR:  3.5 hours  ⚠️  (Target: <2 hours)              │
│  └─ MTTA:  12 minutes ✅ (Target: <15 minutes)            │
│                                                             │
│  Alert Quality                                              │
│  ├─ Total Alerts:     5,340                                │
│  ├─ True Positives:   4,005 (75%) ⚠️                       │
│  ├─ False Positives:  1,335 (25%) ⚠️                       │
│  └─ Closure Rate:     94.4% ✅                             │
│                                                             │
│  Incidents                                                  │
│  ├─ Total Incidents:  52                                   │
│  ├─ Critical:         3                                    │
│  ├─ High:             15                                   │
│  ├─ Medium:           28                                   │
│  └─ Low:              6                                    │
│                                                             │
│  Coverage                                                   │
│  ├─ Asset Coverage:   98% ✅                               │
│  ├─ MITRE Coverage:   78% ⚠️                               │
│  └─ Dwell Time:       18 hours ✅                          │
│                                                             │
└─────────────────────────────────────────────────────────────┘
```

---

## Reporting Best Practices

### Executive Reports (Monthly)
- High-level metrics (MTTD, MTTR, incident count)
- Trend analysis
- Business impact
- Budget justification

### SOC Manager Reports (Weekly)
- Detailed metrics
- Team performance
- Process improvements
- Tool effectiveness

### Analyst Reports (Daily)
- Alert volume
- Open tickets
- Escalations
- Individual performance

---

## Conclusion

Effective SOC metrics drive:
- **Visibility**: Understand SOC performance
- **Accountability**: Measure team effectiveness
- **Improvement**: Identify bottlenecks
- **Justification**: Prove ROI to leadership

**Key Takeaways**:
1. Start with MTTD and MTTR
2. Reduce false positives to improve efficiency
3. Track trends over time (not just snapshots)
4. Benchmark against industry standards
5. Use metrics to drive continuous improvement

---

## Recommended Tools

- **SIEM**: Splunk, QRadar, Sentinel, Chronicle
- **SOAR**: Palo Alto XSOAR, Splunk Phantom, Swimlane
- **Dashboards**: Grafana, Kibana, Power BI, Tableau
- **Ticketing**: Jira, ServiceNow, TheHive

---

## Next Steps for SOC Analysts

1. Identify which metrics your SOC currently tracks
2. Establish baselines for key metrics (MTTD, MTTR, FPR)
3. Create a dashboard for real-time visibility
4. Present monthly metrics to stakeholders
5. Use data to drive process improvements
