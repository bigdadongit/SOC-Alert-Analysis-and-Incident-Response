#!/usr/bin/env python3
"""
Alert Tagger - Automated Severity and MITRE ATT&CK Assignment
Usage: python alert_tagger.py <alert_file.json>

This script analyzes security alerts and automatically assigns:
- Severity levels (Critical, High, Medium, Low, Info)
- MITRE ATT&CK tactics and techniques
- Recommended response actions
- Priority scores for triage

Educational use only - simulated tagging for SOC automation.
"""

import sys
import json
import re
from datetime import datetime

# MITRE ATT&CK technique mapping
TECHNIQUE_PATTERNS = {
    # Credential Access
    'brute.?force|password.?spray|credential.?stuffing': {
        'tactic': 'TA0006 - Credential Access',
        'technique': 'T1110 - Brute Force',
        'sub_technique': 'T1110.001 - Password Guessing'
    },
    'mimikatz|lsass|credential.?dump': {
        'tactic': 'TA0006 - Credential Access',
        'technique': 'T1003 - OS Credential Dumping',
        'sub_technique': 'T1003.001 - LSASS Memory'
    },
    
    # Initial Access
    'phishing|spearphishing|malicious.?email': {
        'tactic': 'TA0001 - Initial Access',
        'technique': 'T1566 - Phishing',
        'sub_technique': 'T1566.001 - Spearphishing Attachment'
    },
    'exploit.*public|vulnerable.*service|rce': {
        'tactic': 'TA0001 - Initial Access',
        'technique': 'T1190 - Exploit Public-Facing Application',
        'sub_technique': None
    },
    
    # Execution
    'powershell|cmd\.exe|command.?line': {
        'tactic': 'TA0002 - Execution',
        'technique': 'T1059 - Command and Scripting Interpreter',
        'sub_technique': 'T1059.001 - PowerShell'
    },
    'malware|trojan|backdoor|ransomware': {
        'tactic': 'TA0002 - Execution',
        'technique': 'T1204 - User Execution',
        'sub_technique': 'T1204.002 - Malicious File'
    },
    
    # Persistence
    'scheduled.?task|cron|registry.*run': {
        'tactic': 'TA0003 - Persistence',
        'technique': 'T1053 - Scheduled Task/Job',
        'sub_technique': 'T1053.005 - Scheduled Task'
    },
    'account.?creat|new.?user|user.?add': {
        'tactic': 'TA0003 - Persistence',
        'technique': 'T1136 - Create Account',
        'sub_technique': 'T1136.001 - Local Account'
    },
    
    # Privilege Escalation
    'privilege.?escala|sudo|uac.*bypass': {
        'tactic': 'TA0004 - Privilege Escalation',
        'technique': 'T1068 - Exploitation for Privilege Escalation',
        'sub_technique': None
    },
    
    # Defense Evasion
    'disable.*antivirus|disable.*firewall|security.*disable': {
        'tactic': 'TA0005 - Defense Evasion',
        'technique': 'T1562 - Impair Defenses',
        'sub_technique': 'T1562.001 - Disable or Modify Tools'
    },
    'obfuscat|encod|base64': {
        'tactic': 'TA0005 - Defense Evasion',
        'technique': 'T1027 - Obfuscated Files or Information',
        'sub_technique': None
    },
    
    # Credential Access (additional)
    'keylog': {
        'tactic': 'TA0006 - Credential Access',
        'technique': 'T1056 - Input Capture',
        'sub_technique': 'T1056.001 - Keylogging'
    },
    
    # Discovery
    'network.?scan|port.?scan|recon': {
        'tactic': 'TA0007 - Discovery',
        'technique': 'T1046 - Network Service Discovery',
        'sub_technique': None
    },
    'process.*list|tasklist': {
        'tactic': 'TA0007 - Discovery',
        'technique': 'T1057 - Process Discovery',
        'sub_technique': None
    },
    
    # Lateral Movement
    'psexec|wmi|remote.*desktop|rdp|smb': {
        'tactic': 'TA0008 - Lateral Movement',
        'technique': 'T1021 - Remote Services',
        'sub_technique': 'T1021.002 - SMB/Windows Admin Shares'
    },
    
    # Collection
    'data.*collect|screenshot|clipboard': {
        'tactic': 'TA0009 - Collection',
        'technique': 'T1113 - Screen Capture',
        'sub_technique': None
    },
    
    # Command and Control
    'c2|command.*control|beacon|callback': {
        'tactic': 'TA0011 - Command and Control',
        'technique': 'T1071 - Application Layer Protocol',
        'sub_technique': 'T1071.001 - Web Protocols'
    },
    'dns.*tunnel|icmp.*tunnel': {
        'tactic': 'TA0011 - Command and Control',
        'technique': 'T1572 - Protocol Tunneling',
        'sub_technique': None
    },
    
    # Exfiltration
    'exfiltrat|data.*transfer|upload': {
        'tactic': 'TA0010 - Exfiltration',
        'technique': 'T1041 - Exfiltration Over C2 Channel',
        'sub_technique': None
    },
    
    # Impact
    'encrypt.*file|ransom|crypto.*lock': {
        'tactic': 'TA0040 - Impact',
        'technique': 'T1486 - Data Encrypted for Impact',
        'sub_technique': None
    },
    'denial.*service|dos|ddos': {
        'tactic': 'TA0040 - Impact',
        'technique': 'T1498 - Network Denial of Service',
        'sub_technique': None
    }
}

# Severity keywords
SEVERITY_INDICATORS = {
    'critical': ['ransomware', 'data breach', 'root access', 'domain admin', 'exfiltration', 'encryption'],
    'high': ['exploit', 'rce', 'malware', 'c2', 'lateral movement', 'privilege escalation'],
    'medium': ['brute force', 'scan', 'reconnaissance', 'suspicious', 'anomaly'],
    'low': ['policy violation', 'informational', 'warning', 'misconfiguration'],
    'info': ['audit', 'log', 'informational', 'notice']
}


def load_alert(filepath):
    """Load alert from JSON file."""
    try:
        with open(filepath, 'r') as f:
            return json.load(f)
    except FileNotFoundError:
        print(f"[ERROR] File not found: {filepath}")
        sys.exit(1)
    except json.JSONDecodeError as e:
        print(f"[ERROR] Invalid JSON: {e}")
        sys.exit(1)


def extract_alert_text(alert):
    """Extract all text fields from alert for pattern matching."""
    text_fields = []
    
    # Common alert fields
    for field in ['title', 'description', 'message', 'rule_name', 'alert_type', 'event_type']:
        if field in alert:
            text_fields.append(str(alert[field]))
    
    # Combine all text
    return ' '.join(text_fields).lower()


def map_mitre_technique(alert_text):
    """Map alert to MITRE ATT&CK technique."""
    matched_techniques = []
    
    for pattern, mapping in TECHNIQUE_PATTERNS.items():
        if re.search(pattern, alert_text, re.IGNORECASE):
            matched_techniques.append(mapping)
    
    # Return first match or unknown
    if matched_techniques:
        return matched_techniques[0]
    
    return {
        'tactic': 'Unknown',
        'technique': 'Unknown',
        'sub_technique': None
    }


def assign_severity(alert_text, alert_data):
    """Assign severity based on keywords and context."""
    # Check for explicit severity in alert
    if 'severity' in alert_data:
        return alert_data['severity'].upper()
    
    # Keyword-based severity
    for severity, keywords in SEVERITY_INDICATORS.items():
        for keyword in keywords:
            if keyword in alert_text:
                return severity.upper()
    
    # Default to medium if unknown
    return 'MEDIUM'


def calculate_priority_score(severity, mitre_mapping, alert_data):
    """Calculate priority score (0-100) for triage."""
    score = 0
    
    # Base score by severity
    severity_scores = {
        'CRITICAL': 90,
        'HIGH': 70,
        'MEDIUM': 50,
        'LOW': 30,
        'INFO': 10
    }
    score += severity_scores.get(severity, 50)
    
    # Adjust for impact tactics
    high_impact_tactics = ['TA0040', 'TA0010', 'TA0006']  # Impact, Exfiltration, Credential Access
    if any(tactic in mitre_mapping['tactic'] for tactic in high_impact_tactics):
        score += 10
    
    # Adjust for confirmed exploitation
    if alert_data.get('confirmed', False) or 'exploit' in str(alert_data).lower():
        score += 15
    
    # Adjust for asset criticality
    if 'asset_criticality' in alert_data:
        criticality_scores = {'critical': 10, 'high': 7, 'medium': 3, 'low': 0}
        score += criticality_scores.get(alert_data['asset_criticality'].lower(), 0)
    
    # Cap at 100
    return min(score, 100)


def recommend_actions(severity, mitre_mapping):
    """Recommend response actions based on severity and technique."""
    actions = []
    
    if severity == 'CRITICAL':
        actions.append("1. Isolate affected system immediately")
        actions.append("2. Escalate to Tier 2/Incident Response team")
        actions.append("3. Preserve forensic evidence (memory dump, disk image)")
        actions.append("4. Notify CISO and management")
    elif severity == 'HIGH':
        actions.append("1. Investigate immediately")
        actions.append("2. Contain threat if confirmed malicious")
        actions.append("3. Review affected system logs")
        actions.append("4. Escalate if indicators of compromise found")
    elif severity == 'MEDIUM':
        actions.append("1. Add to investigation queue")
        actions.append("2. Correlate with other alerts")
        actions.append("3. Review within 24 hours")
        actions.append("4. Document findings")
    else:
        actions.append("1. Review during routine triage")
        actions.append("2. Document and close if false positive")
        actions.append("3. Tune detection rule if needed")
    
    # Add technique-specific actions
    if 'T1110' in mitre_mapping['technique']:
        actions.append("• Lock affected accounts if brute force successful")
        actions.append("• Enable MFA for targeted accounts")
        actions.append("• Block source IP at firewall")
    elif 'T1566' in mitre_mapping['technique']:
        actions.append("• Quarantine phishing email")
        actions.append("• Block sender domain")
        actions.append("• Check if user clicked link/opened attachment")
    elif 'T1486' in mitre_mapping['technique']:
        actions.append("• Isolate from network immediately")
        actions.append("• Do NOT power off (preserves memory)")
        actions.append("• Engage ransomware response team")
    
    return actions


def tag_alert(alert_data):
    """Main tagging function."""
    alert_text = extract_alert_text(alert_data)
    
    # Map to MITRE ATT&CK
    mitre_mapping = map_mitre_technique(alert_text)
    
    # Assign severity
    severity = assign_severity(alert_text, alert_data)
    
    # Calculate priority score
    priority_score = calculate_priority_score(severity, mitre_mapping, alert_data)
    
    # Recommend actions
    actions = recommend_actions(severity, mitre_mapping)
    
    # Build tagged alert
    tagged_alert = {
        'original_alert': alert_data,
        'enrichment': {
            'severity': severity,
            'priority_score': priority_score,
            'mitre_attack': {
                'tactic': mitre_mapping['tactic'],
                'technique': mitre_mapping['technique'],
                'sub_technique': mitre_mapping['sub_technique']
            },
            'recommended_actions': actions,
            'tagged_at': datetime.now().isoformat(),
            'triage_status': 'NEW'
        }
    }
    
    return tagged_alert


def print_tagged_alert(tagged):
    """Print tagged alert in readable format."""
    print("\n" + "="*70)
    print("ALERT TAGGING RESULTS")
    print("="*70)
    
    original = tagged['original_alert']
    enrichment = tagged['enrichment']
    
    print(f"\n[ORIGINAL ALERT]")
    print(f"  Title: {original.get('title', 'N/A')}")
    print(f"  Description: {original.get('description', 'N/A')}")
    if 'timestamp' in original:
        print(f"  Timestamp: {original['timestamp']}")
    if 'source_ip' in original:
        print(f"  Source IP: {original['source_ip']}")
    if 'dest_host' in original:
        print(f"  Destination: {original['dest_host']}")
    
    print(f"\n[ENRICHMENT]")
    print(f"  Severity: {enrichment['severity']}")
    print(f"  Priority Score: {enrichment['priority_score']}/100")
    print(f"  Triage Status: {enrichment['triage_status']}")
    
    print(f"\n[MITRE ATT&CK MAPPING]")
    print(f"  Tactic: {enrichment['mitre_attack']['tactic']}")
    print(f"  Technique: {enrichment['mitre_attack']['technique']}")
    if enrichment['mitre_attack']['sub_technique']:
        print(f"  Sub-Technique: {enrichment['mitre_attack']['sub_technique']}")
    
    print(f"\n[RECOMMENDED ACTIONS]")
    for action in enrichment['recommended_actions']:
        print(f"  {action}")
    
    print(f"\n[METADATA]")
    print(f"  Tagged At: {enrichment['tagged_at']}")
    
    print("\n" + "="*70 + "\n")


def export_tagged_alert(tagged, output_file="tagged_alert.json"):
    """Export tagged alert to JSON."""
    with open(output_file, 'w') as f:
        json.dump(tagged, f, indent=2)
    print(f"[INFO] Tagged alert exported to {output_file}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python alert_tagger.py <alert_file.json> [--export]")
        print("\nExample:")
        print("  python alert_tagger.py sample_alert.json")
        print("  python alert_tagger.py sample_alert.json --export")
        sys.exit(1)
    
    alert_file = sys.argv[1]
    export_flag = '--export' in sys.argv
    
    print(f"\n[INFO] Loading alert from {alert_file}...")
    alert_data = load_alert(alert_file)
    
    print("[INFO] Tagging alert with severity and MITRE ATT&CK mapping...")
    tagged_alert = tag_alert(alert_data)
    
    print_tagged_alert(tagged_alert)
    
    if export_flag:
        export_tagged_alert(tagged_alert)
    
    print("[INFO] Alert tagging complete.\n")
