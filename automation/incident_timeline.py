#!/usr/bin/env python3
"""
Incident Timeline Generator
Usage: python incident_timeline.py <log_file> [--format json|csv|markdown]

This script analyzes security logs and generates a chronological timeline
of events for incident investigation and reporting.

Educational use only - simulated timeline generation for SOC analysis.
"""

import sys
import re
import json
import csv
from datetime import datetime
from collections import defaultdict

# Event type patterns
EVENT_PATTERNS = {
    'authentication': {
        'patterns': [
            r'(?P<status>Failed|Accepted) password for (?P<user>\w+) from (?P<ip>[\d\.]+)',
            r'(?P<status>authentication failure).*user=(?P<user>\w+)',
            r'(?P<status>Invalid user) (?P<user>\w+) from (?P<ip>[\d\.]+)',
            r'session (?P<status>opened|closed) for user (?P<user>\w+)'
        ],
        'category': 'Authentication',
        'severity': 'MEDIUM'
    },
    'network': {
        'patterns': [
            r'(?P<status>Connection) from (?P<ip>[\d\.]+) port (?P<port>\d+)',
            r'(?P<status>Firewall blocked) (?P<ip>[\d\.]+)',
            r'(?P<status>Port scan) detected from (?P<ip>[\d\.]+)'
        ],
        'category': 'Network Activity',
        'severity': 'LOW'
    },
    'process': {
        'patterns': [
            r'Process (?P<process>[\w\.]+) (?P<status>started|terminated) by (?P<user>\w+)',
            r'(?P<status>Command executed): (?P<command>.+)',
            r'(?P<process>powershell|cmd\.exe|bash).* (?P<status>executed)'
        ],
        'category': 'Process Execution',
        'severity': 'HIGH'
    },
    'file': {
        'patterns': [
            r'File (?P<file>.+) (?P<status>created|modified|deleted) by (?P<user>\w+)',
            r'(?P<status>Download) of (?P<file>.+)',
            r'(?P<status>Upload) of (?P<file>.+) to (?P<destination>.+)'
        ],
        'category': 'File Activity',
        'severity': 'MEDIUM'
    },
    'malware': {
        'patterns': [
            r'(?P<status>Malware detected): (?P<malware>.+)',
            r'(?P<status>Ransomware) activity detected',
            r'(?P<status>Suspicious behavior): (?P<description>.+)'
        ],
        'category': 'Malware Detection',
        'severity': 'CRITICAL'
    }
}


def parse_timestamp(log_line):
    """Extract timestamp from log line."""
    # Common timestamp formats
    timestamp_patterns = [
        r'(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})',  # Jan 14 10:23:45
        r'(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})',  # 2026-01-14 10:23:45
        r'(\d{2}/\d{2}/\d{4}\s+\d{2}:\d{2}:\d{2})',  # 01/14/2026 10:23:45
    ]
    
    for pattern in timestamp_patterns:
        match = re.search(pattern, log_line)
        if match:
            return match.group(1)
    
    return None


def parse_log_line(log_line):
    """Parse a log line and extract event information."""
    timestamp = parse_timestamp(log_line)
    
    # Try to match against known event patterns
    for event_type, config in EVENT_PATTERNS.items():
        for pattern in config['patterns']:
            match = re.search(pattern, log_line, re.IGNORECASE)
            if match:
                event = {
                    'timestamp': timestamp or 'Unknown',
                    'raw_log': log_line.strip(),
                    'event_type': event_type,
                    'category': config['category'],
                    'severity': config['severity'],
                    'details': match.groupdict()
                }
                return event
    
    # If no pattern matched, return generic event
    return {
        'timestamp': timestamp or 'Unknown',
        'raw_log': log_line.strip(),
        'event_type': 'unknown',
        'category': 'Other',
        'severity': 'INFO',
        'details': {}
    }


def generate_timeline(log_file):
    """Generate timeline from log file."""
    timeline = []
    
    try:
        with open(log_file, 'r', encoding='utf-8', errors='ignore') as f:
            for line_num, line in enumerate(f, 1):
                if line.strip():  # Skip empty lines
                    event = parse_log_line(line)
                    event['line_number'] = line_num
                    timeline.append(event)
    except FileNotFoundError:
        print(f"[ERROR] File not found: {log_file}")
        sys.exit(1)
    
    return timeline


def analyze_timeline(timeline):
    """Analyze timeline for patterns and anomalies."""
    analysis = {
        'total_events': len(timeline),
        'events_by_category': defaultdict(int),
        'events_by_severity': defaultdict(int),
        'unique_users': set(),
        'unique_ips': set(),
        'suspicious_patterns': []
    }
    
    # Count events
    for event in timeline:
        analysis['events_by_category'][event['category']] += 1
        analysis['events_by_severity'][event['severity']] += 1
        
        # Extract users and IPs
        if 'user' in event['details']:
            analysis['unique_users'].add(event['details']['user'])
        if 'ip' in event['details']:
            analysis['unique_ips'].add(event['details']['ip'])
    
    # Detect suspicious patterns
    # Pattern 1: Multiple failed authentications
    failed_auth_count = sum(1 for e in timeline if e['event_type'] == 'authentication' and 
                            'status' in e['details'] and 'fail' in e['details']['status'].lower())
    if failed_auth_count >= 5:
        analysis['suspicious_patterns'].append(f"Multiple failed authentication attempts detected ({failed_auth_count} total)")
    
    # Pattern 2: High-severity events
    critical_count = sum(1 for e in timeline if e['severity'] == 'CRITICAL')
    if critical_count > 0:
        analysis['suspicious_patterns'].append(f"{critical_count} critical security event(s) detected")
    
    return analysis


def print_timeline_markdown(timeline, analysis):
    """Print timeline in Markdown format."""
    print("\n# Incident Timeline Report")
    print(f"\n**Generated**: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"**Total Events**: {analysis['total_events']}")
    
    # Summary
    print("\n## Executive Summary")
    print(f"- **Unique Users**: {len(analysis['unique_users'])}")
    print(f"- **Unique IPs**: {len(analysis['unique_ips'])}")
    print(f"- **Critical Events**: {analysis['events_by_severity']['CRITICAL']}")
    print(f"- **High Severity Events**: {analysis['events_by_severity']['HIGH']}")
    
    if analysis['suspicious_patterns']:
        print("\n### Suspicious Patterns Detected")
        for pattern in analysis['suspicious_patterns']:
            print(f"- ⚠️ {pattern}")
    
    # Events by category
    print("\n## Events by Category")
    for category, count in sorted(analysis['events_by_category'].items(), key=lambda x: x[1], reverse=True):
        print(f"- {category}: {count}")
    
    # Timeline
    print("\n## Chronological Timeline")
    print("\n| Timestamp | Category | Severity | Event Details |")
    print("|-----------|----------|----------|---------------|")
    
    for event in timeline[:50]:  # Limit to first 50 for readability
        timestamp = event['timestamp'][:19] if len(event['timestamp']) > 19 else event['timestamp']
        category = event['category']
        severity = event['severity']
        
        # Build details string
        details_parts = []
        if 'status' in event['details']:
            details_parts.append(event['details']['status'])
        if 'user' in event['details']:
            details_parts.append(f"User: {event['details']['user']}")
        if 'ip' in event['details']:
            details_parts.append(f"IP: {event['details']['ip']}")
        details = ' | '.join(details_parts) if details_parts else event['raw_log'][:50]
        
        print(f"| {timestamp} | {category} | {severity} | {details} |")
    
    if len(timeline) > 50:
        print(f"\n*Note: Showing first 50 events of {len(timeline)} total*")


def export_timeline_json(timeline, analysis, output_file="timeline.json"):
    """Export timeline to JSON format."""
    output = {
        'generated_at': datetime.now().isoformat(),
        'analysis': {
            'total_events': analysis['total_events'],
            'events_by_category': dict(analysis['events_by_category']),
            'events_by_severity': dict(analysis['events_by_severity']),
            'unique_users': list(analysis['unique_users']),
            'unique_ips': list(analysis['unique_ips']),
            'suspicious_patterns': analysis['suspicious_patterns']
        },
        'timeline': timeline
    }
    
    with open(output_file, 'w') as f:
        json.dump(output, f, indent=2)
    
    print(f"\n[INFO] Timeline exported to {output_file}")


def export_timeline_csv(timeline, output_file="timeline.csv"):
    """Export timeline to CSV format."""
    with open(output_file, 'w', newline='') as f:
        fieldnames = ['timestamp', 'category', 'severity', 'event_type', 'line_number', 'raw_log']
        writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction='ignore')
        
        writer.writeheader()
        for event in timeline:
            writer.writerow(event)
    
    print(f"\n[INFO] Timeline exported to {output_file}")


def print_timeline_summary(timeline, analysis):
    """Print concise timeline summary."""
    print("\n" + "="*70)
    print("INCIDENT TIMELINE SUMMARY")
    print("="*70)
    
    print(f"\nTotal Events: {analysis['total_events']}")
    print(f"Unique Users: {len(analysis['unique_users'])}")
    print(f"Unique Source IPs: {len(analysis['unique_ips'])}")
    
    print(f"\nSeverity Breakdown:")
    for severity in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']:
        count = analysis['events_by_severity'][severity]
        if count > 0:
            print(f"  {severity:10} {count:5} events")
    
    print(f"\nCategory Breakdown:")
    for category, count in sorted(analysis['events_by_category'].items(), key=lambda x: x[1], reverse=True):
        print(f"  {category:20} {count:5} events")
    
    if analysis['suspicious_patterns']:
        print(f"\n⚠️  Suspicious Patterns Detected:")
        for pattern in analysis['suspicious_patterns']:
            print(f"  - {pattern}")
    
    print("\n" + "="*70 + "\n")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python incident_timeline.py <log_file> [--format json|csv|markdown]")
        print("\nExample:")
        print("  python incident_timeline.py logs/auth.log")
        print("  python incident_timeline.py logs/auth.log --format json")
        print("  python incident_timeline.py logs/auth.log --format csv")
        print("  python incident_timeline.py logs/auth.log --format markdown")
        sys.exit(1)
    
    log_file = sys.argv[1]
    
    # Parse format option
    output_format = 'summary'
    if '--format' in sys.argv:
        format_index = sys.argv.index('--format')
        if len(sys.argv) > format_index + 1:
            output_format = sys.argv[format_index + 1]
    
    print(f"\n[INFO] Parsing log file: {log_file}")
    timeline = generate_timeline(log_file)
    
    print(f"[INFO] Analyzing timeline...")
    analysis = analyze_timeline(timeline)
    
    # Output based on format
    if output_format == 'json':
        export_timeline_json(timeline, analysis)
    elif output_format == 'csv':
        export_timeline_csv(timeline)
    elif output_format == 'markdown':
        print_timeline_markdown(timeline, analysis)
    else:
        print_timeline_summary(timeline, analysis)
    
    print("[INFO] Timeline generation complete.\n")
