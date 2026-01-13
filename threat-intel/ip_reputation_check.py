#!/usr/bin/env python3
"""
Threat Intelligence IP Reputation Checker
Usage: python ip_reputation_check.py <ip_address>

This script enriches suspicious IPs with simulated threat intelligence data.
In a production environment, this would integrate with real TI feeds like:
- VirusTotal, AbuseIPDB, AlienVault OTX, Talos, etc.

For educational purposes, this uses mock data only.
"""

import sys
import json
from datetime import datetime

# Simulated threat intelligence database
THREAT_INTEL_DB = {
    "198.51.100.23": {
        "reputation": "malicious",
        "confidence": "high",
        "category": ["scanner", "brute-force"],
        "first_seen": "2025-12-15",
        "last_seen": "2026-01-14",
        "threat_actor": "APT-SIM-001",
        "geographic_origin": "Unknown",
        "tags": ["ssh-bruteforce", "web-scanner", "botnet"],
        "severity": "high",
        "recommended_action": "Block immediately and investigate affected systems"
    },
    "203.0.113.46": {
        "reputation": "malicious",
        "confidence": "high",
        "category": ["brute-force", "credential-stuffing"],
        "first_seen": "2025-11-20",
        "last_seen": "2026-01-13",
        "threat_actor": "Automated Bot",
        "geographic_origin": "Simulated Country A",
        "tags": ["credential-abuse", "authentication-attacks"],
        "severity": "high",
        "recommended_action": "Block and enable MFA on affected accounts"
    },
    "185.220.101.50": {
        "reputation": "suspicious",
        "confidence": "medium",
        "category": ["proxy", "anonymizer"],
        "first_seen": "2025-10-01",
        "last_seen": "2026-01-10",
        "threat_actor": "N/A",
        "geographic_origin": "TOR Exit Node",
        "tags": ["tor", "anonymization"],
        "severity": "medium",
        "recommended_action": "Monitor activity; consider blocking TOR if policy permits"
    },
    "104.21.45.89": {
        "reputation": "suspicious",
        "confidence": "low",
        "category": ["cloud-provider"],
        "first_seen": "2026-01-05",
        "last_seen": "2026-01-12",
        "threat_actor": "Unknown",
        "geographic_origin": "Cloud Provider X",
        "tags": ["cloud-ip", "potential-compromise"],
        "severity": "low",
        "recommended_action": "Investigate context; cloud IPs can be legitimate or compromised"
    }
}


def enrich_ip(ip_address):
    """
    Enrich IP address with threat intelligence data.
    Returns a dictionary with TI information or benign classification.
    """
    # Check if IP is in our simulated TI database
    if ip_address in THREAT_INTEL_DB:
        return THREAT_INTEL_DB[ip_address]
    
    # Check for private/internal IPs
    if (ip_address.startswith("10.") or 
        ip_address.startswith("192.168.") or 
        ip_address.startswith("172.16.") or
        ip_address.startswith("172.17.") or
        ip_address.startswith("172.31.")):
        return {
            "reputation": "internal",
            "confidence": "high",
            "category": ["private-ip"],
            "severity": "info",
            "recommended_action": "Internal IP - verify asset ownership and expected behavior"
        }
    
    # Unknown IPs are classified as benign/unknown
    return {
        "reputation": "unknown",
        "confidence": "low",
        "category": ["no-data"],
        "severity": "info",
        "recommended_action": "No threat intelligence available; consider additional TI sources"
    }


def print_enrichment_report(ip_address, ti_data):
    """
    Print a formatted threat intelligence report for the given IP.
    """
    print("\n" + "="*60)
    print(f"THREAT INTELLIGENCE REPORT")
    print("="*60)
    print(f"IP Address:        {ip_address}")
    print(f"Reputation:        {ti_data['reputation'].upper()}")
    print(f"Confidence:        {ti_data['confidence'].upper()}")
    print(f"Severity:          {ti_data['severity'].upper()}")
    print(f"Category:          {', '.join(ti_data['category'])}")
    
    if 'first_seen' in ti_data:
        print(f"First Seen:        {ti_data['first_seen']}")
        print(f"Last Seen:         {ti_data['last_seen']}")
    
    if 'threat_actor' in ti_data:
        print(f"Threat Actor:      {ti_data['threat_actor']}")
    
    if 'geographic_origin' in ti_data:
        print(f"Geographic Origin: {ti_data['geographic_origin']}")
    
    if 'tags' in ti_data:
        print(f"Tags:              {', '.join(ti_data['tags'])}")
    
    print(f"\nRecommended Action:")
    print(f"  {ti_data['recommended_action']}")
    print("="*60)
    print()


def export_to_json(ip_address, ti_data, output_file="ti_enrichment.json"):
    """
    Export enrichment data to JSON for integration with SIEM or SOAR.
    """
    export_data = {
        "timestamp": datetime.now().isoformat(),
        "ip_address": ip_address,
        "threat_intelligence": ti_data
    }
    
    with open(output_file, "w") as f:
        json.dump(export_data, f, indent=2)
    
    print(f"[INFO] Enrichment data exported to {output_file}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python ip_reputation_check.py <ip_address> [--json]")
        print("\nExample:")
        print("  python ip_reputation_check.py 198.51.100.23")
        print("  python ip_reputation_check.py 203.0.113.46 --json")
        sys.exit(1)
    
    target_ip = sys.argv[1]
    export_json = "--json" in sys.argv
    
    # Enrich the IP
    ti_data = enrich_ip(target_ip)
    
    # Print report
    print_enrichment_report(target_ip, ti_data)
    
    # Export to JSON if requested
    if export_json:
        export_to_json(target_ip, ti_data)
    
    # Exit with appropriate code
    if ti_data['reputation'] == 'malicious':
        sys.exit(2)  # Malicious IP found
    elif ti_data['reputation'] == 'suspicious':
        sys.exit(1)  # Suspicious IP found
    else:
        sys.exit(0)  # Clean or unknown
