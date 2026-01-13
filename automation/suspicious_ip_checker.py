#!/usr/bin/env python3
"""
Simple suspicious IP checker.
Usage: python suspicious_ip_checker.py ip_to_check

Checks the provided IP against a small built-in blacklist and prints suggested action.
This is an educational stub — in real environments you would query threat intelligence feeds.
"""

import sys

# Small example blacklist for lab use
BLACKLIST = {
    "198.51.100.23": "Known scanner reported in recent IDS feeds",
    "203.0.113.46": "Reported brute-force source",
}


def check_ip(ip):
    if ip in BLACKLIST:
        return True, BLACKLIST[ip]
    # Simple heuristic: private IPs are internal
    if ip.startswith("10.") or ip.startswith("192.168.") or ip.startswith("172."):
        return False, "Internal IP - likely safe (verify asset owner)"
    return False, "No match in local blacklist — consider checking TI feeds"


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python suspicious_ip_checker.py <ip>")
        sys.exit(1)
    ip = sys.argv[1]
    flagged, reason = check_ip(ip)
    if flagged:
        print(f"SUSPICIOUS: {ip} - {reason}")
    else:
        print(f"No local match for {ip}. Note: {reason}")
