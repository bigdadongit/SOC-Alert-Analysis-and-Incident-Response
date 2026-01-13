#!/usr/bin/env python3
"""
Email Header Parser for Phishing Analysis
Usage: python header_parser.py <path_to_eml_file>

This script parses email headers and highlights suspicious indicators:
- SPF, DKIM, DMARC authentication results
- Sender/Reply-To mismatches
- Suspicious originating IPs
- Domain alignment issues

Educational use only - simulated analysis for SOC training.
"""

import sys
import email
import re
from email import policy
from email.parser import BytesParser
from datetime import datetime

# ANSI color codes for terminal output
RED = '\033[91m'
GREEN = '\033[92m'
YELLOW = '\033[93m'
BLUE = '\033[94m'
RESET = '\033[0m'
BOLD = '\033[1m'


def parse_email_file(filepath):
    """Parse an .eml file and return email object."""
    try:
        with open(filepath, 'rb') as f:
            msg = BytesParser(policy=policy.default).parse(f)
        return msg
    except FileNotFoundError:
        print(f"{RED}[ERROR] File not found: {filepath}{RESET}")
        sys.exit(1)
    except Exception as e:
        print(f"{RED}[ERROR] Failed to parse email: {e}{RESET}")
        sys.exit(1)


def extract_authentication_results(msg):
    """Extract SPF, DKIM, and DMARC results from headers."""
    auth_results = msg.get('Authentication-Results', '')
    
    results = {
        'spf': 'not found',
        'dkim': 'not found',
        'dmarc': 'not found'
    }
    
    if auth_results:
        # Parse SPF
        spf_match = re.search(r'spf=(\w+)', auth_results, re.IGNORECASE)
        if spf_match:
            results['spf'] = spf_match.group(1).lower()
        
        # Parse DKIM
        dkim_match = re.search(r'dkim=(\w+)', auth_results, re.IGNORECASE)
        if dkim_match:
            results['dkim'] = dkim_match.group(1).lower()
        
        # Parse DMARC
        dmarc_match = re.search(r'dmarc=(\w+)', auth_results, re.IGNORECASE)
        if dmarc_match:
            results['dmarc'] = dmarc_match.group(1).lower()
    
    return results


def extract_originating_ip(msg):
    """Extract the originating IP from Received headers."""
    received_headers = msg.get_all('Received', [])
    
    if not received_headers:
        return None
    
    # The last (bottom-most) Received header contains originating IP
    last_received = received_headers[-1]
    
    # Extract IP using regex
    ip_pattern = r'\[?(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\]?'
    ip_match = re.search(ip_pattern, last_received)
    
    if ip_match:
        return ip_match.group(1)
    
    return None


def check_sender_mismatch(msg):
    """Check if From, Reply-To, and Return-Path match."""
    from_addr = msg.get('From', '')
    reply_to = msg.get('Reply-To', '')
    return_path = msg.get('Return-Path', '')
    
    mismatches = []
    
    # Extract email addresses from headers
    from_email = extract_email_address(from_addr)
    reply_to_email = extract_email_address(reply_to) if reply_to else None
    return_path_email = extract_email_address(return_path) if return_path else None
    
    if reply_to_email and reply_to_email != from_email:
        mismatches.append(f"Reply-To ({reply_to_email}) differs from From ({from_email})")
    
    if return_path_email and return_path_email != from_email:
        mismatches.append(f"Return-Path ({return_path_email}) differs from From ({from_email})")
    
    return mismatches


def extract_email_address(header):
    """Extract email address from header string."""
    email_pattern = r'<?([\w\.-]+@[\w\.-]+\.\w+)>?'
    match = re.search(email_pattern, header)
    return match.group(1) if match else header


def check_suspicious_domains(email_addr):
    """Check for common phishing domain patterns."""
    suspicious_patterns = [
        r'paypa1\.com',  # Typosquatting
        r'amaz0n\.com',
        r'g00gle\.com',
        r'micr0soft\.com',
        r'\.tk$',  # Free TLD
        r'\.ml$',
        r'\.ga$',
        r'\.cf$',
        r'-verify\.',
        r'-secure\.',
        r'-account\.',
        r'urgent',
        r'suspended'
    ]
    
    for pattern in suspicious_patterns:
        if re.search(pattern, email_addr, re.IGNORECASE):
            return True, pattern
    
    return False, None


def assess_risk_score(auth_results, mismatches, originating_ip, from_addr):
    """Calculate risk score based on indicators."""
    score = 0
    reasons = []
    
    # Authentication failures (30 points each)
    if auth_results['spf'] in ['fail', 'softfail']:
        score += 30
        reasons.append(f"SPF check failed: {auth_results['spf']}")
    
    if auth_results['dkim'] == 'fail':
        score += 30
        reasons.append("DKIM signature verification failed")
    
    if auth_results['dmarc'] == 'fail':
        score += 30
        reasons.append("DMARC check failed")
    
    # Sender mismatches (20 points each)
    if mismatches:
        score += 20 * len(mismatches)
        reasons.extend(mismatches)
    
    # Suspicious domain (25 points)
    is_suspicious, pattern = check_suspicious_domains(from_addr)
    if is_suspicious:
        score += 25
        reasons.append(f"Suspicious domain pattern detected: {pattern}")
    
    # Known bad IP (simulated - 40 points)
    bad_ips = ['198.51.100.23', '203.0.113.46']
    if originating_ip in bad_ips:
        score += 40
        reasons.append(f"Originating IP ({originating_ip}) is known malicious")
    
    # Cap score at 100
    score = min(score, 100)
    
    return score, reasons


def print_header_analysis(msg):
    """Print formatted analysis of email headers."""
    print("\n" + "="*70)
    print(f"{BOLD}{BLUE}EMAIL HEADER ANALYSIS REPORT{RESET}")
    print("="*70)
    
    # Basic Information
    print(f"\n{BOLD}Basic Information:{RESET}")
    print(f"  From:        {msg.get('From', 'N/A')}")
    print(f"  To:          {msg.get('To', 'N/A')}")
    print(f"  Subject:     {msg.get('Subject', 'N/A')}")
    print(f"  Date:        {msg.get('Date', 'N/A')}")
    print(f"  Message-ID:  {msg.get('Message-ID', 'N/A')}")
    
    # Additional Headers
    reply_to = msg.get('Reply-To')
    return_path = msg.get('Return-Path')
    
    if reply_to:
        print(f"  Reply-To:    {reply_to}")
    if return_path:
        print(f"  Return-Path: {return_path}")
    
    # Authentication Results
    print(f"\n{BOLD}Authentication Results:{RESET}")
    auth_results = extract_authentication_results(msg)
    
    for protocol, result in auth_results.items():
        if result == 'pass':
            color = GREEN
            symbol = "✓"
        elif result in ['fail', 'softfail']:
            color = RED
            symbol = "✗"
        elif result == 'not found':
            color = YELLOW
            symbol = "?"
        else:
            color = YELLOW
            symbol = "~"
        
        print(f"  {protocol.upper():8} {color}{symbol} {result.upper()}{RESET}")
    
    # Originating IP
    print(f"\n{BOLD}Network Information:{RESET}")
    originating_ip = extract_originating_ip(msg)
    if originating_ip:
        print(f"  Originating IP: {originating_ip}")
        # Simulated threat intel check
        bad_ips = ['198.51.100.23', '203.0.113.46']
        if originating_ip in bad_ips:
            print(f"  {RED}⚠ WARNING: IP is flagged as malicious in threat intelligence{RESET}")
    else:
        print(f"  Originating IP: {YELLOW}Could not determine{RESET}")
    
    # Sender Alignment Check
    print(f"\n{BOLD}Sender Alignment:{RESET}")
    mismatches = check_sender_mismatch(msg)
    if mismatches:
        for mismatch in mismatches:
            print(f"  {RED}✗ {mismatch}{RESET}")
    else:
        print(f"  {GREEN}✓ From, Reply-To, and Return-Path are aligned{RESET}")
    
    # Suspicious Domain Check
    from_addr = msg.get('From', '')
    is_suspicious, pattern = check_suspicious_domains(from_addr)
    if is_suspicious:
        print(f"\n{BOLD}Domain Analysis:{RESET}")
        print(f"  {RED}✗ Suspicious domain pattern detected: {pattern}{RESET}")
    
    # Risk Assessment
    print(f"\n{BOLD}Risk Assessment:{RESET}")
    risk_score, reasons = assess_risk_score(
        auth_results, mismatches, originating_ip, from_addr
    )
    
    # Color-code risk score
    if risk_score >= 70:
        risk_color = RED
        risk_level = "HIGH RISK - LIKELY PHISHING"
    elif risk_score >= 40:
        risk_color = YELLOW
        risk_level = "MEDIUM RISK - INVESTIGATE FURTHER"
    else:
        risk_color = GREEN
        risk_level = "LOW RISK - LIKELY LEGITIMATE"
    
    print(f"  Risk Score: {risk_color}{risk_score}/100{RESET}")
    print(f"  Assessment: {risk_color}{BOLD}{risk_level}{RESET}")
    
    if reasons:
        print(f"\n  Indicators:")
        for reason in reasons:
            print(f"    • {reason}")
    
    # Recommendations
    print(f"\n{BOLD}Recommended Actions:{RESET}")
    if risk_score >= 70:
        print(f"  {RED}1. Quarantine email immediately{RESET}")
        print(f"  {RED}2. Block sender domain/IP at email gateway{RESET}")
        print(f"  {RED}3. Notify affected users if already delivered{RESET}")
        print(f"  {RED}4. Extract IoCs and add to threat intelligence{RESET}")
        print(f"  {RED}5. Create SIEM alert for similar patterns{RESET}")
    elif risk_score >= 40:
        print(f"  {YELLOW}1. Move to quarantine for review{RESET}")
        print(f"  {YELLOW}2. Verify sender through alternate channel{RESET}")
        print(f"  {YELLOW}3. Analyze attachments/URLs in sandbox{RESET}")
        print(f"  {YELLOW}4. Check for similar emails in mailbox{RESET}")
    else:
        print(f"  {GREEN}1. Email appears legitimate{RESET}")
        print(f"  {GREEN}2. Continue monitoring for anomalies{RESET}")
        print(f"  {GREEN}3. User education: always verify urgent requests{RESET}")
    
    print("\n" + "="*70 + "\n")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python header_parser.py <path_to_eml_file>")
        print("\nExample:")
        print("  python header_parser.py ../logs/phishing_email_sample.eml")
        sys.exit(1)
    
    filepath = sys.argv[1]
    
    print(f"\n{BLUE}Analyzing email headers...{RESET}")
    msg = parse_email_file(filepath)
    print_header_analysis(msg)
    
    print(f"{BLUE}Analysis complete.{RESET}\n")
