# Email Header Analysis for Phishing Detection

## Overview

Email headers contain critical forensic information that helps SOC analysts determine if an email is legitimate or malicious. Phishing emails often fail authentication checks (SPF, DKIM, DMARC) or contain spoofed sender information.

## What Are Email Headers?

Email headers are metadata that track the journey of an email from sender to recipient. They include:
- **Routing information**: Mail servers the email passed through
- **Authentication results**: SPF, DKIM, and DMARC validation
- **Sender details**: From address, Reply-To, Return-Path
- **Timestamps**: When the email was sent and received
- **Message IDs**: Unique identifiers for tracking

---

## Key Email Authentication Protocols

### 1. SPF (Sender Policy Framework)

**What it does**: Verifies that the sending mail server is authorized to send email on behalf of the domain.

**How it works**:
1. Domain owner publishes SPF record in DNS
2. Example: `v=spf1 ip4:192.0.2.0/24 include:_spf.google.com ~all`
3. Receiving server checks if sender's IP is in the SPF record
4. Result: `Pass`, `Fail`, `SoftFail`, `Neutral`, `None`

**Why it matters**: 
- **Pass**: Email came from authorized server
- **Fail**: Email is likely spoofed or from unauthorized source

**Limitations**: 
- SPF breaks with email forwarding
- Only validates the `Return-Path` (envelope sender), not the `From` header

**Example SPF Check**:
```
Received-SPF: fail (google.com: domain of attacker@evil.com does not designate 203.0.113.46 as permitted sender)
```
🚩 **Red Flag**: This email is not from an authorized server.

---

### 2. DKIM (DomainKeys Identified Mail)

**What it does**: Uses cryptographic signatures to verify the email hasn't been tampered with in transit.

**How it works**:
1. Sending server signs email with private key
2. Public key is published in DNS
3. Receiving server validates signature using public key
4. Result: `pass` or `fail`

**Why it matters**:
- **Pass**: Email is authentic and unchanged
- **Fail**: Email may have been modified or forged

**Limitations**:
- Requires proper DNS configuration
- Signature can be stripped by intermediary servers

**Example DKIM Check**:
```
DKIM-Signature: v=1; a=rsa-sha256; d=legitimate-bank.com; s=selector1;
Authentication-Results: dkim=pass header.d=legitimate-bank.com
```
✅ **Good**: Email is cryptographically verified.

**Phishing Example**:
```
Authentication-Results: dkim=fail (signature verification failed)
```
🚩 **Red Flag**: Email signature is invalid.

---

### 3. DMARC (Domain-based Message Authentication, Reporting & Conformance)

**What it does**: Builds on SPF and DKIM to tell receiving servers what to do if authentication fails.

**How it works**:
1. Domain owner publishes DMARC policy in DNS
2. Policy options: `none` (monitor), `quarantine` (spam folder), `reject` (block)
3. Example: `v=DMARC1; p=reject; rua=mailto:dmarc@example.com`
4. Alignment check: `From` header must match SPF or DKIM domain

**Why it matters**:
- Prevents domain spoofing
- Provides visibility into email abuse via reports

**Limitations**:
- Not all organizations enforce DMARC
- Mailing lists can break alignment

**Example DMARC Check**:
```
Authentication-Results: dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=company.com
```
✅ **Good**: Email passed DMARC and domain enforces rejection of spoofed emails.

**Phishing Example**:
```
Authentication-Results: dmarc=fail (p=NONE dis=NONE) header.from=paypal.com
```
🚩 **Red Flag**: Email claims to be from PayPal but failed DMARC.

---

## Anatomy of an Email Header

```
Return-Path: <sender@example.com>              ← Envelope sender (checked by SPF)
Delivered-To: victim@company.com
Received: from mail.example.com (unknown [198.51.100.23])  ← Originating server IP
    by mx.google.com with ESMTPS id abc123
    for <victim@company.com>
    Tue, 14 Jan 2026 10:30:00 -0800 (PST)
Received-SPF: fail (google.com: domain of sender@example.com does not designate 198.51.100.23 as permitted sender)
Authentication-Results: mx.google.com;
    dkim=fail reason="signature verification failed" header.d=example.com;
    spf=fail smtp.mailfrom=sender@example.com;
    dmarc=fail (p=QUARANTINE sp=QUARANTINE dis=NONE) header.from=example.com
From: "Legitimate Company" <ceo@example.com>   ← Display name (can be spoofed)
Reply-To: attacker@evil.com                    ← Where replies go (red flag!)
To: victim@company.com
Subject: URGENT: Verify Your Account Now
Date: Tue, 14 Jan 2026 10:28:00 -0800
Message-ID: <random123@evil.com>
MIME-Version: 1.0
Content-Type: text/html; charset=UTF-8
```

---

## Red Flags in Email Headers

### 1. Authentication Failures
- `SPF: fail`
- `DKIM: fail`
- `DMARC: fail`

**Action**: High likelihood of phishing.

### 2. Mismatched From and Reply-To
```
From: support@paypal.com
Reply-To: attacker123@gmail.com
```
**Why it's suspicious**: Legitimate companies don't use free email for replies.

### 3. Suspicious Originating IP
```
Received: from unknown [203.0.113.46]
```
**Action**: Check IP reputation using threat intelligence.

### 4. Unusual Routing
- Multiple hops through suspicious countries
- Mail servers that don't match claimed sender domain

### 5. Generic or Spoofed Display Names
```
From: "Your Bank" <randomstring@evil.com>
```
**Why it's suspicious**: Display name doesn't match actual email address.

### 6. Suspicious Message-ID
```
Message-ID: <abc123@unknown-server.ru>
```
**Why it's suspicious**: Domain doesn't match sender's claimed domain.

---

## How to Analyze Email Headers (Step-by-Step)

### Step 1: Extract the Full Header
- **Gmail**: Open email → Click 3 dots → "Show original"
- **Outlook**: Open email → File → Properties → Internet headers
- **Thunderbird**: View → Message Source

### Step 2: Check Authentication Results
Look for `Authentication-Results` field:
```
Authentication-Results: mx.google.com;
    spf=pass smtp.mailfrom=sender@example.com;
    dkim=pass header.d=example.com;
    dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=example.com
```
✅ All pass = likely legitimate  
🚩 Any fail = investigate further

### Step 3: Verify Sender Alignment
- Does `From` header match `Return-Path`?
- Does `From` domain match DKIM signature domain?

### Step 4: Check Originating IP
Extract the first `Received` header (bottom-most):
```
Received: from mail.example.com ([198.51.100.23])
```
- Run IP through threat intelligence tools
- Verify geographic location matches expected sender

### Step 5: Analyze Reply-To and Return-Path
- Do they match the `From` address?
- Are they using free email providers (Gmail, Yahoo, Outlook)?

### Step 6: Look for URL Manipulation
Check `X-Originating-IP` or `X-Sender-IP` headers for source.

---

## Common Phishing Techniques in Headers

### 1. Domain Spoofing
```
From: security@paypa1.com  ← Note the "1" instead of "l"
```

### 2. Display Name Spoofing
```
From: "PayPal Security" <attacker@evil.com>
```
Most email clients show only "PayPal Security" by default.

### 3. Reply-To Misdirection
```
From: ceo@company.com
Reply-To: attacker@protonmail.com
```

### 4. Forwarding Abuse
Legitimate emails forwarded through compromised accounts may pass SPF/DKIM.

---

## Tools for Email Header Analysis

### Online Tools
- **Google Admin Toolbox Message Header**: https://toolbox.googleapps.com/apps/messageheader/
- **MXToolbox Email Header Analyzer**: https://mxtoolbox.com/EmailHeaders.aspx
- **Microsoft Message Header Analyzer**: https://mha.azurewebsites.net/

### Command-Line Tools
- `spf-check`: Validate SPF records
- `dkim-verify`: Verify DKIM signatures
- `dmarc-check`: Check DMARC policies

### Python Libraries
- `dkimpy`: DKIM verification
- `pyspf`: SPF checking
- `email` (built-in): Parse email headers

---

## Example Phishing vs Legitimate Email

### Legitimate Email Headers
```
Received-SPF: pass
Authentication-Results: dkim=pass; spf=pass; dmarc=pass
From: noreply@amazon.com
Return-Path: <noreply@amazon.com>
Reply-To: noreply@amazon.com
Message-ID: <abc123@amazon.com>
```
✅ All checks pass; domains align.

### Phishing Email Headers
```
Received-SPF: fail
Authentication-Results: dkim=fail; spf=fail; dmarc=fail
From: "Amazon Security" <secure-account@amaz0n-verify.com>
Return-Path: <bounce@malicious-server.ru>
Reply-To: support@gmail.com
Message-ID: <random@unknown.com>
```
🚩 Multiple red flags; likely phishing.

---

## SOC Analyst Checklist

When analyzing suspected phishing emails:

- [ ] Check SPF, DKIM, DMARC results
- [ ] Verify sender domain matches `From` header
- [ ] Check if `Reply-To` differs from `From`
- [ ] Lookup originating IP in threat intelligence
- [ ] Analyze `Received` headers for suspicious routing
- [ ] Check Message-ID domain
- [ ] Look for typosquatting in domain names
- [ ] Review email content for urgency/threats
- [ ] Scan URLs and attachments (sandboxed environment)
- [ ] Check if sender is internal or external

---

## Integration with SIEM

Email header analysis should be automated in SIEM:

```
Email received → Extract headers → Parse SPF/DKIM/DMARC
    ↓
Check against threat intel
    ↓
Score email (0-100 risk score)
    ↓
If score > 75 → Quarantine + Alert SOC
If score 50-75 → Warn user + Log
If score < 50 → Deliver + Monitor
```

---

## Conclusion

Email header analysis is a critical skill for detecting phishing. By understanding SPF, DKIM, and DMARC, SOC analysts can:
- Identify spoofed emails
- Trace email origins
- Verify sender authenticity
- Reduce successful phishing attacks

**Key Takeaway**: Always verify authentication results. Legitimate companies configure SPF/DKIM/DMARC correctly; phishers rarely do.

**Next Steps**:
1. Practice analyzing headers with the parser script (`header_parser.py`)
2. Set up email sandboxes for safe analysis
3. Learn to extract and defang malicious URLs
4. Integrate header checks into SOC workflows
