# Phishing Email Detection & Awareness System

## Overview

The **Phishing Email Detection & Awareness System** is a comprehensive Python-based solution designed to help organizations and individuals identify phishing emails, understand phishing techniques, and defend against cyber threats.

### Key Features

✅ **Multi-dimensional Email Analysis**
- Email header authentication (SPF, DKIM, DMARC)
- URL and domain reputation analysis
- Content-based phishing detection
- Integrated risk scoring

✅ **Three-tier Risk Classification**
- **Safe** - Email appears legitimate
- **Suspicious** - Requires further investigation  
- **Phishing** - Likely malicious intent

✅ **User-Friendly Awareness**
- Explains phishing techniques in simple language
- Provides actionable prevention guidelines
- Business-friendly terminology
- Educational reports

✅ **Comprehensive Reporting**
- JSON detailed reports for technical analysis
- HTML visualization for stakeholder review
- Summary statistics and trends
- Individual email analysis

## Quick Start

### Installation

1. Clone or download the project
2. Install dependencies:
```bash
pip install -r requirements.txt
```

### Running the System

```bash
cd src
python main.py
```

This will:
1. Analyze all sample emails in `/data/sample_emails/`
2. Generate detailed reports in `/output/reports/`
3. Display summary statistics in the console

### Sample Email Analysis

```python
from phishing_detector import detect_phishing

# Load and analyze an email
with open('email.txt', 'r') as f:
    email_content = f.read()

report = detect_phishing(email_content)

# Access results
classification = report['risk_assessment']['classification']
risk_score = report['risk_assessment']['overall_risk_score']
print(f"Classification: {classification}")
print(f"Risk Score: {risk_score:.2%}")
```

## Understanding the Reports

### Classification Levels

| Level | Score | Description | Action |
|-------|-------|-------------|--------|
| 🟢 **Safe** | 0-30% | Email appears legitimate | Normal handling |
| 🟡 **Suspicious** | 30-70% | Potential phishing indicators | Verify sender, use caution |
| 🔴 **Phishing** | 70-100% | Likely malicious | Do not interact, report |

### Component Scores

The system evaluates four dimensions:

1. **Header Analysis (25% weight)**
   - SPF/DKIM authentication
   - Domain matching
   - Email routing analysis

2. **URL/Domain Analysis (30% weight)**
   - Domain reputation
   - URL patterns and shortcuts
   - Character confusion attacks

3. **Content Analysis (35% weight)**
   - Urgency language
   - Financial requests
   - Brand impersonation
   - Login prompts
   - Grammar/spelling quality

4. **Pattern Matching (10% weight)**
   - Known phishing keywords
   - Suspicious indicators

## Common Phishing Indicators

### 🚨 Critical Red Flags

- ❌ Email requesting your password
- ❌ Links asking you to "verify account"
- ❌ Urgent pressure to act immediately
- ❌ Requests for credit card or SSN
- ❌ Email from "executive" asking for wire transfer
- ❌ Suspicious login pages
- ❌ Malicious attachments

### ⚠️ Suspicious Indicators

- Sender domain doesn't match Return-Path
- SPF/DKIM authentication failures
- Multiple urgency keywords
- Misspelled brand names in URLs
- URL shorteners hiding destination
- Generic greetings ("Dear Customer")
- Poor grammar or spelling
- Unusual requests for information

### ✅ Legitimate Indicators

- Proper email authentication (SPF Pass, DKIM Pass)
- Matching sender and return domains
- Professional grammar and formatting
- No urgent pressure tactics
- No requests for sensitive information
- Links match displayed text
- Official company email addresses

## Prevention Best Practices

### 1. Verify Sender Identity
- Check the full email address carefully
- Look for subtle misspellings in domains
- Contact the sender through known channels (phone)
- Never use contact info from the suspicious email

### 2. Inspect URLs Carefully
- **Hover over links** to see true destination (don't click)
- Type important website addresses directly
- **Bookmark trusted websites** for future use
- Be skeptical of shortened URLs (use expanders)

### 3. Protect Sensitive Information
- **Never** respond to requests for passwords via email
- **Never** provide credit cards or bank details via email
- Legitimate companies **never** ask for this information
- Use company websites/apps for account access

### 4. Create Account Security
- Use **strong passwords** (12+ characters, mixed types)
- **Enable multi-factor authentication (MFA)** on important accounts
- Use different passwords for each service
- Consider a **password manager**

### 5. Update and Protect
- **Keep software updated** (OS, browser, plugins)
- **Use antivirus/anti-malware** software
- **Enable email security tools** that scan attachments
- **Disable macros** in documents by default

### 6. Be Suspicious of Emotion
- Phishing uses **fear, urgency, greed, obligation**
- Legitimate companies give time for verification
- **Trust your instincts** if something feels off
- **Don't let urgency override security practices**

### 7. Report Threats
- Report phishing to your IT/Security team
- Forward suspicious emails (full headers) to security
- Use your organization's reporting procedures
- **Don't delete** suspected phishing emails

### 8. Train Continuous Awareness
- **Read security updates** from your IT team
- **Attend training sessions** on phishing
- **Share knowledge** with colleagues
- **Stay informed** about new threats

## Email Analysis Components

### Header Analysis
```
✓ SPF Record Status (Pass/Fail/Softfail)
✓ DKIM Signature Verification
✓ Return-Path vs From Domain Match
✓ Email Routing and Hop Count
✓ Authentication Results
```

### URL & Domain Analysis
```
✓ All URLs Extracted and Analyzed
✓ Domain Reputation Checks
✓ Shortened URL Detection
✓ Character Confusion/Homograph Attacks
✓ Suspicious URL Patterns (IP, ports, encoding)
✓ Domain Misspelling Detection
```

### Content Analysis
```
✓ Urgency Language Detection
✓ Financial Request Identification
✓ Brand Impersonation Detection
✓ Login Prompt Detection
✓ Grammar and Spelling Analysis
✓ Malicious Keyword Detection
✓ HTML/JavaScript Phishing Techniques
```

### Risk Factors Identified
```
Critical Factors (stop immediately)
├─ Authentication failures
├─ Login prompt credentials requests
├─ Suspicious financial demands
└─ HTML phishing techniques

High Risk Factors (investigate)
├─ Domain mismatches
├─ Suspicious TLDs
├─ URL shorteners
├─ Multiple urgency keywords
└─ Brand impersonation

Medium Risk Factors (be cautious)
├─ Unusual URL patterns
├─ Redirect parameters
├─ Poor grammar/spelling
└─ Excessive CAPS LOCK
```

## Report Outputs

### 1. Individual Email Reports (JSON)
Located in: `/output/reports/{email_name}_report.json`

Contains:
- Detailed analysis from all modules
- Risk scores and classifications
- Factor breakdown
- Awareness information

### 2. Summary Statistics
Located in: `/output/reports/summary_statistics.json`

Contains:
- Total emails analyzed
- Classification counts
- Average risk scores
- Common risk factors

### 3. Detailed Text Report
Located in: `/output/reports/PHISHING_DETECTION_REPORT.txt`

Contains:
- Email-by-email analysis
- Key findings
- Prevention guidelines
- Phishing indicators reference

### 4. HTML Report
Located in: `/output/reports/report.html`

Contains:
- Visual dashboard with statistics
- Email analysis summary cards
- Risk classifications
- Awareness tips
- Open in web browser for interactive view

## Common Phishing Scenarios

### Scenario 1: Account Verification Phishing
**Example**: "Your Amazon account has been suspended. Click here to verify."

**Red Flags**:
- ❌ Urgent language ("immediately")
- ❌ Generic greeting ("Dear Customer")
- ❌ Link to unverified domain
- ❌ Request to confirm password

**Response**:
- ✓ Do NOT click the link
- ✓ Go directly to Amazon.com
- ✓ Log into your account normally
- ✓ Check your account status
- ✓ Report the email to Amazon

### Scenario 2: Executive Wire Fraud (BEC)
**Example**: "CEO requesting urgent wire transfer. Keep confidential."

**Red Flags**:
- ❌ Unusual request from executive
- ❌ Urgency and secrecy emphasis
- ❌ Request to bypass normal procedures
- ❌ No phone contact option

**Response**:
- ✓ Call the executive (use known number)
- ✓ Verify the request directly
- ✓ Never process unusual payment requests via email
- ✓ Use normal approval procedures
- ✓ Report to Finance/Security

### Scenario 3: Malware Attachment
**Example**: "Resume.exe" or "Invoice_2024.zip"

**Red Flags**:
- ❌ Unexpected attachment
- ❌ Executable file
- ❌ Unusual file combination
- ❌ Generic sender

**Response**:
- ✓ Do NOT open the attachment
- ✓ Do NOT enable macros
- ✓ Verify sender legitimacy
- ✓ Scan file with antivirus
- ✓ Delete if suspicious

### Scenario 4: Credential Harvesting
**Example**: Forms inside email asking to "update payment method"

**Red Flags**:
- ❌ Login form in email
- ❌ Requests for password/credentials
- ❌ Urgent account action needed
- ❌ Mismatched branding

**Response**:
- ✓ Never enter credentials in email forms
- ✓ Go to official website directly
- ✓ Use company's official app
- ✓ Call support if you're unsure
- ✓ Report the phishing email

## For Security Teams

### Deployment Options

1. **Standalone Analysis**: Use on suspect emails
2. **Batch Processing**: Analyze email archives
3. **Integration**: Embed in mail gateway systems
4. **Training**: Use reports for security awareness programs
5. **Threat Intelligence**: Feed data to security dashboards

### Customization

The system can be customized by modifying:
- Risk score weights in `risk_scoring_engine.py`
- Keyword lists in `content_analyzer.py` and `awareness_module.py`
- URL patterns in `url_domain_analyzer.py`
- Thresholds in `RiskScoringEngine`

### Integration Tips

```python
# Example: Integration with security workflow
from phishing_detector import PhishingDetectionSystem

detector = PhishingDetectionSystem()
report = detector.analyze_email(email_content)

if report['risk_assessment']['classification'] == 'Phishing':
    # Log to SIEM
    log_to_siem(report)
    # Alert security team
    send_alert(f"Phishing detected: {report['email_preview']['from']}")
    # Quarantine email
    quarantine_email(email)
```

## Limitations & Disclaimers

### Limitations

1. **No External API Integration** - Cannot check real-time threat feeds
2. **No Machine Learning** - Uses heuristic pattern matching
3. **No Image Analysis** - Cannot analyze images in emails
4. **No Sandbox Execution** - Cannot safely test malware
5. **Language-Specific** - Primarily English analysis
6. **False Positives/Negatives** - May occur in edge cases

### Important Notes

⚠️ **This system is a tool, not a complete solution**
- Always use **human judgment** in security decisions
- **Combine with other security measures** (MFA, endpoint protection, etc.)
- **Regular training** on phishing awareness is essential
- **Report suspicious emails** to IT/Security teams
- **Keep systems updated** with latest security patches

## Support & Feedback

For questions or improvements:
1. Review the [Technical Documentation](TECHNICAL_DOCUMENTATION.md)
2. Check sample email analysis results
3. Consult the module documentation in source code
4. Reach out to your security team

## License & Usage

This system is designed for:
- ✓ Corporate security teams
- ✓ Cybersecurity training
- ✓ Educational institutions
- ✓ Individual awareness
- ✓ Portfolio projects

## Conclusion

Phishing remains one of the most effective attack methods. **Be vigilant, be skeptical, and stay informed.** This system helps you:

- 🔍 **Identify** phishing indicators
- 📚 **Learn** phishing techniques
- 🛡️ **Protect** yourself and your organization
- 📊 **Measure** threat exposure
- 📈 **Improve** security awareness

---

**Remember: When in doubt, reach out.** Contact your security or IT team if an email seems suspicious.

For the latest security updates and best practices, visit your organization's security portal or consult official cybersecurity resources.
