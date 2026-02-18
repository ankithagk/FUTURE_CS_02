# Phishing Detection System - Technical Documentation

## System Architecture

### Overview
The Phishing Email Detection & Awareness System is a comprehensive solution for identifying and educating users about phishing emails. It analyzes emails across multiple dimensions and assigns a risk score based on weighted analysis of:

1. **Email Header Analysis (25% weight)** - SPF, DKIM, sender verification
2. **URL & Domain Analysis (30% weight)** - Domain reputation, URL patterns, shortened URLs
3. **Content Analysis (35% weight)** - Phishing keywords, urgency language, credentials requests
4. **Pattern Matching (10% weight)** - Historical phishing patterns

### Components

#### 1. Header Analyzer (`header_analyzer.py`)
**Purpose**: Analyze email headers for authentication and routing issues

**Key Functions**:
- `parse_email_headers()` - Extract and parse email headers
- `extract_sender_info()` - Identify sender details and domain matching
- `analyze_spf_record()` - Check SPF authentication status
- `analyze_dkim()` - Verify DKIM signatures
- `analyze_routing()` - Examine email routing and hops
- `calculate_header_risk_score()` - Calculate header-based risk

**Detection Indicators**:
- SPF failures or soft-failures
- Missing or invalid DKIM signatures
- Mismatched Return-Path and From domains
- Suspicious email routing (excessive hops, suspicious IPs)
- Missing critical headers

#### 2. URL & Domain Analyzer (`url_domain_analyzer.py`)
**Purpose**: Analyze URLs and domains for phishing indicators

**Key Functions**:
- `extract_urls()` - Find all URLs in email content
- `extract_domains()` - Parse and analyze domains
- `check_domain_reputation()` - Evaluate domain legitimacy
- `detect_misspelled_domains()` - Identify typosquatting
- `detect_redirects()` - Find redirect parameters
- `detect_shortened_urls()` - Identify URL shorteners
- `analyze_suspicious_url_patterns()` - Check for phishing patterns

**Detection Indicators**:
- Suspicious TLDs (.tk, .ml, .ga, .cf)
- URL shorteners hiding destination
- Misspelled domain names
- Character confusion/homograph attacks
- IP addresses instead of domains
- Non-standard ports
- Excessive URL encoding
- Login paths in URLs
- Multiple subdomains

#### 3. Content Analyzer (`content_analyzer.py`)
**Purpose**: Analyze email body content for phishing indicators

**Key Functions**:
- `detect_urgency_language()` - Find pressure tactics
- `detect_financial_requests()` - Identify money/info requests
- `detect_brand_impersonation()` - Find brand spoofing
- `detect_login_prompts()` - Find credential harvesting attempts
- `analyze_grammar_spelling()` - Check for quality issues
- `detect_malicious_indicators()` - Find malware-related keywords
- `detect_html_phishing_markers()` - Identify HTML tricks

**Detection Indicators**:
- Urgency keywords (urgent, immediate action, etc.)
- Financial keywords (credit card, password, etc.)
- Brand names (Amazon, Apple, Microsoft, etc.)
- Login prompts asking for credentials
- Grammar and spelling errors
- Excessive CAPS LOCK usage
- HTML forms, input fields, JavaScript
- Hidden fields and onclick handlers

#### 4. Risk Scoring Engine (`risk_scoring_engine.py`)
**Purpose**: Combine all indicators into comprehensive risk assessment

**Key Functions**:
- `calculate_weighted_score()` - Compute weighted risk score
- `classify_risk()` - Assign risk classification (Safe/Suspicious/Phishing)
- `identify_risk_factors()` - Extract and rank risk factors
- `generate_risk_summary()` - Create summary report
- `calculate_comprehensive_risk()` - Full assessment

**Risk Classifications**:
- **Safe (0.0 - 0.30)**: Email appears legitimate
- **Suspicious (0.30 - 0.70)**: Requires further investigation
- **Phishing (0.70 - 1.0)**: Likely phishing attempt

**Critical Factors** (highest priority):
- SPF/DKIM failures
- Login prompts with credential requests
- HTML phishing techniques
- Suspicious financial requests

#### 5. Awareness Module (`awareness_module.py`)
**Purpose**: Educate users about phishing techniques

**Key Functions**:
- `explain_technique()` - Detailed technique explanation
- `get_all_techniques_overview()` - List all phishing types
- `get_best_practices()` - Security best practices
- `get_red_flags()` - Common warning signs
- `generate_awareness_report()` - User-friendly report

**Covered Phishing Techniques**:
1. **Spear Phishing** - Targeted attacks using personal info
2. **Credential Harvesting** - Fake login pages
3. **Malware Delivery** - Malicious attachments/links
4. **Business Email Compromise (BEC)** - Executive impersonation
5. **Brand Impersonation** - Spoofing legitimate companies
6. **URL Manipulation** - Fake URLs and typosquatting
7. **Data Harvesting** - Collecting information for future attacks

#### 6. Main Detection System (`phishing_detector.py`)
**Purpose**: Orchestrate all modules into unified detection system

**Key Functions**:
- `analyze_email()` - Comprehensive email analysis
- `batch_analyze_emails()` - Analyze multiple emails
- `generate_summary_statistics()` - Statistical analysis

## Risk Scoring Methodology

### Weighted Component Scoring

```
Final Risk = (Header × 0.25) + (URL × 0.30) + (Content × 0.35) + (Pattern × 0.10)
```

### Header Score (0-1):
- SPF Pass: 0 points
- SPF Soft-fail: 0.1 points
- SPF Fail: 0.2 points
- DKIM Fail: +0.2 points
- Domain Mismatch: +0.15 points
- Suspicious routing: +0.2 points
- Missing headers: +0.1 points

### URL/Domain Score (0-1):
- Suspicious TLD: +0.3 per URL
- URL Shortener: +0.4 per URL
- Character confusion: +0.2
- IP address: +0.3
- Non-standard port: +0.2
- URL encoding: +0.15
- Login path: +0.15
- Excessive subdomains: +0.15

### Content Score (0-1):
- ≥3 urgency keywords: 0.15
- Suspicious financial requests: 0.25
- Multiple brands: 0.2
- Login prompt: 0.2
- Grammar/spelling: 0.1
- Malicious keywords: 0.1

## Detection Confidence

Confidence increases with number of identified factors:
- ≥5 factors: 95% confidence
- ≥3 factors: 85% confidence
- ≥1 factor: 70% confidence
- 0 factors: 60% confidence

## False Positives/Negatives

### Mitigation Strategies:
1. **Multiple indicators required** for high-confidence classifications
2. **Weighted scoring** gives higher importance to authentication
3. **Manual review** recommended for edge cases
4. **Regular updates** to spoof word lists and patterns
5. **User feedback** integration for continuous improvement

## Performance Considerations

- **Processing Time**: ~100-500ms per email depending on size
- **Scalability**: Designed for batch processing of 1000s of emails
- **Memory**: ~50MB base + 10-20MB per email in analysis

## Integration Examples

### Standalone Analysis
```python
from phishing_detector import detect_phishing

with open('email.eml', 'r') as f:
    report = detect_phishing(f.read())

print(f"Classification: {report['risk_assessment']['classification']}")
```

### Batch Analysis
```python
from phishing_detector import PhishingDetectionSystem

detector = PhishingDetectionSystem()
emails = ['email1.txt', 'email2.txt']
reports = detector.batch_analyze_emails(emails)
```

## Limitations

1. **No External API Calls** - Cannot verify domain reputation in real-time
2. **Static Pattern Matching** - Cannot adapt to new phishing techniques automatically
3. **No Image Analysis** - Cannot analyze images in emails
4. **No Sandbox Testing** - Cannot safely detonate malicious code
5. **Language Specific** - Primarily English language analysis

## Future Enhancements

1. Integration with threat intelligence feeds
2. Machine learning classification models
3. Image and attachment analysis
4. Multi-language support
5. Real-time database lookups
6. API endpoint for third-party integration
7. Dashboard and visualization tools
8. Historical trend analysis
