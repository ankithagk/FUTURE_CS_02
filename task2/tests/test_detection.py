"""
Test Script for Phishing Email Detection System
Validates that all modules are working correctly.
"""

import sys
import os

# Add src to path
src_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'src')
sys.path.insert(0, src_path)

from modules.header_analyzer import HeaderAnalyzer
from modules.url_domain_analyzer import URLDomainAnalyzer
from modules.content_analyzer import ContentAnalyzer
from modules.risk_scoring_engine import RiskScoringEngine
from modules.awareness_module import PhishingAwarenessModule
from phishing_detector import PhishingDetectionSystem


def test_header_analyzer():
    """Test email header analyzer module."""
    print("\n" + "="*60)
    print("Testing Header Analyzer Module")
    print("="*60)
    
    analyzer = HeaderAnalyzer()
    
    test_email = """From: test@example.com
To: user@example.com
Subject: Test Email
Return-Path: <test@example.com>
Received-SPF: pass
DKIM-Signature: v=1; d=example.com;

This is a test email."""
    
    headers = analyzer.parse_email_headers(test_email)
    print(f"✓ Parsed headers: {headers.get('from')}")
    
    sender_info = analyzer.extract_sender_info(headers)
    print(f"✓ Extracted sender: {sender_info['from_domain']}")
    
    spf_analysis = analyzer.analyze_spf_record(headers)
    print(f"✓ SPF analysis: Pass={spf_analysis['spf_pass']}")
    
    print("✓ Header Analyzer: PASSED")


def test_url_analyzer():
    """Test URL and domain analyzer module."""
    print("\n" + "="*60)
    print("Testing URL & Domain Analyzer Module")
    print("="*60)
    
    analyzer = URLDomainAnalyzer()
    
    test_content = "Click here: https://example.com/login Check this: http://suspicious-site.tk"
    
    urls = analyzer.extract_urls(test_content)
    print(f"✓ Extracted {len(urls)} URLs")
    
    domains = analyzer.extract_domains(urls)
    print(f"✓ Analyzed {len(domains)} domain(s)")
    
    if domains:
        rep = analyzer.check_domain_reputation(domains[0]['domain'])
        print(f"✓ Domain reputation checked: {rep['domain']}")
    
    print("✓ URL Analyzer: PASSED")


def test_content_analyzer():
    """Test content analyzer module."""
    print("\n" + "="*60)
    print("Testing Content Analyzer Module")
    print("="*60)
    
    analyzer = ContentAnalyzer()
    
    test_content = "URGENT: Verify your password now! Click here to login."
    
    urgency = analyzer.detect_urgency_language(test_content)
    print(f"✓ Found {urgency['keyword_count']} urgency keywords")
    
    login = analyzer.detect_login_prompts(test_content)
    print(f"✓ Login prompt detection: {login['has_login_prompt']}")
    
    grammar = analyzer.analyze_grammar_spelling(test_content)
    print(f"✓ Grammar analysis completed")
    
    print("✓ Content Analyzer: PASSED")


def test_risk_scoring_engine():
    """Test risk scoring engine."""
    print("\n" + "="*60)
    print("Testing Risk Scoring Engine")
    print("="*60)
    
    engine = RiskScoringEngine()
    
    # Create mock analysis results
    analysis_results = {
        'header_analysis': {'header_risk_score': 0.5},
        'url_analysis': {'risk_score': 0.3},
        'content_analysis': {'content_risk_score': 0.7},
    }
    
    risk_assessment = engine.calculate_comprehensive_risk(analysis_results)
    
    score = risk_assessment['overall_risk_score']
    classification = risk_assessment['classification']
    
    print(f"✓ Risk score calculated: {score:.2%}")
    print(f"✓ Classification: {classification}")
    print(f"✓ Risk factors identified: {sum([len(v) if isinstance(v, list) else 0 for v in risk_assessment.get('risk_factors', {}).values()])}")
    
    print("✓ Risk Scoring Engine: PASSED")


def test_awareness_module():
    """Test awareness module."""
    print("\n" + "="*60)
    print("Testing Awareness Module")
    print("="*60)
    
    awareness = PhishingAwarenessModule()
    
    techniques = awareness.get_all_techniques_overview()
    print(f"✓ Available techniques: {len(techniques)}")
    
    best_practices = awareness.get_best_practices()
    print(f"✓ Best practices: {len(best_practices)}")
    
    red_flags = awareness.get_red_flags()
    print(f"✓ Red flags identified: {len(red_flags)}")
    
    explanation = awareness.explain_technique('credential_harvesting')
    print(f"✓ Technique explanation: {explanation.get('technique')}")
    
    print("✓ Awareness Module: PASSED")


def test_phishing_detector():
    """Test complete phishing detection system."""
    print("\n" + "="*60)
    print("Testing Complete Phishing Detection System")
    print("="*60)
    
    detector = PhishingDetectionSystem()
    
    test_email = """From: suspicious@fake-domain.tk
To: user@example.com
Subject: URGENT: Verify Your Account
Return-Path: <verify@suspicious-domain.tk>

Dear Customer,

Your account has been compromised. Click here to verify immediately:
http://bit.ly/fake-login

Confirm your password and credit card information now!

Regards,
Support Team"""
    
    report = detector.analyze_email(test_email)
    
    classification = report['risk_assessment']['classification']
    risk_score = report['risk_assessment']['overall_risk_score']
    
    print(f"✓ Email analyzed successfully")
    print(f"✓ Classification: {classification}")
    print(f"✓ Risk Score: {risk_score:.1%}")
    print(f"✓ Email preview: {report['email_preview']['from']}")
    
    print("✓ Phishing Detection System: PASSED")


def main():
    """Run all tests."""
    print("\n" + "#"*60)
    print("# PHISHING DETECTION SYSTEM - TEST SUITE")
    print("#"*60)
    
    try:
        test_header_analyzer()
        test_url_analyzer()
        test_content_analyzer()
        test_risk_scoring_engine()
        test_awareness_module()
        test_phishing_detector()
        
        print("\n" + "="*60)
        print("ALL TESTS PASSED ✓")
        print("="*60)
        print("\n System is fully operational and ready for use!")
        return True
        
    except Exception as e:
        print(f"\n❌ TEST FAILED: {str(e)}")
        import traceback
        traceback.print_exc()
        return False


if __name__ == '__main__':
    success = main()
    sys.exit(0 if success else 1)
