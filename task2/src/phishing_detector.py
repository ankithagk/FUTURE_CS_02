"""
Phishing Email Detection System
Main system that integrates all modules for comprehensive email analysis.
"""

import sys
import os
from pathlib import Path
import json
from datetime import datetime
from typing import Dict, List

# Add modules to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'modules'))

from header_analyzer import HeaderAnalyzer
from url_domain_analyzer import URLDomainAnalyzer
from content_analyzer import ContentAnalyzer
from risk_scoring_engine import RiskScoringEngine, RiskLevel
from awareness_module import PhishingAwarenessModule


class PhishingDetectionSystem:
    """Comprehensive phishing email detection system."""

    def __init__(self):
        """Initialize all analyzer modules."""
        self.header_analyzer = HeaderAnalyzer()
        self.url_analyzer = URLDomainAnalyzer()
        self.content_analyzer = ContentAnalyzer()
        self.risk_engine = RiskScoringEngine()
        self.awareness = PhishingAwarenessModule()

    def analyze_email(self, email_content: str) -> Dict:
        """
        Perform comprehensive analysis of an email.

        Args:
            email_content: Raw email content

        Returns:
            Complete analysis report
        """
        print("[*] Starting email analysis...")

        # Extract text content
        text_content = self._extract_email_body(email_content)

        # Step 1: Header Analysis
        print("[*] Analyzing email headers...")
        header_analysis = self.header_analyzer.analyze_headers_comprehensive(email_content)

        # Step 2: URL and Domain Analysis
        print("[*] Analyzing URLs and domains...")
        url_analysis = self.url_analyzer.analyze_urls_comprehensive(email_content)

        # Step 3: Content Analysis
        print("[*] Analyzing email content...")
        content_analysis = self.content_analyzer.analyze_content_comprehensive(email_content)

        # Step 4: Risk Scoring
        print("[*] Calculating risk score...")
        analysis_results = {
            'header_analysis': header_analysis,
            'url_analysis': url_analysis,
            'content_analysis': content_analysis,
        }

        risk_assessment = self.risk_engine.calculate_comprehensive_risk(analysis_results)

        # Step 5: Generate awareness content
        detected_techniques = self._identify_phishing_techniques(risk_assessment)
        awareness_report = self.awareness.generate_awareness_report(detected_techniques)

        # Compile complete report
        complete_report = {
            'timestamp': datetime.now().isoformat(),
            'email_preview': {
                'subject': self._extract_header_value(email_content, 'Subject'),
                'from': self._extract_header_value(email_content, 'From'),
                'to': self._extract_header_value(email_content, 'To'),
            },
            'analysis_results': {
                'headers': header_analysis,
                'urls_domains': url_analysis,
                'content': content_analysis,
            },
            'risk_assessment': risk_assessment,
            'awareness_report': awareness_report,
            'user_friendly_summary': self.awareness.create_user_friendly_summary(
                risk_assessment['classification'],
                self._extract_top_indicators(risk_assessment)
            ),
        }

        return complete_report

    def _extract_email_body(self, email_content: str) -> str:
        """Extract email body content."""
        lines = email_content.split('\n')
        for i, line in enumerate(lines):
            if line.strip() == '':
                return '\n'.join(lines[i+1:])
        return email_content

    def _extract_header_value(self, email_content: str, header_name: str) -> str:
        """Extract a specific header value."""
        for line in email_content.split('\n'):
            if line.startswith(header_name + ':'):
                return line[len(header_name)+1:].strip()
        return 'Unknown'

    def _identify_phishing_techniques(self, risk_assessment: Dict) -> List[str]:
        """Identify which phishing techniques were detected."""
        techniques = []
        
        risk_factors = risk_assessment.get('risk_factors', {})
        
        all_factors = (
            risk_factors.get('critical_factors', []) +
            risk_factors.get('high_risk_factors', []) +
            risk_factors.get('medium_risk_factors', [])
        )

        # Map factors to techniques
        factor_text = ' '.join([f.get('factor', '').lower() for f in all_factors])

        if 'login' in factor_text or 'credential' in factor_text:
            techniques.append('credential_harvesting')
        if 'html' in factor_text or 'script' in factor_text:
            techniques.append('malware_delivery')
        if 'urgent' in factor_text or 'act now' in factor_text:
            techniques.append('spear_phishing')
        if 'wire' in factor_text or 'transfer' in factor_text or 'payment' in factor_text:
            techniques.append('business_email_compromise')
        if 'brand' in factor_text or 'imperson' in factor_text:
            techniques.append('brand_impersonation')
        if 'url' in factor_text or 'shortener' in factor_text:
            techniques.append('url_manipulation')
        if 'personal' in factor_text or 'information' in factor_text:
            techniques.append('data_harvesting')

        return techniques if techniques else ['spear_phishing']

    def _extract_top_indicators(self, risk_assessment: Dict) -> List[str]:
        """Extract top risk indicators for summary."""
        indicators = []

        # Get critical factors
        critical = risk_assessment.get('risk_factors', {}).get('critical_factors', [])
        for factor in critical[:3]:
            indicators.append(factor.get('factor', ''))

        # Get high risk factors
        high = risk_assessment.get('risk_factors', {}).get('high_risk_factors', [])
        for factor in high[:2]:
            indicators.append(factor.get('factor', ''))

        return [ind for ind in indicators if ind]

    def batch_analyze_emails(self, email_files: List[str]) -> List[Dict]:
        """
        Analyze multiple emails.

        Args:
            email_files: List of file paths or email contents

        Returns:
            List of analysis reports
        """
        reports = []

        for email_file_or_content in email_files:
            try:
                # Try to read as file first
                if os.path.isfile(email_file_or_content):
                    with open(email_file_or_content, 'r', encoding='utf-8') as f:
                        email_content = f.read()
                    report = self.analyze_email(email_content)
                    report['source'] = email_file_or_content
                else:
                    # Treat as content
                    report = self.analyze_email(email_file_or_content)
                    report['source'] = 'raw_content'

                reports.append(report)
            except Exception as e:
                print(f"[!] Error analyzing {email_file_or_content}: {str(e)}")
                reports.append({
                    'error': str(e),
                    'source': email_file_or_content,
                })

        return reports

    def generate_summary_statistics(self, reports: List[Dict]) -> Dict:
        """
        Generate summary statistics from multiple email analyses.

        Args:
            reports: List of analysis reports

        Returns:
            Summary statistics
        """
        stats = {
            'total_emails': len(reports),
            'phishing_count': 0,
            'suspicious_count': 0,
            'safe_count': 0,
            'average_risk_score': 0.0,
            'most_common_factors': [],
            'common_techniques': [],
        }

        total_risk = 0.0
        factor_counts = {}
        technique_counts = {}

        for report in reports:
            if 'error' in report:
                continue

            classification = report.get('risk_assessment', {}).get('classification', 'Unknown')
            if classification == 'Phishing':
                stats['phishing_count'] += 1
            elif classification == 'Suspicious':
                stats['suspicious_count'] += 1
            elif classification == 'Safe':
                stats['safe_count'] += 1

            risk_score = report.get('risk_assessment', {}).get('overall_risk_score', 0)
            total_risk += risk_score

            # Count factors
            risk_factors = report.get('risk_assessment', {}).get('risk_factors', {})
            for factor_list in risk_factors.values():
                for factor in factor_list:
                    factor_text = factor.get('factor', '')
                    factor_counts[factor_text] = factor_counts.get(factor_text, 0) + 1

        if stats['total_emails'] > 0:
            stats['average_risk_score'] = total_risk / stats['total_emails']

        # Get most common factors
        sorted_factors = sorted(factor_counts.items(), key=lambda x: x[1], reverse=True)
        stats['most_common_factors'] = [
            {'factor': factor, 'count': count}
            for factor, count in sorted_factors[:5]
        ]

        return stats


# Convenience functions
def detect_phishing(email_content: str) -> Dict:
    """
    Quick function to detect phishing in email content.

    Args:
        email_content: Raw email content

    Returns:
        Analysis report
    """
    detector = PhishingDetectionSystem()
    return detector.analyze_email(email_content)


def detect_phishing_file(file_path: str) -> Dict:
    """
    Analyze email from file.

    Args:
        file_path: Path to email file

    Returns:
        Analysis report
    """
    with open(file_path, 'r', encoding='utf-8') as f:
        email_content = f.read()
    
    detector = PhishingDetectionSystem()
    return detector.analyze_email(email_content)


if __name__ == '__main__':
    print("Phishing Email Detection System")
    print("=" * 50)
    print("\nThis module should be imported and used in a main script.")
    print("See main.py for usage examples.")
