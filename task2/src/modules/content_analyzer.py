"""
Content Analysis Module
Analyzes email body content for phishing indicators, keywords, and suspicious patterns.
"""

import re
from typing import Dict, List, Tuple
from collections import Counter


class ContentAnalyzer:
    """Analyzes email content for phishing indicators."""

    def __init__(self):
        # Phishing keywords and suspicious phrases
        self.urgency_keywords = [
            'urgent', 'immediate action', 'act now', 'confirm immediately',
            'verify account', 'click here', 'update payment', 'confirm identity',
            'validate account', 're-activate', 'unlock account', 'limited time',
            'expires', 'due to changes', 'suspended', 'locked', 'disabled',
            'restricted', 'compromised', 'unusual activity', 'suspicious activity',
            'require your attention', 'action required', 'respond immediately',
            'do not delete', 'do not ignore', 'do not forward'
        ]

        self.financial_keywords = [
            'credit card', 'password', 'bank account', 'wire transfer',
            'payment', 'billing', 'invoice', 'receipt', 'refund',
            'debit', 'account number', 'security code', 'cvv', 'pin',
            'ssn', 'social security', 'tax id', 'routing number'
        ]

        self.impersonation_brands = [
            'amazon', 'apple', 'microsoft', 'google', 'facebook', 'paypal',
            'adobe', 'bank', 'irs', 'apple id', 'icloud', 'netflix',
            'dropbox', 'linkedin', 'ebay', 'visa', 'mastercard', 'wells fargo',
            'chase', 'boa', 'bank of america', 'citibank', 'uber', 'airbnb'
        ]

        self.malicious_keywords = [
            'malware', 'ransomware', 'trojan', 'worm', 'virus',
            'exploit', 'vulnerability', 'zero-day', 'backdoor',
            'rootkit', 'spyware', 'adware', 'phishing', 'scam',
            'cryptocurrency', 'bitcoin', 'monero', 'payment required'
        ]

        self.login_prompt_keywords = [
            'enter your username', 'enter your password', 'login to your account',
            'sign in to your account', 'verify your credentials', 'verify password',
            'confirm password', 'update credentials', 're-enter password',
            'authentication required', 'session expired', 'session timeout',
            'click here to login', 'click here to sign in', 'please login',
            'please sign in', 'verify your identity'
        ]

        self.suspicious_requests = [
            'send me your password', 'don\'t use the phone', 'don\'t call us',
            'wire money', 'send bitcoin', 'send payment', 'gift card',
            'money transfer', 'western union', 'request immediately',
            'keep this confidential', 'do not tell', 'do not mention'
        ]

    def extract_text_content(self, email_content: str) -> str:
        """
        Extract plain text content from email.
        
        Args:
            email_content: Raw email content
            
        Returns:
            Extracted text content
        """
        # Simple extraction - remove common headers
        lines = email_content.split('\n')
        text_lines = []
        in_body = False
        
        for line in lines:
            # Skip header lines
            if line.startswith(('From:', 'To:', 'Date:', 'Subject:', 'CC:', 'BCC:')):
                continue
            if line.strip() == '':
                in_body = True
            if in_body:
                text_lines.append(line)
        
        return '\n'.join(text_lines)

    def detect_urgency_language(self, content: str) -> Dict:
        """
        Detect urgency-inducing language in email content.
        
        Args:
            content: Email content/body
            
        Returns:
            Dictionary with urgency indicators
        """
        content_lower = content.lower()
        
        found_keywords = []
        for keyword in self.urgency_keywords:
            if keyword in content_lower:
                found_keywords.append(keyword)
        
        urgency = {
            'urgency_keywords_found': found_keywords,
            'keyword_count': len(found_keywords),
            'has_urgency_language': len(found_keywords) > 0,
            'risk_level': 'high' if len(found_keywords) >= 3 else 'medium' if len(found_keywords) > 0 else 'low',
        }
        
        return urgency

    def detect_financial_requests(self, content: str) -> Dict:
        """
        Detect requests for financial or sensitive information.
        
        Args:
            content: Email content/body
            
        Returns:
            Dictionary with financial request indicators
        """
        content_lower = content.lower()
        
        found_keywords = []
        for keyword in self.financial_keywords:
            if keyword in content_lower:
                found_keywords.append(keyword)
        
        suspicious_requests = []
        for request in self.suspicious_requests:
            if request in content_lower:
                suspicious_requests.append(request)
        
        financial = {
            'financial_keywords_found': found_keywords,
            'suspicious_requests_found': suspicious_requests,
            'keyword_count': len(found_keywords),
            'has_suspicious_requests': len(suspicious_requests) > 0,
            'risk_level': 'critical' if suspicious_requests else 'high' if len(found_keywords) >= 3 else 'low',
        }
        
        return financial

    def detect_brand_impersonation(self, content: str) -> Dict:
        """
        Detect impersonation of legitimate brands or institutions.
        
        Args:
            content: Email content/body
            
        Returns:
            Dictionary with brand impersonation indicators
        """
        content_lower = content.lower()
        
        impersonated_brands = []
        for brand in self.impersonation_brands:
            if brand in content_lower:
                impersonated_brands.append(brand)
        
        impersonation = {
            'impersonated_brands': list(set(impersonated_brands)),
            'brand_count': len(set(impersonated_brands)),
            'has_impersonation': len(impersonated_brands) > 0,
        }
        
        return impersonation

    def detect_login_prompts(self, content: str) -> Dict:
        """
        Detect phishing login prompts and credential harvesting.
        
        Args:
            content: Email content/body
            
        Returns:
            Dictionary with login prompt indicators
        """
        content_lower = content.lower()
        
        found_prompts = []
        for prompt in self.login_prompt_keywords:
            if prompt in content_lower:
                found_prompts.append(prompt)
        
        login_prompts = {
            'login_prompts_found': found_prompts,
            'prompt_count': len(found_prompts),
            'has_login_prompt': len(found_prompts) > 0,
            'risk_level': 'critical' if len(found_prompts) > 0 else 'low',
        }
        
        return login_prompts

    def analyze_grammar_spelling(self, content: str) -> Dict:
        """
        Analyze grammar and spelling - legitimate emails typically have fewer errors.
        
        Args:
            content: Email content/body
            
        Returns:
            Dictionary with grammar/spelling analysis
        """
        # Simple heuristics for common misspellings
        common_misspellings = {
            'teh': 'the',
            'recieve': 'receive',
            'occured': 'occurred',
            'wich': 'which',
            'fron': 'from',
            'becuz': 'because',
            'thier': 'their',
            'your going': 'you\'re going',
            'its a': 'it\'s a',
        }
        
        error_count = 0
        found_errors = []
        
        for misspelling, correct in common_misspellings.items():
            if misspelling in content.lower():
                error_count += 1
                found_errors.append(misspelling)
        
        # Check for ALL CAPS words (often used in phishing for emphasis)
        all_caps_words = len(re.findall(r'\b[A-Z]{3,}\b', content))
        
        grammar = {
            'spelling_error_count': error_count,
            'found_errors': found_errors,
            'ALL_CAPS_word_count': all_caps_words,
            'suspicious_grammar': error_count > 2 or all_caps_words > 3,
        }
        
        return grammar

    def detect_malicious_indicators(self, content: str) -> Dict:
        """
        Detect malicious intent keywords (ransomware, malware, etc.).
        
        Args:
            content: Email content/body
            
        Returns:
            Dictionary with malicious indicators
        """
        content_lower = content.lower()
        
        found_indicators = []
        for keyword in self.malicious_keywords:
            if keyword in content_lower:
                found_indicators.append(keyword)
        
        malicious = {
            'malicious_keywords_found': found_indicators,
            'keyword_count': len(found_indicators),
            'has_malicious_intent': len(found_indicators) > 0,
            'risk_level': 'critical' if 'ransomware' in found_indicators or 'cryptocurrency' in found_indicators
                         else 'high' if found_indicators else 'low',
        }
        
        return malicious

    def analyze_email_length(self, content: str) -> Dict:
        """
        Analyze email length and structure.
        
        Args:
            content: Email content/body
            
        Returns:
            Dictionary with length analysis
        """
        lines = content.split('\n')
        words = content.split()
        
        length = {
            'total_characters': len(content),
            'total_words': len(words),
            'total_lines': len(lines),
            'average_line_length': len(content) / len(lines) if lines else 0,
            'is_very_short': len(words) < 20,  # Very short messages are suspicious
            'is_very_long': len(words) > 1000,  # Very long messages are suspicious
        }
        
        return length

    def detect_html_phishing_markers(self, content: str) -> Dict:
        """
        Detect HTML and formatting tricks used in phishing.
        
        Args:
            content: Email content (may contain HTML)
            
        Returns:
            Dictionary with HTML phishing marker analysis
        """
        html_markers = {
            'contains_form': bool(re.search(r'<form', content, re.IGNORECASE)),
            'contains_input': bool(re.search(r'<input', content, re.IGNORECASE)),
            'contains_password_field': bool(re.search(r'type=["\']?password["\']?', content, re.IGNORECASE)),
            'contains_hidden_fields': bool(re.search(r'type=["\']?hidden["\']?', content, re.IGNORECASE)),
            'contains_onclick': bool(re.search(r'onclick=', content, re.IGNORECASE)),
            'contains_javascript': bool(re.search(r'<script|javascript:', content, re.IGNORECASE)),
            'contains_iframe': bool(re.search(r'<iframe', content, re.IGNORECASE)),
        }
        
        risk_level = sum(html_markers.values())
        
        return {
            'html_markers': html_markers,
            'risk_count': risk_level,
            'risk_level': 'critical' if risk_level >= 3 else 'high' if risk_level > 0 else 'low',
        }

    def calculate_content_risk_score(self, content: str) -> float:
        """
        Calculate overall risk score based on content analysis.
        
        Args:
            content: Email content/body
            
        Returns:
            Risk score (0-1)
        """
        score = 0.0
        
        # Urgency language (weight: 0.15)
        urgency = self.detect_urgency_language(content)
        if urgency['keyword_count'] >= 3:
            score += 0.15
        elif urgency['keyword_count'] > 0:
            score += 0.08
        
        # Financial requests (weight: 0.25)
        financial = self.detect_financial_requests(content)
        if financial['has_suspicious_requests']:
            score += 0.25
        elif financial['keyword_count'] >= 3:
            score += 0.15
        
        # Brand impersonation (weight: 0.20)
        impersonation = self.detect_brand_impersonation(content)
        if impersonation['brand_count'] > 1:
            score += 0.20
        elif impersonation['has_impersonation']:
            score += 0.10
        
        # Login prompts (weight: 0.20)
        login = self.detect_login_prompts(content)
        if login['has_login_prompt']:
            score += 0.20
        
        # Grammar/spelling (weight: 0.10)
        grammar = self.analyze_grammar_spelling(content)
        if grammar['suspicious_grammar']:
            score += 0.10
        
        # Malicious indicators (weight: 0.10)
        malicious = self.detect_malicious_indicators(content)
        if malicious['has_malicious_intent']:
            score += 0.10
        
        return min(score, 1.0)

    def analyze_content_comprehensive(self, email_content: str) -> Dict:
        """
        Perform comprehensive content analysis.
        
        Args:
            email_content: Full email content
            
        Returns:
            Complete content analysis report
        """
        text_content = self.extract_text_content(email_content)
        
        analysis = {
            'urgency_analysis': self.detect_urgency_language(text_content),
            'financial_analysis': self.detect_financial_requests(text_content),
            'brand_impersonation': self.detect_brand_impersonation(text_content),
            'login_prompts': self.detect_login_prompts(text_content),
            'grammar_spelling': self.analyze_grammar_spelling(text_content),
            'malicious_indicators': self.detect_malicious_indicators(text_content),
            'email_length': self.analyze_email_length(text_content),
            'html_markers': self.detect_html_phishing_markers(email_content),
            'content_risk_score': self.calculate_content_risk_score(text_content),
        }
        
        return analysis
