"""
Email Header Analyzer Module
Analyzes email headers to detect SPF, DKIM, sender spoofing, and suspicious routing patterns.
"""

import re
import email
from email.parser import HeaderParser
from typing import Dict, List, Tuple
from datetime import datetime
import ipaddress


class HeaderAnalyzer:
    """Analyzes email headers for phishing indicators."""

    def __init__(self):
        self.spf_patterns = {
            'strict': ['v=spf1', '-all'],  # SPF fail-all
            'permissive': ['v=spf1', '~all'],  # SPF soft-fail
        }
        self.dkim_keywords = ['dkim=pass', 'dkim=fail', 'dkim=softfail']
        self.suspicious_headers = [
            'X-Originating-IP',
            'X-Mailer',
            'User-Agent',
        ]

    def parse_email_headers(self, email_content: str) -> Dict:
        """
        Parse email headers from raw email content.
        
        Args:
            email_content: Raw email content as string
            
        Returns:
            Dictionary containing parsed headers
        """
        try:
            parser = HeaderParser()
            message = parser.parsestr(email_content)
            
            headers = {
                'from': message.get('From', 'Unknown'),
                'to': message.get('To', 'Unknown'),
                'subject': message.get('Subject', 'Unknown'),
                'date': message.get('Date', 'Unknown'),
                'return_path': message.get('Return-Path', 'Unknown'),
                'reply_to': message.get('Reply-To', 'Unknown'),
                'message_id': message.get('Message-ID', 'Unknown'),
                'content_type': message.get('Content-Type', 'Unknown'),
                'mime_version': message.get('MIME-Version', 'Unknown'),
                'all_headers': dict(message.items()),
            }
            return headers
        except Exception as e:
            return {'error': str(e), 'all_headers': {}}

    def extract_sender_info(self, headers: Dict) -> Dict:
        """
        Extract sender information from headers.
        
        Args:
            headers: Parsed headers dictionary
            
        Returns:
            Dictionary with sender details
        """
        from_header = headers.get('from', '')
        return_path = headers.get('return_path', '')
        
        sender_info = {
            'from_header': from_header,
            'return_path': return_path,
            'from_domain': self._extract_domain(from_header),
            'return_path_domain': self._extract_domain(return_path),
            'domains_match': self._extract_domain(from_header) == self._extract_domain(return_path),
        }
        
        return sender_info

    def _extract_domain(self, email_str: str) -> str:
        """Extract domain from email address."""
        try:
            email_pattern = r'<([^<>]+@[^>]+)>|([^\s<>]+@[^\s<>]+)'
            match = re.search(email_pattern, email_str)
            if match:
                email_addr = match.group(1) or match.group(2)
                domain = email_addr.split('@')[1].lower()
                return domain
            return ''
        except:
            return ''

    def analyze_spf_record(self, headers: Dict) -> Dict:
        """
        Analyze SPF (Sender Policy Framework) information.
        
        Args:
            headers: Parsed headers dictionary
            
        Returns:
            Dictionary with SPF analysis
        """
        authentication_results = headers.get('all_headers', {}).get('Authentication-Results', '')
        received_spf = headers.get('all_headers', {}).get('Received-SPF', '')
        
        spf_info = {
            'authentication_results': authentication_results,
            'received_spf': received_spf,
            'spf_pass': 'pass' in received_spf.lower() or 'pass' in authentication_results.lower(),
            'spf_fail': 'fail' in received_spf.lower() or 'fail' in authentication_results.lower(),
            'spf_neutral': 'neutral' in received_spf.lower(),
            'spf_softfail': 'softfail' in received_spf.lower(),
        }
        
        return spf_info

    def analyze_dkim(self, headers: Dict) -> Dict:
        """
        Analyze DKIM (DomainKeys Identified Mail) information.
        
        Args:
            headers: Parsed headers dictionary
            
        Returns:
            Dictionary with DKIM analysis
        """
        authentication_results = headers.get('all_headers', {}).get('Authentication-Results', '')
        dkim_signature = headers.get('all_headers', {}).get('DKIM-Signature', '')
        
        dkim_info = {
            'dkim_signature_present': bool(dkim_signature),
            'dkim_status': self._extract_dkim_status(authentication_results),
            'dkim_domain': self._extract_dkim_domain(dkim_signature),
        }
        
        return dkim_info

    def _extract_dkim_status(self, auth_results: str) -> str:
        """Extract DKIM status from authentication results."""
        if 'dkim=pass' in auth_results.lower():
            return 'pass'
        elif 'dkim=fail' in auth_results.lower():
            return 'fail'
        elif 'dkim=softfail' in auth_results.lower():
            return 'softfail'
        return 'unknown'

    def _extract_dkim_domain(self, dkim_signature: str) -> str:
        """Extract DKIM domain from signature."""
        if not dkim_signature:
            return ''
        match = re.search(r'd=([^;]+);', dkim_signature)
        return match.group(1) if match else ''

    def analyze_routing(self, headers: Dict) -> Dict:
        """
        Analyze email routing and hop information.
        
        Args:
            headers: Parsed headers dictionary
            
        Returns:
            Dictionary with routing analysis
        """
        received_headers = self._get_received_headers(headers.get('all_headers', {}))
        
        routing_info = {
            'hop_count': len(received_headers),
            'received_chain': received_headers,
            'suspicious_routing': self._check_suspicious_routing(received_headers),
            'origin_ip': self._extract_origin_ip(received_headers),
        }
        
        return routing_info

    def _get_received_headers(self, all_headers: Dict) -> List[str]:
        """Extract Received headers from email."""
        received = all_headers.get('Received', [])
        if isinstance(received, str):
            return [received]
        return received if isinstance(received, list) else []

    def _extract_origin_ip(self, received_headers: List) -> str:
        """Extract origin IP from received headers."""
        if not received_headers:
            return ''
        
        first_received = received_headers[0] if isinstance(received_headers, list) else received_headers
        
        # Try to extract IP address
        ip_pattern = r'\[(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\]'
        match = re.search(ip_pattern, str(first_received))
        
        return match.group(1) if match else ''

    def _check_suspicious_routing(self, received_headers: List) -> bool:
        """Check for suspicious routing patterns."""
        if len(received_headers) > 10:
            return True  # Too many hops
        
        # Check for suspicious patterns
        received_str = ' '.join([str(h) for h in received_headers])
        suspicious_patterns = [
            'from localhost',
            'from 127.0.0.1',
            'from unknown',
        ]
        
        return any(pattern.lower() in received_str.lower() for pattern in suspicious_patterns)

    def calculate_header_risk_score(self, headers: Dict) -> float:
        """
        Calculate risk score based on header analysis.
        
        Args:
            headers: Parsed headers dictionary
            
        Returns:
            Risk score (0-1)
        """
        score = 0.0
        max_score = 0.0
        
        # SPF check
        spf_info = self.analyze_spf_record(headers)
        max_score += 0.2
        if spf_info['spf_fail']:
            score += 0.2
        elif spf_info['spf_softfail']:
            score += 0.1
        
        # DKIM check
        dkim_info = self.analyze_dkim(headers)
        max_score += 0.2
        if dkim_info['dkim_status'] == 'fail':
            score += 0.2
        elif dkim_info['dkim_status'] == 'softfail':
            score += 0.1
        
        # Sender domain match
        sender_info = self.extract_sender_info(headers)
        max_score += 0.2
        if not sender_info['domains_match']:
            score += 0.15
        
        # Routing check
        routing_info = self.analyze_routing(headers)
        max_score += 0.2
        if routing_info['suspicious_routing']:
            score += 0.2
        
        # Missing headers check
        max_score += 0.2
        missing_count = sum(1 for v in headers.values() if v in ['Unknown', ''])
        if missing_count > 5:
            score += 0.1
        
        return score / max_score if max_score > 0 else 0

    def analyze_headers_comprehensive(self, email_content: str) -> Dict:
        """
        Perform comprehensive header analysis.
        
        Args:
            email_content: Raw email content
            
        Returns:
            Complete header analysis report
        """
        headers = self.parse_email_headers(email_content)
        
        if 'error' in headers:
            return {'error': headers['error']}
        
        analysis = {
            'basic_headers': {
                'from': headers.get('from'),
                'to': headers.get('to'),
                'subject': headers.get('subject'),
                'date': headers.get('date'),
            },
            'sender_info': self.extract_sender_info(headers),
            'spf_analysis': self.analyze_spf_record(headers),
            'dkim_analysis': self.analyze_dkim(headers),
            'routing_analysis': self.analyze_routing(headers),
            'header_risk_score': self.calculate_header_risk_score(headers),
        }
        
        return analysis
