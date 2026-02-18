"""
URL & Domain Inspection Module
Analyzes URLs and domains in emails to detect phishing indicators.
"""

import re
from urllib.parse import urlparse, parse_qs
from typing import Dict, List, Tuple
import socket


class URLDomainAnalyzer:
    """Analyzes URLs and domains for phishing indicators."""

    def __init__(self):
        self.suspicious_tlds = ['.tk', '.ml', '.ga', '.cf']  # Commonly abused TLDs
        self.legitimate_domains = {
            'google.com', 'microsoft.com', 'apple.com', 'amazon.com',
            'facebook.com', 'twitter.com', 'linkedin.com', 'paypal.com',
            'adobe.com', 'dropbox.com', 'github.com', 'atlassian.com'
        }
        self.url_shorteners = ['bit.ly', 'tinyurl.com', 'short.link', 'ow.ly', 'goo.gl']

    def extract_urls(self, email_content: str) -> List[str]:
        """
        Extract all URLs from email content.
        
        Args:
            email_content: Email content/body
            
        Returns:
            List of extracted URLs
        """
        # Pattern to match URLs
        url_pattern = r'https?://[^\s\)>\<\"\']+'
        urls = re.findall(url_pattern, email_content, re.IGNORECASE)
        
        # Also check for URLs without http
        domain_pattern = r'(?:www\.)?[a-zA-Z0-9-]+\.[a-zA-Z]{2,}'
        potential_urls = re.findall(domain_pattern, email_content)
        
        return list(set(urls + potential_urls))

    def extract_domains(self, urls: List[str]) -> List[Dict]:
        """
        Extract and analyze domains from URLs.
        
        Args:
            urls: List of URLs
            
        Returns:
            List of domain information dictionaries
        """
        domains = []
        
        for url in urls:
            try:
                # Add scheme if missing
                if not url.startswith(('http://', 'https://')):
                    url = 'https://' + url
                
                parsed = urlparse(url)
                domain = parsed.netloc.lower()
                
                # Remove www prefix
                if domain.startswith('www.'):
                    domain = domain[4:]
                
                domains.append({
                    'original_url': url,
                    'domain': domain,
                    'path': parsed.path,
                    'query': parsed.query,
                })
            except:
                pass
        
        return domains

    def check_domain_reputation(self, domain: str) -> Dict:
        """
        Analyze domain reputation and characteristics.
        
        Args:
            domain: Domain name to analyze
            
        Returns:
            Dictionary with domain reputation info
        """
        domain_lower = domain.lower().split('/')[0]
        
        reputation = {
            'domain': domain_lower,
            'is_legitimate': domain_lower in self.legitimate_domains,
            'has_suspicious_tld': any(domain_lower.endswith(tld) for tld in self.suspicious_tlds),
            'is_shortener': any(shortener in domain_lower for shortener in self.url_shorteners),
            'character_confusion': self._check_character_confusion(domain_lower),
            'age_indicators': self._get_age_indicators(domain_lower),
        }
        
        return reputation

    def _check_character_confusion(self, domain: str) -> List[str]:
        """
        Check for character confusion attacks (homograph attacks).
        Common substitutions: 0->O, 1->l->I, etc.
        
        Args:
            domain: Domain name
            
        Returns:
            List of suspicious character patterns found
        """
        suspicious_patterns = []
        
        # Check for excessive numbers that look like letters
        if len(re.findall(r'[0-9]{2,}', domain)) > 0:
            suspicious_patterns.append('excessive_numbers')
        
        # Check for mixing of similar looking characters
        if re.search(r'[liI1O0\-_]', domain):
            suspicious_patterns.append('character_confusion_potential')
        
        # Check for long strings of consonants or vowels
        if re.search(r'[bcdfghjklmnpqrstvwxyz]{4,}', domain):
            suspicious_patterns.append('unusual_character_composition')
        
        return suspicious_patterns

    def _get_age_indicators(self, domain: str) -> Dict:
        """
        Provide indicators about domain age (without actual lookup).
        
        Args:
            domain: Domain name
            
        Returns:
            Dictionary with age indicator information
        """
        # Check if domain looks recently registered (heuristics only)
        suspicious_domains = [
            'just-', 'new-', 'temp-', 'verify-', 'confirm-',
            'secure-', 'auth-', 'login-', 'update-'
        ]
        
        looks_new = any(indicator in domain for indicator in suspicious_domains)
        
        return {
            'looks_suspicious_new': looks_new,
            'note': 'Domain age analysis requires external API - shown as heuristic only'
        }

    def detect_misspelled_domains(self, email_domain: str, found_domains: List[str]) -> Dict:
        """
        Detect intentionally misspelled domains mimicking legitimate companies.
        
        Args:
            email_domain: Domain from email sender
            found_domains: Domains found in email content
            
        Returns:
            Dictionary with mismatches
        """
        mismatches = {
            'domain_mismatches': [],
            'suspicious_redirects': [],
        }
        
        # Check if sender domain matches any URLs in content
        for domain in found_domains:
            domain_lower = domain.lower().split('/')[0]
            
            # Simple typosquatting detection
            if domain_lower != email_domain:
                mismatches['domain_mismatches'].append({
                    'sender_domain': email_domain,
                    'url_domain': domain_lower,
                    'match': domain_lower == email_domain,
                })
        
        return mismatches

    def detect_redirects(self, url: str) -> Dict:
        """
        Analyze URL for redirect indicators.
        
        Args:
            url: URL to analyze
            
        Returns:
            Dictionary with redirect analysis
        """
        parsed = urlparse(url)
        
        redirect_indicators = {
            'url': url,
            'has_redirect_params': False,
            'redirect_factors': [],
        }
        
        # Check for common redirect parameters
        redirect_params = ['redirect', 'return', 'rt', 'goto', 'url', 'link', 'next', 'back']
        
        if parsed.query:
            params = parse_qs(parsed.query)
            for param in redirect_params:
                if param in params:
                    redirect_indicators['has_redirect_params'] = True
                    redirect_indicators['redirect_factors'].append(f'parameter: {param}')
        
        # Check for suspicious path patterns
        if len(parsed.path) > 500:
            redirect_indicators['redirect_factors'].append('excessively_long_path')
        
        return redirect_indicators

    def detect_shortened_urls(self, urls: List[str]) -> Dict:
        """
        Identify shortened URLs which may hide malicious destinations.
        
        Args:
            urls: List of URLs
            
        Returns:
            Dictionary with shortened URL analysis
        """
        shortened = {
            'detected_shortened_urls': [],
            'risk_level': 'low',
            'explanation': 'Shortened URLs hide destination - impossible to verify legitimacy'
        }
        
        for url in urls:
            domain = urlparse(url).netloc.lower()
            
            # Check against known URL shorteners
            for shortener in self.url_shorteners:
                if shortener in domain:
                    shortened['detected_shortened_urls'].append(url)
                    shortened['risk_level'] = 'high'
        
        return shortened

    def analyze_suspicious_url_patterns(self, url: str) -> Dict:
        """
        Analyze URL for suspicious patterns associated with phishing.
        
        Args:
            url: URL to analyze
            
        Returns:
            Dictionary with suspicious pattern analysis
        """
        patterns = {
            'url': url,
            'suspicious_patterns': [],
            'risk_indicators': [],
        }
        
        # Check for IP address instead of domain
        if re.search(r'https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', url):
            patterns['suspicious_patterns'].append('IP_address_instead_of_domain')
            patterns['risk_indicators'].append('high')
        
        # Check for port numbers
        if re.search(r':\d{4,5}/', url):
            patterns['suspicious_patterns'].append('non_standard_port')
            patterns['risk_indicators'].append('medium')
        
        # Check for encoded characters
        if '%' in url:
            patterns['suspicious_patterns'].append('URL_encoding_in_path')
            patterns['risk_indicators'].append('medium')
        
        # Check for login-related paths
        if any(path in url.lower() for path in ['/login', '/signin', '/auth', '/verify']):
            patterns['suspicious_patterns'].append('login_path_detected')
            patterns['risk_indicators'].append('medium')
        
        # Check for multiple subdomains (subdomain spoofing)
        parsed = urlparse(url)
        subdomain_count = parsed.netloc.count('.')
        if subdomain_count > 3:
            patterns['suspicious_patterns'].append('excessive_subdomains')
            patterns['risk_indicators'].append('medium')
        
        return patterns

    def calculate_url_domain_risk_score(self, urls: List[str]) -> float:
        """
        Calculate overall risk score for URLs/domains in email.
        
        Args:
            urls: List of URLs to analyze
            
        Returns:
            Risk score (0-1)
        """
        if not urls:
            return 0.0
        
        risk_score = 0.0
        max_score = 0.0
        
        for url in urls:
            max_score += 1.0
            
            # Parse URL
            parsed = urlparse(url if url.startswith(('http://', 'https://')) else 'https://' + url)
            domain = parsed.netloc.lower()
            
            # Check domain reputation
            rep = self.check_domain_reputation(domain)
            if rep['has_suspicious_tld']:
                risk_score += 0.3
            if rep['is_shortener']:
                risk_score += 0.4
            if rep['character_confusion']:
                risk_score += 0.2
            
            # Check URL patterns
            url_patterns = self.analyze_suspicious_url_patterns(url)
            risk_score += len(url_patterns['suspicious_patterns']) * 0.15
            
            # Check for redirects
            redirects = self.detect_redirects(url)
            if redirects['has_redirect_params']:
                risk_score += 0.2
        
        return min(risk_score / max_score, 1.0) if max_score > 0 else 0

    def analyze_urls_comprehensive(self, email_content: str) -> Dict:
        """
        Perform comprehensive URL and domain analysis.
        
        Args:
            email_content: Email content/body
            
        Returns:
            Complete URL/domain analysis report
        """
        urls = self.extract_urls(email_content)
        domains = self.extract_domains(urls)
        
        analysis = {
            'urls_found': urls,
            'url_count': len(urls),
            'domains_analysis': [],
            'shortened_urls': self.detect_shortened_urls(urls),
            'risk_score': self.calculate_url_domain_risk_score(urls),
        }
        
        for url in urls:
            parsed = urlparse(url if url.startswith(('http://', 'https://')) else 'https://' + url)
            domain = parsed.netloc.lower()
            
            domain_analysis = {
                'domain': domain,
                'reputation': self.check_domain_reputation(domain),
                'patterns': self.analyze_suspicious_url_patterns(url),
                'redirects': self.detect_redirects(url),
            }
            analysis['domains_analysis'].append(domain_analysis)
        
        return analysis
