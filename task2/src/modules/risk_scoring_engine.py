"""
Risk Scoring Engine
Combines multiple indicators to assign a comprehensive phishing risk score.
"""

from typing import Dict, List, Tuple
from enum import Enum


class RiskLevel(Enum):
    """Risk classification levels."""
    SAFE = "Safe"
    SUSPICIOUS = "Suspicious"
    PHISHING = "Phishing"


class RiskScoringEngine:
    """Calculates comprehensive phishing risk scores."""

    def __init__(self):
        # Weight distribution for different analysis components
        self.weights = {
            'header_analysis': 0.25,
            'url_domain_analysis': 0.30,
            'content_analysis': 0.35,
            'pattern_matching': 0.10,
        }

        # Thresholds for classification
        self.thresholds = {
            'safe': (0.0, 0.30),
            'suspicious': (0.30, 0.70),
            'phishing': (0.70, 1.0),
        }

    def calculate_weighted_score(self, analysis_results: Dict) -> Dict:
        """
        Calculate weighted risk score from multiple analyses.
        
        Args:
            analysis_results: Dictionary containing results from all analyzers
                             {
                                 'header_analysis': {...},
                                 'url_analysis': {...},
                                 'content_analysis': {...}
                             }
        
        Returns:
            Dictionary with weighted score and component scores
        """
        scores = {
            'header_score': analysis_results.get('header_analysis', {}).get('header_risk_score', 0.0),
            'url_domain_score': analysis_results.get('url_analysis', {}).get('risk_score', 0.0),
            'content_score': analysis_results.get('content_analysis', {}).get('content_risk_score', 0.0),
        }

        # Calculate weighted average
        weighted_sum = (
            scores['header_score'] * self.weights['header_analysis'] +
            scores['url_domain_score'] * self.weights['url_domain_analysis'] +
            scores['content_score'] * self.weights['content_analysis']
        )

        # Normalize with pattern matching weight
        total_weight = sum(self.weights.values())
        final_score = weighted_sum / total_weight

        return {
            'component_scores': scores,
            'weighted_score': final_score,
            'weight_distribution': self.weights,
        }

    def classify_risk(self, score: float) -> RiskLevel:
        """
        Classify email based on risk score.
        
        Args:
            score: Risk score (0-1)
        
        Returns:
            RiskLevel classification
        """
        if score >= self.thresholds['phishing'][0]:
            return RiskLevel.PHISHING
        elif score >= self.thresholds['suspicious'][0]:
            return RiskLevel.SUSPICIOUS
        else:
            return RiskLevel.SAFE

    def identify_risk_factors(self, analysis_results: Dict) -> Dict:
        """
        Identify and rank individual risk factors.
        
        Args:
            analysis_results: Complete analysis results
        
        Returns:
            Dictionary with ranked risk factors
        """
        risk_factors = {
            'critical_factors': [],
            'high_risk_factors': [],
            'medium_risk_factors': [],
            'low_risk_factors': [],
        }

        # Headers analysis
        header_analysis = analysis_results.get('header_analysis', {})
        
        spf = header_analysis.get('spf_analysis', {})
        if spf.get('spf_fail'):
            risk_factors['critical_factors'].append({
                'category': 'Authentication',
                'factor': 'SPF verification failed',
                'severity': 'critical',
            })
        
        dkim = header_analysis.get('dkim_analysis', {})
        if dkim.get('dkim_status') == 'fail':
            risk_factors['critical_factors'].append({
                'category': 'Authentication',
                'factor': 'DKIM signature verification failed',
                'severity': 'critical',
            })
        
        sender = header_analysis.get('sender_info', {})
        if not sender.get('domains_match'):
            risk_factors['high_risk_factors'].append({
                'category': 'Sender Verification',
                'factor': 'Return-Path domain does not match From domain',
                'severity': 'high',
            })

        # URL/Domain analysis
        url_analysis = analysis_results.get('url_analysis', {})
        
        for domain_analysis in url_analysis.get('domains_analysis', []):
            rep = domain_analysis.get('reputation', {})
            
            if rep.get('has_suspicious_tld'):
                risk_factors['high_risk_factors'].append({
                    'category': 'Domain Analysis',
                    'factor': f'Domain uses suspicious TLD: {rep.get("domain")}',
                    'severity': 'high',
                })
            
            if rep.get('is_shortener'):
                risk_factors['high_risk_factors'].append({
                    'category': 'Domain Analysis',
                    'factor': f'URL shortener detected: {rep.get("domain")}',
                    'severity': 'high',
                })
            
            patterns = domain_analysis.get('patterns', {})
            if patterns.get('suspicious_patterns'):
                risk_factors['medium_risk_factors'].append({
                    'category': 'URL Pattern',
                    'factor': f'Suspicious URL patterns: {", ".join(patterns.get("suspicious_patterns", []))}',
                    'severity': 'medium',
                })

        shortened = url_analysis.get('shortened_urls', {})
        if shortened.get('detected_shortened_urls'):
            risk_factors['high_risk_factors'].append({
                'category': 'Domain Analysis',
                'factor': f'Shortened URLs found: {len(shortened.get("detected_shortened_urls", []))} URL(s)',
                'severity': 'high',
            })

        # Content analysis
        content_analysis = analysis_results.get('content_analysis', {})
        
        urgency = content_analysis.get('urgency_analysis', {})
        keyword_count = urgency.get('keyword_count', 0)
        if keyword_count >= 3:
            risk_factors['high_risk_factors'].append({
                'category': 'Content Analysis',
                'factor': f'Excessive urgency language detected ({keyword_count} keywords)',
                'severity': 'high',
            })
        elif keyword_count > 0:
            risk_factors['medium_risk_factors'].append({
                'category': 'Content Analysis',
                'factor': f'Urgency language detected ({keyword_count} keywords)',
                'severity': 'medium',
            })

        financial = content_analysis.get('financial_analysis', {})
        if financial.get('has_suspicious_requests'):
            risk_factors['critical_factors'].append({
                'category': 'Content Analysis',
                'factor': f'Suspicious financial requests: {", ".join(financial.get("suspicious_requests_found", []))}',
                'severity': 'critical',
            })

        login = content_analysis.get('login_prompts', {})
        if login.get('has_login_prompt'):
            risk_factors['critical_factors'].append({
                'category': 'Credential Harvesting',
                'factor': 'Login prompt detected in email content',
                'severity': 'critical',
            })

        impersonation = content_analysis.get('brand_impersonation', {})
        impersonation_count = impersonation.get('brand_count', 0)
        if impersonation_count and impersonation_count > 1:
            risk_factors['high_risk_factors'].append({
                'category': 'Brand Impersonation',
                'factor': f'Multiple brand impersonations detected: {", ".join(impersonation.get("impersonated_brands", []))}',
                'severity': 'high',
            })

        grammar = content_analysis.get('grammar_spelling', {})
        if grammar.get('suspicious_grammar'):
            risk_factors['medium_risk_factors'].append({
                'category': 'Content Quality',
                'factor': f'Poor grammar/spelling detected ({grammar.get("spelling_error_count")} errors)',
                'severity': 'medium',
            })

        html = content_analysis.get('html_markers', {})
        if html.get('risk_count', 0) >= 3:
            risk_factors['critical_factors'].append({
                'category': 'HTML/Script Analysis',
                'factor': 'Multiple HTML phishing techniques detected',
                'severity': 'critical',
            })

        return risk_factors

    def generate_risk_summary(self, score: float, risk_factors: Dict, 
                            analysis_results: Dict) -> Dict:
        """
        Generate comprehensive risk summary.
        
        Args:
            score: Overall risk score
            risk_factors: Dictionary of identified risk factors
            analysis_results: Complete analysis results
        
        Returns:
            Comprehensive risk summary
        """
        classification = self.classify_risk(score)
        
        total_factors = (
            len(risk_factors.get('critical_factors', [])) +
            len(risk_factors.get('high_risk_factors', [])) +
            len(risk_factors.get('medium_risk_factors', [])) +
            len(risk_factors.get('low_risk_factors', []))
        )
        
        summary = {
            'risk_score': score,
            'classification': classification.value,
            'total_risk_factors': total_factors,
            'critical_factors_count': len(risk_factors.get('critical_factors', [])),
            'high_risk_factors_count': len(risk_factors.get('high_risk_factors', [])),
            'medium_risk_factors_count': len(risk_factors.get('medium_risk_factors', [])),
            'recommendation': self._get_recommendation(classification),
            'confidence': self._calculate_confidence(score, total_factors),
        }
        
        return summary

    def _get_recommendation(self, classification: RiskLevel) -> str:
        """Get recommendation text based on classification."""
        recommendations = {
            RiskLevel.SAFE: 'This email appears to be legitimate. Standard email handling is appropriate.',
            RiskLevel.SUSPICIOUS: 'Exercise caution with this email. Verify sender identity through independent means before taking action or providing information.',
            RiskLevel.PHISHING: 'ALERT: This email is likely a phishing attempt. Do NOT click links, download attachments, or provide personal information. Report to IT/Security.',
        }
        return recommendations.get(classification, 'Review the risk factors above.')

    def _calculate_confidence(self, score: float, factor_count: int) -> str:
        """
        Calculate confidence in the risk assessment.
        
        Args:
            score: Risk score
            factor_count: Number of identified risk factors
        
        Returns:
            Confidence level description
        """
        # Higher confidence with more factors
        if factor_count >= 5:
            confidence_level = 0.95
        elif factor_count >= 3:
            confidence_level = 0.85
        elif factor_count >= 1:
            confidence_level = 0.70
        else:
            confidence_level = 0.60
        
        confidence_pct = int(confidence_level * 100)
        return f'{confidence_pct}%'

    def calculate_comprehensive_risk(self, analysis_results: Dict) -> Dict:
        """
        Calculate comprehensive risk assessment.
        
        Args:
            analysis_results: Complete analysis results from all modules
        
        Returns:
            Comprehensive risk assessment report
        """
        # Calculate weighted score
        score_result = self.calculate_weighted_score(analysis_results)
        final_score = score_result['weighted_score']
        
        # Identify risk factors
        risk_factors = self.identify_risk_factors(analysis_results)
        
        # Generate summary
        summary = self.generate_risk_summary(final_score, risk_factors, analysis_results)
        
        return {
            'overall_risk_score': final_score,
            'component_scores': score_result['component_scores'],
            'weight_distribution': score_result['weight_distribution'],
            'classification': summary['classification'],
            'risk_factors': risk_factors,
            'summary': summary,
        }
