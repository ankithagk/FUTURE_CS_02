"""
Awareness & Education Module
Provides business-friendly explanations of phishing techniques and prevention guidelines.
"""

from typing import Dict, List


class PhishingAwarenessModule:
    """Provides awareness and education about phishing techniques."""

    def __init__(self):
        self.phishing_techniques = {
            'spear_phishing': {
                'name': 'Spear Phishing',
                'description': 'Targeted phishing emails sent to specific individuals or organizations, often using personal information to appear legitimate.',
                'indicators': [
                    'Email personalized with your name or job title',
                    'References to your company or recent activities',
                    'Specific mentions of colleagues or managers',
                    'Tailored urgency related to your work',
                ],
                'prevention': [
                    'Verify sender identity through official channels',
                    'Be suspicious of unexpected urgent requests',
                    'Don\'t share company details on social media',
                    'Use strong, unique passwords',
                    'Enable multi-factor authentication',
                ],
            },
            'credential_harvesting': {
                'name': 'Credential Harvesting',
                'description': 'Phishing attempts designed to steal login credentials by directing users to fake login pages.',
                'indicators': [
                    'Requests to "verify your account"',
                    'Links asking you to update your password',
                    'Forms inside the email asking for login details',
                    'Sessions that appear to have "expired"',
                    'Unusual login from a new location (fake)',
                ],
                'prevention': [
                    'Never enter credentials via email links',
                    'Type the website address directly in your browser',
                    'Check the URL bar before entering credentials',
                    'Look for HTTPS and lock icon in browser',
                    'Legitimate companies won\'t ask for passwords via email',
                ],
            },
            'malware_delivery': {
                'name': 'Malware Delivery',
                'description': 'Email attachments or links designed to download malicious software onto your computer.',
                'indicators': [
                    'Executable file attachments (.exe, .zip, .bat)',
                    'Macro-enabled documents (.docm, .xlsm)',
                    'Urgent requests to open attachments',
                    'Suspicious file names like "Resume.exe"',
                    'Unknown or unexpected attachments',
                ],
                'prevention': [
                    'Be cautious with unexpected attachments',
                    'Verify sender before opening attachments',
                    'Use antivirus and anti-malware software',
                    'Keep software and operating system updated',
                    'Disable macros in documents by default',
                    'Use email security tools that scan attachments',
                ],
            },
            'business_email_compromise': {
                'name': 'Business Email Compromise (BEC)',
                'description': 'Compromise of legitimate business email addresses to conduct fraud, often impersonating executives.',
                'indicators': [
                    'Email from executive requesting urgent fund transfer',
                    'Subtle spelling changes in company domain',
                    'Unusual payment requests',
                    'Requests to bypass normal approval processes',
                    'Urgency and confidentiality emphasis',
                ],
                'prevention': [
                    'Verify urgent payment requests through alternative channels',
                    'Always confirm with the requester before transfers',
                    'Implement approval workflows for large transactions',
                    'Train employees on BEC tactics',
                    'Restrict ACH and wire transfer permissions',
                    'Use email authentication (SPF, DKIM, DMARC)',
                ],
            },
            'brand_impersonation': {
                'name': 'Brand Impersonation',
                'description': 'Phishing attacks pretending to be from trusted brands like PayPal, Amazon, Apple, or Banks.',
                'indicators': [
                    'Generic greetings ("Dear Customer")',
                    'Misspelled brand names or URLs',
                    'Pressure to act immediately',
                    'Requests for account verification',
                    'Account suspension or unusual activity warnings',
                ],
                'prevention': [
                    'Recognize official brand logos and colors',
                    'Check sender email address carefully',
                    'Verify suspicious emails with the company directly',
                    'Look up phone numbers independently',
                    'Never click links in suspicious emails',
                    'Go directly to the official website',
                ],
            },
            'url_manipulation': {
                'name': 'URL Manipulation & Typosquatting',
                'description': 'Using fake URLs that look similar to legitimate ones, or hiding real URLs behind misleading link text.',
                'indicators': [
                    'URLs with slight spelling errors (gogle.com instead of google.com)',
                    'Long, complicated URLs with multiple redirects',
                    'Link text that doesn\'t match the actual URL',
                    'Number/letter substitution (0 for O, 1 for l)',
                    'Unusual domain extensions (.tk, .ml)',
                ],
                'prevention': [
                    'Hover over links to see actual URL (don\'t click)',
                    'Type trusted website addresses directly',
                    'Bookmark important websites',
                    'Be skeptical of unfamiliar domains',
                    'Use URL inspection tools',
                    'Check for HTTPS and valid certificates',
                ],
            },
            'data_harvesting': {
                'name': 'Data Harvesting & Information Gathering',
                'description': 'Collecting personal or business information to build more convincing future attacks.',
                'indicators': [
                    'Requests for personal information (SSN, DOB)',
                    'Questions about company structure',
                    'Survey-style attacks',
                    'Requests for employee directory information',
                    'Seemingly innocent information requests',
                ],
                'prevention': [
                    'Don\'t share personal information via email',
                    'Be cautious with survey requests',
                    'Limit information on social media',
                    'Use privacy settings on social accounts',
                    'Train employees about social engineering',
                    'Restrict access to employee directories',
                ],
            },
        }

        self.best_practices = [
            {
                'title': '1. Verify Sender Identity',
                'description': 'Always verify the sender\'s email address and identity before responding to requests or clicking links.',
                'tips': [
                    'Check the full email address, not just the display name',
                    'Look for unusual domains or misspellings',
                    'Contact the sender through known channels if suspicious',
                    'Use your phone to call the person (don\'t use numbers from email)',
                ]
            },
            {
                'title': '2. Check URLs Before Clicking',
                'description': 'Dangerous links hide the true destination. Always verify URLs before clicking.',
                'tips': [
                    'Hover over links to see the actual URL',
                    'Never click links from unexpected emails',
                    'Type URLs directly into your browser',
                    'Use URL shortener expansion tools if needed',
                    'Be suspicious of unusual domain names',
                ]
            },
            {
                'title': '3. Never Share Sensitive Information via Email',
                'description': 'Legitimate organizations will never ask for passwords, credit cards, or personal information via email.',
                'tips': [
                    'Never provide passwords via email or links',
                    'Don\'t share credit card or banking information',
                    'Don\'t provide SSN or date of birth via email',
                    'Use official websites for sensitive transactions',
                    'Call the organization directly to verify requests',
                ]
            },
            {
                'title': '4. Be Suspicious of Urgency',
                'description': 'Phishing emails often create artificial urgency to make you act without thinking.',
                'tips': [
                    'Take time to verify urgent requests',
                    'Be skeptical of "act now" messages',
                    'Don\'t let urgency override security practices',
                    'Legitimate companies allow time for verification',
                    'Trust your instincts if something feels off',
                ]
            },
            {
                'title': '5. Examine Attachments Carefully',
                'description': 'Malicious attachments can install malware or ransomware on your computer.',
                'tips': [
                    'Be suspicious of unexpected attachments',
                    'Verify sender before opening attachments',
                    'Check file extensions (.exe, .zip are risky)',
                    'Scan attachments with antivirus before opening',
                    'Use cloud-based preview when available',
                ]
            },
            {
                'title': '6. Keep Software Updated',
                'description': 'Security updates patch vulnerabilities that attackers exploit.',
                'tips': [
                    'Update your operating system regularly',
                    'Keep browsers and plugins current',
                    'Update antivirus and security software',
                    'Enable automatic updates when possible',
                    'Apply patches promptly, especially critical ones',
                ]
            },
            {
                'title': '7. Use Strong Authentication',
                'description': 'Multi-factor authentication adds an extra layer of security beyond passwords.',
                'tips': [
                    'Enable two-factor authentication (2FA) on important accounts',
                    'Use authenticator apps (more secure than SMS)',
                    'Use long, complex passwords with mixed characters',
                    'Never reuse passwords across different accounts',
                    'Use a password manager to track credentials securely',
                ]
            },
            {
                'title': '8. Report Suspicious Emails',
                'description': 'Help your organization by reporting phishing attempts to security/IT teams.',
                'tips': [
                    'Don\'t delete suspected phishing emails',
                    'Report to your IT/Security team immediately',
                    'Provide context about suspicious elements',
                    'Don\'t forward to others without security review',
                    'Use your organization\'s reporting procedures',
                ]
            },
        ]

        self.red_flags = [
            'Generic greetings ("Dear Customer", "Dear User")',
            'Misspelled words or poor grammar',
            'Suspicious sender email addresses',
            'Urgent or threatening language',
            'Requests for passwords or personal information',
            'Links that don\'t match the link text',
            'Unexpected attachments',
            'Requests to disable security features',
            'Offers that seem too good to be true',
            'Requests to reply with sensitive information',
        ]

    def explain_technique(self, technique_key: str) -> Dict:
        """
        Provide detailed explanation of a phishing technique.
        
        Args:
            technique_key: Key of the technique to explain
        
        Returns:
            Detailed explanation of the technique
        """
        if technique_key not in self.phishing_techniques:
            return {
                'error': f'Unknown technique: {technique_key}',
                'available_techniques': list(self.phishing_techniques.keys())
            }
        
        technique = self.phishing_techniques[technique_key]
        return {
            'technique': technique['name'],
            'description': technique['description'],
            'how_to_recognize': technique['indicators'],
            'how_to_protect': technique['prevention'],
        }

    def get_all_techniques_overview(self) -> List[Dict]:
        """
        Get overview of all phishing techniques.
        
        Returns:
            List of all phishing techniques with brief descriptions
        """
        overview = []
        for key, technique in self.phishing_techniques.items():
            overview.append({
                'id': key,
                'name': technique['name'],
                'description': technique['description'],
                'indicator_count': len(technique['indicators']),
                'prevention_tips': len(technique['prevention']),
            })
        return overview

    def get_best_practices(self) -> List[Dict]:
        """
        Get best practices for email security.
        
        Returns:
            List of security best practices
        """
        return self.best_practices

    def get_red_flags(self) -> List[str]:
        """
        Get list of common phishing red flags.
        
        Returns:
            List of red flag indicators
        """
        return self.red_flags

    def generate_awareness_report(self, detected_techniques: List[str]) -> Dict:
        """
        Generate awareness report for detected phishing techniques.
        
        Args:
            detected_techniques: List of technique keys detected in the email
        
        Returns:
            Comprehensive awareness report
        """
        report = {
            'title': 'Phishing Awareness Report',
            'detected_techniques': [],
            'relevant_prevention': [],
            'action_summary': self._get_action_summary(detected_techniques),
        }
        
        for technique_key in detected_techniques:
            if technique_key in self.phishing_techniques:
                technique = self.phishing_techniques[technique_key]
                report['detected_techniques'].append({
                    'name': technique['name'],
                    'description': technique['description'],
                    'indicators_found': technique['indicators'],
                    'prevention_steps': technique['prevention'],
                })
        
        # Aggregate relevant prevention tips
        all_prevention = set()
        for technique_key in detected_techniques:
            if technique_key in self.phishing_techniques:
                prevention_tips = self.phishing_techniques[technique_key]['prevention']
                all_prevention.update(prevention_tips)
        
        report['relevant_prevention'] = list(all_prevention)
        
        return report

    def _get_action_summary(self, detected_techniques: List[str]) -> Dict:
        """
        Get recommended actions based on detected techniques.
        
        Args:
            detected_techniques: List of detected technique keys
        
        Returns:
            Action summary and recommendations
        """
        actions = {
            'immediate_actions': [],
            'follow_up_actions': [],
            'reporting_suggestion': 'Report this email to your IT/Security team with full headers'
        }
        
        has_credential_threat = 'credential_harvesting' in detected_techniques
        has_malware_threat = 'malware_delivery' in detected_techniques
        has_financial_threat = 'business_email_compromise' in detected_techniques
        
        if has_credential_threat or has_malware_threat:
            actions['immediate_actions'].append('Do NOT click any links in this email')
            actions['immediate_actions'].append('Do NOT open any attachments')
            actions['immediate_actions'].append('Do NOT reply with any information')
        
        if has_credential_threat:
            actions['immediate_actions'].append('If you clicked a link, change your password immediately')
            actions['follow_up_actions'].append('Monitor your accounts for suspicious activity')
        
        if has_malware_threat:
            actions['immediate_actions'].append('Scan your computer with antivirus software')
            actions['follow_up_actions'].append('Check for unauthorized changes to your system')
        
        if has_financial_threat:
            actions['immediate_actions'].append('Verify any large transaction requests through alternative channels')
            actions['immediate_actions'].append('Do not process wire transfers or payments requested in this email')
            actions['follow_up_actions'].append('Review recent financial transactions')
        
        return actions

    def create_user_friendly_summary(self, risk_classification: str, 
                                   detected_keywords: List[str]) -> str:
        """
        Create a simple, user-friendly summary of phishing risks.
        
        Args:
            risk_classification: Risk level (Safe, Suspicious, Phishing)
            detected_keywords: Keywords detected in email
        
        Returns:
            User-friendly text summary
        """
        summaries = {
            'Safe': '''
This email appears SAFE. 

The email has passed our security checks and shows no major phishing indicators.
However, always use good judgment and verify unexpected requests.

Remember: Be cautious with any email asking for sensitive information.
            ''',
            'Suspicious': '''
This email is SUSPICIOUS - Use Caution!

Our security analysis found several concerning elements that warrant further investigation.
Before taking any action:

  ✓ Verify the sender\'s identity through official channels
  ✓ Do NOT click links - type the URL directly in your browser instead
  ✓ Do NOT open attachments if you\'re unsure
  ✓ Do NOT provide any personal or financial information

If this email is from a known organization, contact them directly using
a phone number or website you find independently (not from the email).
            ''',
            'Phishing': '''
⚠️  WARNING: PHISHING EMAIL DETECTED ⚠️

This email has been flagged as a likely phishing attempt.
DO NOT interact with this email.

IMMEDIATE ACTIONS:
  ✗ Do NOT click ANY links in this email
  ✗ Do NOT open ANY attachments  
  ✗ Do NOT reply to this email
  ✗ Do NOT provide any personal, financial, or password information

NEXT STEPS:
  → Report this email to your IT/Security team immediately
  → Delete this email
  → If you've already clicked a link, change your password now
  → Monitor your accounts for suspicious activity

Remember: Legitimate companies will never ask for passwords, 
credit card numbers, or personal information via email.
            '''
        }
        
        summary = summaries.get(risk_classification, summaries['Safe'])
        
        if detected_keywords:
            summary += f'\n\nDetected Warning Signs:\n'
            for keyword in detected_keywords[:5]:  # Show top 5
                summary += f'  • {keyword}\n'
        
        return summary
