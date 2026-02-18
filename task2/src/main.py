"""
Main Entry Point for Phishing Email Detection System
Analyzes email samples and generates detection reports.
"""

import os
import json
import glob
from datetime import datetime
from pathlib import Path
from typing import Dict, List

# Import the detection system
from phishing_detector import PhishingDetectionSystem


def load_email_samples(sample_dir: str) -> Dict[str, str]:
    """Load all email samples from directory."""
    emails = {}
    
    for email_file in glob.glob(os.path.join(sample_dir, '*.txt')):
        try:
            with open(email_file, 'r', encoding='utf-8') as f:
                emails[os.path.basename(email_file)] = f.read()
        except Exception as e:
            print(f"[!] Error loading {email_file}: {e}")
    
    return emails


def analyze_samples_and_generate_report():
    """Main function to analyze samples and generate reports."""
    
    # Initialize detector
    detector = PhishingDetectionSystem()
    
    # Define paths
    project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    sample_dir = os.path.join(project_root, 'data', 'sample_emails')
    output_dir = os.path.join(project_root, 'output', 'reports')
    
    # Create output directory if it doesn't exist
    os.makedirs(output_dir, exist_ok=True)
    
    print("\n" + "=" * 70)
    print("PHISHING EMAIL DETECTION & AWARENESS SYSTEM")
    print("=" * 70 + "\n")
    
    # Load sample emails
    print(f"[*] Loading email samples from {sample_dir}...")
    emails = load_email_samples(sample_dir)
    
    if not emails:
        print("[!] No email samples found!")
        return
    
    print(f"[*] Found {len(emails)} email samples\n")
    
    # Analyze each email
    all_reports = []
    summary_stats = {
        'total_emails': len(emails),
        'phishing': 0,
        'suspicious': 0,
        'safe': 0,
        'errors': 0,
    }
    
    for email_name, email_content in sorted(emails.items()):
        print(f"\n[*] Analyzing: {email_name}")
        print("-" * 50)
        
        try:
            # Analyze email
            report = detector.analyze_email(email_content)
            all_reports.append({
                'filename': email_name,
                'report': report
            })
            
            # Extract key information
            classification = report.get('risk_assessment', {}).get('classification', 'Unknown')
            risk_score = report.get('risk_assessment', {}).get('overall_risk_score', 0)
            
            # Update summary
            if classification == 'Phishing':
                summary_stats['phishing'] += 1
            elif classification == 'Suspicious':
                summary_stats['suspicious'] += 1
            elif classification == 'Safe':
                summary_stats['safe'] += 1
            
            # Print quick summary
            print(f"Classification: {classification}")
            print(f"Risk Score: {risk_score:.2%}")
            print(f"From: {report['email_preview']['from']}")
            
            # Show critical factors
            critical_factors = report.get('risk_assessment', {}).get('risk_factors', {}).get('critical_factors', [])
            if critical_factors:
                print(f"\n[!] CRITICAL FACTORS DETECTED:")
                for factor in critical_factors:
                    print(f"     - {factor['factor']}")
            
        except Exception as e:
            print(f"[!] Error analyzing {email_name}: {str(e)}")
            summary_stats['errors'] += 1
    
    # Generate comprehensive report
    print("\n\n" + "=" * 70)
    print("GENERATING COMPREHENSIVE REPORTS")
    print("=" * 70 + "\n")
    
    # 1. Individual Email Reports (JSON)
    print("[*] Generating individual email reports...")
    for item in all_reports:
        email_name = item['filename'].replace('.txt', '')
        report_file = os.path.join(output_dir, f"{email_name}_report.json")
        
        with open(report_file, 'w', encoding='utf-8') as f:
            json.dump(item['report'], f, indent=2)
        
        print(f"     ✓ {email_name}_report.json")
    
    # 2. Summary Statistics Report
    print("\n[*] Generating summary statistics...")
    stats_report = {
        'analysis_date': datetime.now().isoformat(),
        'summary': summary_stats,
        'average_risk_score': sum([
            report['report']['risk_assessment']['overall_risk_score']
            for report in all_reports
            if 'error' not in report['report']
        ]) / len([r for r in all_reports if 'error' not in r['report']]),
        'classification_breakdown': {
            'phishing': summary_stats['phishing'],
            'suspicious': summary_stats['suspicious'],
            'safe': summary_stats['safe'],
        }
    }
    
    stats_file = os.path.join(output_dir, 'summary_statistics.json')
    with open(stats_file, 'w', encoding='utf-8') as f:
        json.dump(stats_report, f, indent=2)
    print(f"     ✓ summary_statistics.json")
    
    # 3. Detailed Text Report
    print("\n[*] Generating detailed text report...")
    detailed_report = generate_detailed_report(all_reports, summary_stats)
    
    report_file = os.path.join(output_dir, 'PHISHING_DETECTION_REPORT.txt')
    with open(report_file, 'w', encoding='utf-8') as f:
        f.write(detailed_report)
    print(f"     ✓ PHISHING_DETECTION_REPORT.txt")
    
    # 4. HTML Report for better visualization
    print("\n[*] Generating HTML visualization...")
    html_report = generate_html_report(all_reports, summary_stats)
    
    html_file = os.path.join(output_dir, 'report.html')
    with open(html_file, 'w', encoding='utf-8') as f:
        f.write(html_report)
    print(f"     ✓ report.html")
    
    # Print summary
    print("\n" + "=" * 70)
    print("ANALYSIS SUMMARY")
    print("=" * 70)
    print(f"\nTotal Emails Analyzed: {summary_stats['total_emails']}")
    print(f"  🚨 Phishing: {summary_stats['phishing']}")
    print(f"  ⚠️  Suspicious: {summary_stats['suspicious']}")
    print(f"  ✅ Safe: {summary_stats['safe']}")
    print(f"  ❌ Errors: {summary_stats['errors']}")
    print(f"\nReports saved to: {output_dir}")
    print("\nKey files generated:")
    print(f"  - Individual reports (JSON format)")
    print(f"  - summary_statistics.json")
    print(f"  - PHISHING_DETECTION_REPORT.txt")
    print(f"  - report.html (open in browser)")
    
    return all_reports, summary_stats


def generate_detailed_report(all_reports, summary_stats):
    """Generate detailed text report."""
    
    report = []
    report.append("=" * 80)
    report.append("PHISHING EMAIL DETECTION & AWARENESS SYSTEM - DETAILED REPORT")
    report.append("=" * 80)
    report.append(f"\nGenerated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    report.append(f"\nTotal Emails Analyzed: {summary_stats['total_emails']}")
    report.append(f"Phishing: {summary_stats['phishing']} | Suspicious: {summary_stats['suspicious']} | Safe: {summary_stats['safe']}")
    
    report.append("\n" + "-" * 80)
    report.append("EMAIL ANALYSIS DETAILS")
    report.append("-" * 80 + "\n")
    
    for item in all_reports:
        if 'error' in item['report']:
            continue
            
        report_data = item['report']
        filename = item['filename']
        
        report.append(f"\n{'='*80}")
        report.append(f"EMAIL: {filename}")
        report.append(f"{'='*80}")
        
        # Email preview
        preview = report_data.get('email_preview', {})
        report.append(f"\nFrom: {preview.get('from', 'Unknown')}")
        report.append(f"To: {preview.get('to', 'Unknown')}")
        report.append(f"Subject: {preview.get('subject', 'Unknown')}")
        
        # Risk assessment
        risk = report_data.get('risk_assessment', {})
        report.append(f"\nCLASSIFICATION: {risk.get('classification', 'Unknown')}")
        report.append(f"Risk Score: {risk.get('overall_risk_score', 0):.2%}")
        report.append(f"Confidence: {risk.get('summary', {}).get('confidence', 'Unknown')}")
        
        # Component scores
        components = risk.get('component_scores', {})
        report.append(f"\nComponent Scores:")
        report.append(f"  Header Analysis: {components.get('header_score', 0):.2%}")
        report.append(f"  URL/Domain Analysis: {components.get('url_domain_score', 0):.2%}")
        report.append(f"  Content Analysis: {components.get('content_score', 0):.2%}")
        
        # Risk factors
        factors = risk.get('risk_factors', {})
        if factors.get('critical_factors'):
            report.append(f"\n🚨 CRITICAL FACTORS:")
            for factor in factors['critical_factors']:
                report.append(f"  [{factor['category']}] {factor['factor']}")
        
        if factors.get('high_risk_factors'):
            report.append(f"\n⚠️  HIGH RISK FACTORS:")
            for factor in factors['high_risk_factors'][:3]:
                report.append(f"  [{factor['category']}] {factor['factor']}")
        
        # Recommendation
        recommendation = risk.get('summary', {}).get('recommendation', '')
        report.append(f"\nRECOMMENDATION:")
        report.append(f"  {recommendation}")
        
        # User-friendly summary
        summary = report_data.get('user_friendly_summary', '')
        if summary:
            report.append(f"\nUSER-FRIENDLY SUMMARY:")
            for line in summary.split('\n'):
                if line.strip():
                    report.append(f"  {line}")
    
    report.append("\n\n" + "=" * 80)
    report.append("KEY PHISHING INDICATORS")
    report.append("=" * 80 + "\n")
    
    indicators = [
        "1. SPF/DKIM/DMARC Authentication Failures",
        "2. Domain Mismatches (Return-Path vs From)",
        "3. Suspicious URL Patterns (IP addresses, ports, encoding)",
        "4. URL Shorteners Hiding True Destination",
        "5. Urgency Language and Pressure Tactics",
        "6. Login Prompts Requesting Credentials",
        "7. Brand Impersonation",
        "8. Requests for Sensitive Information",
        "9. Poor Grammar and Spelling",
        "10. HTML with Forms or JavaScript",
    ]
    
    for indicator in indicators:
        report.append(f"  • {indicator}")
    
    report.append("\n\n" + "=" * 80)
    report.append("PREVENTION GUIDELINES")
    report.append("=" * 80 + "\n")
    
    guidelines = [
        "✓ Always verify sender identity through independent channels",
        "✓ Never click links from unexpected emails - type URLs directly",
        "✓ Never share passwords, credit cards, or personal info via email",
        "✓ Be suspicious of urgent or threatening language",
        "✓ Check URLs by hovering before clicking",
        "✓ Use multi-factor authentication on important accounts",
        "✓ Keep software and operating systems updated",
        "✓ Use antivirus and email security tools",
        "✓ Train yourself and your team on phishing awareness",
        "✓ Report suspicious emails to your IT/Security team",
    ]
    
    for guideline in guidelines:
        report.append(f"  {guideline}")
    
    return "\n".join(report)


def generate_html_report(all_reports, summary_stats):
    """Generate HTML report for browser viewing."""
    
    html = []
    html.append("""
    <!DOCTYPE html>
    <html>
    <head>
        <meta charset="utf-8">
        <title>Phishing Detection Report</title>
        <style>
            body {
                font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
                margin: 20px;
                background-color: #f5f5f5;
                color: #333;
            }
            .container {
                max-width: 1200px;
                margin: 0 auto;
                background-color: white;
                padding: 30px;
                border-radius: 8px;
                box-shadow: 0 2px 10px rgba(0,0,0,0.1);
            }
            h1 { color: #d32f2f; text-align: center; }
            h2 { color: #1976d2; border-bottom: 3px solid #1976d2; padding-bottom: 10px; }
            .summary {
                display: grid;
                grid-template-columns: repeat(4, 1fr);
                gap: 15px;
                margin: 20px 0;
            }
            .stat-box {
                background-color: #f9f9f9;
                padding: 20px;
                border-radius: 8px;
                text-align: center;
                border-left: 4px solid #1976d2;
            }
            .stat-number { font-size: 32px; font-weight: bold; }
            .stat-label { color: #666; font-size: 14px; }
            .phishing { border-left-color: #d32f2f; }
            .suspicious { border-left-color: #f57c00; }
            .safe { border-left-color: #388e3c; }
            .email-report {
                border: 1px solid #ddd;
                margin: 20px 0;
                border-radius: 8px;
                overflow: hidden;
            }
            .email-header {
                background-color: #f5f5f5;
                padding: 15px;
                border-bottom: 1px solid #ddd;
            }
            .email-content {
                padding: 15px;
            }
            .classification {
                display: inline-block;
                padding: 8px 12px;
                border-radius: 4px;
                font-weight: bold;
                color: white;
                margin-right: 10px;
            }
            .classification.phishing { background-color: #d32f2f; }
            .classification.suspicious { background-color: #f57c00; }
            .classification.safe { background-color: #388e3c; }
            .risk-score {
                font-size: 18px;
                font-weight: bold;
            }
            .critical { color: #d32f2f; }
            .warning { color: #f57c00; }
            .success { color: #388e3c; }
            .factor-list {
                list-style: none;
                padding: 0;
            }
            .factor-list li {
                padding: 8px;
                margin: 5px 0;
                border-left: 3px solid #1976d2;
                padding-left: 10px;
            }
            .critical-factor { border-left-color: #d32f2f; }
            .high-factor { border-left-color: #f57c00; }
            footer {
                text-align: center;
                margin-top: 40px;
                color: #999;
                font-size: 12px;
            }
        </style>
    </head>
    <body>
        <div class="container">
            <h1>🔒 Phishing Email Detection & Awareness Report</h1>
            <p style="text-align: center; color: #666;">Generated: """ + datetime.now().strftime('%Y-%m-%d %H:%M:%S') + """</p>
            
            <h2>Summary Statistics</h2>
            <div class="summary">
                <div class="stat-box">
                    <div class="stat-number">""" + str(summary_stats['total_emails']) + """</div>
                    <div class="stat-label">Total Emails</div>
                </div>
                <div class="stat-box phishing">
                    <div class="stat-number" style="color: #d32f2f;">""" + str(summary_stats['phishing']) + """</div>
                    <div class="stat-label">Phishing</div>
                </div>
                <div class="stat-box suspicious">
                    <div class="stat-number" style="color: #f57c00;">""" + str(summary_stats['suspicious']) + """</div>
                    <div class="stat-label">Suspicious</div>
                </div>
                <div class="stat-box safe">
                    <div class="stat-number" style="color: #388e3c;">""" + str(summary_stats['safe']) + """</div>
                    <div class="stat-label">Safe</div>
                </div>
            </div>
            
            <h2>Email Analysis Details</h2>
    """)
    
    # Add individual email reports
    for item in all_reports:
        if 'error' in item['report']:
            continue
        
        report_data = item['report']
        risk = report_data.get('risk_assessment', {})
        classification = risk.get('classification', 'Unknown')
        risk_score = risk.get('overall_risk_score', 0)
        
        html.append(f'''
        <div class="email-report">
            <div class="email-header">
                <strong>{item['filename']}</strong><br>
                <small>From: {report_data['email_preview'].get('from', 'Unknown')}</small><br>
                <small>Subject: {report_data['email_preview'].get('subject', 'Unknown')}</small>
            </div>
            <div class="email-content">
                <p>
                    <span class="classification {classification.lower()}">{classification}</span>
                    <span class="risk-score">Risk Score: <span class="{'' if risk_score < 0.3 else 'warning' if risk_score < 0.7 else 'critical'}">{risk_score:.1%}</span></span>
                </p>
        ''')
        
        # Add critical factors
        critical_factors = risk.get('risk_factors', {}).get('critical_factors', [])
        if critical_factors:
            html.append('<p><strong class="critical">🚨 Critical Factors:</strong></p><ul class="factor-list">')
            for factor in critical_factors:
                html.append(f'<li class="critical-factor">[{factor["category"]}] {factor["factor"]}</li>')
            html.append('</ul>')
        
        # Add recommendation
        recommendation = risk.get('summary', {}).get('recommendation', '')
        html.append(f'<p><strong>Recommendation:</strong><br>{recommendation}</p>')
        
        html.append('</div></div>')
    
    html.append('''
            <h2>Phishing Awareness Tips</h2>
            <ul>
                <li>Always verify sender identity through independent channels</li>
                <li>Never click links from unexpected emails - type URLs directly</li>
                <li>Never share passwords, credit cards, or SSN via email</li>
                <li>Be suspicious of urgent or threatening language</li>
                <li>Check URLs by hovering before clicking</li>
                <li>Use multi-factor authentication</li>
                <li>Keep software updated</li>
                <li>Report suspicious emails to your IT team</li>
            </ul>
            
            <footer>
                <p>Phishing Email Detection & Awareness System v1.0</p>
                <p>This system is designed to help identify and raise awareness about phishing attacks.</p>
            </footer>
        </div>
    </body>
    </html>
    ''')
    
    return '\n'.join(html)


if __name__ == '__main__':
    analyze_samples_and_generate_report()
