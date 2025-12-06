"""
Report Generator for Security Scans
Generates PDF, HTML, and text reports
"""

import os
import json
from datetime import datetime
from typing import List, Dict, Any, Optional

from .vulnerability import VulnerabilityTracker, Vulnerability
from .owasp import OWASPMapping


class ReportGenerator:
    """Generate comprehensive security reports"""
    
    def __init__(self, tracker: VulnerabilityTracker):
        self.tracker = tracker
    
    def generate_text_report(self) -> str:
        """Generate a text-based report"""
        return self.tracker.get_formatted_report()
    
    def generate_json_report(self) -> str:
        """Generate a JSON report"""
        return self.tracker.to_json()
    
    def generate_html_report(self) -> str:
        """Generate an HTML report"""
        summary = self.tracker.get_summary()
        
        html = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Security Scan Report</title>
    <style>
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            margin: 0;
            padding: 20px;
            background-color: #f5f5f5;
        }
        .container {
            max-width: 1200px;
            margin: 0 auto;
            background: white;
            padding: 30px;
            border-radius: 10px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
        }
        h1 {
            color: #333;
            border-bottom: 3px solid #e74c3c;
            padding-bottom: 10px;
        }
        h2 {
            color: #2c3e50;
            margin-top: 30px;
        }
        .summary-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin: 20px 0;
        }
        .summary-card {
            background: #f8f9fa;
            padding: 20px;
            border-radius: 8px;
            text-align: center;
        }
        .summary-card h3 {
            margin: 0;
            font-size: 2em;
        }
        .summary-card p {
            margin: 5px 0 0;
            color: #666;
        }
        .severity-critical { color: #c0392b; }
        .severity-high { color: #e67e22; }
        .severity-medium { color: #f39c12; }
        .severity-low { color: #27ae60; }
        .severity-info { color: #3498db; }
        .vulnerability {
            background: #fff;
            border: 1px solid #ddd;
            border-left: 4px solid #e74c3c;
            padding: 15px;
            margin: 15px 0;
            border-radius: 4px;
        }
        .vulnerability.high { border-left-color: #e67e22; }
        .vulnerability.medium { border-left-color: #f39c12; }
        .vulnerability.low { border-left-color: #27ae60; }
        .vulnerability h4 {
            margin: 0 0 10px;
        }
        .vulnerability .details {
            display: grid;
            grid-template-columns: 120px 1fr;
            gap: 5px;
            font-size: 0.9em;
        }
        .vulnerability .label {
            font-weight: bold;
            color: #666;
        }
        .code {
            background: #f4f4f4;
            padding: 5px 10px;
            border-radius: 4px;
            font-family: monospace;
            word-break: break-all;
        }
        .owasp-tag {
            display: inline-block;
            background: #3498db;
            color: white;
            padding: 2px 8px;
            border-radius: 4px;
            font-size: 0.8em;
            margin-top: 10px;
        }
        table {
            width: 100%;
            border-collapse: collapse;
            margin: 20px 0;
        }
        th, td {
            padding: 12px;
            text-align: left;
            border-bottom: 1px solid #ddd;
        }
        th {
            background: #f8f9fa;
        }
        .footer {
            margin-top: 40px;
            padding-top: 20px;
            border-top: 1px solid #ddd;
            text-align: center;
            color: #666;
            font-size: 0.9em;
        }
    </style>
</head>
<body>
    <div class="container">
        <h1>🔒 Security Scan Report</h1>
        
        <div class="meta">
            <p><strong>Target:</strong> {target}</p>
            <p><strong>Scan Date:</strong> {scan_date}</p>
            <p><strong>Duration:</strong> {duration}</p>
        </div>
        
        <h2>📊 Summary</h2>
        <div class="summary-grid">
            <div class="summary-card">
                <h3 class="severity-critical">{critical}</h3>
                <p>Critical</p>
            </div>
            <div class="summary-card">
                <h3 class="severity-high">{high}</h3>
                <p>High</p>
            </div>
            <div class="summary-card">
                <h3 class="severity-medium">{medium}</h3>
                <p>Medium</p>
            </div>
            <div class="summary-card">
                <h3 class="severity-low">{low}</h3>
                <p>Low</p>
            </div>
            <div class="summary-card">
                <h3>{total}</h3>
                <p>Total</p>
            </div>
        </div>
        
        <h2>📈 Statistics</h2>
        <table>
            <tr><th>Metric</th><th>Value</th></tr>
            <tr><td>Pages Scanned</td><td>{pages}</td></tr>
            <tr><td>Forms Tested</td><td>{forms}</td></tr>
            <tr><td>Payloads Sent</td><td>{payloads}</td></tr>
            <tr><td>Successful Attacks</td><td>{attacks}</td></tr>
        </table>
        
        <h2>🔍 Vulnerabilities</h2>
        {vulnerabilities_html}
        
        <div class="footer">
            <p>Generated by Security Scanner | {timestamp}</p>
        </div>
    </div>
</body>
</html>"""
        
        # Generate vulnerabilities HTML
        vulns_html = ""
        for vuln in self.tracker.vulnerabilities:
            severity_class = vuln.severity.lower()
            vulns_html += f"""
        <div class="vulnerability {severity_class}">
            <h4>[{vuln.severity}] {vuln.vuln_type}</h4>
            <div class="details">
                <span class="label">URL:</span>
                <span>{self._escape_html(vuln.url)}</span>
                
                <span class="label">Parameter:</span>
                <span>{self._escape_html(vuln.parameter)}</span>
                
                <span class="label">Payload:</span>
                <span class="code">{self._escape_html(vuln.payload[:100] if vuln.payload else 'N/A')}</span>
                
                <span class="label">Evidence:</span>
                <span>{self._escape_html(vuln.evidence[:200] if vuln.evidence else 'N/A')}</span>
                
                <span class="label">Recommendation:</span>
                <span>{self._escape_html(vuln.recommendation)}</span>
            </div>
            <span class="owasp-tag">{vuln.owasp_category}</span>
        </div>
"""
        
        if not vulns_html:
            vulns_html = "<p>No vulnerabilities found.</p>"
        
        # Calculate duration
        duration = "N/A"
        if self.tracker.scan_start_time and self.tracker.scan_end_time:
            try:
                start = datetime.fromisoformat(self.tracker.scan_start_time)
                end = datetime.fromisoformat(self.tracker.scan_end_time)
                delta = end - start
                duration = str(delta)
            except:
                pass
        
        # Fill in template
        html = html.format(
            target=self._escape_html(summary.get('target_url', 'Unknown')),
            scan_date=self.tracker.scan_start_time or 'Unknown',
            duration=duration,
            critical=summary['severity_breakdown']['Critical'],
            high=summary['severity_breakdown']['High'],
            medium=summary['severity_breakdown']['Medium'],
            low=summary['severity_breakdown']['Low'],
            total=summary['total_vulnerabilities'],
            pages=summary['pages_scanned'],
            forms=summary['forms_tested'],
            payloads=summary['payloads_sent'],
            attacks=summary['successful_attacks'],
            vulnerabilities_html=vulns_html,
            timestamp=datetime.now().isoformat()
        )
        
        return html
    
    def generate_markdown_report(self) -> str:
        """Generate a Markdown report"""
        summary = self.tracker.get_summary()
        
        md = []
        md.append("# 🔒 Security Scan Report\n")
        md.append(f"**Target:** {summary.get('target_url', 'Unknown')}")
        md.append(f"**Scan Date:** {self.tracker.scan_start_time or 'Unknown'}")
        md.append("")
        
        md.append("## 📊 Summary\n")
        md.append("| Severity | Count |")
        md.append("|----------|-------|")
        for sev, count in summary['severity_breakdown'].items():
            md.append(f"| {sev} | {count} |")
        md.append(f"| **Total** | **{summary['total_vulnerabilities']}** |")
        md.append("")
        
        md.append("## 📈 Statistics\n")
        md.append(f"- Pages Scanned: {summary['pages_scanned']}")
        md.append(f"- Forms Tested: {summary['forms_tested']}")
        md.append(f"- Payloads Sent: {summary['payloads_sent']}")
        md.append(f"- Successful Attacks: {summary['successful_attacks']}")
        md.append("")
        
        if self.tracker.vulnerabilities:
            md.append("## 🔍 Vulnerabilities\n")
            for i, vuln in enumerate(self.tracker.vulnerabilities, 1):
                md.append(f"### [{vuln.severity}] {vuln.vuln_type}\n")
                md.append(f"- **URL:** {vuln.url}")
                md.append(f"- **Parameter:** {vuln.parameter}")
                md.append(f"- **OWASP:** {vuln.owasp_category}")
                md.append(f"- **Confirmed:** {'Yes' if vuln.confirmed else 'No'}")
                if vuln.payload:
                    md.append(f"- **Payload:** `{vuln.payload[:80]}...`")
                if vuln.evidence:
                    md.append(f"- **Evidence:** {vuln.evidence[:150]}...")
                md.append(f"- **Recommendation:** {vuln.recommendation}")
                md.append("")
        
        md.append("---")
        md.append(f"*Generated: {datetime.now().isoformat()}*")
        
        return "\n".join(md)
    
    def save_report(self, filepath: str, format: str = "txt") -> str:
        """Save report to file"""
        if format == "json":
            content = self.generate_json_report()
            if not filepath.endswith('.json'):
                filepath += '.json'
        elif format == "html":
            content = self.generate_html_report()
            if not filepath.endswith('.html'):
                filepath += '.html'
        elif format == "md" or format == "markdown":
            content = self.generate_markdown_report()
            if not filepath.endswith('.md'):
                filepath += '.md'
        else:
            content = self.generate_text_report()
            if not filepath.endswith('.txt'):
                filepath += '.txt'
        
        # Create directory if needed
        os.makedirs(os.path.dirname(filepath) if os.path.dirname(filepath) else '.', exist_ok=True)
        
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(content)
        
        return filepath
    
    def save_all_formats(self, base_filepath: str) -> Dict[str, str]:
        """Save report in all formats"""
        paths = {}
        for fmt in ['txt', 'json', 'html', 'md']:
            path = self.save_report(base_filepath, fmt)
            paths[fmt] = path
        return paths
    
    def _escape_html(self, text: str) -> str:
        """Escape HTML special characters"""
        if not text:
            return ""
        return (str(text)
                .replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace('"', "&quot;")
                .replace("'", "&#39;"))
