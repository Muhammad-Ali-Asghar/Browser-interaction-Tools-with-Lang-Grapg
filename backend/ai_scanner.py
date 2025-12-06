"""
AI-Driven Security Scanner
Uses the LLM agent to autonomously scan and test a target for vulnerabilities
"""

import asyncio
import os
import sys
from datetime import datetime
from typing import Dict, Any, Optional
import logging

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from dotenv import load_dotenv
load_dotenv()

from agent import create_browser_agent
from security.vulnerability import VulnerabilityTracker
from security.report_generator import ReportGenerator
from security.security_tools import get_vuln_tracker

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


# AI prompts for different scan phases
SCAN_PROMPTS = {
    "initial_recon": """
Navigate to {target_url} and analyze the page.

1. First, use get_full_page_context to understand what type of page this is
2. Use get_interactive_elements to find all forms and input fields
3. Check security headers using check_security_headers
4. Analyze cookie security using analyze_cookie_security

Report what you find: What type of page is this? What forms/inputs exist? Any security issues with headers or cookies?
""",

    "vulnerability_scan": """
Now perform security testing on the page at {target_url}.

You must test ALL input fields for vulnerabilities. For EACH input field:

1. Start with start_security_scan to initialize tracking
2. Use start_dom_observation before testing (this captures alerts for XSS detection)
3. Get payloads using get_security_payloads for 'xss' and 'sqli'
4. For each input field found:
   a. Fill it with an XSS payload using fill_input
   b. Submit the form (press Enter or click submit button)
   c. Use get_dom_changes to check if any JavaScript alerts were triggered (XSS indicator!)
   d. Check the page content for SQL error messages
   e. If you find a vulnerability, log it using log_vulnerability
5. Stop DOM observation with stop_dom_observation

Be thorough - test EVERY input field you can find. Use multiple payloads.
After testing, use get_vulnerability_report to show what you found.
""",

    "deep_scan": """
Perform a comprehensive security scan on {target_url}.

PHASE 1 - RECONNAISSANCE:
1. Navigate to {target_url}
2. Use get_full_page_context to understand the page
3. Use get_interactive_elements to find ALL forms, inputs, buttons, and links
4. Take note of all links on the page for crawling

PHASE 2 - SECURITY CONFIGURATION:
5. Check security headers using check_security_headers
6. Analyze cookies using analyze_cookie_security
7. Look for sensitive information in page content

PHASE 3 - CRAWL AND DISCOVER:
8. Click on important links (like "Login", "Register", "Admin", "Dashboard")
9. For each new page, use get_interactive_elements to find more forms
10. Go back to the main page after exploring each link

PHASE 4 - VULNERABILITY TESTING:
For EVERY input field found across ALL pages:
11. Start DOM observation with start_dom_observation
12. Get XSS payloads: get_security_payloads with vuln_type='xss'
13. Test each input:
    - Fill with XSS payload like <script>alert('XSS')</script>
    - Submit the form
    - Check get_dom_changes for alerts (if alerts array has items = XSS CONFIRMED!)
14. Get SQLi payloads: get_security_payloads with vuln_type='sqli'  
15. Test each input:
    - Fill with SQLi payload like ' OR '1'='1
    - Submit and check page content for SQL errors
16. Log ALL vulnerabilities found using log_vulnerability

PHASE 5 - DIRECTORY ENUMERATION:
17. Use enumerate_directories to find hidden paths

PHASE 6 - REPORT:
18. Use get_vulnerability_report to show complete findings
19. Summarize: pages visited, forms tested, vulnerabilities by severity

Be THOROUGH - test every input on every page you can access!
""",

    "authenticated_scan": """
Perform an authenticated security scan on {target_url}.

PHASE 1 - AUTHENTICATION:
1. Navigate to {target_url}
2. Look for login forms using get_interactive_elements
3. If login form found with username/password fields:
   - Fill username field with: {username}
   - Fill password field with: {password}
   - Click the login/submit button
4. Verify login success by checking page content for "dashboard", "logout", "welcome"

PHASE 2 - POST-AUTH RECONNAISSANCE:
5. After login, use get_full_page_context
6. Find all authenticated pages and forms
7. Look for admin panels, user settings, sensitive data

PHASE 3 - VULNERABILITY TESTING:
8. Test all authenticated forms for:
   - XSS (check for alerts with get_dom_changes)
   - SQL Injection (check for database errors)
   - IDOR (try accessing other users' data)
   - Privilege escalation
9. Log all findings with log_vulnerability

PHASE 4 - REPORT:
10. Use get_vulnerability_report for final summary
""",

    "crawl_and_scan": """
Perform a multi-page crawling security scan starting from {target_url}.

CRAWLING STRATEGY:
1. Navigate to {target_url}
2. Get all links using get_interactive_elements
3. Create a list of unique internal links (same domain)

FOR EACH PAGE (up to 5 pages):
4. Navigate to the page
5. Use get_full_page_context to analyze it
6. Find all forms and inputs
7. Test inputs for XSS:
   - Start DOM observation
   - Fill with <script>alert(1)</script>
   - Submit and check get_dom_changes for alerts
8. Test inputs for SQLi:
   - Fill with ' OR '1'='1
   - Check response for SQL errors
9. Log vulnerabilities found
10. Go back or navigate to next page

AFTER CRAWLING:
11. Check security headers
12. Analyze cookies
13. Enumerate directories
14. Generate final report with get_vulnerability_report

Pages to prioritize: login, register, admin, search, contact, user, profile, settings
""",

    "quick_scan": """
Quick security scan of {target_url}:

1. Navigate to the URL
2. Get interactive elements
3. Check security headers and cookies
4. Test the first 3 input fields for XSS and SQL injection:
   - Start DOM observation
   - Fill with payload
   - Submit
   - Check for alerts (XSS) or errors (SQLi)
   - Log any findings
5. Show vulnerability report
""",

    "xss_focused": """
Focused XSS testing on {target_url}:

1. Navigate to the target
2. Start DOM observation (CRITICAL - this captures JavaScript alerts)
3. Find all input fields with get_interactive_elements
4. Get XSS payloads using get_security_payloads with vuln_type='xss'
5. For EACH input field:
   - Clear and fill with XSS payload: <script>alert('XSS')</script>
   - Submit the form
   - IMMEDIATELY check get_dom_changes for alerts - if alerts array is not empty, XSS is confirmed!
   - Try more payloads: <img src=x onerror=alert(1)>
   - Log any confirmed XSS with log_vulnerability
6. Stop DOM observation
7. Show final report with get_vulnerability_report
""",

    "sqli_focused": """
Focused SQL Injection testing on {target_url}:

1. Navigate to the target
2. Find all input fields
3. Get SQL injection payloads using get_security_payloads with vuln_type='sqli'
4. For each input field:
   - Fill with SQL payload: ' OR '1'='1
   - Submit the form
   - Get page content and look for SQL error messages like:
     * "mysql" errors
     * "syntax error"
     * "SQL"
     * "database"
   - If errors found, log the SQL injection vulnerability
5. Try authentication bypass payloads on login forms
6. Show vulnerability report
""",

    "api_scan": """
API security testing for {target_url}:

1. Navigate to the target
2. Check for API endpoints in page source and network activity
3. Look for /api/, /rest/, /graphql/ paths
4. Test discovered endpoints for:
   - Authentication bypass
   - SQL injection in parameters
   - XSS in responses
5. Check CORS headers
6. Look for sensitive data exposure
7. Generate report
""",

    "sqlmap_scan": """
Professional SQL Injection testing using SQLMap on {target_url}:

PHASE 1 - RECONNAISSANCE:
1. Navigate to {target_url}
2. Use get_interactive_elements to find all forms and input fields
3. Use fingerprint_technology to identify the backend technology
4. Use detect_waf to check for Web Application Firewall

PHASE 2 - IDENTIFY INJECTION POINTS:
5. Look at the URL for parameters (e.g., ?id=1, ?search=test)
6. Find forms that submit data via GET or POST
7. Note down all potential injection points

PHASE 3 - SQLMAP SCANNING:
For each potential injection point:
8. If URL has parameters like ?id=1:
   - Use sqlmap_scan with the full URL (e.g., http://target.com/page?id=1)
9. If form submits POST data:
   - Use sqlmap_scan with url and data parameter

PHASE 4 - DATABASE ENUMERATION (if vulnerable):
10. If sqlmap_scan reports vulnerability:
    - Use sqlmap_enumerate_databases to list all databases
    - Use sqlmap_enumerate_tables to list tables in interesting databases
    - Use sqlmap_enumerate_columns to see table structure
    - Use sqlmap_dump_table to extract sample data (limit to 5 rows)

PHASE 5 - REPORT:
11. Log all vulnerabilities found with log_vulnerability
12. Use get_vulnerability_report for complete findings
13. Summarize: injection type, DBMS detected, databases found, severity

Be thorough - SQLMap is a professional tool that can find vulnerabilities manual testing might miss!
""",

    "full_scan": """
Complete comprehensive security scan of {target_url} using ALL available tools:

PHASE 1 - SETUP & RECON:
1. Navigate to {target_url}
2. Use start_security_scan to initialize tracking
3. Use fingerprint_technology to identify technologies
4. Use get_full_page_context to understand the page
5. Use get_interactive_elements to find ALL inputs, forms, buttons, links

PHASE 2 - SECURITY CONFIGURATION:
6. Use check_security_headers to find missing headers
7. Use analyze_cookie_security to check cookie flags
8. Use detect_waf to check for Web Application Firewall

PHASE 3 - CRAWL & DISCOVER:
9. Use crawl_and_discover_pages to find more pages (max 5)
10. For each page found, note the forms and inputs

PHASE 4 - XSS TESTING:
11. Use start_dom_observation
12. For each input field:
    - Fill with XSS payload: <script>alert('XSS')</script>
    - Submit the form
    - Check get_dom_changes for alerts
    - If alerts found, log XSS vulnerability
13. Stop DOM observation

PHASE 5 - SQL INJECTION TESTING:
14. For each form/input:
    - First try manual payloads with test_input_for_vulnerability
    - If potential SQLi found, use sqlmap_scan for deep testing
15. If sqlmap finds vulnerability:
    - Enumerate databases with sqlmap_enumerate_databases
    - List tables with sqlmap_enumerate_tables

PHASE 6 - OTHER TESTS:
16. Use test_csrf_protection on all forms
17. Use test_time_based_sqli on login forms
18. Use enumerate_directories to find hidden paths

PHASE 7 - FINAL REPORT:
19. Use get_vulnerability_report to show all findings
20. Use save_security_report to save reports
21. Provide executive summary with:
    - Total vulnerabilities by severity
    - Most critical findings
    - Recommended fixes

This is the most thorough scan - test EVERYTHING!
"""
}


class AIDrivenScanner:
    """
    AI-Driven Security Scanner
    Uses the LLM agent to autonomously explore and test targets
    """
    
    def __init__(self, headless: bool = True, verbose: bool = True):
        self.headless = headless
        self.verbose = verbose
        self.agent = None
        self.scan_results = []
        
    def log(self, message: str):
        if self.verbose:
            print(message)
    
    async def initialize(self):
        """Initialize the AI agent"""
        self.agent = create_browser_agent(
            headless=self.headless,
            use_vision=False
        )
        self.log("✅ AI Agent initialized with 35 tools")
    
    async def close(self):
        """Close the agent and browser"""
        if self.agent:
            await self.agent.close()
    
    async def run_scan(
        self,
        target_url: str,
        scan_type: str = "deep_scan",
        custom_prompt: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Run an AI-driven security scan
        
        Args:
            target_url: URL to scan
            scan_type: Type of scan ('quick_scan', 'deep_scan', 'xss_focused', 'sqli_focused')
            custom_prompt: Optional custom prompt for the AI
            
        Returns:
            Scan results including vulnerabilities and reports
        """
        self.log(f"\n{'='*60}")
        self.log(f"🤖 AI-DRIVEN SECURITY SCAN")
        self.log(f"{'='*60}")
        self.log(f"🎯 Target: {target_url}")
        self.log(f"📋 Scan Type: {scan_type}")
        self.log(f"📅 Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        self.log(f"{'='*60}\n")
        
        try:
            # Initialize agent
            await self.initialize()
            
            # Get the prompt
            if custom_prompt:
                prompt = custom_prompt.format(target_url=target_url)
            else:
                prompt_template = SCAN_PROMPTS.get(scan_type, SCAN_PROMPTS["deep_scan"])
                prompt = prompt_template.format(target_url=target_url)
            
            self.log("🤖 Sending task to AI agent...\n")
            self.log("-" * 60)
            
            # Run the AI agent with the scan prompt
            result = await self.agent.run(prompt)
            
            self.log("-" * 60)
            
            if result["success"]:
                self.log("\n✅ AI Agent completed the scan")
                self.log("\n📝 Agent Response:")
                self.log("-" * 40)
                print(result["output"])
                self.log("-" * 40)
            else:
                self.log(f"\n⚠️ Agent encountered an issue: {result.get('error', 'Unknown error')}")
            
            # Get vulnerability tracker results
            tracker = get_vuln_tracker()
            summary = tracker.get_summary()
            
            # Generate reports if vulnerabilities were found
            report_paths = {}
            if summary['total_vulnerabilities'] > 0:
                self.log("\n📄 Generating reports...")
                os.makedirs("./reports", exist_ok=True)
                timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                generator = ReportGenerator(tracker)
                report_paths = generator.save_all_formats(f"./reports/ai_scan_{timestamp}")
                
                for fmt, path in report_paths.items():
                    self.log(f"   📄 {fmt.upper()}: {path}")
            
            # Print final summary
            self._print_summary(summary)
            
            return {
                "success": True,
                "target": target_url,
                "scan_type": scan_type,
                "agent_output": result.get("output", ""),
                "summary": summary,
                "reports": report_paths,
                "vulnerabilities": [v.to_dict() for v in tracker.vulnerabilities]
            }
            
        except Exception as e:
            self.log(f"\n❌ Scan error: {str(e)}")
            import traceback
            traceback.print_exc()
            return {
                "success": False,
                "error": str(e),
                "target": target_url
            }
        finally:
            await self.close()
    
    def _print_summary(self, summary: Dict[str, Any]):
        """Print scan summary"""
        self.log(f"\n{'='*60}")
        self.log("📊 SCAN SUMMARY")
        self.log(f"{'='*60}")
        
        self.log(f"\n🔍 Vulnerabilities Found: {summary['total_vulnerabilities']}")
        
        if summary['total_vulnerabilities'] > 0:
            for severity, count in summary['severity_breakdown'].items():
                if count > 0:
                    emoji = {
                        "Critical": "🔴",
                        "High": "🟠", 
                        "Medium": "🟡",
                        "Low": "🟢",
                        "Info": "🔵"
                    }.get(severity, "⚪")
                    self.log(f"   {emoji} {severity}: {count}")
            
            if summary.get('type_breakdown'):
                self.log(f"\n📋 By Type:")
                for vtype, count in summary['type_breakdown'].items():
                    self.log(f"   • {vtype}: {count}")
        else:
            self.log("   ✅ No vulnerabilities detected")
        
        self.log(f"\n📈 Testing Statistics:")
        self.log(f"   • Pages Scanned: {summary['pages_scanned']}")
        self.log(f"   • Forms Tested: {summary['forms_tested']}")
        self.log(f"   • Payloads Sent: {summary['payloads_sent']}")
        
        self.log(f"\n{'='*60}")


async def scan(
    target_url: str,
    scan_type: str = "deep_scan",
    headless: bool = True,
    verbose: bool = True
) -> Dict[str, Any]:
    """
    Convenience function to run an AI-driven scan
    
    Args:
        target_url: URL to scan
        scan_type: 'quick_scan', 'deep_scan', 'xss_focused', 'sqli_focused'
        headless: Run browser in headless mode
        verbose: Print progress messages
        
    Returns:
        Scan results
    """
    scanner = AIDrivenScanner(headless=headless, verbose=verbose)
    return await scanner.run_scan(target_url, scan_type)


def main():
    """Command-line entry point"""
    import argparse
    
    parser = argparse.ArgumentParser(
        description="AI-Driven Security Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Scan Types:
  quick_scan       - Fast scan, tests first few inputs
  deep_scan        - Comprehensive scan (default)
  full_scan        - Complete scan using ALL tools including SQLMap
  xss_focused      - Focus on XSS testing
  sqli_focused     - Focus on SQL injection testing
  sqlmap_scan      - Professional SQLMap-based SQL injection testing
  authenticated_scan - Scan after logging in
  crawl_and_scan   - Multi-page crawling scan
  api_scan         - API endpoint security testing

Examples:
  python ai_scanner.py https://example.com
  python ai_scanner.py https://example.com --type full_scan
  python ai_scanner.py https://example.com --type sqlmap_scan
  python ai_scanner.py https://example.com --type xss_focused
  python ai_scanner.py https://example.com --type authenticated_scan -u admin -p password
  python ai_scanner.py https://example.com --no-headless
        """
    )
    
    parser.add_argument("target", help="Target URL to scan")
    parser.add_argument(
        "--type", "-t",
        choices=["quick_scan", "deep_scan", "full_scan", "xss_focused", "sqli_focused", 
                 "sqlmap_scan", "authenticated_scan", "crawl_and_scan", "api_scan"],
        default="deep_scan",
        help="Type of scan to perform"
    )
    parser.add_argument("--no-headless", action="store_true", help="Show browser window")
    parser.add_argument("--quiet", "-q", action="store_true", help="Suppress output")
    parser.add_argument("--username", "-u", help="Username for authenticated scans")
    parser.add_argument("--password", "-p", help="Password for authenticated scans")
    
    args = parser.parse_args()
    
    async def run():
        # Handle authenticated scan with credentials
        scan_type = args.type
        custom_prompt = None
        
        if scan_type == "authenticated_scan" and args.username and args.password:
            # Inject credentials into the prompt
            prompt_template = SCAN_PROMPTS["authenticated_scan"]
            custom_prompt = prompt_template.replace("{username}", args.username).replace("{password}", args.password)
        
        result = await scan(
            target_url=args.target,
            scan_type=scan_type,
            headless=not args.no_headless,
            verbose=not args.quiet
        )
        
        if result["success"]:
            print(f"\n✅ AI scan completed!")
            if result.get("reports"):
                print(f"📄 Reports saved to: ./reports/")
            return 0
        else:
            print(f"\n❌ Scan failed: {result.get('error')}")
            return 1
    
    exit_code = asyncio.run(run())
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
