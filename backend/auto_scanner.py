"""
Automated Security Scanner
Runs a complete security scan on a target without user interaction
"""

import asyncio
import os
import sys
from datetime import datetime
from typing import Dict, Any, List, Optional
import logging

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from dotenv import load_dotenv
load_dotenv()

from browser_manager import BrowserManager
from security.vulnerability import VulnerabilityTracker, Vulnerability, AttackResult
from security.payloads import PayloadGenerator
from security.owasp import OWASPMapping
from security.config import SecurityConfig
from security.report_generator import ReportGenerator

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


class AutomatedSecurityScanner:
    """
    Fully automated security scanner that:
    1. Navigates to target
    2. Discovers all forms and inputs
    3. Tests each input with various payloads
    4. Detects vulnerabilities via DOM changes, alerts, error messages
    5. Generates comprehensive reports
    """
    
    def __init__(self, headless: bool = True, verbose: bool = True):
        self.browser = BrowserManager(headless=headless)
        self.tracker = VulnerabilityTracker()
        self.verbose = verbose
        self.scan_config = {
            "test_sqli": True,
            "test_xss": True,
            "test_command_injection": True,
            "test_path_traversal": False,  # Less common in forms
            "check_headers": True,
            "check_cookies": True,
            "enumerate_dirs": True,
            "max_payloads_per_type": 5,
            "payload_level": "standard",
        }
    
    def log(self, message: str, level: str = "info"):
        """Log message if verbose mode is on"""
        if self.verbose:
            if level == "info":
                logger.info(message)
            elif level == "warning":
                logger.warning(message)
            elif level == "error":
                logger.error(message)
            print(message)
    
    async def run_scan(self, target_url: str, config: Optional[Dict] = None) -> Dict[str, Any]:
        """
        Run a complete automated security scan on the target
        
        Args:
            target_url: The URL to scan
            config: Optional configuration overrides
            
        Returns:
            Dict containing scan results and report paths
        """
        if config:
            self.scan_config.update(config)
        
        self.log(f"\n{'='*60}")
        self.log(f"🔒 AUTOMATED SECURITY SCAN")
        self.log(f"{'='*60}")
        self.log(f"🎯 Target: {target_url}")
        self.log(f"📅 Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        self.log(f"{'='*60}\n")
        
        # Initialize
        self.tracker.start_scan(target_url)
        
        try:
            # Initialize browser
            await self.browser.initialize()
            self.log("✅ Browser initialized")
            
            # Navigate to target
            self.log(f"\n📍 Navigating to {target_url}...")
            nav_result = await self.browser.navigate(target_url)
            if not nav_result["success"]:
                raise Exception(f"Failed to navigate: {nav_result.get('error')}")
            
            self.log(f"✅ Page loaded: {nav_result.get('title', 'Unknown')}")
            self.tracker.pages_scanned += 1
            
            # Phase 1: Reconnaissance
            self.log("\n" + "="*50)
            self.log("📡 PHASE 1: RECONNAISSANCE")
            self.log("="*50)
            await self._run_reconnaissance()
            
            # Phase 2: Security Headers & Cookies
            self.log("\n" + "="*50)
            self.log("🔒 PHASE 2: SECURITY CONFIGURATION")
            self.log("="*50)
            if self.scan_config["check_headers"]:
                await self._check_security_headers()
            if self.scan_config["check_cookies"]:
                await self._check_cookie_security()
            
            # Phase 3: Input Testing
            self.log("\n" + "="*50)
            self.log("🎯 PHASE 3: VULNERABILITY TESTING")
            self.log("="*50)
            await self._test_all_inputs()
            
            # Phase 4: Directory Enumeration
            if self.scan_config["enumerate_dirs"]:
                self.log("\n" + "="*50)
                self.log("📂 PHASE 4: DIRECTORY ENUMERATION")
                self.log("="*50)
                await self._enumerate_directories()
            
            # Finalize
            self.tracker.end_scan()
            
            # Generate reports
            self.log("\n" + "="*50)
            self.log("📄 GENERATING REPORTS")
            self.log("="*50)
            report_paths = await self._generate_reports()
            
            # Print summary
            self._print_summary()
            
            return {
                "success": True,
                "target": target_url,
                "summary": self.tracker.get_summary(),
                "reports": report_paths,
                "vulnerabilities": [v.to_dict() for v in self.tracker.vulnerabilities]
            }
            
        except Exception as e:
            self.log(f"❌ Scan error: {str(e)}", "error")
            self.tracker.end_scan()
            return {
                "success": False,
                "error": str(e),
                "target": target_url
            }
        finally:
            await self.browser.close()
            self.log("\n✅ Browser closed")
    
    async def _run_reconnaissance(self):
        """Gather information about the page"""
        # Get page context
        context = await self.browser.get_full_page_context()
        if context["success"]:
            patterns = context.get("page_patterns", {})
            self.log("\n🔍 Page Analysis:")
            if patterns.get("hasLoginForm"):
                self.log("   • Login form detected")
            if patterns.get("hasSearchBox"):
                self.log("   • Search box detected")
            if patterns.get("hasCaptcha"):
                self.log("   ⚠️ CAPTCHA detected - may limit testing")
            
            elements = context.get("elements_summary", {})
            self.log(f"\n📊 Elements Found:")
            self.log(f"   • Inputs: {elements.get('inputs', 0)}")
            self.log(f"   • Buttons: {elements.get('buttons', 0)}")
            self.log(f"   • Links: {elements.get('links', 0)}")
            self.log(f"   • Selects: {elements.get('selects', 0)}")
        
        # Get interactive elements
        elements_result = await self.browser.get_interactive_elements()
        if elements_result["success"]:
            self.forms = elements_result.get("elements", {})
            self.log(f"\n✅ Found {len(self.forms.get('inputs', []))} testable inputs")
        else:
            self.forms = {"inputs": [], "buttons": [], "links": [], "selects": []}
    
    async def _check_security_headers(self):
        """Check for missing security headers"""
        self.log("\n🔒 Checking security headers...")
        
        network = await self.browser.get_network_activity(limit=10)
        headers = {}
        
        if network["success"]:
            for req in network.get("recent_requests", []):
                if req.get("resource_type") == "document":
                    headers = req.get("headers", {})
                    break
        
        required_headers = {
            "content-security-policy": "Content Security Policy",
            "x-frame-options": "X-Frame-Options (Clickjacking)",
            "x-content-type-options": "X-Content-Type-Options",
            "strict-transport-security": "HSTS",
            "x-xss-protection": "X-XSS-Protection",
            "referrer-policy": "Referrer-Policy",
        }
        
        headers_lower = {k.lower(): v for k, v in headers.items()}
        missing = []
        present = []
        
        for header, description in required_headers.items():
            if header in headers_lower:
                present.append(description)
            else:
                missing.append(description)
                vuln = Vulnerability(
                    vuln_type="Missing Security Headers",
                    severity="Low",
                    url=self.browser._page.url,
                    parameter=header,
                    payload="",
                    description=f"Missing security header: {description}",
                    evidence=f"Header '{header}' not found",
                    recommendation=f"Add the {header} header to responses.",
                    owasp_category="A05:2021 - Security Misconfiguration",
                    confirmed=True
                )
                self.tracker.add_vulnerability(vuln)
        
        self.log(f"   ✅ Present: {len(present)}")
        self.log(f"   ❌ Missing: {len(missing)}")
        for h in missing:
            self.log(f"      - {h}")
    
    async def _check_cookie_security(self):
        """Check cookie security flags"""
        self.log("\n🍪 Checking cookie security...")
        
        result = await self.browser.get_cookies()
        if not result["success"]:
            self.log("   ⚠️ Could not retrieve cookies")
            return
        
        cookies = result.get("cookies", [])
        if not cookies:
            self.log("   ℹ️ No cookies found")
            return
        
        insecure_count = 0
        for cookie in cookies:
            issues = []
            if not cookie.get("httpOnly"):
                issues.append("HttpOnly missing")
            if not cookie.get("secure"):
                issues.append("Secure missing")
            if not cookie.get("sameSite") or cookie.get("sameSite") == "None":
                issues.append("SameSite weak")
            
            if issues:
                insecure_count += 1
                vuln = Vulnerability(
                    vuln_type="Insecure Cookie",
                    severity="Low",
                    url=self.browser._page.url,
                    parameter=cookie.get("name", "unknown"),
                    payload="",
                    description=f"Cookie '{cookie.get('name')}' has security issues: {', '.join(issues)}",
                    evidence=f"Flags: HttpOnly={cookie.get('httpOnly')}, Secure={cookie.get('secure')}, SameSite={cookie.get('sameSite')}",
                    recommendation="Set HttpOnly, Secure, and SameSite=Strict on all cookies.",
                    owasp_category="A05:2021 - Security Misconfiguration",
                    confirmed=True
                )
                self.tracker.add_vulnerability(vuln)
        
        self.log(f"   Total cookies: {len(cookies)}")
        self.log(f"   Insecure cookies: {insecure_count}")
    
    async def _test_all_inputs(self):
        """Test all input fields for vulnerabilities"""
        inputs = self.forms.get("inputs", [])
        
        if not inputs:
            self.log("   ℹ️ No input fields to test")
            return
        
        self.log(f"\n🎯 Testing {len(inputs)} input fields...")
        
        for i, inp in enumerate(inputs):
            selector = inp.get("selector")
            input_type = inp.get("type", "text")
            input_name = inp.get("name") or inp.get("id") or f"input_{i}"
            
            # Skip certain input types
            if input_type in ["hidden", "submit", "button", "file", "image", "checkbox", "radio"]:
                continue
            
            self.log(f"\n   [{i+1}/{len(inputs)}] Testing: {input_name} ({input_type})")
            self.tracker.forms_tested += 1
            
            # Test for each vulnerability type
            if self.scan_config["test_xss"]:
                await self._test_input_xss(selector, input_name)
            
            if self.scan_config["test_sqli"]:
                await self._test_input_sqli(selector, input_name)
            
            if self.scan_config["test_command_injection"]:
                await self._test_input_command_injection(selector, input_name)
    
    async def _test_input_xss(self, selector: str, input_name: str):
        """Test an input for XSS"""
        payloads = PayloadGenerator.get_xss_payloads(self.scan_config["payload_level"])
        payloads = payloads[:self.scan_config["max_payloads_per_type"]]
        
        current_url = self.browser._page.url
        
        for payload in payloads:
            try:
                # Start DOM observation to catch alerts
                await self.browser.start_dom_observation()
                
                # Fill and submit
                await self.browser._page.fill(selector, "")
                await self.browser._page.fill(selector, payload)
                await self.browser._page.press(selector, "Enter")
                await asyncio.sleep(0.5)
                
                self.tracker.payloads_sent += 1
                
                # Check for alerts (XSS indicator)
                dom_result = await self.browser.compare_dom_state()
                alerts = dom_result.get("alerts", [])
                
                if alerts:
                    self.log(f"      🚨 XSS FOUND! Alert triggered: {alerts[0]}")
                    
                    result = AttackResult(
                        successful=True,
                        vulnerability_type="XSS (Reflected)",
                        payload_used=payload,
                        target_url=current_url,
                        target_parameter=input_name,
                        request_data={"payload": payload},
                        response_data={"alerts": alerts},
                        evidence=f"JavaScript alert triggered: {alerts[0]}",
                        detection_method="alert"
                    )
                    self.tracker.add_attack_result(result)
                    await self.browser.stop_dom_observation()
                    
                    # Navigate back if needed
                    if self.browser._page.url != current_url:
                        await self.browser.navigate(current_url)
                    return  # Found vulnerability, move to next input
                
                await self.browser.stop_dom_observation()
                
                # Navigate back if needed
                if self.browser._page.url != current_url:
                    await self.browser.navigate(current_url)
                    
            except Exception as e:
                await self.browser.stop_dom_observation()
                if self.browser._page.url != current_url:
                    try:
                        await self.browser.navigate(current_url)
                    except:
                        pass
    
    async def _test_input_sqli(self, selector: str, input_name: str):
        """Test an input for SQL Injection"""
        payloads = PayloadGenerator.get_sql_injection_payloads(self.scan_config["payload_level"])
        payloads = payloads[:self.scan_config["max_payloads_per_type"]]
        
        current_url = self.browser._page.url
        
        for payload in payloads:
            try:
                # Fill and submit
                await self.browser._page.fill(selector, "")
                await self.browser._page.fill(selector, payload)
                await self.browser._page.press(selector, "Enter")
                await asyncio.sleep(0.5)
                
                self.tracker.payloads_sent += 1
                
                # Check response for SQL errors
                content_result = await self.browser.get_page_content()
                if content_result["success"]:
                    page_text = content_result.get("content", "").lower()
                    
                    for pattern in SecurityConfig.SQL_ERROR_PATTERNS[:15]:
                        if pattern.lower() in page_text:
                            self.log(f"      🚨 SQL INJECTION FOUND! Error: {pattern}")
                            
                            result = AttackResult(
                                successful=True,
                                vulnerability_type="SQL Injection",
                                payload_used=payload,
                                target_url=current_url,
                                target_parameter=input_name,
                                request_data={"payload": payload},
                                response_data={"error_pattern": pattern},
                                evidence=f"SQL error in response: {pattern}",
                                detection_method="error_message"
                            )
                            self.tracker.add_attack_result(result)
                            
                            # Navigate back
                            if self.browser._page.url != current_url:
                                await self.browser.navigate(current_url)
                            return  # Found vulnerability
                
                # Navigate back if needed
                if self.browser._page.url != current_url:
                    await self.browser.navigate(current_url)
                    
            except Exception:
                if self.browser._page.url != current_url:
                    try:
                        await self.browser.navigate(current_url)
                    except:
                        pass
    
    async def _test_input_command_injection(self, selector: str, input_name: str):
        """Test an input for Command Injection"""
        payloads = PayloadGenerator.get_command_injection_payloads(self.scan_config["payload_level"])
        payloads = payloads[:self.scan_config["max_payloads_per_type"]]
        
        current_url = self.browser._page.url
        
        for payload in payloads:
            try:
                # Fill and submit
                await self.browser._page.fill(selector, "")
                await self.browser._page.fill(selector, payload)
                await self.browser._page.press(selector, "Enter")
                await asyncio.sleep(0.5)
                
                self.tracker.payloads_sent += 1
                
                # Check response for command output
                content_result = await self.browser.get_page_content()
                if content_result["success"]:
                    page_text = content_result.get("content", "").lower()
                    
                    for pattern in SecurityConfig.COMMAND_OUTPUT_PATTERNS[:10]:
                        if pattern.lower() in page_text:
                            self.log(f"      🚨 COMMAND INJECTION FOUND! Output: {pattern}")
                            
                            result = AttackResult(
                                successful=True,
                                vulnerability_type="Command Injection",
                                payload_used=payload,
                                target_url=current_url,
                                target_parameter=input_name,
                                request_data={"payload": payload},
                                response_data={"output_pattern": pattern},
                                evidence=f"Command output detected: {pattern}",
                                detection_method="response_content"
                            )
                            self.tracker.add_attack_result(result)
                            
                            if self.browser._page.url != current_url:
                                await self.browser.navigate(current_url)
                            return
                
                if self.browser._page.url != current_url:
                    await self.browser.navigate(current_url)
                    
            except Exception:
                if self.browser._page.url != current_url:
                    try:
                        await self.browser.navigate(current_url)
                    except:
                        pass
    
    async def _enumerate_directories(self):
        """Check for common sensitive directories"""
        self.log("\n📂 Checking common directories...")
        
        from urllib.parse import urlparse
        parsed = urlparse(self.browser._page.url)
        base_url = f"{parsed.scheme}://{parsed.netloc}"
        
        directories = SecurityConfig.COMMON_DIRECTORIES[:15]
        found = []
        
        for directory in directories:
            try:
                test_url = base_url + directory
                result = await self.browser.navigate(test_url, wait_until="domcontentloaded")
                
                if result["success"] and result.get("status") == 200:
                    found.append(directory)
                    self.log(f"   🟢 Found: {directory}")
                    
                    vuln = Vulnerability(
                        vuln_type="Exposed Directory/File",
                        severity="Medium" if any(x in directory for x in [".git", ".env", "admin", "config"]) else "Low",
                        url=test_url,
                        parameter="path",
                        payload=directory,
                        description=f"Accessible path found: {directory}",
                        evidence=f"HTTP 200 response",
                        recommendation="Restrict access to sensitive directories.",
                        owasp_category="A05:2021 - Security Misconfiguration",
                        confirmed=True
                    )
                    self.tracker.add_vulnerability(vuln)
                    
            except Exception:
                pass
        
        # Navigate back to original
        await self.browser.navigate(self.tracker.target_url)
        
        self.log(f"\n   Found {len(found)} accessible paths")
    
    async def _generate_reports(self) -> Dict[str, str]:
        """Generate all report formats"""
        os.makedirs("./reports", exist_ok=True)
        
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        base_path = f"./reports/security_scan_{timestamp}"
        
        generator = ReportGenerator(self.tracker)
        paths = generator.save_all_formats(base_path)
        
        for fmt, path in paths.items():
            self.log(f"   📄 {fmt.upper()}: {path}")
        
        return paths
    
    def _print_summary(self):
        """Print scan summary"""
        summary = self.tracker.get_summary()
        
        self.log(f"\n{'='*60}")
        self.log("📊 SCAN SUMMARY")
        self.log(f"{'='*60}")
        self.log(f"🎯 Target: {summary['target_url']}")
        self.log(f"⏱️  Duration: {summary['scan_start']} to {summary['scan_end']}")
        self.log(f"\n📈 Statistics:")
        self.log(f"   • Pages Scanned: {summary['pages_scanned']}")
        self.log(f"   • Forms Tested: {summary['forms_tested']}")
        self.log(f"   • Payloads Sent: {summary['payloads_sent']}")
        self.log(f"   • Successful Attacks: {summary['successful_attacks']}")
        
        self.log(f"\n🔍 Vulnerabilities Found: {summary['total_vulnerabilities']}")
        for severity, count in summary['severity_breakdown'].items():
            if count > 0:
                emoji = {"Critical": "🔴", "High": "🟠", "Medium": "🟡", "Low": "🟢"}.get(severity, "⚪")
                self.log(f"   {emoji} {severity}: {count}")
        
        if summary['type_breakdown']:
            self.log(f"\n📋 By Type:")
            for vtype, count in summary['type_breakdown'].items():
                self.log(f"   • {vtype}: {count}")
        
        self.log(f"\n{'='*60}")


async def scan_target(target_url: str, headless: bool = True, verbose: bool = True) -> Dict[str, Any]:
    """
    Convenience function to scan a target
    
    Args:
        target_url: URL to scan
        headless: Run browser in headless mode
        verbose: Print progress messages
        
    Returns:
        Scan results dictionary
    """
    scanner = AutomatedSecurityScanner(headless=headless, verbose=verbose)
    return await scanner.run_scan(target_url)


def main():
    """Command-line entry point"""
    import argparse
    
    parser = argparse.ArgumentParser(
        description="Automated Security Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python auto_scanner.py https://example.com
  python auto_scanner.py https://example.com --no-headless
  python auto_scanner.py https://example.com --quiet
        """
    )
    
    parser.add_argument("target", help="Target URL to scan")
    parser.add_argument("--no-headless", action="store_true", help="Show browser window")
    parser.add_argument("--quiet", "-q", action="store_true", help="Suppress output")
    parser.add_argument("--max-payloads", type=int, default=5, help="Max payloads per test")
    parser.add_argument("--no-dirs", action="store_true", help="Skip directory enumeration")
    
    args = parser.parse_args()
    
    # Run the scan
    async def run():
        scanner = AutomatedSecurityScanner(
            headless=not args.no_headless,
            verbose=not args.quiet
        )
        scanner.scan_config["max_payloads_per_type"] = args.max_payloads
        scanner.scan_config["enumerate_dirs"] = not args.no_dirs
        
        result = await scanner.run_scan(args.target)
        
        if result["success"]:
            print(f"\n✅ Scan completed successfully!")
            print(f"📄 Reports saved to: ./reports/")
            return 0
        else:
            print(f"\n❌ Scan failed: {result.get('error')}")
            return 1
    
    exit_code = asyncio.run(run())
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
