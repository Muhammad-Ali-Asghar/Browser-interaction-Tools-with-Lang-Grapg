"""
Security Tools for the Browser Automation Agent
These tools allow the agent to perform security testing
"""

import asyncio
import re
from typing import Optional, Type, List, Dict, Any
from pydantic import BaseModel, Field
from langchain_core.tools import BaseTool

from .payloads import PayloadGenerator
from .vulnerability import Vulnerability, AttackResult, VulnerabilityTracker
from .owasp import OWASPMapping
from .config import SecurityConfig

# Import browser manager
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from browser_manager import BrowserManager


# Global vulnerability tracker
_vuln_tracker: Optional[VulnerabilityTracker] = None
_browser_manager: Optional[BrowserManager] = None


def get_vuln_tracker() -> VulnerabilityTracker:
    """Get or create the global vulnerability tracker"""
    global _vuln_tracker
    if _vuln_tracker is None:
        _vuln_tracker = VulnerabilityTracker()
    return _vuln_tracker


def set_browser_manager(manager: BrowserManager) -> None:
    """Set the browser manager for security tools"""
    global _browser_manager
    _browser_manager = manager


def get_browser_manager() -> BrowserManager:
    """Get the browser manager"""
    global _browser_manager
    if _browser_manager is None:
        raise RuntimeError("Browser manager not set. Call set_browser_manager first.")
    return _browser_manager


# ============== Input Schemas ==============

class GetPayloadsInput(BaseModel):
    vuln_type: str = Field(description="Type of vulnerability: 'sqli', 'xss', 'command_injection', 'path_traversal', 'ssrf', 'xxe'")
    level: str = Field(description="Payload level: 'basic', 'standard', 'advanced', 'brutal'", default="standard")
    limit: int = Field(description="Maximum number of payloads to return", default=10)


class TestInputFieldInput(BaseModel):
    selector: str = Field(description="CSS selector of the input field to test")
    vuln_type: str = Field(description="Type of vulnerability to test: 'sqli', 'xss', 'command_injection'")
    payload_count: int = Field(description="Number of payloads to test", default=5)


class TestFormInput(BaseModel):
    form_selector: str = Field(description="CSS selector of the form to test", default="form")
    vuln_types: str = Field(description="Comma-separated vulnerability types to test: 'sqli,xss,command_injection'", default="sqli,xss")


class LogVulnerabilityInput(BaseModel):
    vuln_type: str = Field(description="Type of vulnerability found")
    url: str = Field(description="URL where vulnerability was found")
    parameter: str = Field(description="Parameter/field that is vulnerable")
    payload: str = Field(description="Payload that triggered the vulnerability")
    evidence: str = Field(description="Evidence of the vulnerability (error message, alert, etc.)")
    confirmed: bool = Field(description="Whether the vulnerability is confirmed", default=True)


class CheckResponseInput(BaseModel):
    response_text: str = Field(description="Response text to analyze for vulnerability indicators")
    vuln_type: str = Field(description="Type of vulnerability to check for: 'sqli', 'xss', 'command_injection', 'path_traversal'")


class EnumerateDirectoriesInput(BaseModel):
    limit: int = Field(description="Maximum number of directories to check", default=20)


# ============== Security Tools ==============

class GetPayloadsTool(BaseTool):
    name: str = "get_security_payloads"
    description: str = """Get attack payloads for a specific vulnerability type.
    Use this to get payloads before testing input fields.
    
    Vulnerability types:
    - sqli: SQL Injection payloads
    - xss: Cross-Site Scripting payloads
    - command_injection: OS Command Injection payloads
    - path_traversal: Path/Directory Traversal payloads
    - ssrf: Server-Side Request Forgery payloads
    - xxe: XML External Entity payloads
    
    Levels:
    - basic: Simple payloads for quick testing
    - standard: Common payloads (recommended)
    - advanced: Complex evasion payloads
    - brutal: All payloads including heavy evasion"""
    args_schema: Type[BaseModel] = GetPayloadsInput
    
    def _run(self, vuln_type: str, level: str = "standard", limit: int = 10) -> str:
        payloads = PayloadGenerator.get_all_payloads(vuln_type, level)
        if not payloads:
            return f"No payloads found for vulnerability type: {vuln_type}"
        
        # Limit and format payloads
        limited = payloads[:limit]
        output = f"🎯 {vuln_type.upper()} Payloads ({len(limited)} of {len(payloads)} available):\n\n"
        for i, payload in enumerate(limited, 1):
            output += f"{i}. {payload}\n"
        
        return output
    
    async def _arun(self, vuln_type: str, level: str = "standard", limit: int = 10) -> str:
        return self._run(vuln_type, level, limit)


class TestInputFieldTool(BaseTool):
    name: str = "test_input_for_vulnerability"
    description: str = """Test a specific input field for vulnerabilities.
    This will:
    1. Start DOM observation
    2. Fill the input with attack payloads
    3. Submit the form (press Enter)
    4. Check for vulnerability indicators (alerts, errors, DOM changes)
    5. Log any vulnerabilities found
    
    Use this after identifying input fields with get_interactive_elements."""
    args_schema: Type[BaseModel] = TestInputFieldInput
    
    def _run(self, selector: str, vuln_type: str, payload_count: int = 5) -> str:
        return asyncio.get_event_loop().run_until_complete(
            self._arun(selector, vuln_type, payload_count)
        )
    
    async def _arun(self, selector: str, vuln_type: str, payload_count: int = 5) -> str:
        browser = get_browser_manager()
        tracker = get_vuln_tracker()
        
        payloads = PayloadGenerator.get_all_payloads(vuln_type, "standard")[:payload_count]
        if not payloads:
            return f"No payloads available for {vuln_type}"
        
        results = []
        vulnerabilities_found = 0
        current_url = browser._page.url
        
        for i, payload in enumerate(payloads, 1):
            try:
                # Start DOM observation
                await browser.start_dom_observation()
                
                # Clear and fill the input
                await browser._page.fill(selector, "")
                await browser._page.fill(selector, payload)
                
                # Try to submit (press Enter)
                await browser._page.press(selector, "Enter")
                await asyncio.sleep(1)  # Wait for response
                
                # Check for vulnerability indicators
                dom_changes = await browser.compare_dom_state()
                
                # Check for alerts (XSS indicator)
                alerts = dom_changes.get("alerts", [])
                if alerts:
                    vulnerabilities_found += 1
                    result = AttackResult(
                        successful=True,
                        vulnerability_type=f"XSS ({vuln_type})",
                        payload_used=payload,
                        target_url=current_url,
                        target_parameter=selector,
                        request_data={"payload": payload},
                        response_data={"alerts": alerts},
                        evidence=f"Alert triggered: {alerts[0]}",
                        detection_method="alert"
                    )
                    tracker.add_attack_result(result)
                    results.append(f"  ✅ VULNERABLE! Payload {i}: Alert triggered - {alerts[0]}")
                    continue
                
                # Check page content for SQL errors
                content_result = await browser.get_page_content()
                if content_result["success"]:
                    page_content = content_result.get("content", "").lower()
                    
                    # Check for SQL errors
                    if vuln_type in ["sqli", "sql", "sql_injection"]:
                        for pattern in SecurityConfig.SQL_ERROR_PATTERNS:
                            if pattern.lower() in page_content:
                                vulnerabilities_found += 1
                                result = AttackResult(
                                    successful=True,
                                    vulnerability_type="SQL Injection",
                                    payload_used=payload,
                                    target_url=current_url,
                                    target_parameter=selector,
                                    request_data={"payload": payload},
                                    response_data={"error_pattern": pattern},
                                    evidence=f"SQL error detected: {pattern}",
                                    detection_method="error_message"
                                )
                                tracker.add_attack_result(result)
                                results.append(f"  ✅ VULNERABLE! Payload {i}: SQL error - {pattern}")
                                break
                        else:
                            results.append(f"  ❌ Payload {i}: No SQL error detected")
                    
                    # Check for command output
                    elif vuln_type in ["command_injection", "cmd", "rce"]:
                        for pattern in SecurityConfig.COMMAND_OUTPUT_PATTERNS:
                            if pattern.lower() in page_content:
                                vulnerabilities_found += 1
                                result = AttackResult(
                                    successful=True,
                                    vulnerability_type="Command Injection",
                                    payload_used=payload,
                                    target_url=current_url,
                                    target_parameter=selector,
                                    request_data={"payload": payload},
                                    response_data={"output_pattern": pattern},
                                    evidence=f"Command output detected: {pattern}",
                                    detection_method="response_content"
                                )
                                tracker.add_attack_result(result)
                                results.append(f"  ✅ VULNERABLE! Payload {i}: Command output - {pattern}")
                                break
                        else:
                            results.append(f"  ❌ Payload {i}: No command output detected")
                    
                    # Check for XSS reflection
                    elif vuln_type == "xss":
                        # Check if payload is reflected
                        if payload.lower() in page_content or "alert" in page_content:
                            # Check DOM changes for script additions
                            changes = dom_changes.get("changes", [])
                            script_added = any(c.get("element") == "script" for c in changes)
                            
                            if script_added or alerts:
                                vulnerabilities_found += 1
                                result = AttackResult(
                                    successful=True,
                                    vulnerability_type="XSS (Reflected)",
                                    payload_used=payload,
                                    target_url=current_url,
                                    target_parameter=selector,
                                    request_data={"payload": payload},
                                    response_data={"reflected": True},
                                    evidence=f"Payload reflected in response",
                                    detection_method="dom_change"
                                )
                                tracker.add_attack_result(result)
                                results.append(f"  ✅ VULNERABLE! Payload {i}: XSS reflected/executed")
                            else:
                                results.append(f"  ⚠️ Payload {i}: Reflected but not executed")
                        else:
                            results.append(f"  ❌ Payload {i}: Not reflected")
                    else:
                        results.append(f"  ❌ Payload {i}: No vulnerability indicators")
                
                # Stop DOM observation
                await browser.stop_dom_observation()
                
                # Navigate back if URL changed
                if browser._page.url != current_url:
                    await browser.navigate(current_url)
                
            except Exception as e:
                results.append(f"  ⚠️ Payload {i}: Error - {str(e)[:50]}")
                await browser.stop_dom_observation()
        
        tracker.payloads_sent += len(payloads)
        
        output = f"🔍 Testing {selector} for {vuln_type}\n"
        output += f"Tested {len(payloads)} payloads:\n"
        output += "\n".join(results)
        output += f"\n\n{'🚨' if vulnerabilities_found else '✅'} "
        output += f"Vulnerabilities found: {vulnerabilities_found}"
        
        return output


class LogVulnerabilityTool(BaseTool):
    name: str = "log_vulnerability"
    description: str = """Log a discovered vulnerability.
    Use this when you confirm a vulnerability through testing.
    The vulnerability will be added to the scan report."""
    args_schema: Type[BaseModel] = LogVulnerabilityInput
    
    def _run(self, vuln_type: str, url: str, parameter: str, payload: str, evidence: str, confirmed: bool = True) -> str:
        tracker = get_vuln_tracker()
        
        vuln = Vulnerability(
            vuln_type=vuln_type,
            severity=OWASPMapping.get_severity(vuln_type),
            url=url,
            parameter=parameter,
            payload=payload,
            description=f"{'Confirmed' if confirmed else 'Potential'} {vuln_type} vulnerability",
            evidence=evidence,
            recommendation=OWASPMapping.get_recommendation(vuln_type),
            owasp_category=OWASPMapping.get_owasp_category(vuln_type),
            confirmed=confirmed
        )
        
        added = tracker.add_vulnerability(vuln)
        if added:
            return f"✅ Vulnerability logged: [{vuln.severity}] {vuln_type} at {url} (param: {parameter})"
        else:
            return f"ℹ️ Vulnerability already logged (duplicate)"
    
    async def _arun(self, vuln_type: str, url: str, parameter: str, payload: str, evidence: str, confirmed: bool = True) -> str:
        return self._run(vuln_type, url, parameter, payload, evidence, confirmed)


class GetVulnerabilityReportTool(BaseTool):
    name: str = "get_vulnerability_report"
    description: str = """Get a summary of all discovered vulnerabilities.
    Shows count by severity and type, plus details of each finding."""
    
    def _run(self) -> str:
        tracker = get_vuln_tracker()
        summary = tracker.get_summary()
        
        if summary['total_vulnerabilities'] == 0:
            return "📋 No vulnerabilities discovered yet.\n\nUse test_input_for_vulnerability to test input fields."
        
        output = "📋 VULNERABILITY REPORT\n"
        output += "=" * 50 + "\n\n"
        output += f"🎯 Target: {summary['target_url'] or 'Not set'}\n"
        output += f"📊 Total Vulnerabilities: {summary['total_vulnerabilities']}\n"
        output += f"✅ Confirmed: {summary['confirmed_vulnerabilities']}\n\n"
        
        output += "📈 By Severity:\n"
        for sev, count in summary['severity_breakdown'].items():
            if count > 0:
                emoji = {"Critical": "🔴", "High": "🟠", "Medium": "🟡", "Low": "🟢", "Info": "🔵"}.get(sev, "⚪")
                output += f"  {emoji} {sev}: {count}\n"
        
        if summary['type_breakdown']:
            output += "\n📊 By Type:\n"
            for vtype, count in summary['type_breakdown'].items():
                output += f"  • {vtype}: {count}\n"
        
        output += f"\n📉 Stats:\n"
        output += f"  • Pages Scanned: {summary['pages_scanned']}\n"
        output += f"  • Forms Tested: {summary['forms_tested']}\n"
        output += f"  • Payloads Sent: {summary['payloads_sent']}\n"
        output += f"  • Successful Attacks: {summary['successful_attacks']}\n"
        
        # Show details of vulnerabilities
        if tracker.vulnerabilities:
            output += "\n" + "-" * 50 + "\n"
            output += "📝 DETAILED FINDINGS:\n\n"
            for i, vuln in enumerate(tracker.vulnerabilities[:10], 1):
                output += f"[{i}] {vuln.vuln_type} ({vuln.severity})\n"
                output += f"    URL: {vuln.url}\n"
                output += f"    Parameter: {vuln.parameter}\n"
                output += f"    OWASP: {vuln.owasp_category}\n"
                output += f"    Evidence: {vuln.evidence[:100]}...\n\n"
        
        return output
    
    async def _arun(self) -> str:
        return self._run()


class StartSecurityScanTool(BaseTool):
    name: str = "start_security_scan"
    description: str = """Start a new security scan session.
    This initializes vulnerability tracking for the target URL.
    Call this before beginning security testing."""
    
    def _run(self) -> str:
        return asyncio.get_event_loop().run_until_complete(self._arun())
    
    async def _arun(self) -> str:
        browser = get_browser_manager()
        tracker = get_vuln_tracker()
        
        await browser.initialize()
        current_url = browser._page.url
        
        tracker.start_scan(current_url)
        
        return f"🔒 Security scan started for: {current_url}\n\nReady to test for vulnerabilities. Use:\n• get_interactive_elements - Find input fields\n• test_input_for_vulnerability - Test a field\n• get_vulnerability_report - View findings"


class CheckResponseForVulnsTool(BaseTool):
    name: str = "check_response_for_vulnerabilities"
    description: str = """Analyze response text for vulnerability indicators.
    Use this after submitting forms to check if the response contains
    SQL errors, command output, or other vulnerability signs."""
    args_schema: Type[BaseModel] = CheckResponseInput
    
    def _run(self, response_text: str, vuln_type: str) -> str:
        indicators_found = []
        response_lower = response_text.lower()
        
        if vuln_type in ["sqli", "sql", "sql_injection"]:
            patterns = SecurityConfig.SQL_ERROR_PATTERNS
            for pattern in patterns:
                if pattern.lower() in response_lower:
                    indicators_found.append(f"SQL Error: {pattern}")
        
        elif vuln_type in ["xss", "cross_site_scripting"]:
            patterns = SecurityConfig.XSS_REFLECTION_PATTERNS
            for pattern in patterns:
                if pattern.lower() in response_lower:
                    indicators_found.append(f"XSS Pattern: {pattern}")
        
        elif vuln_type in ["command_injection", "cmd", "rce"]:
            patterns = SecurityConfig.COMMAND_OUTPUT_PATTERNS
            for pattern in patterns:
                if pattern.lower() in response_lower:
                    indicators_found.append(f"Command Output: {pattern}")
        
        elif vuln_type in ["path_traversal", "lfi"]:
            patterns = SecurityConfig.PATH_DISCLOSURE_PATTERNS
            for pattern in patterns:
                if pattern.lower() in response_lower:
                    indicators_found.append(f"Path Disclosure: {pattern}")
        
        if indicators_found:
            return f"🚨 VULNERABILITY INDICATORS FOUND:\n" + "\n".join(f"  • {ind}" for ind in indicators_found)
        else:
            return f"✅ No {vuln_type} indicators found in response."
    
    async def _arun(self, response_text: str, vuln_type: str) -> str:
        return self._run(response_text, vuln_type)


class EnumerateDirectoriesTool(BaseTool):
    name: str = "enumerate_directories"
    description: str = """Check for common sensitive directories and files.
    Tests for admin panels, config files, backup files, etc."""
    args_schema: Type[BaseModel] = EnumerateDirectoriesInput
    
    def _run(self, limit: int = 20) -> str:
        return asyncio.get_event_loop().run_until_complete(self._arun(limit))
    
    async def _arun(self, limit: int = 20) -> str:
        browser = get_browser_manager()
        tracker = get_vuln_tracker()
        
        await browser.initialize()
        base_url = browser._page.url.rstrip('/')
        
        # Parse base URL
        from urllib.parse import urlparse
        parsed = urlparse(base_url)
        base = f"{parsed.scheme}://{parsed.netloc}"
        
        directories = SecurityConfig.COMMON_DIRECTORIES[:limit]
        found = []
        
        for directory in directories:
            try:
                test_url = base + directory
                result = await browser.navigate(test_url, wait_until="domcontentloaded")
                
                if result["success"] and result.get("status") in [200, 301, 302, 403]:
                    status = result.get("status")
                    found.append(f"  {'🟢' if status == 200 else '🟡'} [{status}] {directory}")
                    
                    if status == 200:
                        # Log as potential security finding
                        vuln = Vulnerability(
                            vuln_type="Exposed Directory/File",
                            severity="Low" if status == 403 else "Medium",
                            url=test_url,
                            parameter="path",
                            payload=directory,
                            description=f"Accessible path found: {directory}",
                            evidence=f"HTTP {status} response",
                            recommendation="Restrict access to sensitive directories and files.",
                            owasp_category="A05:2021 - Security Misconfiguration",
                            confirmed=True
                        )
                        tracker.add_vulnerability(vuln)
            except:
                pass
        
        # Navigate back
        await browser.navigate(base_url)
        
        if found:
            return f"🔍 Directory Enumeration Results:\n\n" + "\n".join(found) + f"\n\n✅ Found {len(found)} accessible paths"
        else:
            return "✅ No common directories found accessible."


class GetSecurityHeadersTool(BaseTool):
    name: str = "check_security_headers"
    description: str = """Check for missing security headers on the current page.
    Analyzes headers like CSP, X-Frame-Options, HSTS, etc."""
    
    def _run(self) -> str:
        return asyncio.get_event_loop().run_until_complete(self._arun())
    
    async def _arun(self) -> str:
        browser = get_browser_manager()
        tracker = get_vuln_tracker()
        
        await browser.initialize()
        
        # Get network activity to find response headers
        network = await browser.get_network_activity(limit=10)
        
        # Check the most recent document response
        responses = network.get("recent_requests", [])
        headers = {}
        
        for resp in responses:
            if resp.get("resource_type") == "document":
                headers = resp.get("headers", {})
                break
        
        security_headers = {
            "content-security-policy": "Content Security Policy (CSP)",
            "x-frame-options": "X-Frame-Options (Clickjacking Protection)",
            "x-content-type-options": "X-Content-Type-Options (MIME Sniffing)",
            "x-xss-protection": "X-XSS-Protection",
            "strict-transport-security": "HSTS (HTTP Strict Transport Security)",
            "referrer-policy": "Referrer-Policy",
            "permissions-policy": "Permissions-Policy",
        }
        
        missing = []
        present = []
        
        for header, description in security_headers.items():
            header_lower = header.lower()
            found = False
            for h in headers.keys():
                if h.lower() == header_lower:
                    found = True
                    present.append(f"  ✅ {description}")
                    break
            if not found:
                missing.append(f"  ❌ {description}")
                
                # Log as vulnerability
                vuln = Vulnerability(
                    vuln_type="Missing Security Headers",
                    severity="Low",
                    url=browser._page.url,
                    parameter=header,
                    payload="",
                    description=f"Missing security header: {description}",
                    evidence=f"Header '{header}' not found in response",
                    recommendation=f"Add the {header} header to responses.",
                    owasp_category="A05:2021 - Security Misconfiguration",
                    confirmed=True
                )
                tracker.add_vulnerability(vuln)
        
        output = "🔒 Security Headers Analysis\n"
        output += "=" * 40 + "\n\n"
        
        if present:
            output += "Present:\n" + "\n".join(present) + "\n\n"
        
        if missing:
            output += "Missing:\n" + "\n".join(missing) + "\n"
        
        return output


class AnalyzeCookieSecurityTool(BaseTool):
    name: str = "analyze_cookie_security"
    description: str = """Analyze cookies for security issues.
    Checks for missing HttpOnly, Secure, and SameSite flags."""
    
    def _run(self) -> str:
        return asyncio.get_event_loop().run_until_complete(self._arun())
    
    async def _arun(self) -> str:
        browser = get_browser_manager()
        tracker = get_vuln_tracker()
        
        cookies_result = await browser.get_cookies()
        if not cookies_result["success"]:
            return f"Failed to get cookies: {cookies_result['error']}"
        
        cookies = cookies_result.get("cookies", [])
        if not cookies:
            return "No cookies found on this page."
        
        issues = []
        secure_cookies = []
        
        for cookie in cookies:
            name = cookie.get("name", "unknown")
            cookie_issues = []
            
            if not cookie.get("httpOnly"):
                cookie_issues.append("Missing HttpOnly")
            if not cookie.get("secure"):
                cookie_issues.append("Missing Secure")
            if not cookie.get("sameSite") or cookie.get("sameSite") == "None":
                cookie_issues.append("Weak SameSite")
            
            if cookie_issues:
                issues.append(f"  ⚠️ {name}: {', '.join(cookie_issues)}")
                
                # Log vulnerability
                vuln = Vulnerability(
                    vuln_type="Cookie Without Flags",
                    severity="Low",
                    url=browser._page.url,
                    parameter=name,
                    payload="",
                    description=f"Cookie '{name}' has security issues: {', '.join(cookie_issues)}",
                    evidence=f"Cookie flags: HttpOnly={cookie.get('httpOnly')}, Secure={cookie.get('secure')}, SameSite={cookie.get('sameSite')}",
                    recommendation="Set HttpOnly, Secure, and SameSite=Strict flags on all cookies.",
                    owasp_category="A05:2021 - Security Misconfiguration",
                    confirmed=True
                )
                tracker.add_vulnerability(vuln)
            else:
                secure_cookies.append(f"  ✅ {name}: Properly secured")
        
        output = f"🍪 Cookie Security Analysis ({len(cookies)} cookies)\n"
        output += "=" * 40 + "\n\n"
        
        if issues:
            output += "Issues Found:\n" + "\n".join(issues) + "\n\n"
        
        if secure_cookies:
            output += "Secure Cookies:\n" + "\n".join(secure_cookies) + "\n"
        
        return output


class SaveReportTool(BaseTool):
    name: str = "save_security_report"
    description: str = """Save the security scan report to a file.
    Generates both text and JSON reports."""
    
    def _run(self) -> str:
        tracker = get_vuln_tracker()
        
        import os
        from datetime import datetime
        
        # Create reports directory
        report_dir = SecurityConfig.REPORT_DIR
        os.makedirs(report_dir, exist_ok=True)
        
        # Generate filename
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        base_name = f"security_report_{timestamp}"
        
        # Save text report
        txt_path = tracker.save_report(os.path.join(report_dir, base_name), "txt")
        
        # Save JSON report
        json_path = tracker.save_report(os.path.join(report_dir, base_name), "json")
        
        return f"📄 Reports saved:\n  • {txt_path}\n  • {json_path}"
    
    async def _arun(self) -> str:
        return self._run()


# ============== Additional Input Schemas ==============

class LoginInput(BaseModel):
    username: str = Field(description="Username to login with")
    password: str = Field(description="Password to login with")
    username_selector: str = Field(description="CSS selector for username field", default="")
    password_selector: str = Field(description="CSS selector for password field", default="")
    submit_selector: str = Field(description="CSS selector for submit button", default="")


class CrawlPagesInput(BaseModel):
    max_pages: int = Field(description="Maximum number of pages to crawl", default=5)
    same_domain_only: bool = Field(description="Only crawl pages on the same domain", default=True)


class TestCSRFInput(BaseModel):
    form_selector: str = Field(description="CSS selector of the form to test for CSRF", default="form")


class TimeBasedSQLiInput(BaseModel):
    selector: str = Field(description="CSS selector of the input field to test")
    delay_seconds: int = Field(description="Delay in seconds to test for", default=5)


# ============== Authentication Tool ==============

class LoginTool(BaseTool):
    name: str = "login_to_application"
    description: str = """Login to a web application.
    Automatically finds login form fields or uses provided selectors.
    Use this before testing authenticated areas of an application."""
    args_schema: Type[BaseModel] = LoginInput
    
    def _run(self, username: str, password: str, username_selector: str = "", 
             password_selector: str = "", submit_selector: str = "") -> str:
        return asyncio.get_event_loop().run_until_complete(
            self._arun(username, password, username_selector, password_selector, submit_selector)
        )
    
    async def _arun(self, username: str, password: str, username_selector: str = "",
                    password_selector: str = "", submit_selector: str = "") -> str:
        browser = get_browser_manager()
        await browser.initialize()
        
        try:
            # If selectors not provided, try to find them automatically
            if not username_selector or not password_selector:
                elements = await browser.get_interactive_elements()
                if not elements["success"]:
                    return "❌ Failed to get page elements"
                
                inputs = elements.get("elements", {}).get("inputs", [])
                
                # Find username field
                for inp in inputs:
                    inp_type = inp.get("type", "").lower()
                    inp_name = (inp.get("name") or inp.get("id") or "").lower()
                    
                    if not username_selector:
                        if inp_type in ["text", "email"] or any(x in inp_name for x in ["user", "email", "login", "name"]):
                            username_selector = inp.get("selector")
                    
                    if not password_selector:
                        if inp_type == "password" or "pass" in inp_name:
                            password_selector = inp.get("selector")
                
                # Find submit button
                if not submit_selector:
                    buttons = elements.get("elements", {}).get("buttons", [])
                    for btn in buttons:
                        btn_text = (btn.get("text") or "").lower()
                        btn_type = btn.get("type", "").lower()
                        if btn_type == "submit" or any(x in btn_text for x in ["login", "sign in", "submit", "log in"]):
                            submit_selector = btn.get("selector")
                            break
            
            if not username_selector:
                return "❌ Could not find username field. Please provide username_selector."
            if not password_selector:
                return "❌ Could not find password field. Please provide password_selector."
            
            # Fill in credentials
            await browser._page.fill(username_selector, username)
            await browser._page.fill(password_selector, password)
            
            # Submit the form
            if submit_selector:
                await browser._page.click(submit_selector)
            else:
                await browser._page.press(password_selector, "Enter")
            
            # Wait for navigation
            await asyncio.sleep(2)
            
            # Check if login was successful
            current_url = browser._page.url
            content = await browser.get_page_content()
            page_text = content.get("content", "").lower() if content["success"] else ""
            
            # Look for indicators of successful login
            success_indicators = ["dashboard", "welcome", "logout", "sign out", "profile", "account", "my account"]
            failure_indicators = ["invalid", "incorrect", "failed", "error", "wrong password", "try again"]
            
            is_success = any(ind in page_text for ind in success_indicators)
            is_failure = any(ind in page_text for ind in failure_indicators)
            
            if is_success and not is_failure:
                return f"✅ Login successful!\n   Current URL: {current_url}\n   Ready to test authenticated areas."
            elif is_failure:
                return f"❌ Login failed. Invalid credentials or login error detected.\n   Current URL: {current_url}"
            else:
                return f"⚠️ Login status uncertain. Please verify manually.\n   Current URL: {current_url}"
                
        except Exception as e:
            return f"❌ Login error: {str(e)}"


# ============== Crawling Tool ==============

class CrawlPagesTool(BaseTool):
    name: str = "crawl_and_discover_pages"
    description: str = """Crawl the website to discover additional pages and forms.
    Finds links on the current page and visits them to discover more attack surface.
    Returns a list of discovered pages with their forms and inputs."""
    args_schema: Type[BaseModel] = CrawlPagesInput
    
    def _run(self, max_pages: int = 5, same_domain_only: bool = True) -> str:
        return asyncio.get_event_loop().run_until_complete(
            self._arun(max_pages, same_domain_only)
        )
    
    async def _arun(self, max_pages: int = 5, same_domain_only: bool = True) -> str:
        browser = get_browser_manager()
        tracker = get_vuln_tracker()
        await browser.initialize()
        
        from urllib.parse import urlparse, urljoin
        
        start_url = browser._page.url
        parsed_start = urlparse(start_url)
        base_domain = parsed_start.netloc
        
        visited = set()
        to_visit = [start_url]
        discovered_pages = []
        
        while to_visit and len(visited) < max_pages:
            current_url = to_visit.pop(0)
            
            if current_url in visited:
                continue
            
            visited.add(current_url)
            
            try:
                # Navigate to page
                result = await browser.navigate(current_url)
                if not result["success"]:
                    continue
                
                tracker.pages_scanned += 1
                
                # Get page info
                elements = await browser.get_interactive_elements()
                if not elements["success"]:
                    continue
                
                page_elements = elements.get("elements", {})
                inputs = page_elements.get("inputs", [])
                forms_count = len([i for i in inputs if i.get("type") != "hidden"])
                
                discovered_pages.append({
                    "url": current_url,
                    "title": result.get("title", "Unknown"),
                    "inputs": len(inputs),
                    "forms": forms_count
                })
                
                # Find more links
                links = page_elements.get("links", [])
                for link in links:
                    href = link.get("href", "")
                    if not href or href.startswith("#") or href.startswith("javascript:"):
                        continue
                    
                    # Make absolute URL
                    full_url = urljoin(current_url, href)
                    parsed_url = urlparse(full_url)
                    
                    # Check domain
                    if same_domain_only and parsed_url.netloc != base_domain:
                        continue
                    
                    # Skip already visited or queued
                    if full_url not in visited and full_url not in to_visit:
                        # Prioritize interesting pages
                        priority_keywords = ["login", "register", "admin", "dashboard", "user", "account", "profile", "settings", "search", "contact"]
                        if any(kw in full_url.lower() for kw in priority_keywords):
                            to_visit.insert(0, full_url)  # Add to front
                        else:
                            to_visit.append(full_url)
                
            except Exception as e:
                continue
        
        # Navigate back to start
        await browser.navigate(start_url)
        
        # Format output
        output = f"🔍 Crawl Results\n"
        output += f"{'='*50}\n"
        output += f"Pages discovered: {len(discovered_pages)}\n\n"
        
        total_inputs = 0
        for page in discovered_pages:
            output += f"📄 {page['title'][:40]}\n"
            output += f"   URL: {page['url'][:60]}...\n" if len(page['url']) > 60 else f"   URL: {page['url']}\n"
            output += f"   Inputs: {page['inputs']}, Forms: {page['forms']}\n\n"
            total_inputs += page['inputs']
        
        output += f"{'='*50}\n"
        output += f"Total testable inputs found: {total_inputs}\n"
        
        return output


# ============== CSRF Testing Tool ==============

class TestCSRFTool(BaseTool):
    name: str = "test_csrf_protection"
    description: str = """Test a form for CSRF (Cross-Site Request Forgery) protection.
    Checks if the form has anti-CSRF tokens and proper protections."""
    args_schema: Type[BaseModel] = TestCSRFInput
    
    def _run(self, form_selector: str = "form") -> str:
        return asyncio.get_event_loop().run_until_complete(self._arun(form_selector))
    
    async def _arun(self, form_selector: str = "form") -> str:
        browser = get_browser_manager()
        tracker = get_vuln_tracker()
        await browser.initialize()
        
        try:
            # Check for CSRF tokens in the form
            csrf_check = await browser._page.evaluate('''(formSelector) => {
                const form = document.querySelector(formSelector);
                if (!form) return { found: false, error: "Form not found" };
                
                const inputs = form.querySelectorAll('input[type="hidden"]');
                const csrfPatterns = ['csrf', 'token', '_token', 'authenticity', 'xsrf', 'nonce'];
                
                let csrfTokens = [];
                inputs.forEach(input => {
                    const name = (input.name || '').toLowerCase();
                    const id = (input.id || '').toLowerCase();
                    if (csrfPatterns.some(p => name.includes(p) || id.includes(p))) {
                        csrfTokens.push({
                            name: input.name,
                            hasValue: !!input.value,
                            valueLength: input.value ? input.value.length : 0
                        });
                    }
                });
                
                // Check form method
                const method = form.method ? form.method.toUpperCase() : 'GET';
                
                // Check for same-site cookie
                const cookies = document.cookie;
                
                return {
                    found: true,
                    method: method,
                    hasCSRFToken: csrfTokens.length > 0,
                    csrfTokens: csrfTokens,
                    action: form.action || window.location.href
                };
            }''', form_selector)
            
            if not csrf_check.get("found"):
                return f"❌ Form not found: {form_selector}"
            
            output = f"🔒 CSRF Protection Analysis\n"
            output += f"{'='*40}\n"
            output += f"Form Action: {csrf_check['action']}\n"
            output += f"Method: {csrf_check['method']}\n\n"
            
            if csrf_check['method'] == 'GET':
                output += "⚠️ Form uses GET method - state-changing actions should use POST\n"
            
            if csrf_check['hasCSRFToken']:
                output += "✅ CSRF token found:\n"
                for token in csrf_check['csrfTokens']:
                    output += f"   • {token['name']} (length: {token['valueLength']})\n"
            else:
                output += "❌ No CSRF token found!\n"
                
                # Log vulnerability
                vuln = Vulnerability(
                    vuln_type="CSRF",
                    severity="Medium",
                    url=browser._page.url,
                    parameter=form_selector,
                    payload="",
                    description="Form lacks CSRF protection token",
                    evidence=f"No anti-CSRF token found in form with action: {csrf_check['action']}",
                    recommendation="Implement anti-CSRF tokens for all state-changing forms.",
                    owasp_category="A01:2021 - Broken Access Control",
                    confirmed=True
                )
                tracker.add_vulnerability(vuln)
            
            # Check SameSite cookie
            cookies_result = await browser.get_cookies()
            if cookies_result["success"]:
                session_cookies = [c for c in cookies_result["cookies"] 
                                   if any(x in c.get("name", "").lower() for x in ["session", "sess", "sid"])]
                for cookie in session_cookies:
                    if not cookie.get("sameSite") or cookie.get("sameSite") == "None":
                        output += f"\n⚠️ Session cookie '{cookie['name']}' has weak SameSite setting\n"
            
            return output
            
        except Exception as e:
            return f"❌ CSRF test error: {str(e)}"


# ============== Time-Based SQLi Tool ==============

class TestTimeBasedSQLiTool(BaseTool):
    name: str = "test_time_based_sqli"
    description: str = """Test an input field for time-based blind SQL injection.
    This sends payloads that cause database delays if vulnerable.
    Useful when error-based detection doesn't work."""
    args_schema: Type[BaseModel] = TimeBasedSQLiInput
    
    def _run(self, selector: str, delay_seconds: int = 5) -> str:
        return asyncio.get_event_loop().run_until_complete(
            self._arun(selector, delay_seconds)
        )
    
    async def _arun(self, selector: str, delay_seconds: int = 5) -> str:
        browser = get_browser_manager()
        tracker = get_vuln_tracker()
        await browser.initialize()
        
        current_url = browser._page.url
        
        # Time-based payloads for different databases
        time_payloads = [
            f"' AND SLEEP({delay_seconds})--",  # MySQL
            f"' AND pg_sleep({delay_seconds})--",  # PostgreSQL
            f"'; WAITFOR DELAY '00:00:0{delay_seconds}'--",  # SQL Server
            f"' AND 1=DBMS_PIPE.RECEIVE_MESSAGE('a',{delay_seconds})--",  # Oracle
        ]
        
        results = []
        vulnerability_found = False
        
        for payload in time_payloads:
            try:
                # Measure baseline response time
                start_baseline = asyncio.get_event_loop().time()
                await browser._page.fill(selector, "test")
                await browser._page.press(selector, "Enter")
                await asyncio.sleep(0.5)
                baseline_time = asyncio.get_event_loop().time() - start_baseline
                
                # Navigate back
                if browser._page.url != current_url:
                    await browser.navigate(current_url)
                
                # Test with time-based payload
                start_test = asyncio.get_event_loop().time()
                await browser._page.fill(selector, payload)
                await browser._page.press(selector, "Enter")
                
                # Wait for potential delay
                await asyncio.sleep(delay_seconds + 2)
                test_time = asyncio.get_event_loop().time() - start_test
                
                tracker.payloads_sent += 1
                
                # Check if response was delayed
                time_difference = test_time - baseline_time
                
                if time_difference >= (delay_seconds - 1):  # Allow 1 second tolerance
                    vulnerability_found = True
                    results.append(f"🚨 VULNERABLE! Payload caused {time_difference:.1f}s delay")
                    
                    # Log vulnerability
                    result = AttackResult(
                        successful=True,
                        vulnerability_type="SQL Injection (Time-Based Blind)",
                        payload_used=payload,
                        target_url=current_url,
                        target_parameter=selector,
                        request_data={"payload": payload},
                        response_data={"delay": time_difference},
                        evidence=f"Response delayed by {time_difference:.1f} seconds (expected {delay_seconds}s)",
                        detection_method="time_based"
                    )
                    tracker.add_attack_result(result)
                    break
                else:
                    results.append(f"❌ No delay detected ({time_difference:.1f}s)")
                
                # Navigate back
                if browser._page.url != current_url:
                    await browser.navigate(current_url)
                    
            except Exception as e:
                results.append(f"⚠️ Error: {str(e)[:30]}")
                if browser._page.url != current_url:
                    try:
                        await browser.navigate(current_url)
                    except:
                        pass
        
        output = f"⏱️ Time-Based SQL Injection Test\n"
        output += f"{'='*40}\n"
        output += f"Target: {selector}\n"
        output += f"Delay: {delay_seconds} seconds\n\n"
        output += "Results:\n"
        for r in results:
            output += f"  {r}\n"
        
        if vulnerability_found:
            output += f"\n🚨 TIME-BASED BLIND SQL INJECTION CONFIRMED!"
        else:
            output += f"\n✅ No time-based SQL injection detected"
        
        return output


# ============== Technology Fingerprinting Tool ==============

class FingerprintTechnologyTool(BaseTool):
    name: str = "fingerprint_technology"
    description: str = """Detect technologies and frameworks used by the web application.
    Identifies CMS, frameworks, libraries, and server software."""
    
    def _run(self) -> str:
        return asyncio.get_event_loop().run_until_complete(self._arun())
    
    async def _arun(self) -> str:
        browser = get_browser_manager()
        await browser.initialize()
        
        try:
            # Get page content and headers
            content_result = await browser.get_page_content()
            network = await browser.get_network_activity(limit=5)
            
            page_content = content_result.get("content", "").lower() if content_result["success"] else ""
            
            # Get response headers
            headers = {}
            for req in network.get("recent_requests", []):
                if req.get("resource_type") == "document":
                    headers = {k.lower(): v for k, v in req.get("headers", {}).items()}
                    break
            
            detected = []
            
            # Server detection
            if "server" in headers:
                detected.append(f"🖥️ Server: {headers['server']}")
            if "x-powered-by" in headers:
                detected.append(f"⚙️ Powered By: {headers['x-powered-by']}")
            
            # Framework detection from page content
            tech_patterns = {
                "WordPress": ["wp-content", "wp-includes", "wordpress"],
                "Drupal": ["drupal", "sites/all", "sites/default"],
                "Joomla": ["joomla", "/components/com_"],
                "Django": ["csrfmiddlewaretoken", "__admin__"],
                "Laravel": ["laravel_session", "laravel"],
                "Ruby on Rails": ["csrf-token", "rails", "authenticity_token"],
                "ASP.NET": ["__viewstate", "__eventvalidation", "asp.net"],
                "React": ["react", "_reactroot", "data-reactroot"],
                "Vue.js": ["vue", "v-cloak", "data-v-"],
                "Angular": ["ng-", "angular", "ng-app"],
                "jQuery": ["jquery"],
                "Bootstrap": ["bootstrap"],
                "PHP": [".php", "phpsessid"],
            }
            
            for tech, patterns in tech_patterns.items():
                if any(p in page_content for p in patterns):
                    detected.append(f"📦 {tech}")
            
            # Check meta generator
            generator_check = await browser._page.evaluate('''() => {
                const meta = document.querySelector('meta[name="generator"]');
                return meta ? meta.content : null;
            }''')
            if generator_check:
                detected.append(f"🏷️ Generator: {generator_check}")
            
            output = f"🔍 Technology Fingerprinting\n"
            output += f"{'='*40}\n"
            output += f"URL: {browser._page.url}\n\n"
            
            if detected:
                output += "Detected Technologies:\n"
                for tech in detected:
                    output += f"  {tech}\n"
            else:
                output += "No specific technologies detected.\n"
            
            return output
            
        except Exception as e:
            return f"❌ Fingerprinting error: {str(e)}"


# ============== Get All Security Tools ==============

def get_security_tools() -> list:
    """Get all security testing tools"""
    # Import SQLMap tools
    sqlmap_tools = []
    try:
        from .sqlmap_tools import get_sqlmap_tools
        sqlmap_tools = get_sqlmap_tools()
    except Exception as e:
        # Log but don't fail - SQLMap tools are optional
        import logging
        logging.getLogger(__name__).warning(f"SQLMap tools not loaded: {e}")
    
    base_tools = [
        GetPayloadsTool(),
        TestInputFieldTool(),
        LogVulnerabilityTool(),
        GetVulnerabilityReportTool(),
        StartSecurityScanTool(),
        CheckResponseForVulnsTool(),
        EnumerateDirectoriesTool(),
        GetSecurityHeadersTool(),
        AnalyzeCookieSecurityTool(),
        SaveReportTool(),
        # New tools
        LoginTool(),
        CrawlPagesTool(),
        TestCSRFTool(),
        TestTimeBasedSQLiTool(),
        FingerprintTechnologyTool(),
    ]
    
    # Add SQLMap tools if available
    return base_tools + sqlmap_tools
