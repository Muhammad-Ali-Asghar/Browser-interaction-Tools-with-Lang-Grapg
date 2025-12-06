"""
Security Scanner - Orchestrates automated security scans
"""

import asyncio
from typing import Dict, Any, List, Optional
from datetime import datetime
import logging

from .payloads import PayloadGenerator
from .vulnerability import VulnerabilityTracker, Vulnerability, AttackResult
from .owasp import OWASPMapping
from .config import SecurityConfig

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class SecurityScanner:
    """Orchestrates automated security scans using browser automation"""
    
    def __init__(self, browser_manager):
        self.browser = browser_manager
        self.tracker = VulnerabilityTracker()
        self.config = SecurityConfig()
        self.scan_running = False
        self.current_url = ""
        
    async def start_scan(self, target_url: str) -> Dict[str, Any]:
        """Start a new security scan"""
        self.scan_running = True
        self.current_url = target_url
        self.tracker.start_scan(target_url)
        
        logger.info(f"Starting security scan for: {target_url}")
        
        # Navigate to target
        result = await self.browser.navigate(target_url)
        if not result["success"]:
            return {"success": False, "error": f"Failed to navigate to target: {result.get('error')}"}
        
        return {
            "success": True,
            "message": f"Scan started for {target_url}",
            "scan_id": datetime.now().strftime("%Y%m%d_%H%M%S")
        }
    
    async def scan_page(self) -> Dict[str, Any]:
        """Scan the current page for vulnerabilities"""
        results = {
            "url": self.browser._page.url,
            "forms_found": 0,
            "inputs_tested": 0,
            "vulnerabilities_found": 0,
            "details": []
        }
        
        self.tracker.pages_scanned += 1
        
        # Get interactive elements
        elements_result = await self.browser.get_interactive_elements()
        if not elements_result["success"]:
            return {"success": False, "error": "Failed to get interactive elements"}
        
        elements = elements_result["elements"]
        inputs = elements.get("inputs", [])
        
        results["forms_found"] = len(elements.get("buttons", []))
        
        # Test each input field
        for inp in inputs:
            selector = inp.get("selector")
            input_type = inp.get("type", "text")
            
            # Skip certain input types
            if input_type in ["hidden", "submit", "button", "file", "image"]:
                continue
            
            results["inputs_tested"] += 1
            self.tracker.forms_tested += 1
            
            # Test for different vulnerability types
            for vuln_type in ["sqli", "xss"]:
                vuln_result = await self.test_input(selector, vuln_type)
                if vuln_result.get("vulnerable"):
                    results["vulnerabilities_found"] += 1
                    results["details"].append(vuln_result)
        
        return {"success": True, "results": results}
    
    async def test_input(self, selector: str, vuln_type: str, payload_count: int = 3) -> Dict[str, Any]:
        """Test a specific input for vulnerabilities"""
        payloads = PayloadGenerator.get_all_payloads(vuln_type, "standard")[:payload_count]
        current_url = self.browser._page.url
        
        for payload in payloads:
            try:
                # Start DOM observation
                await self.browser.start_dom_observation()
                
                # Fill and submit
                await self.browser._page.fill(selector, "")
                await self.browser._page.fill(selector, payload)
                await self.browser._page.press(selector, "Enter")
                await asyncio.sleep(0.5)
                
                # Check for vulnerability indicators
                dom_result = await self.browser.compare_dom_state()
                
                # Check for alerts (XSS)
                alerts = dom_result.get("alerts", [])
                if alerts:
                    result = AttackResult(
                        successful=True,
                        vulnerability_type="XSS",
                        payload_used=payload,
                        target_url=current_url,
                        target_parameter=selector,
                        request_data={"payload": payload},
                        response_data={"alerts": alerts},
                        evidence=f"Alert triggered: {alerts[0]}",
                        detection_method="alert"
                    )
                    self.tracker.add_attack_result(result)
                    await self.browser.stop_dom_observation()
                    
                    # Navigate back
                    if self.browser._page.url != current_url:
                        await self.browser.navigate(current_url)
                    
                    return {"vulnerable": True, "type": "XSS", "payload": payload, "evidence": alerts[0]}
                
                # Check response for SQL errors
                if vuln_type == "sqli":
                    content = await self.browser.get_page_content()
                    if content["success"]:
                        page_text = content.get("content", "").lower()
                        for pattern in SecurityConfig.SQL_ERROR_PATTERNS[:10]:
                            if pattern.lower() in page_text:
                                result = AttackResult(
                                    successful=True,
                                    vulnerability_type="SQL Injection",
                                    payload_used=payload,
                                    target_url=current_url,
                                    target_parameter=selector,
                                    request_data={"payload": payload},
                                    response_data={"error": pattern},
                                    evidence=f"SQL error: {pattern}",
                                    detection_method="error_message"
                                )
                                self.tracker.add_attack_result(result)
                                await self.browser.stop_dom_observation()
                                
                                if self.browser._page.url != current_url:
                                    await self.browser.navigate(current_url)
                                
                                return {"vulnerable": True, "type": "SQL Injection", "payload": payload, "evidence": pattern}
                
                await self.browser.stop_dom_observation()
                self.tracker.payloads_sent += 1
                
                # Navigate back if needed
                if self.browser._page.url != current_url:
                    await self.browser.navigate(current_url)
                    
            except Exception as e:
                logger.error(f"Error testing input: {e}")
                await self.browser.stop_dom_observation()
        
        return {"vulnerable": False, "type": vuln_type, "selector": selector}
    
    async def check_security_headers(self) -> List[Dict[str, Any]]:
        """Check for missing security headers"""
        issues = []
        
        network = await self.browser.get_network_activity(limit=5)
        headers = {}
        
        for req in network.get("recent_requests", []):
            if req.get("resource_type") == "document":
                headers = req.get("headers", {})
                break
        
        required_headers = [
            "content-security-policy",
            "x-frame-options", 
            "x-content-type-options",
            "strict-transport-security",
            "x-xss-protection",
        ]
        
        headers_lower = {k.lower(): v for k, v in headers.items()}
        
        for header in required_headers:
            if header not in headers_lower:
                vuln = Vulnerability(
                    vuln_type="Missing Security Headers",
                    severity="Low",
                    url=self.browser._page.url,
                    parameter=header,
                    payload="",
                    description=f"Missing header: {header}",
                    evidence="Header not present in response",
                    recommendation=f"Add {header} header",
                    owasp_category="A05:2021 - Security Misconfiguration",
                    confirmed=True
                )
                self.tracker.add_vulnerability(vuln)
                issues.append({"header": header, "status": "missing"})
        
        return issues
    
    async def check_cookies(self) -> List[Dict[str, Any]]:
        """Check cookie security"""
        issues = []
        
        cookies_result = await self.browser.get_cookies()
        if not cookies_result["success"]:
            return issues
        
        for cookie in cookies_result.get("cookies", []):
            cookie_issues = []
            
            if not cookie.get("httpOnly"):
                cookie_issues.append("HttpOnly missing")
            if not cookie.get("secure"):
                cookie_issues.append("Secure missing")
            if not cookie.get("sameSite") or cookie.get("sameSite") == "None":
                cookie_issues.append("SameSite weak")
            
            if cookie_issues:
                vuln = Vulnerability(
                    vuln_type="Cookie Without Flags",
                    severity="Low",
                    url=self.browser._page.url,
                    parameter=cookie.get("name"),
                    payload="",
                    description=f"Cookie issues: {', '.join(cookie_issues)}",
                    evidence=str(cookie),
                    recommendation="Set HttpOnly, Secure, and SameSite flags",
                    owasp_category="A05:2021 - Security Misconfiguration",
                    confirmed=True
                )
                self.tracker.add_vulnerability(vuln)
                issues.append({"cookie": cookie.get("name"), "issues": cookie_issues})
        
        return issues
    
    async def run_full_scan(self, target_url: str) -> Dict[str, Any]:
        """Run a comprehensive security scan"""
        logger.info(f"Starting full scan of {target_url}")
        
        # Start scan
        start_result = await self.start_scan(target_url)
        if not start_result["success"]:
            return start_result
        
        scan_results = {
            "target": target_url,
            "start_time": datetime.now().isoformat(),
            "pages_scanned": 0,
            "vulnerabilities": [],
            "headers_check": [],
            "cookies_check": [],
        }
        
        # Scan current page
        page_result = await self.scan_page()
        if page_result["success"]:
            scan_results["pages_scanned"] += 1
        
        # Check security headers
        scan_results["headers_check"] = await self.check_security_headers()
        
        # Check cookies
        scan_results["cookies_check"] = await self.check_cookies()
        
        # End scan
        self.tracker.end_scan()
        self.scan_running = False
        
        scan_results["end_time"] = datetime.now().isoformat()
        scan_results["summary"] = self.tracker.get_summary()
        
        return {"success": True, "results": scan_results}
    
    def get_report(self) -> str:
        """Get the formatted vulnerability report"""
        return self.tracker.get_formatted_report()
    
    def save_report(self, filepath: str, format: str = "txt") -> str:
        """Save the report to a file"""
        return self.tracker.save_report(filepath, format)
    
    def get_tracker(self) -> VulnerabilityTracker:
        """Get the vulnerability tracker"""
        return self.tracker
