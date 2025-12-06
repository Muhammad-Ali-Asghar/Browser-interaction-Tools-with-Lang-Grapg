"""
OWASP Top 10 Mapping and Severity Rating
Maps vulnerabilities to OWASP categories and provides severity ratings
"""

from typing import Dict, List, Any
from enum import Enum


class SeverityRating(Enum):
    """Severity ratings for vulnerabilities"""
    CRITICAL = 4
    HIGH = 3
    MEDIUM = 2
    LOW = 1
    INFO = 0
    
    @classmethod
    def from_string(cls, severity: str) -> 'SeverityRating':
        """Convert string to SeverityRating"""
        mapping = {
            "critical": cls.CRITICAL,
            "high": cls.HIGH,
            "medium": cls.MEDIUM,
            "low": cls.LOW,
            "info": cls.INFO,
            "informational": cls.INFO,
        }
        return mapping.get(severity.lower(), cls.MEDIUM)
    
    def __str__(self) -> str:
        return self.name.capitalize()


class OWASPMapping:
    """OWASP Top 10 2021 Mapping"""
    
    # OWASP Top 10 2021 Categories
    CATEGORIES = {
        "A01": {
            "id": "A01:2021",
            "name": "Broken Access Control",
            "description": "Access control enforces policy such that users cannot act outside of their intended permissions.",
            "vulnerabilities": [
                "Authentication Bypass",
                "Authorization Bypass", 
                "Insecure Direct Object Reference",
                "IDOR",
                "Path Traversal",
                "Directory Traversal",
                "Privilege Escalation",
                "CSRF",
                "Cross-Site Request Forgery",
                "Forced Browsing",
                "Missing Function Level Access Control",
            ]
        },
        "A02": {
            "id": "A02:2021",
            "name": "Cryptographic Failures",
            "description": "Failures related to cryptography which often lead to exposure of sensitive data.",
            "vulnerabilities": [
                "Sensitive Data Exposure",
                "Weak Encryption",
                "Missing Encryption",
                "Hardcoded Credentials",
                "Weak Password Storage",
                "Insecure Transport",
                "Missing HTTPS",
                "Weak TLS",
                "Information Disclosure",
            ]
        },
        "A03": {
            "id": "A03:2021",
            "name": "Injection",
            "description": "Injection flaws occur when untrusted data is sent to an interpreter as part of a command or query.",
            "vulnerabilities": [
                "SQL Injection",
                "SQLi",
                "NoSQL Injection",
                "Command Injection",
                "OS Command Injection",
                "LDAP Injection",
                "XPath Injection",
                "XSS",
                "Cross-Site Scripting",
                "XSS (Reflected)",
                "XSS (Stored)",
                "XSS (DOM-based)",
                "HTML Injection",
                "Template Injection",
                "SSTI",
                "Header Injection",
                "Email Injection",
                "Code Injection",
            ]
        },
        "A04": {
            "id": "A04:2021",
            "name": "Insecure Design",
            "description": "Insecure design represents different weaknesses, expressed as missing or ineffective control design.",
            "vulnerabilities": [
                "Insecure Design",
                "Business Logic Flaw",
                "Race Condition",
                "Mass Assignment",
                "Insecure Direct Object Reference",
            ]
        },
        "A05": {
            "id": "A05:2021",
            "name": "Security Misconfiguration",
            "description": "Security misconfiguration is the most commonly seen issue.",
            "vulnerabilities": [
                "Security Misconfiguration",
                "Default Credentials",
                "Directory Listing",
                "Verbose Error Messages",
                "Missing Security Headers",
                "Unnecessary Features Enabled",
                "Outdated Software",
                "Debug Mode Enabled",
                "Exposed Admin Interface",
                "CORS Misconfiguration",
            ]
        },
        "A06": {
            "id": "A06:2021",
            "name": "Vulnerable and Outdated Components",
            "description": "Components with known vulnerabilities can undermine application defenses.",
            "vulnerabilities": [
                "Outdated Component",
                "Vulnerable Dependency",
                "Using Components with Known Vulnerabilities",
                "Unpatched Software",
                "End of Life Software",
            ]
        },
        "A07": {
            "id": "A07:2021",
            "name": "Identification and Authentication Failures",
            "description": "Confirmation of the user's identity, authentication, and session management is critical.",
            "vulnerabilities": [
                "Weak Authentication",
                "Authentication Bypass",
                "Broken Authentication",
                "Session Fixation",
                "Session Hijacking",
                "Weak Password Policy",
                "Credential Stuffing",
                "Brute Force",
                "Missing Multi-Factor Authentication",
                "Insecure Password Recovery",
            ]
        },
        "A08": {
            "id": "A08:2021",
            "name": "Software and Data Integrity Failures",
            "description": "Software and data integrity failures relate to code and infrastructure that does not protect against integrity violations.",
            "vulnerabilities": [
                "Insecure Deserialization",
                "Code Injection",
                "Remote Code Execution",
                "RCE",
                "XXE",
                "XML External Entity",
                "Object Injection",
                "Prototype Pollution",
            ]
        },
        "A09": {
            "id": "A09:2021",
            "name": "Security Logging and Monitoring Failures",
            "description": "Insufficient logging and monitoring, coupled with missing or ineffective integration with incident response.",
            "vulnerabilities": [
                "Insufficient Logging",
                "Missing Audit Trail",
                "Log Injection",
                "Missing Monitoring",
                "No Alerting",
            ]
        },
        "A10": {
            "id": "A10:2021",
            "name": "Server-Side Request Forgery (SSRF)",
            "description": "SSRF flaws occur when a web application is fetching a remote resource without validating the user-supplied URL.",
            "vulnerabilities": [
                "SSRF",
                "Server-Side Request Forgery",
                "Blind SSRF",
            ]
        }
    }
    
    # Severity mapping for vulnerability types
    SEVERITY_MAP: Dict[str, str] = {
        # Critical
        "SQL Injection": "Critical",
        "Command Injection": "Critical",
        "OS Command Injection": "Critical",
        "Remote Code Execution": "Critical",
        "RCE": "Critical",
        "Insecure Deserialization": "Critical",
        "Authentication Bypass": "Critical",
        "XXE": "Critical",
        "XML External Entity": "Critical",
        
        # High
        "XSS (Stored)": "High",
        "XSS (Reflected)": "High",
        "XSS (DOM-based)": "High",
        "Path Traversal": "High",
        "Directory Traversal": "High",
        "SSRF": "High",
        "Server-Side Request Forgery": "High",
        "Privilege Escalation": "High",
        "Insecure Direct Object Reference": "High",
        "IDOR": "High",
        "LDAP Injection": "High",
        "Template Injection": "High",
        "SSTI": "High",
        "Sensitive Data Exposure": "High",
        
        # Medium
        "CSRF": "Medium",
        "Cross-Site Request Forgery": "Medium",
        "XSS": "Medium",
        "Cross-Site Scripting": "Medium",
        "Open Redirect": "Medium",
        "Session Fixation": "Medium",
        "Security Misconfiguration": "Medium",
        "CORS Misconfiguration": "Medium",
        "Information Disclosure": "Medium",
        "Weak Password Policy": "Medium",
        "Missing Function Level Access Control": "Medium",
        "Business Logic Flaw": "Medium",
        
        # Low
        "Missing Security Headers": "Low",
        "Cookie Without Flags": "Low",
        "Verbose Error Messages": "Low",
        "Directory Listing": "Low",
        "Clickjacking": "Low",
        "Missing HTTPS": "Low",
        "Outdated Component": "Low",
        "Information Leakage": "Low",
        
        # Info
        "Banner Disclosure": "Info",
        "Technology Detection": "Info",
        "Email Disclosure": "Info",
    }
    
    @classmethod
    def get_owasp_category(cls, vuln_type: str) -> str:
        """Get OWASP category for a vulnerability type"""
        vuln_type_lower = vuln_type.lower()
        
        for category_id, category_data in cls.CATEGORIES.items():
            for vuln in category_data["vulnerabilities"]:
                if vuln.lower() == vuln_type_lower or vuln_type_lower in vuln.lower():
                    return f"{category_data['id']} - {category_data['name']}"
        
        return "A00:2021 - Uncategorized"
    
    @classmethod
    def get_severity(cls, vuln_type: str) -> str:
        """Get severity for a vulnerability type"""
        # Check exact match first
        if vuln_type in cls.SEVERITY_MAP:
            return cls.SEVERITY_MAP[vuln_type]
        
        # Check partial match
        vuln_type_lower = vuln_type.lower()
        for key, severity in cls.SEVERITY_MAP.items():
            if key.lower() in vuln_type_lower or vuln_type_lower in key.lower():
                return severity
        
        return "Medium"  # Default
    
    @classmethod
    def get_category_details(cls, category_id: str) -> Dict[str, Any]:
        """Get details for an OWASP category"""
        # Handle both "A01" and "A01:2021" formats
        short_id = category_id.split(":")[0] if ":" in category_id else category_id
        return cls.CATEGORIES.get(short_id, {})
    
    @classmethod
    def get_all_categories(cls) -> List[Dict[str, Any]]:
        """Get all OWASP categories"""
        return [
            {"id": cat_id, **cat_data}
            for cat_id, cat_data in cls.CATEGORIES.items()
        ]
    
    @classmethod
    def get_recommendation(cls, vuln_type: str) -> str:
        """Get remediation recommendation for a vulnerability type"""
        recommendations = {
            "SQL Injection": "Use parameterized queries or prepared statements. Implement input validation and use ORM frameworks.",
            "XSS": "Encode all user input before rendering. Implement Content Security Policy (CSP). Use frameworks with auto-escaping.",
            "XSS (Reflected)": "Encode all user input in responses. Implement CSP headers. Validate and sanitize input.",
            "XSS (Stored)": "Sanitize and encode all stored user input. Implement CSP. Use HTML sanitization libraries.",
            "XSS (DOM-based)": "Avoid using innerHTML with user data. Use safe DOM APIs like textContent. Implement CSP.",
            "Command Injection": "Never pass user input to system commands. Use parameterized APIs. Implement strict input validation.",
            "Path Traversal": "Validate and sanitize file paths. Use allowlists. Implement proper access controls.",
            "CSRF": "Implement anti-CSRF tokens. Use SameSite cookie attribute. Verify Origin/Referer headers.",
            "SSRF": "Validate and sanitize URLs. Use allowlists for permitted hosts. Block internal IP ranges.",
            "XXE": "Disable external entity processing. Use less complex data formats like JSON.",
            "Authentication Bypass": "Implement proper session management. Use secure password hashing. Enable MFA.",
            "IDOR": "Implement proper access controls. Validate user permissions for each request.",
            "Security Misconfiguration": "Follow security hardening guides. Remove default credentials. Disable unnecessary features.",
            "Missing Security Headers": "Implement security headers: CSP, X-Frame-Options, X-Content-Type-Options, HSTS.",
            "Sensitive Data Exposure": "Encrypt sensitive data at rest and in transit. Use strong encryption algorithms.",
        }
        
        # Check exact match
        if vuln_type in recommendations:
            return recommendations[vuln_type]
        
        # Check partial match
        for key, rec in recommendations.items():
            if key.lower() in vuln_type.lower() or vuln_type.lower() in key.lower():
                return rec
        
        return f"Review and remediate the {vuln_type} vulnerability following security best practices and OWASP guidelines."
    
    @classmethod
    def get_cwe_mapping(cls, vuln_type: str) -> str:
        """Get CWE ID for a vulnerability type"""
        cwe_map = {
            "SQL Injection": "CWE-89",
            "XSS": "CWE-79",
            "XSS (Reflected)": "CWE-79",
            "XSS (Stored)": "CWE-79",
            "XSS (DOM-based)": "CWE-79",
            "Command Injection": "CWE-78",
            "Path Traversal": "CWE-22",
            "CSRF": "CWE-352",
            "SSRF": "CWE-918",
            "XXE": "CWE-611",
            "Authentication Bypass": "CWE-287",
            "IDOR": "CWE-639",
            "Open Redirect": "CWE-601",
            "Information Disclosure": "CWE-200",
            "Insecure Deserialization": "CWE-502",
        }
        return cwe_map.get(vuln_type, "CWE-Unknown")
