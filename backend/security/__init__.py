"""
Security Module for Browser Automation Agent
Provides vulnerability scanning, attack payloads, and OWASP compliance checking
"""

from .vulnerability import Vulnerability, AttackResult, VulnerabilityTracker
from .payloads import PayloadGenerator
from .owasp import OWASPMapping, SeverityRating
from .config import SecurityConfig

# Lazy imports to avoid circular dependencies
def get_scanner():
    from .scanner import SecurityScanner
    return SecurityScanner

def get_report_generator():
    from .report_generator import ReportGenerator
    return ReportGenerator

__all__ = [
    'Vulnerability',
    'AttackResult', 
    'VulnerabilityTracker',
    'PayloadGenerator',
    'OWASPMapping',
    'SeverityRating',
    'SecurityConfig',
    'get_scanner',
    'get_report_generator',
]
