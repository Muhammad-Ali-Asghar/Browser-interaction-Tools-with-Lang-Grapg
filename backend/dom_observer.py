"""
DOM Observer - Tracks changes to the DOM structure
Useful for detecting dynamic content changes, XSS injections, and verifying actions
"""

from typing import Dict, Any, List, Optional
from dataclasses import dataclass, field
from datetime import datetime
import json


@dataclass
class DOMSnapshot:
    """Represents a snapshot of the DOM at a point in time"""
    timestamp: str
    url: str
    title: str
    elements_count: int
    forms: List[Dict[str, Any]]
    inputs: List[Dict[str, Any]]
    scripts: List[Dict[str, Any]]
    iframes: List[Dict[str, Any]]
    event_listeners: List[Dict[str, Any]]
    alerts_detected: List[str]
    console_messages: List[Dict[str, Any]]
    html_hash: str
    body_text_length: int
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "url": self.url,
            "title": self.title,
            "elements_count": self.elements_count,
            "forms": self.forms,
            "inputs": self.inputs,
            "scripts": self.scripts,
            "iframes": self.iframes,
            "event_listeners": self.event_listeners,
            "alerts_detected": self.alerts_detected,
            "console_messages": self.console_messages,
            "html_hash": self.html_hash,
            "body_text_length": self.body_text_length
        }


@dataclass
class DOMChange:
    """Represents a change detected between two DOM snapshots"""
    change_type: str  # 'added', 'removed', 'modified'
    element_type: str  # 'script', 'input', 'form', 'iframe', 'text', etc.
    description: str
    details: Dict[str, Any] = field(default_factory=dict)
    severity: str = "info"  # 'info', 'warning', 'critical'


class DOMChangeAnalyzer:
    """Analyzes differences between DOM snapshots"""
    
    @staticmethod
    def compare_snapshots(before: DOMSnapshot, after: DOMSnapshot) -> List[DOMChange]:
        """Compare two DOM snapshots and return list of changes"""
        changes = []
        
        # Check URL change
        if before.url != after.url:
            changes.append(DOMChange(
                change_type="modified",
                element_type="navigation",
                description=f"Page navigated from {before.url} to {after.url}",
                details={"before": before.url, "after": after.url}
            ))
        
        # Check title change
        if before.title != after.title:
            changes.append(DOMChange(
                change_type="modified",
                element_type="title",
                description=f"Page title changed from '{before.title}' to '{after.title}'",
                details={"before": before.title, "after": after.title}
            ))
        
        # Check for new scripts (potential XSS)
        before_scripts = {s.get('src', s.get('content', ''))[:100] for s in before.scripts}
        after_scripts = {s.get('src', s.get('content', ''))[:100] for s in after.scripts}
        
        new_scripts = after_scripts - before_scripts
        for script in new_scripts:
            changes.append(DOMChange(
                change_type="added",
                element_type="script",
                description=f"New script detected: {script[:100]}...",
                details={"script": script},
                severity="critical" if not script.startswith('http') else "warning"
            ))
        
        removed_scripts = before_scripts - after_scripts
        for script in removed_scripts:
            changes.append(DOMChange(
                change_type="removed",
                element_type="script",
                description=f"Script removed: {script[:100]}...",
                details={"script": script}
            ))
        
        # Check for new iframes (potential clickjacking or injection)
        before_iframes = {f.get('src', '') for f in before.iframes}
        after_iframes = {f.get('src', '') for f in after.iframes}
        
        new_iframes = after_iframes - before_iframes
        for iframe in new_iframes:
            changes.append(DOMChange(
                change_type="added",
                element_type="iframe",
                description=f"New iframe detected: {iframe}",
                details={"src": iframe},
                severity="warning"
            ))
        
        # Check for alerts (XSS indicator)
        new_alerts = set(after.alerts_detected) - set(before.alerts_detected)
        for alert in new_alerts:
            changes.append(DOMChange(
                change_type="added",
                element_type="alert",
                description=f"Alert triggered: {alert}",
                details={"message": alert},
                severity="critical"
            ))
        
        # Check for console errors/messages
        before_console = {json.dumps(m) for m in before.console_messages}
        after_console = {json.dumps(m) for m in after.console_messages}
        
        new_console = after_console - before_console
        for msg_json in new_console:
            msg = json.loads(msg_json)
            severity = "warning" if msg.get('type') == 'error' else "info"
            changes.append(DOMChange(
                change_type="added",
                element_type="console",
                description=f"Console {msg.get('type', 'log')}: {msg.get('text', '')[:200]}",
                details=msg,
                severity=severity
            ))
        
        # Check for new form fields (might indicate DOM manipulation)
        before_inputs = {(i.get('name', ''), i.get('type', ''), i.get('id', '')) for i in before.inputs}
        after_inputs = {(i.get('name', ''), i.get('type', ''), i.get('id', '')) for i in after.inputs}
        
        new_inputs = after_inputs - before_inputs
        for inp in new_inputs:
            changes.append(DOMChange(
                change_type="added",
                element_type="input",
                description=f"New input field: name='{inp[0]}', type='{inp[1]}', id='{inp[2]}'",
                details={"name": inp[0], "type": inp[1], "id": inp[2]},
                severity="warning" if inp[1] in ['hidden', 'password'] else "info"
            ))
        
        removed_inputs = before_inputs - after_inputs
        for inp in removed_inputs:
            changes.append(DOMChange(
                change_type="removed",
                element_type="input",
                description=f"Input field removed: name='{inp[0]}', type='{inp[1]}'",
                details={"name": inp[0], "type": inp[1], "id": inp[2]}
            ))
        
        # Check element count change
        element_diff = after.elements_count - before.elements_count
        if abs(element_diff) > 10:
            changes.append(DOMChange(
                change_type="modified",
                element_type="dom_size",
                description=f"DOM size changed significantly: {element_diff:+d} elements",
                details={"before": before.elements_count, "after": after.elements_count},
                severity="info"
            ))
        
        # Check text content change
        text_diff = after.body_text_length - before.body_text_length
        if abs(text_diff) > 500:
            changes.append(DOMChange(
                change_type="modified",
                element_type="text_content",
                description=f"Page text content changed: {text_diff:+d} characters",
                details={"before": before.body_text_length, "after": after.body_text_length}
            ))
        
        return changes
    
    @staticmethod
    def format_changes(changes: List[DOMChange]) -> str:
        """Format changes into a readable string"""
        if not changes:
            return "No DOM changes detected."
        
        output = f"## DOM Changes Detected ({len(changes)} changes)\n\n"
        
        # Group by severity
        critical = [c for c in changes if c.severity == "critical"]
        warnings = [c for c in changes if c.severity == "warning"]
        info = [c for c in changes if c.severity == "info"]
        
        if critical:
            output += "### 🚨 CRITICAL CHANGES\n"
            for c in critical:
                output += f"- **[{c.change_type.upper()}] {c.element_type}**: {c.description}\n"
            output += "\n"
        
        if warnings:
            output += "### ⚠️ WARNINGS\n"
            for c in warnings:
                output += f"- **[{c.change_type.upper()}] {c.element_type}**: {c.description}\n"
            output += "\n"
        
        if info:
            output += "### ℹ️ INFO\n"
            for c in info:
                output += f"- [{c.change_type}] {c.element_type}: {c.description}\n"
        
        return output
