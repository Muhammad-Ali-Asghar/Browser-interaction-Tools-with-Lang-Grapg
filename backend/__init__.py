"""
Browser Automation Backend
LangChain-powered browser automation with Playwright
"""

from .browser_manager import BrowserManager
from .browser_tools import get_all_browser_tools, get_browser_manager, set_browser_manager
from .agent import BrowserAgent, VisionBrowserAgent, create_browser_agent

__all__ = [
    "BrowserManager",
    "BrowserAgent", 
    "VisionBrowserAgent",
    "create_browser_agent",
    "get_all_browser_tools",
    "get_browser_manager",
    "set_browser_manager",
]

__version__ = "1.0.0"
