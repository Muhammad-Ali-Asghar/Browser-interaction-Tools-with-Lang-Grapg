"""
LangChain Tools for Browser Automation
These tools allow an LLM to control a headless browser
"""

import asyncio
from typing import Optional, Type
from pydantic import BaseModel, Field
from langchain_core.tools import BaseTool
from browser_manager import BrowserManager


# Global browser manager instance
_browser_manager: Optional[BrowserManager] = None


def get_browser_manager() -> BrowserManager:
    """Get or create the global browser manager instance"""
    global _browser_manager
    if _browser_manager is None:
        _browser_manager = BrowserManager(headless=True)
    return _browser_manager


def set_browser_manager(manager: BrowserManager) -> None:
    """Set the global browser manager instance"""
    global _browser_manager
    _browser_manager = manager


# Input schemas for tools
class NavigateInput(BaseModel):
    url: str = Field(description="The URL to navigate to")


class ClickInput(BaseModel):
    selector: str = Field(description="CSS selector of the element to click (e.g., '#submit-btn', '.login-button', 'button[type=submit]')")


class FillInputSchema(BaseModel):
    selector: str = Field(description="CSS selector of the input field (e.g., '#email', '[name=username]', 'input[type=email]')")
    value: str = Field(description="The value to fill in the input field")


class TypeTextInput(BaseModel):
    selector: str = Field(description="CSS selector of the element to type into")
    text: str = Field(description="The text to type")


class SelectOptionInput(BaseModel):
    selector: str = Field(description="CSS selector of the select dropdown")
    value: str = Field(description="The value of the option to select")


class ScrollInput(BaseModel):
    direction: str = Field(description="Direction to scroll: 'up', 'down', 'top', or 'bottom'", default="down")
    amount: int = Field(description="Amount to scroll in pixels (for up/down)", default=500)


class WaitInput(BaseModel):
    selector: str = Field(description="CSS selector of the element to wait for")
    timeout: int = Field(description="Maximum time to wait in milliseconds", default=10000)


class GetElementTextInput(BaseModel):
    selector: str = Field(description="CSS selector of the element to get text from")


class PressKeyInput(BaseModel):
    key: str = Field(description="The key to press (e.g., 'Enter', 'Tab', 'Escape', 'ArrowDown')")


# Tool implementations
class NavigateTool(BaseTool):
    name: str = "navigate_to_url"
    description: str = """Navigate the browser to a specific URL. 
    Use this to open a webpage. The browser will wait for the page to load completely.
    Returns the page title and URL after navigation."""
    args_schema: Type[BaseModel] = NavigateInput
    
    def _run(self, url: str) -> str:
        result = asyncio.get_event_loop().run_until_complete(
            get_browser_manager().navigate(url)
        )
        if result["success"]:
            return f"Successfully navigated to {result['url']}. Page title: {result['title']}"
        return f"Failed to navigate: {result['error']}"
    
    async def _arun(self, url: str) -> str:
        result = await get_browser_manager().navigate(url)
        if result["success"]:
            return f"Successfully navigated to {result['url']}. Page title: {result['title']}"
        return f"Failed to navigate: {result['error']}"


class TakeScreenshotTool(BaseTool):
    name: str = "take_screenshot"
    description: str = """Take a screenshot of the current page. 
    Use this to see what's currently displayed on the page.
    Returns the filepath where the screenshot was saved."""
    
    def _run(self) -> str:
        result = asyncio.get_event_loop().run_until_complete(
            get_browser_manager().take_screenshot()
        )
        if result["success"]:
            return f"Screenshot saved to {result['filepath']}"
        return f"Failed to take screenshot: {result['error']}"
    
    async def _arun(self) -> str:
        result = await get_browser_manager().take_screenshot()
        if result["success"]:
            return f"Screenshot saved to {result['filepath']}"
        return f"Failed to take screenshot: {result['error']}"


class GetPageContentTool(BaseTool):
    name: str = "get_page_content"
    description: str = """Get the text content of the current page in a readable format.
    Use this to understand what's on the page, read articles, or find information.
    Returns the page title, URL, and main text content."""
    
    def _run(self) -> str:
        result = asyncio.get_event_loop().run_until_complete(
            get_browser_manager().get_page_content()
        )
        if result["success"]:
            content = result['content'][:5000]  # Limit content length
            return f"Page: {result['title']}\nURL: {result['url']}\n\nContent:\n{content}"
        return f"Failed to get content: {result['error']}"
    
    async def _arun(self) -> str:
        result = await get_browser_manager().get_page_content()
        if result["success"]:
            content = result['content'][:5000]
            return f"Page: {result['title']}\nURL: {result['url']}\n\nContent:\n{content}"
        return f"Failed to get content: {result['error']}"


class GetInteractiveElementsTool(BaseTool):
    name: str = "get_interactive_elements"
    description: str = """Get all interactive elements on the current page including buttons, input fields, links, and dropdowns.
    Use this to understand what actions are possible on the page.
    Returns lists of buttons, inputs, links, and select dropdowns with their selectors."""
    
    def _run(self) -> str:
        result = asyncio.get_event_loop().run_until_complete(
            get_browser_manager().get_interactive_elements()
        )
        if result["success"]:
            elements = result['elements']
            output = "Interactive Elements:\n\n"
            
            if elements['buttons']:
                output += "BUTTONS:\n"
                for btn in elements['buttons'][:15]:
                    output += f"  - [{btn['selector']}] {btn['text']}\n"
            
            if elements['inputs']:
                output += "\nINPUT FIELDS:\n"
                for inp in elements['inputs'][:15]:
                    output += f"  - [{inp['selector']}] type={inp['type']}, placeholder={inp['placeholder']}\n"
            
            if elements['selects']:
                output += "\nDROPDOWNS:\n"
                for sel in elements['selects'][:10]:
                    options = [o['text'] for o in sel['options'][:5]]
                    output += f"  - [{sel['selector']}] options: {', '.join(options)}\n"
            
            if elements['links']:
                output += "\nLINKS (first 15):\n"
                for link in elements['links'][:15]:
                    output += f"  - [{link['selector']}] {link['text'][:50]} -> {link['href'][:60]}\n"
            
            return output
        return f"Failed to get elements: {result['error']}"
    
    async def _arun(self) -> str:
        result = await get_browser_manager().get_interactive_elements()
        if result["success"]:
            elements = result['elements']
            output = "Interactive Elements:\n\n"
            
            if elements['buttons']:
                output += "BUTTONS:\n"
                for btn in elements['buttons'][:15]:
                    output += f"  - [{btn['selector']}] {btn['text']}\n"
            
            if elements['inputs']:
                output += "\nINPUT FIELDS:\n"
                for inp in elements['inputs'][:15]:
                    output += f"  - [{inp['selector']}] type={inp['type']}, placeholder={inp['placeholder']}\n"
            
            if elements['selects']:
                output += "\nDROPDOWNS:\n"
                for sel in elements['selects'][:10]:
                    options = [o['text'] for o in sel['options'][:5]]
                    output += f"  - [{sel['selector']}] options: {', '.join(options)}\n"
            
            if elements['links']:
                output += "\nLINKS (first 15):\n"
                for link in elements['links'][:15]:
                    output += f"  - [{link['selector']}] {link['text'][:50]} -> {link['href'][:60]}\n"
            
            return output
        return f"Failed to get elements: {result['error']}"


class ClickElementTool(BaseTool):
    name: str = "click_element"
    description: str = """Click on an element on the page.
    Use this to click buttons, links, or any clickable element.
    Provide a CSS selector to identify the element (e.g., '#submit', '.login-btn', 'button[type=submit]')."""
    args_schema: Type[BaseModel] = ClickInput
    
    def _run(self, selector: str) -> str:
        result = asyncio.get_event_loop().run_until_complete(
            get_browser_manager().click_element(selector)
        )
        if result["success"]:
            return f"{result['message']}. Current URL: {result['current_url']}"
        return f"Failed to click: {result['error']}"
    
    async def _arun(self, selector: str) -> str:
        result = await get_browser_manager().click_element(selector)
        if result["success"]:
            return f"{result['message']}. Current URL: {result['current_url']}"
        return f"Failed to click: {result['error']}"


class FillInputTool(BaseTool):
    name: str = "fill_input"
    description: str = """Fill an input field with a value. This clears any existing value first.
    Use this to enter text into form fields, search boxes, etc.
    Provide a CSS selector and the value to enter."""
    args_schema: Type[BaseModel] = FillInputSchema
    
    def _run(self, selector: str, value: str) -> str:
        result = asyncio.get_event_loop().run_until_complete(
            get_browser_manager().fill_input(selector, value)
        )
        if result["success"]:
            return result['message']
        return f"Failed to fill input: {result['error']}"
    
    async def _arun(self, selector: str, value: str) -> str:
        result = await get_browser_manager().fill_input(selector, value)
        if result["success"]:
            return result['message']
        return f"Failed to fill input: {result['error']}"


class TypeTextTool(BaseTool):
    name: str = "type_text"
    description: str = """Type text into an element character by character. 
    Use this when you need to simulate realistic typing, which may trigger autocomplete or search suggestions.
    Unlike fill_input, this doesn't clear existing text first."""
    args_schema: Type[BaseModel] = TypeTextInput
    
    def _run(self, selector: str, text: str) -> str:
        result = asyncio.get_event_loop().run_until_complete(
            get_browser_manager().type_text(selector, text)
        )
        if result["success"]:
            return result['message']
        return f"Failed to type: {result['error']}"
    
    async def _arun(self, selector: str, text: str) -> str:
        result = await get_browser_manager().type_text(selector, text)
        if result["success"]:
            return result['message']
        return f"Failed to type: {result['error']}"


class SelectOptionTool(BaseTool):
    name: str = "select_option"
    description: str = """Select an option from a dropdown menu.
    Use this to choose from dropdown/select elements.
    Provide the selector of the dropdown and the value to select."""
    args_schema: Type[BaseModel] = SelectOptionInput
    
    def _run(self, selector: str, value: str) -> str:
        result = asyncio.get_event_loop().run_until_complete(
            get_browser_manager().select_option(selector, value)
        )
        if result["success"]:
            return result['message']
        return f"Failed to select: {result['error']}"
    
    async def _arun(self, selector: str, value: str) -> str:
        result = await get_browser_manager().select_option(selector, value)
        if result["success"]:
            return result['message']
        return f"Failed to select: {result['error']}"


class PressKeyTool(BaseTool):
    name: str = "press_key"
    description: str = """Press a keyboard key.
    Use this to press Enter to submit forms, Tab to move focus, Escape to close dialogs, etc.
    Common keys: Enter, Tab, Escape, ArrowUp, ArrowDown, ArrowLeft, ArrowRight, Backspace, Delete."""
    args_schema: Type[BaseModel] = PressKeyInput
    
    def _run(self, key: str) -> str:
        result = asyncio.get_event_loop().run_until_complete(
            get_browser_manager().press_key(key)
        )
        if result["success"]:
            return result['message']
        return f"Failed to press key: {result['error']}"
    
    async def _arun(self, key: str) -> str:
        result = await get_browser_manager().press_key(key)
        if result["success"]:
            return result['message']
        return f"Failed to press key: {result['error']}"


class ScrollTool(BaseTool):
    name: str = "scroll_page"
    description: str = """Scroll the page in a specified direction.
    Use this to reveal more content on the page.
    Directions: 'up', 'down', 'top' (scroll to top), 'bottom' (scroll to bottom)."""
    args_schema: Type[BaseModel] = ScrollInput
    
    def _run(self, direction: str = "down", amount: int = 500) -> str:
        result = asyncio.get_event_loop().run_until_complete(
            get_browser_manager().scroll(direction, amount)
        )
        if result["success"]:
            return result['message']
        return f"Failed to scroll: {result['error']}"
    
    async def _arun(self, direction: str = "down", amount: int = 500) -> str:
        result = await get_browser_manager().scroll(direction, amount)
        if result["success"]:
            return result['message']
        return f"Failed to scroll: {result['error']}"


class WaitForElementTool(BaseTool):
    name: str = "wait_for_element"
    description: str = """Wait for an element to appear on the page.
    Use this when you expect content to load dynamically after an action.
    Provide a CSS selector of the element to wait for."""
    args_schema: Type[BaseModel] = WaitInput
    
    def _run(self, selector: str, timeout: int = 10000) -> str:
        result = asyncio.get_event_loop().run_until_complete(
            get_browser_manager().wait_for_element(selector, timeout)
        )
        if result["success"]:
            return result['message']
        return f"Failed to find element: {result['error']}"
    
    async def _arun(self, selector: str, timeout: int = 10000) -> str:
        result = await get_browser_manager().wait_for_element(selector, timeout)
        if result["success"]:
            return result['message']
        return f"Failed to find element: {result['error']}"


class GoBackTool(BaseTool):
    name: str = "go_back"
    description: str = """Navigate back to the previous page in browser history.
    Use this like clicking the browser's back button."""
    
    def _run(self) -> str:
        result = asyncio.get_event_loop().run_until_complete(
            get_browser_manager().go_back()
        )
        if result["success"]:
            return f"Navigated back to: {result['title']} ({result['url']})"
        return f"Failed to go back: {result['error']}"
    
    async def _arun(self) -> str:
        result = await get_browser_manager().go_back()
        if result["success"]:
            return f"Navigated back to: {result['title']} ({result['url']})"
        return f"Failed to go back: {result['error']}"


class GoForwardTool(BaseTool):
    name: str = "go_forward"
    description: str = """Navigate forward in browser history.
    Use this like clicking the browser's forward button."""
    
    def _run(self) -> str:
        result = asyncio.get_event_loop().run_until_complete(
            get_browser_manager().go_forward()
        )
        if result["success"]:
            return f"Navigated forward to: {result['title']} ({result['url']})"
        return f"Failed to go forward: {result['error']}"
    
    async def _arun(self) -> str:
        result = await get_browser_manager().go_forward()
        if result["success"]:
            return f"Navigated forward to: {result['title']} ({result['url']})"
        return f"Failed to go forward: {result['error']}"


class RefreshPageTool(BaseTool):
    name: str = "refresh_page"
    description: str = """Refresh/reload the current page.
    Use this to reload the page content."""
    
    def _run(self) -> str:
        result = asyncio.get_event_loop().run_until_complete(
            get_browser_manager().refresh()
        )
        if result["success"]:
            return f"Page refreshed: {result['title']} ({result['url']})"
        return f"Failed to refresh: {result['error']}"
    
    async def _arun(self) -> str:
        result = await get_browser_manager().refresh()
        if result["success"]:
            return f"Page refreshed: {result['title']} ({result['url']})"
        return f"Failed to refresh: {result['error']}"


class GetElementTextTool(BaseTool):
    name: str = "get_element_text"
    description: str = """Get the text content of a specific element.
    Use this to read text from a specific part of the page."""
    args_schema: Type[BaseModel] = GetElementTextInput
    
    def _run(self, selector: str) -> str:
        result = asyncio.get_event_loop().run_until_complete(
            get_browser_manager().get_element_text(selector)
        )
        if result["success"]:
            return f"Text content: {result['text']}"
        return f"Failed to get text: {result['error']}"
    
    async def _arun(self, selector: str) -> str:
        result = await get_browser_manager().get_element_text(selector)
        if result["success"]:
            return f"Text content: {result['text']}"
        return f"Failed to get text: {result['error']}"


class GetBrowserStateTool(BaseTool):
    name: str = "get_browser_state"
    description: str = """Get the current state of the browser including the current URL and page title.
    Use this to check where you currently are."""
    
    def _run(self) -> str:
        result = asyncio.get_event_loop().run_until_complete(
            get_browser_manager().get_current_state()
        )
        if result["success"]:
            return f"Current page: {result['title']}\nURL: {result['url']}"
        return f"Failed to get state: {result['error']}"
    
    async def _arun(self) -> str:
        result = await get_browser_manager().get_current_state()
        if result["success"]:
            return f"Current page: {result['title']}\nURL: {result['url']}"
        return f"Failed to get state: {result['error']}"


# ============== DOM Observation Tools ==============

class StartDOMObservationTool(BaseTool):
    name: str = "start_dom_observation"
    description: str = """Start observing DOM changes on the current page.
    This captures the initial state and begins tracking:
    - DOM mutations (elements added/removed/modified)
    - JavaScript alerts, confirms, and prompts
    - Console messages and errors
    
    Use this BEFORE performing actions when you want to detect what changes occur.
    This is essential for detecting XSS vulnerabilities (alerts), DOM-based attacks, 
    and understanding dynamic page behavior."""
    
    def _run(self) -> str:
        result = asyncio.get_event_loop().run_until_complete(
            get_browser_manager().start_dom_observation()
        )
        if result["success"]:
            return result['message']
        return f"Failed to start observation: {result['error']}"
    
    async def _arun(self) -> str:
        result = await get_browser_manager().start_dom_observation()
        if result["success"]:
            return result['message']
        return f"Failed to start observation: {result['error']}"


class GetDOMChangesTool(BaseTool):
    name: str = "get_dom_changes"
    description: str = """Get all DOM changes that occurred since observation started.
    Returns a detailed comparison including:
    - New/removed scripts (potential XSS)
    - New/removed iframes
    - Form field changes
    - Alert/prompt triggers (XSS indicator!)
    - Console errors
    - Overall DOM mutations summary
    
    Use this AFTER performing actions (like submitting forms with payloads) 
    to see what changed on the page."""
    
    def _run(self) -> str:
        result = asyncio.get_event_loop().run_until_complete(
            get_browser_manager().compare_dom_state()
        )
        if result["success"]:
            output = result.get('changes_formatted', 'No changes detected.')
            
            # Add alerts (critical for XSS detection)
            alerts = result.get('alerts', [])
            if alerts:
                output += f"\n\n🚨 ALERTS TRIGGERED ({len(alerts)}):\n"
                for alert in alerts:
                    output += f"  - {alert}\n"
            
            # Add console messages
            console = result.get('console_messages', [])
            if console:
                output += f"\n\n📋 Console Messages ({len(console)}):\n"
                for msg in console[:10]:
                    output += f"  - [{msg.get('type', 'log')}] {msg.get('text', '')[:100]}\n"
            
            # Add mutations summary
            mutations = result.get('mutations_summary', '')
            if mutations:
                output += f"\n\n🔄 Mutations Summary:\n{mutations}"
            
            return output
        return f"Failed to get changes: {result['error']}"
    
    async def _arun(self) -> str:
        result = await get_browser_manager().compare_dom_state()
        if result["success"]:
            output = result.get('changes_formatted', 'No changes detected.')
            
            alerts = result.get('alerts', [])
            if alerts:
                output += f"\n\n🚨 ALERTS TRIGGERED ({len(alerts)}):\n"
                for alert in alerts:
                    output += f"  - {alert}\n"
            
            console = result.get('console_messages', [])
            if console:
                output += f"\n\n📋 Console Messages ({len(console)}):\n"
                for msg in console[:10]:
                    output += f"  - [{msg.get('type', 'log')}] {msg.get('text', '')[:100]}\n"
            
            mutations = result.get('mutations_summary', '')
            if mutations:
                output += f"\n\n🔄 Mutations Summary:\n{mutations}"
            
            return output
        return f"Failed to get changes: {result['error']}"


class StopDOMObservationTool(BaseTool):
    name: str = "stop_dom_observation"
    description: str = """Stop DOM observation and get a final report of all changes.
    Use this when you're done testing a particular interaction.
    Returns a summary of all changes detected during the observation period."""
    
    def _run(self) -> str:
        result = asyncio.get_event_loop().run_until_complete(
            get_browser_manager().stop_dom_observation()
        )
        if result["success"]:
            report = result.get('final_report', 'No changes detected.')
            return f"DOM observation stopped.\n\nFinal Report:\n{report}"
        return f"Failed to stop observation: {result['error']}"
    
    async def _arun(self) -> str:
        result = await get_browser_manager().stop_dom_observation()
        if result["success"]:
            report = result.get('final_report', 'No changes detected.')
            return f"DOM observation stopped.\n\nFinal Report:\n{report}"
        return f"Failed to stop observation: {result['error']}"


class CaptureDOMSnapshotTool(BaseTool):
    name: str = "capture_dom_snapshot"
    description: str = """Capture a detailed snapshot of the current DOM state.
    Returns information about:
    - All forms and their fields
    - All input elements
    - All scripts (inline and external)
    - All iframes
    - Total element count
    
    Use this to understand the page structure before testing."""
    
    def _run(self) -> str:
        result = asyncio.get_event_loop().run_until_complete(
            get_browser_manager().capture_dom_snapshot()
        )
        if result["success"]:
            snapshot = result['snapshot']
            output = f"""DOM Snapshot captured at {snapshot.timestamp}
URL: {snapshot.url}
Title: {snapshot.title}

📊 Summary:
- Total elements: {snapshot.elements_count}
- Forms: {len(snapshot.forms)}
- Input fields: {len(snapshot.inputs)}
- Scripts: {len(snapshot.scripts)}
- Iframes: {len(snapshot.iframes)}

📝 Forms:"""
            for form in snapshot.forms[:5]:
                output += f"\n  - {form.get('id') or form.get('name') or 'unnamed'}: action={form.get('action')}, method={form.get('method')}, inputs={form.get('inputs_count')}"
            
            output += "\n\n📥 Input Fields:"
            for inp in snapshot.inputs[:10]:
                output += f"\n  - [{inp.get('type', 'text')}] name={inp.get('name')}, id={inp.get('id')}"
            
            if snapshot.scripts:
                output += f"\n\n📜 Scripts ({len(snapshot.scripts)}):"
                for script in snapshot.scripts[:5]:
                    if script.get('src'):
                        output += f"\n  - External: {script['src'][:80]}"
                    else:
                        output += f"\n  - Inline: {(script.get('content') or '')[:50]}..."
            
            if snapshot.iframes:
                output += f"\n\n🖼️ Iframes ({len(snapshot.iframes)}):"
                for iframe in snapshot.iframes[:5]:
                    output += f"\n  - src={iframe.get('src')}, sandbox={iframe.get('sandbox')}"
            
            return output
        return f"Failed to capture snapshot: {result['error']}"
    
    async def _arun(self) -> str:
        result = await get_browser_manager().capture_dom_snapshot()
        if result["success"]:
            snapshot = result['snapshot']
            output = f"""DOM Snapshot captured at {snapshot.timestamp}
URL: {snapshot.url}
Title: {snapshot.title}

📊 Summary:
- Total elements: {snapshot.elements_count}
- Forms: {len(snapshot.forms)}
- Input fields: {len(snapshot.inputs)}
- Scripts: {len(snapshot.scripts)}
- Iframes: {len(snapshot.iframes)}

📝 Forms:"""
            for form in snapshot.forms[:5]:
                output += f"\n  - {form.get('id') or form.get('name') or 'unnamed'}: action={form.get('action')}, method={form.get('method')}, inputs={form.get('inputs_count')}"
            
            output += "\n\n📥 Input Fields:"
            for inp in snapshot.inputs[:10]:
                output += f"\n  - [{inp.get('type', 'text')}] name={inp.get('name')}, id={inp.get('id')}"
            
            if snapshot.scripts:
                output += f"\n\n📜 Scripts ({len(snapshot.scripts)}):"
                for script in snapshot.scripts[:5]:
                    if script.get('src'):
                        output += f"\n  - External: {script['src'][:80]}"
                    else:
                        output += f"\n  - Inline: {(script.get('content') or '')[:50]}..."
            
            if snapshot.iframes:
                output += f"\n\n🖼️ Iframes ({len(snapshot.iframes)}):"
                for iframe in snapshot.iframes[:5]:
                    output += f"\n  - src={iframe.get('src')}, sandbox={iframe.get('sandbox')}"
            
            return output
        return f"Failed to capture snapshot: {result['error']}"


# ============== Enhanced Context Tools ==============

class GetNetworkActivityInput(BaseModel):
    limit: int = Field(description="Maximum number of requests to return", default=20)


class GetElementDetailsInput(BaseModel):
    selector: str = Field(description="CSS selector of the element to get details for")


class FindElementByTextInput(BaseModel):
    text: str = Field(description="Text to search for in elements")
    element_type: str = Field(description="Type of element to search (e.g., 'button', 'a', 'div', or '*' for all)", default="*")


class GetNetworkActivityTool(BaseTool):
    name: str = "get_network_activity"
    description: str = """Get recent network requests and responses.
    Shows API calls, form submissions, and failed requests.
    Use this to:
    - See what data is being sent to the server
    - Detect if form submissions are working
    - Find API endpoints being called
    - Identify failed requests or errors"""
    args_schema: Type[BaseModel] = GetNetworkActivityInput
    
    def _run(self, limit: int = 20) -> str:
        result = asyncio.get_event_loop().run_until_complete(
            get_browser_manager().get_network_activity(limit)
        )
        if result["success"]:
            output = f"📡 Network Activity (Total: {result['total_requests']} requests)\n\n"
            
            if result.get('form_submissions'):
                output += "📤 Form Submissions (POST requests):\n"
                for req in result['form_submissions'][:5]:
                    output += f"  - {req['method']} {req['url'][:80]}\n"
                    if req.get('post_data'):
                        output += f"    Data: {req['post_data'][:100]}...\n"
                output += "\n"
            
            if result.get('api_calls'):
                output += "🔌 API Calls:\n"
                for req in result['api_calls'][:10]:
                    output += f"  - [{req['method']}] {req['url'][:80]}\n"
                output += "\n"
            
            if result.get('failed_responses'):
                output += "❌ Failed Responses:\n"
                for res in result['failed_responses'][:5]:
                    output += f"  - [{res['status']}] {res['url'][:80]}\n"
                output += "\n"
            
            if result.get('errors'):
                output += "⚠️ Errors:\n"
                for err in result['errors'][:5]:
                    output += f"  - {err}\n"
            
            return output
        return f"Failed to get network activity: {result['error']}"
    
    async def _arun(self, limit: int = 20) -> str:
        result = await get_browser_manager().get_network_activity(limit)
        if result["success"]:
            output = f"📡 Network Activity (Total: {result['total_requests']} requests)\n\n"
            
            if result.get('form_submissions'):
                output += "📤 Form Submissions (POST requests):\n"
                for req in result['form_submissions'][:5]:
                    output += f"  - {req['method']} {req['url'][:80]}\n"
                    if req.get('post_data'):
                        output += f"    Data: {req['post_data'][:100]}...\n"
                output += "\n"
            
            if result.get('api_calls'):
                output += "🔌 API Calls:\n"
                for req in result['api_calls'][:10]:
                    output += f"  - [{req['method']}] {req['url'][:80]}\n"
                output += "\n"
            
            if result.get('failed_responses'):
                output += "❌ Failed Responses:\n"
                for res in result['failed_responses'][:5]:
                    output += f"  - [{res['status']}] {res['url'][:80]}\n"
                output += "\n"
            
            if result.get('errors'):
                output += "⚠️ Errors:\n"
                for err in result['errors'][:5]:
                    output += f"  - {err}\n"
            
            return output
        return f"Failed to get network activity: {result['error']}"


class GetElementDetailsTool(BaseTool):
    name: str = "get_element_details"
    description: str = """Get comprehensive details about a specific element.
    Returns visibility, position, attributes, form context, and alternative selectors.
    Use this when you need more information about an element before interacting with it."""
    args_schema: Type[BaseModel] = GetElementDetailsInput
    
    def _run(self, selector: str) -> str:
        result = asyncio.get_event_loop().run_until_complete(
            get_browser_manager().get_element_details(selector)
        )
        if result["success"]:
            el = result['element']
            output = f"🔍 Element Details: {selector}\n\n"
            output += f"Tag: <{el['tag']}>\n"
            output += f"Text: {el['text'][:100] if el['text'] else 'None'}\n"
            output += f"Value: {el['value'] or 'None'}\n"
            output += f"Type: {el['type'] or 'N/A'}\n"
            output += f"Visible: {'✅ Yes' if el['isVisible'] else '❌ No'}\n"
            output += f"In Viewport: {'✅ Yes' if el['inViewport'] else '❌ No (may need scroll)'}\n"
            output += f"Enabled: {'✅ Yes' if el['isEnabled'] else '❌ Disabled'}\n"
            output += f"Required: {'Yes' if el['isRequired'] else 'No'}\n"
            
            if el.get('formContext'):
                output += f"\n📋 Form Context:\n"
                output += f"  Action: {el['formContext']['action']}\n"
                output += f"  Method: {el['formContext']['method']}\n"
            
            if el.get('alternativeSelectors'):
                output += f"\n🎯 Alternative Selectors:\n"
                for sel in el['alternativeSelectors'][:3]:
                    output += f"  - {sel}\n"
            
            return output
        return f"Failed to get element details: {result['error']}"
    
    async def _arun(self, selector: str) -> str:
        result = await get_browser_manager().get_element_details(selector)
        if result["success"]:
            el = result['element']
            output = f"🔍 Element Details: {selector}\n\n"
            output += f"Tag: <{el['tag']}>\n"
            output += f"Text: {el['text'][:100] if el['text'] else 'None'}\n"
            output += f"Value: {el['value'] or 'None'}\n"
            output += f"Type: {el['type'] or 'N/A'}\n"
            output += f"Visible: {'✅ Yes' if el['isVisible'] else '❌ No'}\n"
            output += f"In Viewport: {'✅ Yes' if el['inViewport'] else '❌ No (may need scroll)'}\n"
            output += f"Enabled: {'✅ Yes' if el['isEnabled'] else '❌ Disabled'}\n"
            output += f"Required: {'Yes' if el['isRequired'] else 'No'}\n"
            
            if el.get('formContext'):
                output += f"\n📋 Form Context:\n"
                output += f"  Action: {el['formContext']['action']}\n"
                output += f"  Method: {el['formContext']['method']}\n"
            
            if el.get('alternativeSelectors'):
                output += f"\n🎯 Alternative Selectors:\n"
                for sel in el['alternativeSelectors'][:3]:
                    output += f"  - {sel}\n"
            
            return output
        return f"Failed to get element details: {result['error']}"


class GetFullPageContextTool(BaseTool):
    name: str = "get_full_page_context"
    description: str = """Get comprehensive context about the current page.
    Returns metadata, page patterns (login form, search, navigation), 
    element counts, recent actions, and errors.
    Use this to get a complete understanding of the page state."""
    
    def _run(self) -> str:
        result = asyncio.get_event_loop().run_until_complete(
            get_browser_manager().get_full_page_context()
        )
        if result["success"]:
            output = f"📄 Full Page Context\n\n"
            output += f"🔗 URL: {result['url']}\n"
            output += f"📌 Title: {result['title']}\n\n"
            
            output += "🔍 Page Patterns Detected:\n"
            patterns = result['page_patterns']
            if patterns.get('hasLoginForm'): output += "  ✅ Login Form\n"
            if patterns.get('hasSearchBox'): output += "  ✅ Search Box\n"
            if patterns.get('hasNavigation'): output += "  ✅ Navigation\n"
            if patterns.get('hasModal'): output += "  ⚠️ Modal/Popup\n"
            if patterns.get('hasErrors'): output += "  ❌ Error Messages\n"
            if patterns.get('hasCaptcha'): output += "  🔒 CAPTCHA Detected\n"
            if patterns.get('hasLoadingIndicator'): output += "  ⏳ Loading...\n"
            
            output += f"\n📊 Elements Summary:\n"
            summary = result['elements_summary']
            output += f"  Buttons: {summary['buttons']}, Inputs: {summary['inputs']}\n"
            output += f"  Links: {summary['links']}, Selects: {summary['selects']}\n"
            
            if result.get('js_errors'):
                output += f"\n⚠️ JavaScript Errors:\n"
                for err in result['js_errors'][:3]:
                    output += f"  - {err.get('message', '')[:80]}\n"
            
            output += f"\n📝 Visible Text Preview:\n{result['visible_text_preview'][:500]}..."
            
            return output
        return f"Failed to get page context: {result['error']}"
    
    async def _arun(self) -> str:
        result = await get_browser_manager().get_full_page_context()
        if result["success"]:
            output = f"📄 Full Page Context\n\n"
            output += f"🔗 URL: {result['url']}\n"
            output += f"📌 Title: {result['title']}\n\n"
            
            output += "🔍 Page Patterns Detected:\n"
            patterns = result['page_patterns']
            if patterns.get('hasLoginForm'): output += "  ✅ Login Form\n"
            if patterns.get('hasSearchBox'): output += "  ✅ Search Box\n"
            if patterns.get('hasNavigation'): output += "  ✅ Navigation\n"
            if patterns.get('hasModal'): output += "  ⚠️ Modal/Popup\n"
            if patterns.get('hasErrors'): output += "  ❌ Error Messages\n"
            if patterns.get('hasCaptcha'): output += "  🔒 CAPTCHA Detected\n"
            if patterns.get('hasLoadingIndicator'): output += "  ⏳ Loading...\n"
            
            output += f"\n📊 Elements Summary:\n"
            summary = result['elements_summary']
            output += f"  Buttons: {summary['buttons']}, Inputs: {summary['inputs']}\n"
            output += f"  Links: {summary['links']}, Selects: {summary['selects']}\n"
            
            if result.get('js_errors'):
                output += f"\n⚠️ JavaScript Errors:\n"
                for err in result['js_errors'][:3]:
                    output += f"  - {err.get('message', '')[:80]}\n"
            
            output += f"\n📝 Visible Text Preview:\n{result['visible_text_preview'][:500]}..."
            
            return output
        return f"Failed to get page context: {result['error']}"


class FindElementByTextTool(BaseTool):
    name: str = "find_element_by_text"
    description: str = """Find elements containing specific text.
    Useful when you know what text is displayed but not the selector.
    Returns matching elements with their selectors."""
    args_schema: Type[BaseModel] = FindElementByTextInput
    
    def _run(self, text: str, element_type: str = "*") -> str:
        result = asyncio.get_event_loop().run_until_complete(
            get_browser_manager().find_element_by_text(text, element_type)
        )
        if result["success"]:
            if not result['elements']:
                return f"No elements found containing text: '{text}'"
            
            output = f"🔍 Found {result['count']} element(s) containing '{text}':\n\n"
            for el in result['elements']:
                output += f"  <{el['tag']}> {el['text'][:50]}\n"
                output += f"    Selector: {el['selector']}\n"
                output += f"    Visible: {'✅' if el['isVisible'] else '❌'}\n\n"
            return output
        return f"Failed to find elements: {result['error']}"
    
    async def _arun(self, text: str, element_type: str = "*") -> str:
        result = await get_browser_manager().find_element_by_text(text, element_type)
        if result["success"]:
            if not result['elements']:
                return f"No elements found containing text: '{text}'"
            
            output = f"🔍 Found {result['count']} element(s) containing '{text}':\n\n"
            for el in result['elements']:
                output += f"  <{el['tag']}> {el['text'][:50]}\n"
                output += f"    Selector: {el['selector']}\n"
                output += f"    Visible: {'✅' if el['isVisible'] else '❌'}\n\n"
            return output
        return f"Failed to find elements: {result['error']}"


class GetCookiesTool(BaseTool):
    name: str = "get_cookies"
    description: str = """Get all cookies for the current page.
    Useful for checking authentication state, session tokens, and security flags."""
    
    def _run(self) -> str:
        result = asyncio.get_event_loop().run_until_complete(
            get_browser_manager().get_cookies()
        )
        if result["success"]:
            if not result['cookies']:
                return "No cookies found for this page."
            
            output = f"🍪 Cookies ({result['count']}):\n\n"
            for cookie in result['cookies'][:15]:
                output += f"  {cookie['name']}: {str(cookie['value'])[:50]}\n"
                flags = []
                if cookie.get('httpOnly'): flags.append('HttpOnly')
                if cookie.get('secure'): flags.append('Secure')
                if cookie.get('sameSite'): flags.append(f"SameSite={cookie['sameSite']}")
                if flags:
                    output += f"    Flags: {', '.join(flags)}\n"
            return output
        return f"Failed to get cookies: {result['error']}"
    
    async def _arun(self) -> str:
        result = await get_browser_manager().get_cookies()
        if result["success"]:
            if not result['cookies']:
                return "No cookies found for this page."
            
            output = f"🍪 Cookies ({result['count']}):\n\n"
            for cookie in result['cookies'][:15]:
                output += f"  {cookie['name']}: {str(cookie['value'])[:50]}\n"
                flags = []
                if cookie.get('httpOnly'): flags.append('HttpOnly')
                if cookie.get('secure'): flags.append('Secure')
                if cookie.get('sameSite'): flags.append(f"SameSite={cookie['sameSite']}")
                if flags:
                    output += f"    Flags: {', '.join(flags)}\n"
            return output
        return f"Failed to get cookies: {result['error']}"


def get_all_browser_tools() -> list:
    """Get all browser automation tools"""
    from security.security_tools import get_security_tools, set_browser_manager as set_security_browser
    
    # Set browser manager for security tools
    set_security_browser(get_browser_manager())
    
    browser_tools = [
        NavigateTool(),
        TakeScreenshotTool(),
        GetPageContentTool(),
        GetInteractiveElementsTool(),
        ClickElementTool(),
        FillInputTool(),
        TypeTextTool(),
        SelectOptionTool(),
        PressKeyTool(),
        ScrollTool(),
        WaitForElementTool(),
        GoBackTool(),
        GoForwardTool(),
        RefreshPageTool(),
        GetElementTextTool(),
        GetBrowserStateTool(),
        # DOM Observation Tools
        StartDOMObservationTool(),
        GetDOMChangesTool(),
        StopDOMObservationTool(),
        CaptureDOMSnapshotTool(),
        # Enhanced Context Tools
        GetNetworkActivityTool(),
        GetElementDetailsTool(),
        GetFullPageContextTool(),
        FindElementByTextTool(),
        GetCookiesTool(),
    ]
    
    # Add security tools
    security_tools = get_security_tools()
    
    return browser_tools + security_tools
