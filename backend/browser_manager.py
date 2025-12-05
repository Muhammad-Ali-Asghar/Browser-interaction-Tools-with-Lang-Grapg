"""
Browser Manager - Handles Playwright browser instances
Provides methods for browser automation including navigation, interactions, and screenshots
"""

import asyncio
import base64
import os
from datetime import datetime
from pathlib import Path
from typing import Optional, Dict, Any, List
from playwright.async_api import async_playwright, Browser, BrowserContext, Page, Playwright


class BrowserManager:
    """Manages headless Chrome browser instances using Playwright"""
    
    def __init__(self, headless: bool = True, screenshot_dir: str = "./screenshots"):
        self.headless = headless
        self.screenshot_dir = Path(screenshot_dir)
        self.screenshot_dir.mkdir(parents=True, exist_ok=True)
        
        self._playwright: Optional[Playwright] = None
        self._browser: Optional[Browser] = None
        self._context: Optional[BrowserContext] = None
        self._page: Optional[Page] = None
        self._is_initialized = False
        
        # Enhanced monitoring data
        self._network_requests: List[Dict[str, Any]] = []
        self._network_responses: List[Dict[str, Any]] = []
        self._js_errors: List[Dict[str, Any]] = []
        self._page_errors: List[str] = []
        self._navigation_history: List[Dict[str, Any]] = []
        self._action_history: List[Dict[str, Any]] = []
    
    def _find_system_chrome(self) -> Optional[str]:
        """Find system-installed Chrome or Chromium executable"""
        # Common Chrome/Chromium paths on Linux
        possible_paths = [
            "/usr/bin/chromium",
            "/usr/bin/chromium-browser", 
            "/usr/bin/google-chrome",
            "/usr/bin/google-chrome-stable",
            "/snap/bin/chromium",
            "/usr/bin/brave-browser",
            "/usr/bin/microsoft-edge",
        ]
        
        for path in possible_paths:
            if os.path.exists(path):
                return path
        
        # Try using 'which' command
        import shutil
        for browser in ["chromium", "chromium-browser", "google-chrome", "google-chrome-stable"]:
            path = shutil.which(browser)
            if path:
                return path
        
        return None
    
    async def initialize(self) -> None:
        """Initialize the browser instance"""
        if self._is_initialized:
            return
        
        self._playwright = await async_playwright().start()
        
        # Try to use system Chrome/Chromium first (better for Arch Linux)
        system_chrome = self._find_system_chrome()
        
        if system_chrome:
            print(f"🌐 Using system browser: {system_chrome}")
            self._browser = await self._playwright.chromium.launch(
                executable_path=system_chrome,
                headless=self.headless,
                args=[
                    '--disable-blink-features=AutomationControlled',
                    '--no-sandbox',
                    '--disable-dev-shm-usage',
                ]
            )
        else:
            # Fall back to Playwright's bundled Chromium
            print("🌐 Using Playwright's bundled Chromium")
            self._browser = await self._playwright.chromium.launch(
                headless=self.headless,
                args=[
                    '--disable-blink-features=AutomationControlled',
                    '--no-sandbox',
                    '--disable-dev-shm-usage',
                ]
            )
        self._context = await self._browser.new_context(
            viewport={'width': 1920, 'height': 1080},
            user_agent='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36'
        )
        self._page = await self._context.new_page()
        
        # Set up enhanced monitoring
        await self._setup_monitoring()
        
        self._is_initialized = True
    
    async def _setup_monitoring(self) -> None:
        """Set up network, error, and event monitoring"""
        # Monitor network requests
        self._page.on("request", lambda req: self._network_requests.append({
            "timestamp": datetime.now().isoformat(),
            "url": req.url,
            "method": req.method,
            "resource_type": req.resource_type,
            "headers": dict(req.headers) if req.headers else {},
            "post_data": req.post_data[:500] if req.post_data else None
        }))
        
        # Monitor network responses
        self._page.on("response", lambda res: self._network_responses.append({
            "timestamp": datetime.now().isoformat(),
            "url": res.url,
            "status": res.status,
            "status_text": res.status_text,
            "headers": dict(res.headers) if res.headers else {}
        }))
        
        # Monitor JavaScript errors
        self._page.on("pageerror", lambda err: self._js_errors.append({
            "timestamp": datetime.now().isoformat(),
            "message": str(err),
            "type": "pageerror"
        }))
        
        # Monitor console errors
        def handle_console(msg):
            if msg.type in ["error", "warning"]:
                self._js_errors.append({
                    "timestamp": datetime.now().isoformat(),
                    "message": msg.text,
                    "type": msg.type,
                    "location": str(msg.location) if msg.location else None
                })
        
        self._page.on("console", handle_console)
        
        # Monitor failed requests
        self._page.on("requestfailed", lambda req: self._page_errors.append(
            f"Failed request: {req.method} {req.url} - {req.failure}"
        ))
    
    async def close(self) -> None:
        """Close the browser and cleanup resources"""
        if self._context:
            await self._context.close()
        if self._browser:
            await self._browser.close()
        if self._playwright:
            await self._playwright.stop()
        self._is_initialized = False
    
    @property
    def page(self) -> Page:
        """Get the current page instance"""
        if not self._page:
            raise RuntimeError("Browser not initialized. Call initialize() first.")
        return self._page
    
    async def navigate(self, url: str, wait_until: str = "networkidle") -> Dict[str, Any]:
        """Navigate to a URL"""
        await self.initialize()
        try:
            response = await self._page.goto(url, wait_until=wait_until, timeout=30000)
            await asyncio.sleep(1)  # Wait for dynamic content
            return {
                "success": True,
                "url": self._page.url,
                "title": await self._page.title(),
                "status": response.status if response else None
            }
        except Exception as e:
            return {"success": False, "error": str(e)}
    
    async def take_screenshot(self, full_page: bool = False) -> Dict[str, Any]:
        """Take a screenshot of the current page"""
        await self.initialize()
        try:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"screenshot_{timestamp}.png"
            filepath = self.screenshot_dir / filename
            
            screenshot_bytes = await self._page.screenshot(full_page=full_page)
            
            with open(filepath, 'wb') as f:
                f.write(screenshot_bytes)
            
            # Also return base64 for LLM processing
            base64_image = base64.b64encode(screenshot_bytes).decode('utf-8')
            
            return {
                "success": True,
                "filepath": str(filepath),
                "base64": base64_image,
                "timestamp": timestamp
            }
        except Exception as e:
            return {"success": False, "error": str(e)}
    
    async def get_page_content(self) -> Dict[str, Any]:
        """Get the current page content as markdown-like text"""
        await self.initialize()
        try:
            # Get page info
            title = await self._page.title()
            url = self._page.url
            
            # Extract text content with structure
            content = await self._page.evaluate('''() => {
                function extractContent(element, depth = 0) {
                    let result = '';
                    const tag = element.tagName?.toLowerCase();
                    
                    // Skip hidden elements
                    const style = window.getComputedStyle(element);
                    if (style.display === 'none' || style.visibility === 'hidden') {
                        return '';
                    }
                    
                    // Skip script, style, etc.
                    if (['script', 'style', 'noscript', 'svg', 'path'].includes(tag)) {
                        return '';
                    }
                    
                    // Handle headings
                    if (['h1', 'h2', 'h3', 'h4', 'h5', 'h6'].includes(tag)) {
                        const level = '#'.repeat(parseInt(tag[1]));
                        result += `${level} ${element.textContent.trim()}\\n\\n`;
                        return result;
                    }
                    
                    // Handle paragraphs
                    if (tag === 'p') {
                        const text = element.textContent.trim();
                        if (text) result += `${text}\\n\\n`;
                        return result;
                    }
                    
                    // Handle links
                    if (tag === 'a') {
                        const href = element.getAttribute('href');
                        const text = element.textContent.trim();
                        if (text && href) {
                            result += `[${text}](${href})`;
                        }
                        return result;
                    }
                    
                    // Handle lists
                    if (tag === 'li') {
                        result += `- ${element.textContent.trim()}\\n`;
                        return result;
                    }
                    
                    // Recursively process children
                    for (const child of element.childNodes) {
                        if (child.nodeType === Node.TEXT_NODE) {
                            const text = child.textContent.trim();
                            if (text) result += text + ' ';
                        } else if (child.nodeType === Node.ELEMENT_NODE) {
                            result += extractContent(child, depth + 1);
                        }
                    }
                    
                    return result;
                }
                
                return extractContent(document.body);
            }''')
            
            return {
                "success": True,
                "title": title,
                "url": url,
                "content": content
            }
        except Exception as e:
            return {"success": False, "error": str(e)}
    
    async def get_interactive_elements(self) -> Dict[str, Any]:
        """Get all interactive elements on the page"""
        await self.initialize()
        try:
            elements = await self._page.evaluate('''() => {
                const result = {
                    buttons: [],
                    inputs: [],
                    links: [],
                    selects: []
                };
                
                // Get buttons
                document.querySelectorAll('button, input[type="button"], input[type="submit"], [role="button"]').forEach((el, i) => {
                    result.buttons.push({
                        index: i,
                        text: el.textContent?.trim() || el.value || el.getAttribute('aria-label') || '',
                        id: el.id || null,
                        name: el.name || null,
                        type: el.type || 'button',
                        selector: el.id ? `#${el.id}` : (el.name ? `[name="${el.name}"]` : `button:nth-of-type(${i + 1})`)
                    });
                });
                
                // Get inputs
                document.querySelectorAll('input:not([type="hidden"]):not([type="button"]):not([type="submit"]), textarea').forEach((el, i) => {
                    result.inputs.push({
                        index: i,
                        type: el.type || 'text',
                        id: el.id || null,
                        name: el.name || null,
                        placeholder: el.placeholder || null,
                        value: el.type !== 'password' ? el.value : '[hidden]',
                        selector: el.id ? `#${el.id}` : (el.name ? `[name="${el.name}"]` : `input:nth-of-type(${i + 1})`)
                    });
                });
                
                // Get links
                document.querySelectorAll('a[href]').forEach((el, i) => {
                    if (i < 30) {  // Limit to first 30 links
                        result.links.push({
                            index: i,
                            text: el.textContent?.trim() || '',
                            href: el.href,
                            selector: el.id ? `#${el.id}` : `a:nth-of-type(${i + 1})`
                        });
                    }
                });
                
                // Get selects
                document.querySelectorAll('select').forEach((el, i) => {
                    const options = Array.from(el.options).map(opt => ({
                        value: opt.value,
                        text: opt.text
                    }));
                    result.selects.push({
                        index: i,
                        id: el.id || null,
                        name: el.name || null,
                        options: options,
                        selectedValue: el.value,
                        selector: el.id ? `#${el.id}` : (el.name ? `[name="${el.name}"]` : `select:nth-of-type(${i + 1})`)
                    });
                });
                
                return result;
            }''')
            
            return {"success": True, "elements": elements}
        except Exception as e:
            return {"success": False, "error": str(e)}
    
    async def click_element(self, selector: str) -> Dict[str, Any]:
        """Click an element on the page"""
        await self.initialize()
        try:
            await self._page.click(selector, timeout=10000)
            await asyncio.sleep(0.5)  # Wait for any animations/navigation
            return {
                "success": True,
                "message": f"Clicked element: {selector}",
                "current_url": self._page.url
            }
        except Exception as e:
            return {"success": False, "error": str(e)}
    
    async def fill_input(self, selector: str, value: str) -> Dict[str, Any]:
        """Fill an input field with a value"""
        await self.initialize()
        try:
            await self._page.fill(selector, value, timeout=10000)
            return {
                "success": True,
                "message": f"Filled '{selector}' with value"
            }
        except Exception as e:
            return {"success": False, "error": str(e)}
    
    async def type_text(self, selector: str, text: str, delay: int = 50) -> Dict[str, Any]:
        """Type text into an element with a delay between keystrokes"""
        await self.initialize()
        try:
            await self._page.type(selector, text, delay=delay)
            return {
                "success": True,
                "message": f"Typed text into '{selector}'"
            }
        except Exception as e:
            return {"success": False, "error": str(e)}
    
    async def select_option(self, selector: str, value: str) -> Dict[str, Any]:
        """Select an option from a dropdown"""
        await self.initialize()
        try:
            await self._page.select_option(selector, value, timeout=10000)
            return {
                "success": True,
                "message": f"Selected '{value}' in '{selector}'"
            }
        except Exception as e:
            return {"success": False, "error": str(e)}
    
    async def press_key(self, key: str) -> Dict[str, Any]:
        """Press a keyboard key"""
        await self.initialize()
        try:
            await self._page.keyboard.press(key)
            return {
                "success": True,
                "message": f"Pressed key: {key}"
            }
        except Exception as e:
            return {"success": False, "error": str(e)}
    
    async def scroll(self, direction: str = "down", amount: int = 500) -> Dict[str, Any]:
        """Scroll the page"""
        await self.initialize()
        try:
            if (direction == "down"):
                await self._page.evaluate(f'window.scrollBy(0, {amount})')
            elif (direction == "up"):
                await self._page.evaluate(f'window.scrollBy(0, -{amount})')
            elif (direction == "top"):
                await self._page.evaluate('window.scrollTo(0, 0)')
            elif (direction == "bottom"):
                await self._page.evaluate('window.scrollTo(0, document.body.scrollHeight)')
            
            await asyncio.sleep(0.3)
            return {
                "success": True,
                "message": f"Scrolled {direction}"
            }
        except Exception as e:
            return {"success": False, "error": str(e)}
    
    async def wait_for_element(self, selector: str, timeout: int = 10000) -> Dict[str, Any]:
        """Wait for an element to appear"""
        await self.initialize()
        try:
            await self._page.wait_for_selector(selector, timeout=timeout)
            return {
                "success": True,
                "message": f"Element '{selector}' found"
            }
        except Exception as e:
            return {"success": False, "error": str(e)}
    
    async def go_back(self) -> Dict[str, Any]:
        """Navigate back in history"""
        await self.initialize()
        try:
            await self._page.go_back()
            await asyncio.sleep(0.5)
            return {
                "success": True,
                "url": self._page.url,
                "title": await self._page.title()
            }
        except Exception as e:
            return {"success": False, "error": str(e)}
    
    async def go_forward(self) -> Dict[str, Any]:
        """Navigate forward in history"""
        await self.initialize()
        try:
            await self._page.go_forward()
            await asyncio.sleep(0.5)
            return {
                "success": True,
                "url": self._page.url,
                "title": await self._page.title()
            }
        except Exception as e:
            return {"success": False, "error": str(e)}
    
    async def refresh(self) -> Dict[str, Any]:
        """Refresh the current page"""
        await self.initialize()
        try:
            await self._page.reload()
            await asyncio.sleep(1)
            return {
                "success": True,
                "url": self._page.url,
                "title": await self._page.title()
            }
        except Exception as e:
            return {"success": False, "error": str(e)}
    
    async def get_element_text(self, selector: str) -> Dict[str, Any]:
        """Get text content of an element"""
        await self.initialize()
        try:
            element = await self._page.query_selector(selector)
            if element:
                text = await element.text_content()
                return {"success": True, "text": text.strip() if text else ""}
            return {"success": False, "error": "Element not found"}
        except Exception as e:
            return {"success": False, "error": str(e)}
    
    async def get_current_state(self) -> Dict[str, Any]:
        """Get the current state of the browser"""
        await self.initialize()
        try:
            return {
                "success": True,
                "url": self._page.url,
                "title": await self._page.title(),
                "is_initialized": self._is_initialized
            }
        except Exception as e:
            return {"success": False, "error": str(e)}

    # ============== DOM Observation Methods ==============
    
    async def capture_dom_snapshot(self) -> Dict[str, Any]:
        """Capture a comprehensive snapshot of the current DOM state"""
        await self.initialize()
        try:
            from dom_observer import DOMSnapshot
            import hashlib
            
            snapshot_data = await self._page.evaluate('''() => {
                const result = {
                    elements_count: document.getElementsByTagName('*').length,
                    forms: [],
                    inputs: [],
                    scripts: [],
                    iframes: [],
                    event_listeners: [],
                    body_text_length: document.body?.innerText?.length || 0,
                    html_content: document.documentElement.outerHTML.substring(0, 10000)
                };
                
                // Capture forms
                document.querySelectorAll('form').forEach((form, i) => {
                    result.forms.push({
                        index: i,
                        id: form.id || null,
                        name: form.name || null,
                        action: form.action || null,
                        method: form.method || 'get',
                        inputs_count: form.querySelectorAll('input, textarea, select').length
                    });
                });
                
                // Capture all inputs
                document.querySelectorAll('input, textarea, select').forEach((el, i) => {
                    result.inputs.push({
                        index: i,
                        tag: el.tagName.toLowerCase(),
                        type: el.type || null,
                        id: el.id || null,
                        name: el.name || null,
                        value: el.type !== 'password' ? (el.value || '').substring(0, 100) : '[hidden]',
                        placeholder: el.placeholder || null
                    });
                });
                
                // Capture scripts
                document.querySelectorAll('script').forEach((script, i) => {
                    result.scripts.push({
                        index: i,
                        src: script.src || null,
                        type: script.type || null,
                        content: script.src ? null : (script.textContent || '').substring(0, 500),
                        async: script.async,
                        defer: script.defer
                    });
                });
                
                // Capture iframes
                document.querySelectorAll('iframe').forEach((iframe, i) => {
                    result.iframes.push({
                        index: i,
                        src: iframe.src || null,
                        id: iframe.id || null,
                        name: iframe.name || null,
                        sandbox: iframe.sandbox?.value || null
                    });
                });
                
                return result;
            }''')
            
            # Get page info
            title = await self._page.title()
            url = self._page.url
            
            # Create hash of HTML for quick comparison
            html_hash = hashlib.md5(snapshot_data['html_content'].encode()).hexdigest()
            
            snapshot = DOMSnapshot(
                timestamp=datetime.now().isoformat(),
                url=url,
                title=title,
                elements_count=snapshot_data['elements_count'],
                forms=snapshot_data['forms'],
                inputs=snapshot_data['inputs'],
                scripts=snapshot_data['scripts'],
                iframes=snapshot_data['iframes'],
                event_listeners=snapshot_data.get('event_listeners', []),
                alerts_detected=self._captured_alerts if hasattr(self, '_captured_alerts') else [],
                console_messages=self._captured_console if hasattr(self, '_captured_console') else [],
                html_hash=html_hash,
                body_text_length=snapshot_data['body_text_length']
            )
            
            return {"success": True, "snapshot": snapshot}
        except Exception as e:
            return {"success": False, "error": str(e)}
    
    async def start_dom_observation(self) -> Dict[str, Any]:
        """Start observing DOM changes, console messages, and alerts"""
        await self.initialize()
        try:
            # Initialize capture lists
            self._captured_alerts = []
            self._captured_console = []
            self._dom_mutations = []
            
            # Capture console messages
            def handle_console(msg):
                self._captured_console.append({
                    "type": msg.type,
                    "text": msg.text,
                    "location": str(msg.location) if msg.location else None
                })
            
            self._page.on("console", handle_console)
            
            # Capture dialogs (alerts, confirms, prompts)
            async def handle_dialog(dialog):
                self._captured_alerts.append(f"{dialog.type}: {dialog.message}")
                await dialog.dismiss()
            
            self._page.on("dialog", handle_dialog)
            
            # Inject MutationObserver to track DOM changes
            await self._page.evaluate('''() => {
                window.__domMutations = [];
                window.__mutationObserver = new MutationObserver((mutations) => {
                    mutations.forEach((mutation) => {
                        const record = {
                            type: mutation.type,
                            timestamp: new Date().toISOString()
                        };
                        
                        if (mutation.type === 'childList') {
                            record.addedNodes = mutation.addedNodes.length;
                            record.removedNodes = mutation.removedNodes.length;
                            record.addedTags = Array.from(mutation.addedNodes)
                                .filter(n => n.nodeType === 1)
                                .map(n => n.tagName?.toLowerCase())
                                .filter(Boolean);
                            record.removedTags = Array.from(mutation.removedNodes)
                                .filter(n => n.nodeType === 1)
                                .map(n => n.tagName?.toLowerCase())
                                .filter(Boolean);
                        } else if (mutation.type === 'attributes') {
                            record.attributeName = mutation.attributeName;
                            record.targetTag = mutation.target.tagName?.toLowerCase();
                            record.targetId = mutation.target.id || null;
                        } else if (mutation.type === 'characterData') {
                            record.targetTag = mutation.target.parentElement?.tagName?.toLowerCase();
                        }
                        
                        window.__domMutations.push(record);
                        
                        // Keep only last 100 mutations
                        if (window.__domMutations.length > 100) {
                            window.__domMutations.shift();
                        }
                    });
                });
                
                window.__mutationObserver.observe(document.body, {
                    childList: true,
                    attributes: true,
                    characterData: true,
                    subtree: true,
                    attributeOldValue: true
                });
            }''')
            
            # Capture initial snapshot
            initial_snapshot = await self.capture_dom_snapshot()
            self._initial_snapshot = initial_snapshot.get("snapshot") if initial_snapshot["success"] else None
            
            return {
                "success": True,
                "message": "DOM observation started. Tracking mutations, console messages, and alerts."
            }
        except Exception as e:
            return {"success": False, "error": str(e)}
    
    async def get_dom_mutations(self) -> Dict[str, Any]:
        """Get the list of DOM mutations captured since observation started"""
        await self.initialize()
        try:
            mutations = await self._page.evaluate('() => window.__domMutations || []')
            
            # Also get captured alerts and console messages
            return {
                "success": True,
                "mutations": mutations,
                "alerts": self._captured_alerts if hasattr(self, '_captured_alerts') else [],
                "console_messages": self._captured_console if hasattr(self, '_captured_console') else []
            }
        except Exception as e:
            return {"success": False, "error": str(e)}
    
    async def compare_dom_state(self) -> Dict[str, Any]:
        """Compare current DOM state with the initial snapshot"""
        await self.initialize()
        try:
            from dom_observer import DOMChangeAnalyzer
            
            if not hasattr(self, '_initial_snapshot') or self._initial_snapshot is None:
                return {
                    "success": False,
                    "error": "No initial snapshot. Call start_dom_observation() first."
                }
            
            # Capture current snapshot
            current_result = await self.capture_dom_snapshot()
            if not current_result["success"]:
                return current_result
            
            current_snapshot = current_result["snapshot"]
            
            # Compare snapshots
            changes = DOMChangeAnalyzer.compare_snapshots(
                self._initial_snapshot,
                current_snapshot
            )
            
            # Get mutations
            mutations_result = await self.get_dom_mutations()
            mutations = mutations_result.get("mutations", []) if mutations_result["success"] else []
            
            return {
                "success": True,
                "changes": [{"type": c.change_type, "element": c.element_type, 
                            "description": c.description, "severity": c.severity,
                            "details": c.details} for c in changes],
                "changes_formatted": DOMChangeAnalyzer.format_changes(changes),
                "mutations_count": len(mutations),
                "mutations_summary": self._summarize_mutations(mutations),
                "alerts": self._captured_alerts if hasattr(self, '_captured_alerts') else [],
                "console_messages": self._captured_console if hasattr(self, '_captured_console') else []
            }
        except Exception as e:
            return {"success": False, "error": str(e)}
    
    def _summarize_mutations(self, mutations: List[Dict]) -> str:
        """Summarize DOM mutations into a readable format"""
        if not mutations:
            return "No DOM mutations recorded."
        
        summary = f"Total mutations: {len(mutations)}\n"
        
        # Count by type
        type_counts: Dict[str, int] = {}
        added_tags: List[str] = []
        removed_tags: List[str] = []
        
        for m in mutations:
            mt = m.get('type', 'unknown')
            type_counts[mt] = type_counts.get(mt, 0) + 1
            
            if mt == 'childList':
                added_tags.extend(m.get('addedTags', []))
                removed_tags.extend(m.get('removedTags', []))
        
        summary += f"By type: {type_counts}\n"
        
        if added_tags:
            tag_counts: Dict[str, int] = {}
            for tag in added_tags:
                tag_counts[tag] = tag_counts.get(tag, 0) + 1
            summary += f"Added elements: {dict(sorted(tag_counts.items(), key=lambda x: -x[1])[:10])}\n"
        
        if removed_tags:
            tag_counts = {}
            for tag in removed_tags:
                tag_counts[tag] = tag_counts.get(tag, 0) + 1
            summary += f"Removed elements: {dict(sorted(tag_counts.items(), key=lambda x: -x[1])[:10])}\n"
        
        # Check for suspicious mutations
        suspicious = [t for t in added_tags if t in ['script', 'iframe', 'object', 'embed']]
        if suspicious:
            summary += f"⚠️ SUSPICIOUS: Added security-relevant elements: {suspicious}\n"
        
        return summary
    
    async def stop_dom_observation(self) -> Dict[str, Any]:
        """Stop DOM observation and clean up"""
        await self.initialize()
        try:
            # Disconnect the observer
            await self._page.evaluate('''() => {
                if (window.__mutationObserver) {
                    window.__mutationObserver.disconnect();
                    window.__mutationObserver = null;
                }
                window.__domMutations = [];
            }''')
            
            # Get final comparison before stopping
            final_comparison = await self.compare_dom_state()
            
            # Clear captured data
            self._captured_alerts = []
            self._captured_console = []
            self._initial_snapshot = None
            
            return {
                "success": True,
                "message": "DOM observation stopped.",
                "final_report": final_comparison.get("changes_formatted", "") if final_comparison["success"] else ""
            }
        except Exception as e:
            return {"success": False, "error": str(e)}

    # ============== Enhanced Context Methods ==============
    
    async def get_network_activity(self, limit: int = 50) -> Dict[str, Any]:
        """Get recent network requests and responses for context"""
        await self.initialize()
        try:
            recent_requests = self._network_requests[-limit:][::-1]
            recent_responses = self._network_responses[-limit:][::-1]
            api_calls = [r for r in recent_requests if r['resource_type'] in ['xhr', 'fetch', 'document']]
            form_submissions = [r for r in recent_requests if r['method'] == 'POST']
            failed_responses = [r for r in recent_responses if r['status'] >= 400]
            
            return {
                "success": True,
                "total_requests": len(self._network_requests),
                "recent_requests": recent_requests[:20],
                "api_calls": api_calls[:15],
                "form_submissions": form_submissions[:10],
                "failed_responses": failed_responses[:10],
                "errors": self._page_errors[-10:]
            }
        except Exception as e:
            return {"success": False, "error": str(e)}
    
    async def get_element_details(self, selector: str) -> Dict[str, Any]:
        """Get comprehensive details about a specific element"""
        await self.initialize()
        try:
            details = await self._page.evaluate('''(selector) => {
                const el = document.querySelector(selector);
                if (!el) return null;
                
                const rect = el.getBoundingClientRect();
                const style = window.getComputedStyle(el);
                const attrs = {};
                for (const attr of el.attributes) {
                    attrs[attr.name] = attr.value;
                }
                
                const isVisible = rect.width > 0 && rect.height > 0 && 
                    style.display !== 'none' && style.visibility !== 'hidden' && style.opacity !== '0';
                const inViewport = rect.top < window.innerHeight && rect.bottom > 0 && 
                    rect.left < window.innerWidth && rect.right > 0;
                
                const parent = el.parentElement;
                const parentInfo = parent ? { tag: parent.tagName.toLowerCase(), id: parent.id || null, class: parent.className || null } : null;
                
                const form = el.closest('form');
                const formInfo = form ? { id: form.id || null, name: form.name || null, action: form.action || null, method: form.method || 'get' } : null;
                
                const selectors = [];
                if (el.id) selectors.push('#' + el.id);
                if (el.name) selectors.push(`[name="${el.name}"]`);
                if (el.className) {
                    const classes = el.className.split(' ').filter(c => c.trim());
                    if (classes.length > 0) selectors.push('.' + classes.join('.'));
                }
                
                return {
                    found: true, tag: el.tagName.toLowerCase(),
                    text: (el.textContent || '').trim().substring(0, 200),
                    value: el.value || null, attributes: attrs,
                    position: { x: rect.x, y: rect.y, width: rect.width, height: rect.height },
                    isVisible: isVisible, inViewport: inViewport,
                    isEnabled: !el.disabled, isRequired: el.required || false,
                    parent: parentInfo, formContext: formInfo, alternativeSelectors: selectors,
                    ariaLabel: el.getAttribute('aria-label'), placeholder: el.placeholder || null, type: el.type || null
                };
            }''', selector)
            
            if details:
                return {"success": True, "element": details}
            return {"success": False, "error": f"Element not found: {selector}"}
        except Exception as e:
            return {"success": False, "error": str(e)}
    
    async def get_full_page_context(self) -> Dict[str, Any]:
        """Get comprehensive context about the current page state"""
        await self.initialize()
        try:
            state = await self.get_current_state()
            elements = await self.get_interactive_elements()
            
            metadata = await self._page.evaluate('''() => {
                const meta = {};
                document.querySelectorAll('meta').forEach(m => {
                    const name = m.getAttribute('name') || m.getAttribute('property');
                    if (name) meta[name] = m.getAttribute('content');
                });
                return {
                    meta: meta, title: document.title, charset: document.characterSet,
                    forms_count: document.forms.length, links_count: document.links.length,
                    images_count: document.images.length, scripts_count: document.scripts.length
                };
            }''')
            
            page_patterns = await self._page.evaluate('''() => {
                return {
                    hasLoginForm: !!document.querySelector('input[type="password"]'),
                    hasSearchBox: !!document.querySelector('input[type="search"], input[name*="search"], input[placeholder*="search" i]'),
                    hasNavigation: !!document.querySelector('nav, [role="navigation"]'),
                    hasModal: !!document.querySelector('[role="dialog"], .modal, .popup'),
                    hasErrors: !!document.querySelector('.error, .alert-danger, [role="alert"]'),
                    hasCaptcha: !!document.querySelector('[class*="captcha"], [id*="captcha"], iframe[src*="recaptcha"]')
                };
            }''')
            
            visible_text = await self._page.evaluate('''() => {
                return document.body?.innerText?.substring(0, 2000) || '';
            }''')
            
            return {
                "success": True,
                "url": state.get("url"), "title": state.get("title"),
                "metadata": metadata, "page_patterns": page_patterns,
                "elements_summary": {
                    "buttons": len(elements.get("elements", {}).get("buttons", [])),
                    "inputs": len(elements.get("elements", {}).get("inputs", [])),
                    "links": len(elements.get("elements", {}).get("links", [])),
                    "selects": len(elements.get("elements", {}).get("selects", []))
                },
                "visible_text_preview": visible_text[:1000],
                "js_errors": self._js_errors[-5:],
                "network_errors": self._page_errors[-5:]
            }
        except Exception as e:
            return {"success": False, "error": str(e)}
    
    async def find_element_by_text(self, text: str, element_type: str = "*") -> Dict[str, Any]:
        """Find elements containing specific text"""
        await self.initialize()
        try:
            elements = await self._page.evaluate('''(searchText, elemType) => {
                const results = [];
                const xpath = `//${elemType}[contains(text(), "${searchText}")]`;
                const snapshot = document.evaluate(xpath, document, null, XPathResult.ORDERED_NODE_SNAPSHOT_TYPE, null);
                
                for (let i = 0; i < Math.min(snapshot.snapshotLength, 10); i++) {
                    const el = snapshot.snapshotItem(i);
                    const rect = el.getBoundingClientRect();
                    results.push({
                        tag: el.tagName.toLowerCase(),
                        text: el.textContent.trim().substring(0, 100),
                        id: el.id || null, className: el.className || null,
                        isVisible: rect.width > 0 && rect.height > 0,
                        selector: el.id ? '#' + el.id : (el.className ? '.' + el.className.split(' ')[0] : el.tagName.toLowerCase())
                    });
                }
                return results;
            }''', text, element_type)
            
            return {"success": True, "elements": elements, "count": len(elements)}
        except Exception as e:
            return {"success": False, "error": str(e)}
    
    async def get_cookies(self) -> Dict[str, Any]:
        """Get all cookies for the current page"""
        await self.initialize()
        try:
            cookies = await self._context.cookies()
            return {"success": True, "cookies": cookies, "count": len(cookies)}
        except Exception as e:
            return {"success": False, "error": str(e)}
    
    async def get_local_storage(self) -> Dict[str, Any]:
        """Get localStorage data"""
        await self.initialize()
        try:
            storage = await self._page.evaluate('''() => {
                const data = {};
                for (let i = 0; i < localStorage.length; i++) {
                    const key = localStorage.key(i);
                    data[key] = localStorage.getItem(key);
                }
                return data;
            }''')
            return {"success": True, "localStorage": storage, "count": len(storage)}
        except Exception as e:
            return {"success": False, "error": str(e)}
    
    async def clear_monitoring_data(self) -> Dict[str, Any]:
        """Clear all monitoring data"""
        self._network_requests = []
        self._network_responses = []
        self._js_errors = []
        self._page_errors = []
        self._action_history = []
        return {"success": True, "message": "Monitoring data cleared"}
