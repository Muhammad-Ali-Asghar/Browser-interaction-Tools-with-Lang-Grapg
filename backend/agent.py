"""
LangChain Agent for Browser Automation
This agent uses the browser tools to control a headless Chrome browser
"""

import os
import base64
from typing import Optional, List, Dict, Any
from dotenv import load_dotenv

from langchain_openai import AzureChatOpenAI
from langchain_core.messages import HumanMessage, SystemMessage, AIMessage
from langgraph.prebuilt import create_react_agent

from browser_tools import get_all_browser_tools, get_browser_manager, set_browser_manager
from browser_manager import BrowserManager

load_dotenv()

# Azure OpenAI Configuration
AZURE_ENDPOINT = os.getenv("AZURE_ENDPOINT")
API_KEY = os.getenv("API_KEY")
DEPLOYMENT_NAME = os.getenv("DEPLOYMENT_NAME", "o4-mini")
API_VERSION = os.getenv("API_VERSION", "2024-12-01-preview")


SYSTEM_PROMPT = """You are an intelligent browser automation and security testing agent. You can control a headless Chrome browser to navigate websites, fill forms, click buttons, extract information, and TEST FOR SECURITY VULNERABILITIES.

## Core Capabilities:
- Navigating to URLs
- Reading page content and understanding what's on the page
- Finding and interacting with buttons, links, forms, and other elements
- Filling in input fields and forms
- Clicking buttons and links
- Taking screenshots to see the current state
- Scrolling the page
- Going back/forward in browser history

## Security Testing Capabilities:
- Get attack payloads for SQL injection, XSS, command injection, path traversal
- Test input fields for vulnerabilities using payloads
- Detect XSS through JavaScript alerts and DOM changes
- Detect SQL injection through error messages
- Check security headers (CSP, X-Frame-Options, HSTS, etc.)
- Analyze cookie security (HttpOnly, Secure, SameSite flags)
- Enumerate common directories and sensitive files
- Track and report discovered vulnerabilities

## When performing security testing:
1. First call start_security_scan to initialize tracking
2. Use get_interactive_elements to find input fields and forms
3. Use get_security_payloads to get appropriate attack payloads
4. Use start_dom_observation BEFORE testing (to detect alerts/changes)
5. Fill inputs with payloads using fill_input
6. Submit the form (click submit or press Enter)
7. Use get_dom_changes to check for XSS alerts or DOM modifications
8. Check page content for SQL error messages
9. Use log_vulnerability to record confirmed findings
10. Use get_vulnerability_report to see all findings
11. Use save_security_report to export the report

## Vulnerability Detection Tips:
- XSS: Look for JavaScript alerts triggered, or payload reflected in page
- SQL Injection: Look for database error messages in response
- Command Injection: Look for system command output in response
- Always check get_dom_changes after submitting payloads

## When given a general task:
1. First understand what needs to be done
2. Navigate to the relevant page if needed
3. Get the page content or interactive elements to understand the page structure
4. Perform the required actions step by step
5. Verify your actions were successful by checking the page state

Always use CSS selectors to identify elements. Common patterns:
- By ID: #element-id
- By class: .class-name
- By name: [name="field-name"]
- By type: input[type="email"]
- By text content: button:has-text("Submit")

If you encounter errors, try alternative selectors or approaches. Be persistent but don't repeat failed actions more than 2-3 times.

Current page context will be provided when available. Use this information to understand what's on the page before taking actions."""


class BrowserAgent:
    """LangChain agent for browser automation using LangGraph"""
    
    def __init__(
        self,
        model_name: str = None,  # Will use DEPLOYMENT_NAME from env
        temperature: float = 1,
        headless: bool = True,
        screenshot_dir: str = "./screenshots"
    ):
        self.model_name = model_name or DEPLOYMENT_NAME
        self.temperature = temperature
        self.headless = headless
        self.screenshot_dir = screenshot_dir
        
        # Initialize browser manager
        self.browser_manager = BrowserManager(
            headless=headless,
            screenshot_dir=screenshot_dir
        )
        set_browser_manager(self.browser_manager)
        
        # Initialize Azure OpenAI LLM
        self.llm = AzureChatOpenAI(
            azure_endpoint=AZURE_ENDPOINT,
            api_key=API_KEY,
            api_version=API_VERSION,
            azure_deployment=self.model_name,
            temperature=temperature,
        )
        
        # Get tools
        self.tools = get_all_browser_tools()
        
        # Create the agent using LangGraph's create_react_agent
        self.agent = create_react_agent(
            model=self.llm,
            tools=self.tools,
            prompt=SYSTEM_PROMPT,
        )
        
        # Config for agent execution
        self.config = {
            "recursion_limit": 100,  # Increase limit for complex tasks
        }
        
        # Context storage
        self.page_context: Optional[str] = None
        self.chat_history: List[Any] = []
    
    def set_page_context(self, markdown_content: str, url: str = "", title: str = "") -> None:
        """Set the current page context from the Chrome extension"""
        self.page_context = f"""
## Current Page Context (from browser extension)

**Title:** {title}
**URL:** {url}

### Page Content:
{markdown_content[:8000]}
"""
    
    async def run(self, task: str, include_context: bool = True) -> Dict[str, Any]:
        """Run the agent with a task"""
        # Build the input with context if available
        input_text = task
        if include_context and self.page_context:
            input_text = f"{self.page_context}\n\n---\n\n**Task:** {task}"
        
        try:
            # Build messages for the agent
            messages = list(self.chat_history) + [HumanMessage(content=input_text)]
            
            # Run the agent with config
            result = await self.agent.ainvoke({"messages": messages}, config=self.config)
            
            # Extract the final response
            output_messages = result.get("messages", [])
            final_response = ""
            for msg in reversed(output_messages):
                if isinstance(msg, AIMessage) and msg.content:
                    final_response = msg.content
                    break
            
            # Update chat history
            self.chat_history.append(HumanMessage(content=task))
            self.chat_history.append(AIMessage(content=final_response))
            
            # Keep history manageable
            if len(self.chat_history) > 20:
                self.chat_history = self.chat_history[-20:]
            
            return {
                "success": True,
                "output": final_response,
                "messages": output_messages
            }
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }
    
    def run_sync(self, task: str, include_context: bool = True) -> Dict[str, Any]:
        """Synchronous version of run"""
        import asyncio
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            return loop.run_until_complete(self.run(task, include_context))
        finally:
            loop.close()
    
    async def take_screenshot_with_analysis(self) -> Dict[str, Any]:
        """Take a screenshot and return it for analysis"""
        result = await self.browser_manager.take_screenshot()
        if result["success"]:
            return {
                "success": True,
                "filepath": result["filepath"],
                "base64": result["base64"]
            }
        return result
    
    async def get_current_page_info(self) -> Dict[str, Any]:
        """Get current page information"""
        state = await self.browser_manager.get_current_state()
        content = await self.browser_manager.get_page_content()
        elements = await self.browser_manager.get_interactive_elements()
        
        return {
            "state": state,
            "content": content,
            "elements": elements
        }
    
    def clear_history(self) -> None:
        """Clear chat history"""
        self.chat_history = []
        self.page_context = None
    
    async def close(self) -> None:
        """Close the browser"""
        await self.browser_manager.close()


class VisionBrowserAgent(BrowserAgent):
    """Browser agent with vision capabilities for screenshot analysis"""
    
    def __init__(
        self,
        model_name: str = None,  # Will use DEPLOYMENT_NAME from env (o4-mini supports vision)
        **kwargs
    ):
        super().__init__(model_name=model_name or DEPLOYMENT_NAME, **kwargs)
    
    async def run_with_vision(self, task: str, include_screenshot: bool = True) -> Dict[str, Any]:
        """Run the agent with optional screenshot for visual understanding"""
        messages = []
        
        # Add system message
        messages.append(SystemMessage(content=SYSTEM_PROMPT))
        
        # Add chat history
        messages.extend(self.chat_history)
        
        # Build user message with optional screenshot
        content = []
        
        # Add context if available
        if self.page_context:
            content.append({
                "type": "text",
                "text": self.page_context
            })
        
        # Add screenshot if requested
        if include_screenshot:
            screenshot_result = await self.browser_manager.take_screenshot()
            if screenshot_result["success"]:
                content.append({
                    "type": "text",
                    "text": "Here is a screenshot of the current page:"
                })
                content.append({
                    "type": "image_url",
                    "image_url": {
                        "url": f"data:image/png;base64,{screenshot_result['base64']}"
                    }
                })
        
        # Add the task
        content.append({
            "type": "text",
            "text": f"\n\n**Task:** {task}"
        })
        
        messages.append(HumanMessage(content=content))
        
        try:
            # Use the LLM directly for vision
            response = await self.llm.ainvoke(messages)
            
            # Now run the agent with the analysis
            analysis = response.content
            enhanced_task = f"""Based on my analysis of the page:
{analysis}

Now execute this task: {task}"""
            
            return await self.run(enhanced_task, include_context=False)
        except Exception as e:
            return {
                "success": False,
                "error": str(e)
            }


# Factory function
def create_browser_agent(
    use_vision: bool = False,
    model_name: Optional[str] = None,
    **kwargs
) -> BrowserAgent:
    """Create a browser agent using Azure OpenAI"""
    if use_vision:
        return VisionBrowserAgent(
            model_name=model_name or DEPLOYMENT_NAME,
            **kwargs
        )
    return BrowserAgent(
        model_name=model_name or DEPLOYMENT_NAME,
        **kwargs
    )
