"""
CLI Interface for Browser Automation Agent
Allows interactive testing of the browser automation capabilities
"""

import asyncio
import os
import sys
from dotenv import load_dotenv

load_dotenv()

from agent import create_browser_agent
from browser_manager import BrowserManager


async def main():
    """Main CLI loop"""
    print("=" * 60)
    print("🔒 Security Testing Agent - Interactive CLI")
    print("=" * 60)
    print("\n📌 Browser Commands:")
    print("  /nav <url>     - Navigate to URL")
    print("  /screenshot    - Take a screenshot")
    print("  /content       - Get page content")
    print("  /elements      - List interactive elements")
    print("  /state         - Get browser state")
    print("\n🔒 Security Commands:")
    print("  /scan          - Start security scan on current page")
    print("  /payloads <type> - Show payloads (sqli, xss, cmd)")
    print("  /vulns         - Show discovered vulnerabilities")
    print("  /report        - Generate security report")
    print("  /headers       - Check security headers")
    print("  /cookies       - Analyze cookie security")
    print("\n⚙️ Other Commands:")
    print("  /clear         - Clear chat history")
    print("  /vision        - Toggle vision mode")
    print("  /help          - Show this help")
    print("  /quit          - Exit the CLI")
    print("\n💡 Or just type a task for the agent to perform.")
    print("-" * 60)
    
    # Create agent
    use_vision = os.getenv("USE_VISION", "false").lower() == "true"
    agent = create_browser_agent(
        use_vision=use_vision,
        headless=os.getenv("HEADLESS", "true").lower() == "true",
        screenshot_dir=os.getenv("SCREENSHOT_DIR", "./screenshots")
    )
    
    print(f"\n✅ Agent initialized (Vision: {'enabled' if use_vision else 'disabled'})")
    print("💡 Tip: Start by navigating to a website with '/nav https://example.com'\n")
    
    try:
        while True:
            try:
                user_input = input("\n🤖 You: ").strip()
            except EOFError:
                break
            
            if not user_input:
                continue
            
            # Handle commands
            if user_input.startswith("/"):
                parts = user_input.split(" ", 1)
                command = parts[0].lower()
                arg = parts[1] if len(parts) > 1 else ""
                
                if command == "/quit" or command == "/exit":
                    print("\n👋 Goodbye!")
                    break
                
                elif command == "/help":
                    print("\n📌 Browser Commands:")
                    print("  /nav <url>     - Navigate to URL")
                    print("  /screenshot    - Take a screenshot")
                    print("  /content       - Get page content")
                    print("  /elements      - List interactive elements")
                    print("  /state         - Get browser state")
                    print("\n🔒 Security Commands:")
                    print("  /scan          - Start security scan on current page")
                    print("  /payloads <type> - Show payloads (sqli, xss, cmd)")
                    print("  /vulns         - Show discovered vulnerabilities")
                    print("  /report        - Generate security report")
                    print("  /headers       - Check security headers")
                    print("  /cookies       - Analyze cookie security")
                    print("\n⚙️ Other Commands:")
                    print("  /clear         - Clear chat history")
                    print("  /vision        - Toggle vision mode")
                    print("  /quit          - Exit the CLI")
                
                elif command == "/nav":
                    if not arg:
                        print("❌ Please provide a URL: /nav https://example.com")
                        continue
                    print(f"🔄 Navigating to {arg}...")
                    result = await agent.browser_manager.navigate(arg)
                    if result["success"]:
                        print(f"✅ Navigated to: {result['title']}")
                        print(f"   URL: {result['url']}")
                    else:
                        print(f"❌ Failed: {result['error']}")
                
                elif command == "/screenshot":
                    print("📸 Taking screenshot...")
                    result = await agent.browser_manager.take_screenshot()
                    if result["success"]:
                        print(f"✅ Screenshot saved: {result['filepath']}")
                    else:
                        print(f"❌ Failed: {result['error']}")
                
                elif command == "/content":
                    print("📄 Getting page content...")
                    result = await agent.browser_manager.get_page_content()
                    if result["success"]:
                        print(f"\n📌 {result['title']}")
                        print(f"🔗 {result['url']}\n")
                        content = result['content'][:2000]
                        print(content)
                        if len(result['content']) > 2000:
                            print(f"\n... (truncated, {len(result['content'])} chars total)")
                    else:
                        print(f"❌ Failed: {result['error']}")
                
                elif command == "/elements":
                    print("🔍 Finding interactive elements...")
                    result = await agent.browser_manager.get_interactive_elements()
                    if result["success"]:
                        elements = result['elements']
                        print(f"\n📌 Buttons: {len(elements['buttons'])}")
                        for btn in elements['buttons'][:5]:
                            print(f"   - [{btn['selector']}] {btn['text'][:40]}")
                        
                        print(f"\n📝 Inputs: {len(elements['inputs'])}")
                        for inp in elements['inputs'][:5]:
                            print(f"   - [{inp['selector']}] type={inp['type']}")
                        
                        print(f"\n🔗 Links: {len(elements['links'])}")
                        for link in elements['links'][:5]:
                            print(f"   - [{link['selector']}] {link['text'][:30]}")
                        
                        print(f"\n📋 Selects: {len(elements['selects'])}")
                    else:
                        print(f"❌ Failed: {result['error']}")
                
                elif command == "/state":
                    result = await agent.browser_manager.get_current_state()
                    if result["success"]:
                        print(f"\n📌 Title: {result['title']}")
                        print(f"🔗 URL: {result['url']}")
                    else:
                        print(f"❌ Failed: {result['error']}")
                
                elif command == "/clear":
                    agent.clear_history()
                    print("✅ Chat history cleared")
                
                elif command == "/vision":
                    use_vision = not use_vision
                    agent = create_browser_agent(
                        use_vision=use_vision,
                        headless=os.getenv("HEADLESS", "true").lower() == "true",
                        screenshot_dir=os.getenv("SCREENSHOT_DIR", "./screenshots")
                    )
                    print(f"✅ Vision mode: {'enabled' if use_vision else 'disabled'}")
                
                elif command == "/scan":
                    print("🔒 Starting security scan...")
                    from security.scanner import SecurityScanner
                    scanner = SecurityScanner(agent.browser_manager)
                    current_url = agent.browser_manager._page.url if agent.browser_manager._page else None
                    if not current_url or current_url == "about:blank":
                        print("❌ Please navigate to a page first: /nav https://example.com")
                        continue
                    result = await scanner.run_full_scan(current_url)
                    if result["success"]:
                        print("\n" + scanner.get_report())
                    else:
                        print(f"❌ Scan failed: {result.get('error')}")
                
                elif command == "/payloads":
                    from security.payloads import PayloadGenerator
                    vuln_type = arg.lower() if arg else "xss"
                    payloads = PayloadGenerator.get_all_payloads(vuln_type, "standard")[:15]
                    if payloads:
                        print(f"\n🎯 {vuln_type.upper()} Payloads ({len(payloads)} shown):\n")
                        for i, p in enumerate(payloads, 1):
                            print(f"  {i}. {p}")
                    else:
                        print(f"❌ Unknown type: {vuln_type}. Try: sqli, xss, cmd, path_traversal")
                
                elif command == "/vulns":
                    from security.security_tools import get_vuln_tracker
                    tracker = get_vuln_tracker()
                    summary = tracker.get_summary()
                    if summary['total_vulnerabilities'] == 0:
                        print("📋 No vulnerabilities discovered yet.")
                        print("   Use /scan or ask the agent to test for vulnerabilities.")
                    else:
                        print(tracker.get_formatted_report())
                
                elif command == "/report":
                    from security.security_tools import get_vuln_tracker
                    from security.report_generator import ReportGenerator
                    tracker = get_vuln_tracker()
                    if tracker.get_summary()['total_vulnerabilities'] == 0:
                        print("📋 No vulnerabilities to report.")
                        continue
                    generator = ReportGenerator(tracker)
                    os.makedirs("./reports", exist_ok=True)
                    from datetime import datetime
                    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                    paths = generator.save_all_formats(f"./reports/security_report_{timestamp}")
                    print("📄 Reports saved:")
                    for fmt, path in paths.items():
                        print(f"   • {path}")
                
                elif command == "/headers":
                    print("🔒 Checking security headers...")
                    result = await agent.browser_manager.get_network_activity(limit=5)
                    if result["success"]:
                        headers = {}
                        for req in result.get("recent_requests", []):
                            if req.get("resource_type") == "document":
                                headers = req.get("headers", {})
                                break
                        
                        security_headers = [
                            "content-security-policy", "x-frame-options",
                            "x-content-type-options", "strict-transport-security",
                            "x-xss-protection", "referrer-policy"
                        ]
                        print("\n🔒 Security Headers Analysis:")
                        headers_lower = {k.lower(): v for k, v in headers.items()}
                        for h in security_headers:
                            if h in headers_lower:
                                print(f"   ✅ {h}: Present")
                            else:
                                print(f"   ❌ {h}: Missing")
                    else:
                        print(f"❌ Failed: {result.get('error')}")
                
                elif command == "/cookies":
                    print("🍪 Analyzing cookies...")
                    result = await agent.browser_manager.get_cookies()
                    if result["success"]:
                        cookies = result.get("cookies", [])
                        if not cookies:
                            print("   No cookies found.")
                        else:
                            print(f"\n🍪 Found {len(cookies)} cookies:\n")
                            for c in cookies[:10]:
                                issues = []
                                if not c.get("httpOnly"): issues.append("No HttpOnly")
                                if not c.get("secure"): issues.append("No Secure")
                                if not c.get("sameSite") or c.get("sameSite") == "None":
                                    issues.append("Weak SameSite")
                                
                                status = "⚠️" if issues else "✅"
                                print(f"   {status} {c['name']}")
                                if issues:
                                    print(f"      Issues: {', '.join(issues)}")
                    else:
                        print(f"❌ Failed: {result.get('error')}")
                
                else:
                    print(f"❌ Unknown command: {command}. Type /help for commands.")
            
            else:
                # Regular task for the agent
                print("\n🔄 Working on it...")
                result = await agent.run(user_input)
                
                if result["success"]:
                    print(f"\n🤖 Agent: {result['output']}")
                else:
                    print(f"\n❌ Error: {result['error']}")
    
    finally:
        print("\n🧹 Cleaning up...")
        await agent.close()
        print("✅ Done!")


if __name__ == "__main__":
    asyncio.run(main())
