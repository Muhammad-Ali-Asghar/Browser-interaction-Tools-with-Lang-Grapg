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
    print("🌐 Browser Automation Agent - Interactive CLI")
    print("=" * 60)
    print("\nCommands:")
    print("  /nav <url>     - Navigate to URL")
    print("  /screenshot    - Take a screenshot")
    print("  /content       - Get page content")
    print("  /elements      - List interactive elements")
    print("  /state         - Get browser state")
    print("  /clear         - Clear chat history")
    print("  /vision        - Toggle vision mode")
    print("  /help          - Show this help")
    print("  /quit          - Exit the CLI")
    print("\nOr just type a task for the agent to perform.")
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
                    print("\nCommands:")
                    print("  /nav <url>     - Navigate to URL")
                    print("  /screenshot    - Take a screenshot")
                    print("  /content       - Get page content")
                    print("  /elements      - List interactive elements")
                    print("  /state         - Get browser state")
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
