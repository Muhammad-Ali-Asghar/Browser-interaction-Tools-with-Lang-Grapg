#!/usr/bin/env python3
"""
Main entry point for the browser automation and security testing system
"""

import os
import sys
import argparse
from dotenv import load_dotenv

load_dotenv()


def main():
    parser = argparse.ArgumentParser(
        description="Browser Automation & Security Testing with LangChain",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py server                    Start the FastAPI server
  python main.py cli                       Start the interactive CLI
  python main.py task "Go to google.com"   Execute a single task
  python main.py scan https://example.com  Run security scan on URL
        """
    )
    
    parser.add_argument(
        "command",
        choices=["server", "cli", "task", "scan"],
        help="Command to run"
    )
    
    parser.add_argument(
        "target",
        nargs="?",
        default=None,
        help="Task text or target URL (for 'task' and 'scan' commands)"
    )
    
    parser.add_argument(
        "--host",
        default=os.getenv("HOST", "0.0.0.0"),
        help="Server host (default: 0.0.0.0)"
    )
    
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.getenv("PORT", 8000)),
        help="Server port (default: 8000)"
    )
    
    parser.add_argument(
        "--headless",
        action="store_true",
        default=os.getenv("HEADLESS", "true").lower() == "true",
        help="Run browser in headless mode"
    )
    
    parser.add_argument(
        "--no-headless",
        action="store_true",
        help="Run browser with visible window"
    )
    
    parser.add_argument(
        "--vision",
        action="store_true",
        default=os.getenv("USE_VISION", "false").lower() == "true",
        help="Enable vision model for screenshot analysis"
    )
    
    args = parser.parse_args()
    
    # Handle headless flag
    if args.no_headless:
        os.environ["HEADLESS"] = "false"
    elif args.headless:
        os.environ["HEADLESS"] = "true"
    
    if args.vision:
        os.environ["USE_VISION"] = "true"
    
    if args.command == "server":
        # Start the FastAPI server
        import uvicorn
        print(f"🚀 Starting server on {args.host}:{args.port}")
        uvicorn.run(
            "server:app",
            host=args.host,
            port=args.port,
            reload=True
        )
    
    elif args.command == "cli":
        # Start the interactive CLI
        import asyncio
        from cli import main as cli_main
        asyncio.run(cli_main())
    
    elif args.command == "task":
        if not args.target:
            print("❌ Error: Please provide a task text")
            print("   Example: python main.py task 'Go to google.com'")
            sys.exit(1)
        
        # Execute a single task
        import asyncio
        from agent import create_browser_agent
        
        async def run_task():
            agent = create_browser_agent(
                use_vision=args.vision,
                headless=not args.no_headless
            )
            try:
                print(f"🔄 Executing task: {args.target}")
                result = await agent.run(args.target)
                if result["success"]:
                    print(f"\n✅ Success:\n{result['output']}")
                else:
                    print(f"\n❌ Error: {result['error']}")
            finally:
                await agent.close()
        
        asyncio.run(run_task())
    
    elif args.command == "scan":
        if not args.target:
            print("❌ Error: Please provide a target URL")
            print("   Example: python main.py scan https://example.com")
            sys.exit(1)
        
        # Run AI-driven security scan
        import asyncio
        from ai_scanner import AIDrivenScanner
        
        async def run_scan():
            scanner = AIDrivenScanner(
                headless=not args.no_headless,
                verbose=True
            )
            # Use deep_scan by default - the AI will explore and test everything
            result = await scanner.run_scan(args.target, scan_type="deep_scan")
            
            if result["success"]:
                print(f"\n✅ AI Scan completed!")
                if result.get("reports"):
                    print(f"📄 Reports saved to: ./reports/")
                return 0
            else:
                print(f"\n❌ Scan failed: {result.get('error')}")
                return 1
        
        exit_code = asyncio.run(run_scan())
        sys.exit(exit_code)


if __name__ == "__main__":
    main()
