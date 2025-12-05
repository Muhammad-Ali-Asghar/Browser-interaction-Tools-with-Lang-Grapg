#!/usr/bin/env python3
"""
Example tasks demonstrating the browser automation capabilities
"""

import asyncio
import os
from dotenv import load_dotenv

load_dotenv()

from agent import create_browser_agent


async def example_google_search():
    """Example: Perform a Google search"""
    agent = create_browser_agent(headless=True)
    
    try:
        print("🔍 Example: Google Search")
        print("-" * 40)
        
        result = await agent.run(
            "Go to google.com, search for 'Python web automation', and tell me the first 3 results"
        )
        
        print(f"Result: {result['output']}")
        
    finally:
        await agent.close()


async def example_form_filling():
    """Example: Fill out a form"""
    agent = create_browser_agent(headless=True)
    
    try:
        print("\n📝 Example: Form Filling")
        print("-" * 40)
        
        result = await agent.run(
            """Go to https://httpbin.org/forms/post and fill out the form with:
            - Customer name: John Doe
            - Telephone: 555-1234
            - Email: john@example.com
            - Size: Large
            - Topping: Bacon
            Then submit the form and tell me what the response shows."""
        )
        
        print(f"Result: {result['output']}")
        
    finally:
        await agent.close()


async def example_navigation():
    """Example: Navigate and extract information"""
    agent = create_browser_agent(headless=True)
    
    try:
        print("\n🌐 Example: Navigation and Information Extraction")
        print("-" * 40)
        
        result = await agent.run(
            "Go to https://news.ycombinator.com and tell me the top 5 stories on the front page"
        )
        
        print(f"Result: {result['output']}")
        
    finally:
        await agent.close()


async def example_with_screenshots():
    """Example: Using screenshots for visual understanding"""
    agent = create_browser_agent(use_vision=True, headless=True)
    
    try:
        print("\n📸 Example: Visual Analysis with Screenshots")
        print("-" * 40)
        
        # First navigate
        await agent.browser_manager.navigate("https://example.com")
        
        # Take screenshot and analyze
        result = await agent.run_with_vision(
            "Describe what you see on this page and identify any interactive elements"
        )
        
        print(f"Result: {result['output']}")
        
    finally:
        await agent.close()


async def example_multi_step_workflow():
    """Example: Complex multi-step workflow"""
    agent = create_browser_agent(headless=True)
    
    try:
        print("\n🔄 Example: Multi-step Workflow")
        print("-" * 40)
        
        # Step 1: Navigate
        print("Step 1: Navigating...")
        await agent.run("Go to https://quotes.toscrape.com")
        
        # Step 2: Extract information
        print("Step 2: Extracting quotes...")
        result = await agent.run("Extract the first 3 quotes and their authors from this page")
        print(f"Quotes: {result['output']}")
        
        # Step 3: Navigate to next page
        print("Step 3: Going to next page...")
        result = await agent.run("Click the 'Next' button to go to page 2")
        
        # Step 4: Extract more
        print("Step 4: Extracting more quotes...")
        result = await agent.run("Extract the first 3 quotes from page 2")
        print(f"More quotes: {result['output']}")
        
    finally:
        await agent.close()


async def interactive_session():
    """Run an interactive session"""
    agent = create_browser_agent(headless=True)
    
    print("\n🤖 Interactive Browser Agent Session")
    print("=" * 50)
    print("Type your commands or 'quit' to exit")
    print("Examples:")
    print("  - Go to google.com")
    print("  - Search for 'Python tutorials'")
    print("  - Click the first result")
    print("  - Take a screenshot")
    print("=" * 50)
    
    try:
        while True:
            user_input = input("\n> ").strip()
            
            if user_input.lower() in ['quit', 'exit', 'q']:
                break
            
            if not user_input:
                continue
            
            print("Working...")
            result = await agent.run(user_input)
            
            if result['success']:
                print(f"\n{result['output']}")
            else:
                print(f"\nError: {result['error']}")
    
    finally:
        await agent.close()
        print("\nSession ended.")


if __name__ == "__main__":
    import sys
    
    print("Browser Automation Examples")
    print("=" * 50)
    print("1. Google Search")
    print("2. Form Filling")
    print("3. Navigation & Extraction")
    print("4. Visual Analysis (requires GPT-4o)")
    print("5. Multi-step Workflow")
    print("6. Interactive Session")
    print("=" * 50)
    
    choice = input("Select an example (1-6): ").strip()
    
    examples = {
        "1": example_google_search,
        "2": example_form_filling,
        "3": example_navigation,
        "4": example_with_screenshots,
        "5": example_multi_step_workflow,
        "6": interactive_session,
    }
    
    if choice in examples:
        asyncio.run(examples[choice]())
    else:
        print("Invalid choice. Running interactive session...")
        asyncio.run(interactive_session())
