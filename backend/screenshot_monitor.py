#!/usr/bin/env python3
"""
Periodic Screenshot Monitor
Takes screenshots at regular intervals for continuous visual monitoring
"""

import asyncio
import os
import base64
from datetime import datetime
from pathlib import Path
from typing import Optional, Callable, List
from browser_manager import BrowserManager


class ScreenshotMonitor:
    """Takes periodic screenshots for visual monitoring of browser state"""
    
    def __init__(
        self,
        browser_manager: BrowserManager,
        interval_seconds: float = 5.0,
        output_dir: str = "./screenshots/monitor",
        max_screenshots: int = 100,
        on_screenshot: Optional[Callable] = None
    ):
        self.browser_manager = browser_manager
        self.interval = interval_seconds
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.max_screenshots = max_screenshots
        self.on_screenshot = on_screenshot
        
        self._running = False
        self._task: Optional[asyncio.Task] = None
        self._screenshots: List[dict] = []
    
    async def start(self):
        """Start the periodic screenshot monitor"""
        if self._running:
            return
        
        self._running = True
        self._task = asyncio.create_task(self._monitor_loop())
        print(f"📸 Screenshot monitor started (interval: {self.interval}s)")
    
    async def stop(self):
        """Stop the periodic screenshot monitor"""
        self._running = False
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
        print("📸 Screenshot monitor stopped")
    
    async def _monitor_loop(self):
        """Main monitoring loop"""
        while self._running:
            try:
                await self._take_screenshot()
                await asyncio.sleep(self.interval)
            except asyncio.CancelledError:
                break
            except Exception as e:
                print(f"Screenshot error: {e}")
                await asyncio.sleep(self.interval)
    
    async def _take_screenshot(self):
        """Take a single screenshot"""
        try:
            result = await self.browser_manager.take_screenshot()
            
            if result["success"]:
                screenshot_data = {
                    "timestamp": datetime.now().isoformat(),
                    "filepath": result["filepath"],
                    "base64": result["base64"],
                    "url": self.browser_manager._page.url if self.browser_manager._page else "unknown"
                }
                
                self._screenshots.append(screenshot_data)
                
                # Limit stored screenshots
                if len(self._screenshots) > self.max_screenshots:
                    # Remove oldest screenshots
                    old = self._screenshots.pop(0)
                    try:
                        os.remove(old["filepath"])
                    except:
                        pass
                
                # Call callback if provided
                if self.on_screenshot:
                    await self.on_screenshot(screenshot_data)
                    
        except Exception as e:
            print(f"Error taking screenshot: {e}")
    
    def get_latest_screenshot(self) -> Optional[dict]:
        """Get the most recent screenshot"""
        return self._screenshots[-1] if self._screenshots else None
    
    def get_screenshots(self, count: int = 10) -> List[dict]:
        """Get the last N screenshots"""
        return self._screenshots[-count:]
    
    def get_screenshot_base64(self) -> Optional[str]:
        """Get the latest screenshot as base64"""
        latest = self.get_latest_screenshot()
        return latest["base64"] if latest else None


class VisualContextProvider:
    """Provides visual context from screenshots for LLM understanding"""
    
    def __init__(self, monitor: ScreenshotMonitor):
        self.monitor = monitor
    
    def get_visual_context_message(self) -> Optional[dict]:
        """Get the latest screenshot as a message for vision-capable LLMs"""
        base64_image = self.monitor.get_screenshot_base64()
        if not base64_image:
            return None
        
        return {
            "type": "image_url",
            "image_url": {
                "url": f"data:image/png;base64,{base64_image}",
                "detail": "high"
            }
        }
    
    def get_visual_diff_context(self, count: int = 3) -> List[dict]:
        """Get multiple screenshots to show page changes over time"""
        screenshots = self.monitor.get_screenshots(count)
        messages = []
        
        for i, screenshot in enumerate(screenshots):
            messages.append({
                "type": "text",
                "text": f"Screenshot {i+1} at {screenshot['timestamp']}:"
            })
            messages.append({
                "type": "image_url",
                "image_url": {
                    "url": f"data:image/png;base64,{screenshot['base64']}",
                    "detail": "low"  # Use low detail for multiple images
                }
            })
        
        return messages


# Integration with the browser agent
async def create_monitored_agent(
    interval_seconds: float = 5.0,
    headless: bool = True,
    use_vision: bool = False
):
    """Create a browser agent with screenshot monitoring"""
    from agent import create_browser_agent
    
    agent = create_browser_agent(
        use_vision=use_vision,
        headless=headless
    )
    
    # Create monitor
    monitor = ScreenshotMonitor(
        browser_manager=agent.browser_manager,
        interval_seconds=interval_seconds
    )
    
    # Start monitoring
    await monitor.start()
    
    return agent, monitor


if __name__ == "__main__":
    # Demo: Take periodic screenshots while navigating
    async def demo():
        from browser_manager import BrowserManager
        
        browser = BrowserManager(headless=True)
        await browser.initialize()
        
        monitor = ScreenshotMonitor(
            browser_manager=browser,
            interval_seconds=2.0
        )
        
        await monitor.start()
        
        # Navigate to some pages
        print("Navigating to example.com...")
        await browser.navigate("https://example.com")
        await asyncio.sleep(3)
        
        print("Navigating to python.org...")
        await browser.navigate("https://www.python.org")
        await asyncio.sleep(3)
        
        print("Navigating to github.com...")
        await browser.navigate("https://github.com")
        await asyncio.sleep(3)
        
        await monitor.stop()
        
        print(f"\nCaptured {len(monitor._screenshots)} screenshots:")
        for s in monitor._screenshots:
            print(f"  - {s['timestamp']}: {s['url']}")
        
        await browser.close()
    
    asyncio.run(demo())
