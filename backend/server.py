"""
FastAPI Server for Browser Automation
Provides REST API endpoints for the Chrome extension and browser agent
"""

import os
import asyncio
from typing import Optional, List
from datetime import datetime
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel
from dotenv import load_dotenv

from agent import create_browser_agent, BrowserAgent
from browser_manager import BrowserManager

load_dotenv()

# Global agent instance
agent: Optional[BrowserAgent] = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Manage application lifespan"""
    global agent
    # Startup
    print("Starting browser automation server...")
    agent = create_browser_agent(
        use_vision=os.getenv("USE_VISION", "false").lower() == "true",
        headless=os.getenv("HEADLESS", "true").lower() == "true",
        screenshot_dir=os.getenv("SCREENSHOT_DIR", "./screenshots")
    )
    yield
    # Shutdown
    print("Shutting down browser automation server...")
    if agent:
        await agent.close()


app = FastAPI(
    title="Browser Automation API",
    description="LangChain-powered browser automation with Playwright",
    version="1.0.0",
    lifespan=lifespan
)

# CORS for Chrome extension
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # In production, restrict this
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# Request/Response Models
class PageContext(BaseModel):
    markdown: str
    url: str
    title: str
    timestamp: Optional[str] = None


class TaskRequest(BaseModel):
    task: str
    include_context: bool = True
    use_vision: bool = False


class NavigateRequest(BaseModel):
    url: str


class ClickRequest(BaseModel):
    selector: str


class FillRequest(BaseModel):
    selector: str
    value: str


class SelectRequest(BaseModel):
    selector: str
    value: str


class ScrollRequest(BaseModel):
    direction: str = "down"
    amount: int = 500


class TypeRequest(BaseModel):
    selector: str
    text: str


class KeyRequest(BaseModel):
    key: str


class WaitRequest(BaseModel):
    selector: str
    timeout: int = 10000


class ChatMessage(BaseModel):
    role: str
    content: str


class ChatRequest(BaseModel):
    messages: List[ChatMessage]
    task: str


# API Endpoints

@app.get("/")
async def root():
    """Health check endpoint"""
    return {
        "status": "running",
        "service": "Browser Automation API",
        "version": "1.0.0"
    }


@app.get("/health")
async def health():
    """Health check"""
    return {"status": "healthy", "timestamp": datetime.now().isoformat()}


# Context Management

@app.post("/api/context")
async def set_context(context: PageContext):
    """Receive page context from Chrome extension"""
    global agent
    if not agent:
        raise HTTPException(status_code=500, detail="Agent not initialized")
    
    agent.set_page_context(
        markdown_content=context.markdown,
        url=context.url,
        title=context.title
    )
    
    return {
        "success": True,
        "message": "Context received successfully",
        "content_length": len(context.markdown)
    }


@app.get("/api/context")
async def get_context():
    """Get current page context"""
    global agent
    if not agent:
        raise HTTPException(status_code=500, detail="Agent not initialized")
    
    return {
        "context": agent.page_context,
        "has_context": agent.page_context is not None
    }


@app.delete("/api/context")
async def clear_context():
    """Clear page context and chat history"""
    global agent
    if not agent:
        raise HTTPException(status_code=500, detail="Agent not initialized")
    
    agent.clear_history()
    return {"success": True, "message": "Context and history cleared"}


# Agent Task Execution

@app.post("/api/task")
async def execute_task(request: TaskRequest):
    """Execute a browser automation task"""
    global agent
    if not agent:
        raise HTTPException(status_code=500, detail="Agent not initialized")
    
    try:
        result = await agent.run(
            task=request.task,
            include_context=request.include_context
        )
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/task/vision")
async def execute_task_with_vision(request: TaskRequest):
    """Execute a task with screenshot analysis (requires vision model)"""
    global agent
    if not agent:
        raise HTTPException(status_code=500, detail="Agent not initialized")
    
    if not hasattr(agent, 'run_with_vision'):
        raise HTTPException(
            status_code=400,
            detail="Vision not enabled. Set USE_VISION=true in environment"
        )
    
    try:
        result = await agent.run_with_vision(
            task=request.task,
            include_screenshot=True
        )
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# Direct Browser Control

@app.post("/api/browser/navigate")
async def navigate(request: NavigateRequest):
    """Navigate to a URL"""
    global agent
    if not agent:
        raise HTTPException(status_code=500, detail="Agent not initialized")
    
    result = await agent.browser_manager.navigate(request.url)
    return result


@app.post("/api/browser/click")
async def click(request: ClickRequest):
    """Click an element"""
    global agent
    if not agent:
        raise HTTPException(status_code=500, detail="Agent not initialized")
    
    result = await agent.browser_manager.click_element(request.selector)
    return result


@app.post("/api/browser/fill")
async def fill(request: FillRequest):
    """Fill an input field"""
    global agent
    if not agent:
        raise HTTPException(status_code=500, detail="Agent not initialized")
    
    result = await agent.browser_manager.fill_input(request.selector, request.value)
    return result


@app.post("/api/browser/type")
async def type_text(request: TypeRequest):
    """Type text into an element"""
    global agent
    if not agent:
        raise HTTPException(status_code=500, detail="Agent not initialized")
    
    result = await agent.browser_manager.type_text(request.selector, request.text)
    return result


@app.post("/api/browser/select")
async def select_option(request: SelectRequest):
    """Select an option from a dropdown"""
    global agent
    if not agent:
        raise HTTPException(status_code=500, detail="Agent not initialized")
    
    result = await agent.browser_manager.select_option(request.selector, request.value)
    return result


@app.post("/api/browser/scroll")
async def scroll(request: ScrollRequest):
    """Scroll the page"""
    global agent
    if not agent:
        raise HTTPException(status_code=500, detail="Agent not initialized")
    
    result = await agent.browser_manager.scroll(request.direction, request.amount)
    return result


@app.post("/api/browser/key")
async def press_key(request: KeyRequest):
    """Press a keyboard key"""
    global agent
    if not agent:
        raise HTTPException(status_code=500, detail="Agent not initialized")
    
    result = await agent.browser_manager.press_key(request.key)
    return result


@app.post("/api/browser/wait")
async def wait_for_element(request: WaitRequest):
    """Wait for an element to appear"""
    global agent
    if not agent:
        raise HTTPException(status_code=500, detail="Agent not initialized")
    
    result = await agent.browser_manager.wait_for_element(
        request.selector,
        request.timeout
    )
    return result


@app.post("/api/browser/back")
async def go_back():
    """Go back in browser history"""
    global agent
    if not agent:
        raise HTTPException(status_code=500, detail="Agent not initialized")
    
    result = await agent.browser_manager.go_back()
    return result


@app.post("/api/browser/forward")
async def go_forward():
    """Go forward in browser history"""
    global agent
    if not agent:
        raise HTTPException(status_code=500, detail="Agent not initialized")
    
    result = await agent.browser_manager.go_forward()
    return result


@app.post("/api/browser/refresh")
async def refresh():
    """Refresh the current page"""
    global agent
    if not agent:
        raise HTTPException(status_code=500, detail="Agent not initialized")
    
    result = await agent.browser_manager.refresh()
    return result


# Page Information

@app.get("/api/browser/state")
async def get_browser_state():
    """Get current browser state"""
    global agent
    if not agent:
        raise HTTPException(status_code=500, detail="Agent not initialized")
    
    result = await agent.browser_manager.get_current_state()
    return result


@app.get("/api/browser/content")
async def get_page_content():
    """Get page content as text"""
    global agent
    if not agent:
        raise HTTPException(status_code=500, detail="Agent not initialized")
    
    result = await agent.browser_manager.get_page_content()
    return result


@app.get("/api/browser/elements")
async def get_interactive_elements():
    """Get all interactive elements on the page"""
    global agent
    if not agent:
        raise HTTPException(status_code=500, detail="Agent not initialized")
    
    result = await agent.browser_manager.get_interactive_elements()
    return result


@app.get("/api/browser/element-text")
async def get_element_text(selector: str):
    """Get text content of an element"""
    global agent
    if not agent:
        raise HTTPException(status_code=500, detail="Agent not initialized")
    
    result = await agent.browser_manager.get_element_text(selector)
    return result


# Screenshots

@app.get("/api/screenshot")
async def take_screenshot(full_page: bool = False):
    """Take a screenshot of the current page"""
    global agent
    if not agent:
        raise HTTPException(status_code=500, detail="Agent not initialized")
    
    result = await agent.browser_manager.take_screenshot(full_page=full_page)
    if result["success"]:
        return {
            "success": True,
            "filepath": result["filepath"],
            "base64": result["base64"][:100] + "..." if len(result["base64"]) > 100 else result["base64"],
            "message": "Screenshot taken successfully"
        }
    return result


@app.get("/api/screenshot/file")
async def get_screenshot_file(full_page: bool = False):
    """Take and return screenshot as file"""
    global agent
    if not agent:
        raise HTTPException(status_code=500, detail="Agent not initialized")
    
    result = await agent.browser_manager.take_screenshot(full_page=full_page)
    if result["success"]:
        return FileResponse(
            result["filepath"],
            media_type="image/png",
            filename=os.path.basename(result["filepath"])
        )
    raise HTTPException(status_code=500, detail=result.get("error", "Failed to take screenshot"))


@app.get("/api/screenshot/base64")
async def get_screenshot_base64(full_page: bool = False):
    """Take and return screenshot as base64"""
    global agent
    if not agent:
        raise HTTPException(status_code=500, detail="Agent not initialized")
    
    result = await agent.browser_manager.take_screenshot(full_page=full_page)
    if result["success"]:
        return {
            "success": True,
            "base64": result["base64"],
            "timestamp": result["timestamp"]
        }
    raise HTTPException(status_code=500, detail=result.get("error", "Failed to take screenshot"))


# Chat History

@app.get("/api/history")
async def get_chat_history():
    """Get chat history"""
    global agent
    if not agent:
        raise HTTPException(status_code=500, detail="Agent not initialized")
    
    history = []
    for msg in agent.chat_history:
        history.append({
            "role": "user" if hasattr(msg, "type") and msg.type == "human" else "assistant",
            "content": msg.content if isinstance(msg.content, str) else str(msg.content)
        })
    
    return {"history": history}


@app.delete("/api/history")
async def clear_history():
    """Clear chat history"""
    global agent
    if not agent:
        raise HTTPException(status_code=500, detail="Agent not initialized")
    
    agent.clear_history()
    return {"success": True, "message": "History cleared"}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "server:app",
        host=os.getenv("HOST", "0.0.0.0"),
        port=int(os.getenv("PORT", 8000)),
        reload=True
    )
