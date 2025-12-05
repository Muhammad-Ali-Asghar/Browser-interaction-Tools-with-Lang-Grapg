# Browser Automation with LangChain

A complete browser automation system that combines:
- **Chrome Extension**: Converts web pages to Markdown for LLM context
- **Python Backend**: LangChain-powered agent with Playwright for browser automation
- **Vision Support**: Optional screenshot analysis for visual understanding
- **Periodic Monitoring**: Continuous screenshot capture for real-time awareness

## Architecture

```
┌─────────────────────┐     ┌─────────────────────┐
│  Chrome Extension   │────▶│   FastAPI Server    │
│  (Page to Markdown) │     │   (REST API)        │
└─────────────────────┘     └──────────┬──────────┘
                                       │
                            ┌──────────▼──────────┐
                            │   LangChain Agent   │
                            │   (GPT-4 + Tools)   │
                            └──────────┬──────────┘
                                       │
                            ┌──────────▼──────────┐
                            │     Playwright      │
                            │  (Headless Chrome)  │
                            └─────────────────────┘
```

## Features

### Chrome Extension
- Convert any webpage to clean Markdown
- Extract interactive elements (buttons, inputs, links, forms)
- Send page context to the backend API
- One-click copy to clipboard
- Configurable extraction options

### Python Backend
- **16+ Browser Automation Tools**:
  - `navigate_to_url` - Navigate to any URL
  - `click_element` - Click buttons, links, etc.
  - `fill_input` - Fill form fields
  - `type_text` - Type with realistic keystrokes
  - `select_option` - Select from dropdowns
  - `press_key` - Press keyboard keys (Enter, Tab, etc.)
  - `scroll_page` - Scroll up/down/to top/bottom
  - `take_screenshot` - Capture page screenshots
  - `get_page_content` - Extract page text
  - `get_interactive_elements` - Find all clickable elements
  - `wait_for_element` - Wait for dynamic content
  - `go_back` / `go_forward` - Browser history navigation
  - `refresh_page` - Reload the page
  - `get_element_text` - Get specific element text
  - `get_browser_state` - Get current URL and title

- **Vision Capabilities**: Use GPT-4o for screenshot analysis
- **Periodic Monitoring**: Automatic screenshot capture at intervals
- **REST API**: Full HTTP API for extension integration
- **Interactive CLI**: Test commands directly

## Installation

### 1. Chrome Extension

1. Open Chrome and go to `chrome://extensions/`
2. Enable "Developer mode" (toggle in top right)
3. Click "Load unpacked"
4. Select the `chrome_extension` folder
5. The extension icon should appear in your toolbar

### 2. Python Backend

```bash
cd backend

# Create virtual environment
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Install Playwright browsers
playwright install chromium

# Copy environment file and add your API key
cp .env.example .env
# Edit .env and add your OPENAI_API_KEY
```

## Usage

### Option 1: Start the Backend Server

```bash
cd backend
python main.py server
# Or with options:
python main.py server --host 0.0.0.0 --port 8000 --no-headless
```

The server runs on `http://localhost:8000` by default.

### Option 2: Using the Interactive CLI

```bash
cd backend
python main.py cli
# Or directly:
python cli.py
```

**CLI Commands:**
| Command | Description |
|---------|-------------|
| `/nav <url>` | Navigate to a URL |
| `/screenshot` | Take a screenshot |
| `/content` | Get page content |
| `/elements` | List interactive elements |
| `/state` | Get browser state |
| `/clear` | Clear chat history |
| `/vision` | Toggle vision mode |
| `/quit` | Exit |

**Example tasks:**
```
> Go to google.com and search for 'Python tutorials'
> Fill in the login form with username 'test' and password 'test123'
> Click the submit button and tell me what happens
> Extract all product prices from this page
```

### Option 3: Run a Single Task

```bash
python main.py task "Go to github.com and find the trending repositories"
```

### Using the Chrome Extension

1. Navigate to any webpage
2. Click the extension icon in toolbar
3. Click **"Convert Page to Markdown"** to extract content
4. Click **"Copy to Clipboard"** to copy the Markdown
5. Click **"Send to LLM Backend"** to send context to the server

The extension extracts:
- Page title and URL
- Headings and paragraphs
- Links (with URLs)
- Images (with alt text)
- Forms and input fields
- Buttons and interactive elements

## API Reference

### Context Management

| Endpoint | Method | Description |
|----------|--------|-------------|
| `POST /api/context` | Set page context from extension |
| `GET /api/context` | Get current page context |
| `DELETE /api/context` | Clear context and history |

### Task Execution

| Endpoint | Method | Description |
|----------|--------|-------------|
| `POST /api/task` | Execute a browser automation task |
| `POST /api/task/vision` | Execute with screenshot analysis |

### Direct Browser Control

| Endpoint | Method | Description |
|----------|--------|-------------|
| `POST /api/browser/navigate` | Navigate to URL |
| `POST /api/browser/click` | Click an element |
| `POST /api/browser/fill` | Fill an input field |
| `POST /api/browser/type` | Type text into element |
| `POST /api/browser/select` | Select dropdown option |
| `POST /api/browser/scroll` | Scroll the page |
| `POST /api/browser/key` | Press a keyboard key |
| `POST /api/browser/wait` | Wait for element |
| `POST /api/browser/back` | Go back in history |
| `POST /api/browser/forward` | Go forward in history |
| `POST /api/browser/refresh` | Refresh page |

### Page Information

| Endpoint | Method | Description |
|----------|--------|-------------|
| `GET /api/browser/state` | Get current URL and title |
| `GET /api/browser/content` | Get page content as text |
| `GET /api/browser/elements` | Get interactive elements |
| `GET /api/screenshot` | Take a screenshot |
| `GET /api/screenshot/base64` | Get screenshot as base64 |

## Example: Automated Form Submission

```python
import asyncio
from agent import create_browser_agent

async def fill_form():
    agent = create_browser_agent(headless=True)
    
    result = await agent.run("""
        1. Go to https://httpbin.org/forms/post
        2. Fill the form with:
           - Customer: John Doe
           - Telephone: 555-1234
           - Email: john@example.com
        3. Submit the form
        4. Tell me the response
    """)
    
    print(result['output'])
    await agent.close()

asyncio.run(fill_form())
```

## Example: Web Scraping

```python
async def scrape_news():
    agent = create_browser_agent(headless=True)
    
    result = await agent.run(
        "Go to news.ycombinator.com and extract the top 10 story titles with their URLs"
    )
    
    print(result['output'])
    await agent.close()
```

## Periodic Screenshot Monitoring

For continuous visual awareness:

```python
from screenshot_monitor import create_monitored_agent

async def monitored_session():
    agent, monitor = await create_monitored_agent(
        interval_seconds=5.0,  # Take screenshot every 5 seconds
        headless=True
    )
    
    # The monitor runs in the background
    await agent.run("Navigate to example.com")
    
    # Get latest screenshot
    screenshot = monitor.get_latest_screenshot()
    print(f"Latest screenshot: {screenshot['filepath']}")
    
    await monitor.stop()
    await agent.close()
```

## Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `OPENAI_API_KEY` | (required) | Your OpenAI API key |
| `HOST` | `0.0.0.0` | Server host |
| `PORT` | `8000` | Server port |
| `HEADLESS` | `true` | Run browser in headless mode |
| `USE_VISION` | `false` | Enable GPT-4o vision analysis |
| `SCREENSHOT_DIR` | `./screenshots` | Screenshot save directory |

## Troubleshooting

### "Browser not initialized"
Run `playwright install chromium` to install the browser.

### "OPENAI_API_KEY not set"
Create a `.env` file with your API key:
```
OPENAI_API_KEY=sk-your-key-here
```

### Extension not connecting to server
- Ensure the server is running on port 8000
- Check the server URL in the extension popup
- Check browser console for CORS errors

### Element not found errors
- Use `/elements` command to see available selectors
- Try more specific CSS selectors
- Use `wait_for_element` tool before interacting

## License

MIT
