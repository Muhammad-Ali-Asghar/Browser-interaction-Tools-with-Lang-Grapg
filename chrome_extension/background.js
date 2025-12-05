// Background service worker for the extension

chrome.runtime.onInstalled.addListener(() => {
  console.log('Page to Markdown extension installed');
});

// Handle messages from content scripts or popup
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (request.action === 'getTabInfo') {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      if (tabs[0]) {
        sendResponse({ url: tabs[0].url, title: tabs[0].title });
      }
    });
    return true;
  }
});

// Context menu for quick conversion
chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({
    id: 'convertToMarkdown',
    title: 'Convert page to Markdown',
    contexts: ['page']
  });
});

chrome.contextMenus.onClicked.addListener((info, tab) => {
  if (info.menuItemId === 'convertToMarkdown') {
    chrome.tabs.sendMessage(tab.id, {
      action: 'convertToMarkdown',
      options: {
        includeLinks: true,
        includeImages: true,
        includeInteractive: true
      }
    }, (response) => {
      if (response && response.success) {
        // Copy to clipboard via content script
        chrome.scripting.executeScript({
          target: { tabId: tab.id },
          func: (markdown) => {
            navigator.clipboard.writeText(markdown);
            alert('Markdown copied to clipboard!');
          },
          args: [response.markdown]
        });
      }
    });
  }
});
