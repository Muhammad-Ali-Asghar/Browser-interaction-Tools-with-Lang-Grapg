let currentMarkdown = '';

document.addEventListener('DOMContentLoaded', () => {
  const convertBtn = document.getElementById('convertBtn');
  const copyBtn = document.getElementById('copyBtn');
  const sendToLLMBtn = document.getElementById('sendToLLMBtn');
  const output = document.getElementById('output');
  const status = document.getElementById('status');
  const serverUrl = document.getElementById('serverUrl');
  
  // Load saved settings
  chrome.storage.local.get(['serverUrl'], (result) => {
    if (result.serverUrl) {
      serverUrl.value = result.serverUrl;
    }
  });
  
  // Save server URL on change
  serverUrl.addEventListener('change', () => {
    chrome.storage.local.set({ serverUrl: serverUrl.value });
  });
  
  convertBtn.addEventListener('click', async () => {
    showStatus('Converting page...', 'loading');
    
    try {
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      
      const options = {
        includeLinks: document.getElementById('includeLinks').checked,
        includeImages: document.getElementById('includeImages').checked,
        includeInteractive: document.getElementById('includeInteractive').checked
      };
      
      const result = await chrome.tabs.sendMessage(tab.id, {
        action: 'convertToMarkdown',
        options: options
      });
      
      if (result.success) {
        currentMarkdown = result.markdown;
        output.textContent = currentMarkdown;
        output.classList.add('show');
        showStatus('Conversion successful!', 'success');
      } else {
        showStatus('Error: ' + result.error, 'error');
      }
    } catch (error) {
      showStatus('Error: ' + error.message, 'error');
    }
  });
  
  copyBtn.addEventListener('click', async () => {
    if (!currentMarkdown) {
      showStatus('No content to copy. Convert page first.', 'error');
      return;
    }
    
    try {
      await navigator.clipboard.writeText(currentMarkdown);
      showStatus('Copied to clipboard!', 'success');
    } catch (error) {
      showStatus('Failed to copy: ' + error.message, 'error');
    }
  });
  
  sendToLLMBtn.addEventListener('click', async () => {
    if (!currentMarkdown) {
      showStatus('No content to send. Convert page first.', 'error');
      return;
    }
    
    showStatus('Sending to LLM backend...', 'loading');
    
    try {
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      
      const response = await fetch(`${serverUrl.value}/api/context`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          markdown: currentMarkdown,
          url: tab.url,
          title: tab.title,
          timestamp: new Date().toISOString()
        })
      });
      
      if (response.ok) {
        const data = await response.json();
        showStatus('Sent successfully! ' + (data.message || ''), 'success');
      } else {
        showStatus('Server error: ' + response.status, 'error');
      }
    } catch (error) {
      showStatus('Failed to send: ' + error.message, 'error');
    }
  });
  
  function showStatus(message, type) {
    status.textContent = message;
    status.className = 'status ' + type;
  }
});
