// Content script for converting page to Markdown

class PageToMarkdown {
  constructor(options = {}) {
    this.options = {
      includeLinks: true,
      includeImages: true,
      includeInteractive: true,
      ...options
    };
  }

  convert() {
    const doc = document;
    let markdown = '';

    // Page metadata
    markdown += `# ${doc.title}\n\n`;
    markdown += `**URL:** ${window.location.href}\n\n`;
    markdown += `---\n\n`;

    // Get main content
    const mainContent = this.getMainContent(doc);
    markdown += this.processElement(mainContent);

    // Add interactive elements summary if enabled
    if (this.options.includeInteractive) {
      markdown += this.getInteractiveElementsSummary(doc);
    }

    return markdown;
  }

  getMainContent(doc) {
    // Try to find main content area
    const selectors = [
      'main',
      'article',
      '[role="main"]',
      '#content',
      '#main',
      '.content',
      '.main',
      'body'
    ];

    for (const selector of selectors) {
      const element = doc.querySelector(selector);
      if (element && element.textContent.trim().length > 100) {
        return element;
      }
    }

    return doc.body;
  }

  processElement(element, depth = 0) {
    if (!element) return '';

    let markdown = '';
    const tagName = element.tagName?.toLowerCase();

    // Skip hidden elements and scripts
    if (this.shouldSkip(element)) {
      return '';
    }

    switch (tagName) {
      case 'h1':
        markdown += `# ${this.getTextContent(element)}\n\n`;
        break;
      case 'h2':
        markdown += `## ${this.getTextContent(element)}\n\n`;
        break;
      case 'h3':
        markdown += `### ${this.getTextContent(element)}\n\n`;
        break;
      case 'h4':
        markdown += `#### ${this.getTextContent(element)}\n\n`;
        break;
      case 'h5':
        markdown += `##### ${this.getTextContent(element)}\n\n`;
        break;
      case 'h6':
        markdown += `###### ${this.getTextContent(element)}\n\n`;
        break;
      case 'p':
        const text = this.processInlineElements(element);
        if (text.trim()) {
          markdown += `${text}\n\n`;
        }
        break;
      case 'a':
        if (this.options.includeLinks) {
          const href = element.getAttribute('href');
          const linkText = this.getTextContent(element);
          if (href && linkText) {
            markdown += `[${linkText}](${this.resolveUrl(href)})`;
          }
        } else {
          markdown += this.getTextContent(element);
        }
        break;
      case 'img':
        if (this.options.includeImages) {
          const alt = element.getAttribute('alt') || 'Image';
          const src = element.getAttribute('src');
          markdown += `![${alt}](${this.resolveUrl(src)})\n\n`;
        }
        break;
      case 'ul':
        markdown += this.processList(element, false) + '\n';
        break;
      case 'ol':
        markdown += this.processList(element, true) + '\n';
        break;
      case 'li':
        // Handled by processList
        break;
      case 'blockquote':
        const quoteContent = this.processChildren(element, depth);
        markdown += quoteContent.split('\n').map(line => `> ${line}`).join('\n') + '\n\n';
        break;
      case 'pre':
      case 'code':
        const code = element.textContent;
        if (tagName === 'pre' || element.parentElement?.tagName?.toLowerCase() !== 'pre') {
          markdown += `\`\`\`\n${code}\n\`\`\`\n\n`;
        } else {
          markdown += `\`${code}\``;
        }
        break;
      case 'strong':
      case 'b':
        markdown += `**${this.getTextContent(element)}**`;
        break;
      case 'em':
      case 'i':
        markdown += `*${this.getTextContent(element)}*`;
        break;
      case 'br':
        markdown += '\n';
        break;
      case 'hr':
        markdown += '\n---\n\n';
        break;
      case 'table':
        markdown += this.processTable(element) + '\n';
        break;
      case 'form':
        if (this.options.includeInteractive) {
          markdown += this.processForm(element);
        }
        break;
      case 'input':
      case 'textarea':
      case 'select':
      case 'button':
        // These are handled in getInteractiveElementsSummary
        break;
      case 'div':
      case 'section':
      case 'article':
      case 'main':
      case 'header':
      case 'footer':
      case 'nav':
      case 'aside':
      case 'span':
        markdown += this.processChildren(element, depth);
        break;
      case 'script':
      case 'style':
      case 'noscript':
      case 'iframe':
        // Skip these elements
        break;
      default:
        markdown += this.processChildren(element, depth);
    }

    return markdown;
  }

  processChildren(element, depth) {
    let markdown = '';
    for (const child of element.childNodes) {
      if (child.nodeType === Node.TEXT_NODE) {
        const text = child.textContent.trim();
        if (text) {
          markdown += text + ' ';
        }
      } else if (child.nodeType === Node.ELEMENT_NODE) {
        markdown += this.processElement(child, depth + 1);
      }
    }
    return markdown;
  }

  processInlineElements(element) {
    let result = '';
    for (const child of element.childNodes) {
      if (child.nodeType === Node.TEXT_NODE) {
        result += child.textContent;
      } else if (child.nodeType === Node.ELEMENT_NODE) {
        const tag = child.tagName.toLowerCase();
        switch (tag) {
          case 'strong':
          case 'b':
            result += `**${this.getTextContent(child)}**`;
            break;
          case 'em':
          case 'i':
            result += `*${this.getTextContent(child)}*`;
            break;
          case 'code':
            result += `\`${child.textContent}\``;
            break;
          case 'a':
            if (this.options.includeLinks) {
              const href = child.getAttribute('href');
              result += `[${this.getTextContent(child)}](${this.resolveUrl(href)})`;
            } else {
              result += this.getTextContent(child);
            }
            break;
          case 'br':
            result += '\n';
            break;
          default:
            result += this.processInlineElements(child);
        }
      }
    }
    return result;
  }

  processList(element, ordered) {
    let markdown = '';
    let index = 1;
    for (const child of element.children) {
      if (child.tagName.toLowerCase() === 'li') {
        const prefix = ordered ? `${index}. ` : '- ';
        const content = this.processInlineElements(child).trim();
        markdown += `${prefix}${content}\n`;
        index++;
      }
    }
    return markdown;
  }

  processTable(table) {
    let markdown = '\n';
    const rows = table.querySelectorAll('tr');
    let headerProcessed = false;

    for (const row of rows) {
      const cells = row.querySelectorAll('th, td');
      const cellContents = Array.from(cells).map(cell => this.getTextContent(cell).trim());
      
      markdown += '| ' + cellContents.join(' | ') + ' |\n';
      
      if (!headerProcessed && row.querySelector('th')) {
        markdown += '| ' + cellContents.map(() => '---').join(' | ') + ' |\n';
        headerProcessed = true;
      }
    }

    return markdown + '\n';
  }

  processForm(form) {
    let markdown = '\n### Form\n\n';
    const formName = form.getAttribute('name') || form.getAttribute('id') || 'Unnamed Form';
    markdown += `**Form:** ${formName}\n\n`;
    
    const inputs = form.querySelectorAll('input, textarea, select, button');
    for (const input of inputs) {
      const type = input.getAttribute('type') || input.tagName.toLowerCase();
      const name = input.getAttribute('name') || input.getAttribute('id') || 'unnamed';
      const placeholder = input.getAttribute('placeholder') || '';
      const value = input.value || '';
      
      markdown += `- **${name}** (${type})`;
      if (placeholder) markdown += ` - Placeholder: "${placeholder}"`;
      if (value && type !== 'password') markdown += ` - Value: "${value}"`;
      markdown += '\n';
    }
    
    return markdown + '\n';
  }

  getInteractiveElementsSummary(doc) {
    let markdown = '\n---\n\n## Interactive Elements\n\n';
    let hasElements = false;

    // Buttons
    const buttons = doc.querySelectorAll('button, input[type="button"], input[type="submit"], [role="button"]');
    if (buttons.length > 0) {
      hasElements = true;
      markdown += '### Buttons\n\n';
      buttons.forEach((btn, index) => {
        const text = this.getTextContent(btn) || btn.value || btn.getAttribute('aria-label') || 'Unnamed Button';
        const id = btn.id || btn.name || `button-${index}`;
        markdown += `- **[${id}]** ${text}\n`;
      });
      markdown += '\n';
    }

    // Input fields
    const inputs = doc.querySelectorAll('input:not([type="hidden"]):not([type="button"]):not([type="submit"]), textarea');
    if (inputs.length > 0) {
      hasElements = true;
      markdown += '### Input Fields\n\n';
      inputs.forEach((input, index) => {
        const type = input.type || 'text';
        const name = input.name || input.id || `input-${index}`;
        const placeholder = input.placeholder || '';
        const label = this.findLabel(input);
        
        markdown += `- **[${name}]** Type: ${type}`;
        if (label) markdown += ` | Label: "${label}"`;
        if (placeholder) markdown += ` | Placeholder: "${placeholder}"`;
        markdown += '\n';
      });
      markdown += '\n';
    }

    // Select dropdowns
    const selects = doc.querySelectorAll('select');
    if (selects.length > 0) {
      hasElements = true;
      markdown += '### Dropdowns\n\n';
      selects.forEach((select, index) => {
        const name = select.name || select.id || `select-${index}`;
        const options = Array.from(select.options).map(opt => opt.text).slice(0, 5);
        markdown += `- **[${name}]** Options: ${options.join(', ')}${select.options.length > 5 ? '...' : ''}\n`;
      });
      markdown += '\n';
    }

    // Links (first 20)
    const links = doc.querySelectorAll('a[href]');
    if (links.length > 0 && this.options.includeLinks) {
      hasElements = true;
      markdown += '### Navigation Links\n\n';
      const uniqueLinks = new Map();
      links.forEach((link) => {
        const text = this.getTextContent(link).trim();
        const href = link.getAttribute('href');
        if (text && href && !uniqueLinks.has(text)) {
          uniqueLinks.set(text, href);
        }
      });
      
      let count = 0;
      for (const [text, href] of uniqueLinks) {
        if (count >= 20) {
          markdown += `- ... and ${uniqueLinks.size - 20} more links\n`;
          break;
        }
        markdown += `- [${text}](${this.resolveUrl(href)})\n`;
        count++;
      }
      markdown += '\n';
    }

    return hasElements ? markdown : '';
  }

  findLabel(input) {
    // Try to find associated label
    const id = input.id;
    if (id) {
      const label = document.querySelector(`label[for="${id}"]`);
      if (label) return this.getTextContent(label);
    }
    
    // Check if input is inside a label
    const parentLabel = input.closest('label');
    if (parentLabel) {
      return this.getTextContent(parentLabel).replace(input.value || '', '').trim();
    }
    
    return null;
  }

  shouldSkip(element) {
    if (!element || !element.tagName) return true;
    
    const tag = element.tagName.toLowerCase();
    const skipTags = ['script', 'style', 'noscript', 'svg', 'path', 'meta', 'link'];
    if (skipTags.includes(tag)) return true;

    const style = window.getComputedStyle(element);
    if (style.display === 'none' || style.visibility === 'hidden') return true;

    return false;
  }

  getTextContent(element) {
    return element.textContent?.replace(/\s+/g, ' ').trim() || '';
  }

  resolveUrl(url) {
    if (!url) return '';
    try {
      return new URL(url, window.location.href).href;
    } catch {
      return url;
    }
  }
}

// Listen for messages from popup
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (request.action === 'convertToMarkdown') {
    try {
      const converter = new PageToMarkdown(request.options);
      const markdown = converter.convert();
      sendResponse({ success: true, markdown });
    } catch (error) {
      sendResponse({ success: false, error: error.message });
    }
  }
  return true;
});

// Also expose for programmatic access
window.PageToMarkdown = PageToMarkdown;
