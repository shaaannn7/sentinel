import DOMPurify from 'dompurify';

const URL_RE = /\b(https?:\/\/[^\s"'<>]+)/gi;

export type ObservableKind = 'auto' | 'url' | 'domain' | 'ip' | 'email' | 'hash' | 'text';

const IPV4_RE = /^\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?$/;

export function defangUrl(raw: string): string {
  const cleanScheme = raw
    .replace(/^https:\/\//i, 'hxxps://')
    .replace(/^http:\/\//i, 'hxxp://');
  const schemeSplit = cleanScheme.match(/^(hxxps?:\/\/)([^/?#]+)(.*)$/i);
  if (!schemeSplit) {
    return cleanScheme.replace(/@/g, '[at]');
  }
  const [, prefix, host, rest] = schemeSplit;
  return `${prefix}${host.replace(/\./g, '[.]').replace(/@/g, '[at]')}${rest}`;
}

export function defangIp(raw: string): string {
  return raw.replace(/\./g, '[.]').replace(/:/g, '[:]');
}

export function defangDomain(raw: string): string {
  return raw.replace(/\./g, '[.]');
}

export function defangEmail(raw: string): string {
  return raw.replace(/@/g, '[at]').replace(/\./g, '[.]');
}

export function defangObservable(raw: string, kind: ObservableKind = 'auto'): string {
  if (!raw) return '';
  if (kind === 'url') return defangUrl(raw);
  if (kind === 'ip') return defangIp(raw);
  if (kind === 'domain') return defangDomain(raw);
  if (kind === 'email') return defangEmail(raw);
  if (kind === 'hash') return raw;
  if (kind === 'text') return defangTextUrls(raw);

  const trimmed = raw.trim();
  if (/^https?:\/\//i.test(trimmed)) return defangUrl(trimmed);
  if (trimmed.includes('@')) return defangEmail(trimmed);
  if (IPV4_RE.test(trimmed) || (trimmed.includes(':') && /^[0-9a-fA-F:[\]]+$/.test(trimmed))) {
    return defangIp(trimmed);
  }
  if (/^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i.test(trimmed)) return defangDomain(trimmed);
  return defangTextUrls(raw);
}

export function defangTextUrls(text: string): string {
  return text.replace(URL_RE, (match) => defangUrl(match));
}

let domPurifyHookRegistered = false;

function ensureDomPurifyHook(): void {
  if (domPurifyHookRegistered || typeof window === 'undefined') return;
  DOMPurify.addHook('afterSanitizeAttributes', (node) => {
    if (node.tagName === 'A') {
      const origHref = node.getAttribute('href') || '';
      node.removeAttribute('href');
      node.removeAttribute('target');
      node.removeAttribute('rel');
      if (origHref) {
        const defanged = defangUrl(origHref);
        node.setAttribute('data-defanged-href', defanged);
        node.setAttribute('title', `Defanged link: ${defanged}`);
        const text = node.textContent?.trim() || '';
        if (!text || /^https?:\/\//i.test(text)) {
          node.textContent = defanged;
        } else {
          node.textContent = `${text} [${defanged}]`;
        }
      }
    }
  });
  domPurifyHookRegistered = true;
}

export function sanitizeAndDefangHtml(rawHtml: string): string {
  if (!rawHtml) return '';

  if (typeof window === 'undefined') {
    return rawHtml
      .replace(/<script[\s\S]*?>[\s\S]*?<\/script>/gi, '')
      .replace(/on\w+="[^"]*"/gi, '');
  }

  ensureDomPurifyHook();

  return DOMPurify.sanitize(rawHtml, {
    ALLOWED_TAGS: [
      'a',
      'b',
      'blockquote',
      'br',
      'code',
      'div',
      'em',
      'h1',
      'h2',
      'h3',
      'h4',
      'h5',
      'h6',
      'hr',
      'i',
      'li',
      'ol',
      'p',
      'pre',
      'span',
      'strong',
      'table',
      'tbody',
      'td',
      'th',
      'thead',
      'tr',
      'u',
      'ul',
    ],
    ALLOWED_ATTR: ['title', 'class', 'data-defanged-href', 'href'],
    FORBID_TAGS: [
      'script',
      'iframe',
      'object',
      'embed',
      'form',
      'input',
      'button',
      'svg',
      'math',
      'base',
      'link',
      'style',
      'img',
      'video',
      'audio',
      'canvas',
      'meta',
    ],
    FORBID_ATTR: [
      'style',
      'src',
      'srcset',
      'onerror',
      'onload',
      'onclick',
      'onmouseover',
      'onfocus',
      'onblur',
      'formaction',
    ],
    RETURN_TRUSTED_TYPE: false,
  });
}

export function buildSandboxedEmailSrcDoc(
  sanitizedHtml: string,
  theme: 'dark' | 'light' = 'dark',
): string {
  const palette =
    theme === 'light'
      ? {
          text: '#0f172a',
          bg: '#f8fafc',
          link: '#9a3412',
          quoteBorder: '#cbd5e1',
          quoteText: '#475569',
          tableBorder: '#cbd5e1',
        }
      : {
          text: '#e2e8f0',
          bg: '#0d1422',
          link: '#f8c76a',
          quoteBorder: '#334155',
          quoteText: '#94a3b8',
          tableBorder: '#334155',
        };

  return [
    '<!DOCTYPE html>',
    '<html><head><meta charset="utf-8" />',
    '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; img-src \'none\'; script-src \'none\'; object-src \'none\'; base-uri \'none\'; form-action \'none\';" />',
    '<style>',
    `body { margin: 0; padding: 14px; font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; font-size: 13px; line-height: 1.55; color: ${palette.text}; background: ${palette.bg}; overflow-wrap: anywhere; }`,
    `a, [data-defanged-href] { color: ${palette.link}; text-decoration: underline dotted; cursor: not-allowed; }`,
    `blockquote { border-left: 3px solid ${palette.quoteBorder}; margin: 8px 0; padding-left: 12px; color: ${palette.quoteText}; }`,
    `table { border-collapse: collapse; max-width: 100%; } td, th { border: 1px solid ${palette.tableBorder}; padding: 4px 8px; }`,
    '</style></head>',
    `<body>${sanitizedHtml}</body></html>`,
  ].join('');
}

export function downloadTextFile(filename: string, content: string, mimeType = 'text/plain;charset=utf-8'): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  URL.revokeObjectURL(url);
}
