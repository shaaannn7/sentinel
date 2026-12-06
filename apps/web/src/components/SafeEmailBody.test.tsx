import React from 'react';
import { render, screen, fireEvent } from '@testing-library/react';
import SafeEmailBody from './SafeEmailBody';

describe('SafeEmailBody', () => {
  it('renders HTML inside an empty-sandbox iframe and strips scripts, images, and live href links', () => {
    const maliciousHtml =
      '<p>Hello team</p><script>alert("xss")</script><img src="https://evil.example/pixel.png" onerror="alert(1)" /><a href="https://evil.example/login">Verify</a>';
    const { container } = render(
      <SafeEmailBody htmlBody={maliciousHtml} plainBody="Hello team" />,
    );

    const iframe = container.querySelector('iframe');
    expect(iframe).not.toBeNull();
    expect(iframe?.getAttribute('sandbox')).toBe('');

    const srcDoc = iframe?.getAttribute('srcdoc') || '';
    expect(srcDoc).toContain("Content-Security-Policy");
    expect(srcDoc).toContain("default-src 'none'");
    expect(srcDoc).toContain('Hello team');
    expect(srcDoc).not.toContain('<script');
    expect(srcDoc).not.toContain('<img');
    expect(srcDoc).not.toContain('onerror');
    expect(srcDoc).not.toContain('href="https://evil.example');
    expect(srcDoc).toContain('hxxps://evil[.]example/login');
  });

  it('strips javascript: URLs cleanly from links', () => {
    const maliciousHtml = '<a href="javascript:alert(2)">Malicious Link</a>';
    const { container } = render(
      <SafeEmailBody htmlBody={maliciousHtml} plainBody="Fallback" />,
    );

    const srcDoc = container.querySelector('iframe')?.getAttribute('srcdoc') || '';
    expect(srcDoc).not.toContain('javascript:');
  });

  it('toggles between Sandboxed HTML iframe and defanged Plain Text view', () => {
    render(
      <SafeEmailBody
        htmlBody="<strong>Formatted HTML</strong>"
        plainBody="Visit https://phish.example.com/reset"
      />,
    );

    expect(screen.getByTitle('Sandboxed email HTML preview')).toBeInTheDocument();

    const plainTextBtn = screen.getByRole('button', { name: /plain text/i });
    fireEvent.click(plainTextBtn);

    expect(screen.getByText(/hxxps:\/\/phish\[\.\]example\[\.\]com\/reset/i)).toBeInTheDocument();
  });

  it('renders empty fallback when neither htmlBody nor plainBody is provided', () => {
    render(<SafeEmailBody />);
    expect(screen.getByText(/no body content available/i)).toBeInTheDocument();
  });
});
