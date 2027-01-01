import React from 'react';
import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { ConsoleFrame } from './ConsoleFrame';

describe('ConsoleFrame responsive layout', () => {
  it('renders skip link, desktop/tablet landmarks, and opens/closes mobile drawer via Escape', () => {
    render(
      <ConsoleFrame
        brand={<span>SENTINEL</span>}
        topBar={<span>Topbar</span>}
        sidebarContent={(collapsed) => (
          <nav aria-label={collapsed ? 'Icon nav' : 'Full nav'}>
            <a href="#overview">Overview</a>
          </nav>
        )}
      >
        <div>Body content</div>
      </ConsoleFrame>,
    );

    const skip = screen.getByRole('link', { name: 'Skip to main content' });
    expect(skip).toHaveAttribute('href', '#main-content');
    expect(screen.getByRole('main')).toHaveAttribute('id', 'main-content');

    const openBtn = screen.getByRole('button', { name: 'Open navigation menu' });
    fireEvent.click(openBtn);
    expect(screen.getByRole('dialog', { name: 'Navigation menu' })).toBeInTheDocument();

    fireEvent.keyDown(document, { key: 'Escape' });
    expect(screen.queryByRole('dialog', { name: 'Navigation menu' })).not.toBeInTheDocument();
  });
});
