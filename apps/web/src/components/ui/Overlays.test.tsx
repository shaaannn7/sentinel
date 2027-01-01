import React from 'react';
import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { Dialog, Menu, ToastProvider, Tooltip, useToast } from './index';

describe('Overlays: Dialog, Menu, Tooltip & Toast', () => {
  it('opens Dialog, traps/manages focus, and closes via Escape restoring trigger focus', () => {
    render(
      <Dialog>
        <Dialog.Trigger>Open Modal</Dialog.Trigger>
        <Dialog.Content>
          <Dialog.Header>
            <Dialog.Title>Delete connector</Dialog.Title>
            <Dialog.Description>Target connector will be removed.</Dialog.Description>
          </Dialog.Header>
          <Dialog.Footer>
            <Dialog.Close>Cancel</Dialog.Close>
          </Dialog.Footer>
        </Dialog.Content>
      </Dialog>,
    );

    const trigger = screen.getByRole('button', { name: 'Open Modal' });
    fireEvent.click(trigger);
    expect(screen.getByRole('dialog', { name: 'Delete connector' })).toBeInTheDocument();

    fireEvent.keyDown(document, { key: 'Escape' });
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(document.activeElement).toBe(trigger);
  });

  it('navigates Menu with Arrow keys and invokes Menu.Item onSelect', () => {
    const onSelect = vi.fn();
    render(
      <Menu>
        <Menu.Trigger>Actions</Menu.Trigger>
        <Menu.Content>
          <Menu.Item onSelect={() => onSelect('first')}>First Action</Menu.Item>
          <Menu.Item onSelect={() => onSelect('second')}>Second Action</Menu.Item>
        </Menu.Content>
      </Menu>,
    );

    fireEvent.click(screen.getByRole('button', { name: 'Actions' }));
    const menu = screen.getByRole('menu');
    const items = screen.getAllByRole('menuitem');
    expect(document.activeElement).toBe(items[0]);

    fireEvent.keyDown(menu, { key: 'ArrowDown' });
    expect(document.activeElement).toBe(items[1]);

    fireEvent.click(items[1]);
    expect(onSelect).toHaveBeenCalledWith('second');
    expect(screen.queryByRole('menu')).not.toBeInTheDocument();
  });

  it('shows Tooltip on focus and dismisses cleanly on Escape', () => {
    render(
      <Tooltip content="UTC timestamp details">
        <button type="button">Time Hint</button>
      </Tooltip>,
    );

    const trigger = screen.getByRole('button', { name: 'Time Hint' });
    fireEvent.focus(trigger);
    expect(screen.getByRole('tooltip')).toHaveTextContent('UTC timestamp details');

    fireEvent.keyDown(trigger, { key: 'Escape' });
    expect(screen.queryByRole('tooltip')).not.toBeInTheDocument();
  });

  it('renders and dismisses Toasts via ToastProvider', () => {
    function Demo() {
      const { pushToast } = useToast();
      return (
        <button
          type="button"
          onClick={() => pushToast({ tone: 'info', title: 'Sync started', durationMs: 0 })}
        >
          Notify
        </button>
      );
    }

    render(
      <ToastProvider>
        <Demo />
      </ToastProvider>,
    );

    fireEvent.click(screen.getByRole('button', { name: 'Notify' }));
    expect(screen.getByText('Sync started')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Dismiss Sync started' }));
    expect(screen.queryByText('Sync started')).not.toBeInTheDocument();
  });
});
