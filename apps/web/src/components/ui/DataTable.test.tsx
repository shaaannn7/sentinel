import React from 'react';
import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { DataTable } from './DataTable';

describe('DataTable', () => {
  const rows = [
    { id: 'row-1', subject: 'Invoice spoof', score: 82 },
    { id: 'row-2', subject: 'Weekly update', score: 5 },
  ];

  it('supports sortable columns, selection checkboxes, and keyboard j/k/x/Enter navigation', () => {
    const onSortChange = vi.fn();
    const onToggleRow = vi.fn();
    const onActivateRow = vi.fn();

    render(
      <DataTable
        caption="Queue"
        scrollLabel="Queue table"
        rowIds={rows.map((r) => r.id)}
        selectedIds={new Set(['row-1'])}
        onToggleRow={onToggleRow}
        onActivateRow={onActivateRow}
        sortKey="score"
        sortOrder="desc"
        onSortChange={onSortChange}
      >
        <DataTable.Header>
          <DataTable.Column>Select</DataTable.Column>
          <DataTable.Column sortKey="score">Score</DataTable.Column>
          <DataTable.Column>Subject</DataTable.Column>
        </DataTable.Header>
        <DataTable.Body>
          {rows.map((r) => (
            <DataTable.Row key={r.id} rowId={r.id}>
              <DataTable.SelectCell rowId={r.id} label={`Select ${r.subject}`} />
              <DataTable.Cell>{r.score}</DataTable.Cell>
              <DataTable.Cell>{r.subject}</DataTable.Cell>
            </DataTable.Row>
          ))}
        </DataTable.Body>
      </DataTable>,
    );

    const scoreHeader = screen.getByRole('columnheader', { name: 'Score' });
    expect(scoreHeader).toHaveAttribute('aria-sort', 'descending');
    fireEvent.click(screen.getByRole('button', { name: 'Score' }));
    expect(onSortChange).toHaveBeenCalledWith('score');

    const region = screen.getByRole('region', { name: 'Queue table' });
    fireEvent.keyDown(region, { key: 'j' });
    fireEvent.keyDown(region, { key: 'x' });
    expect(onToggleRow).toHaveBeenCalledWith('row-2');

    fireEvent.keyDown(region, { key: 'Enter' });
    expect(onActivateRow).toHaveBeenCalledWith('row-2');
  });

  it('renders loading skeleton rows and empty fallback cleanly', () => {
    const { rerender, container } = render(
      <DataTable>
        <DataTable.Body>
          <DataTable.Loading colSpan={3} rows={2} />
        </DataTable.Body>
      </DataTable>,
    );
    expect(container.querySelectorAll('tbody tr').length).toBe(2);

    rerender(
      <DataTable>
        <DataTable.Body>
          <DataTable.Empty colSpan={3} title="Nothing queued" description="Upload a file to begin." />
        </DataTable.Body>
      </DataTable>,
    );
    expect(screen.getByText('Nothing queued')).toBeInTheDocument();
  });
});
