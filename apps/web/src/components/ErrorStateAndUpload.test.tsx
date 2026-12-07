import React from 'react';
import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import ErrorState from './ErrorState';
import UploadDropzone from './UploadDropzone';

describe('ErrorState & UploadDropzone', () => {
  it('displays API error message, code, and requestId cleanly', () => {
    render(
      <ErrorState
        title="Access Denied"
        message="Missing required permission"
        code="FORBIDDEN"
        requestId="req-999"
      />,
    );
    expect(screen.getByRole('alert')).toHaveTextContent('Missing required permission');
    expect(screen.getByRole('alert')).toHaveTextContent('Code: FORBIDDEN');
    expect(screen.getByRole('alert')).toHaveTextContent('Request ID: req-999');
  });

  it('accepts .eml and .msg files while rejecting unsupported extensions', async () => {
    const onUpload = vi.fn();
    const { container } = render(<UploadDropzone onUpload={onUpload} />);
    const input = container.querySelector('input[type="file"]') as HTMLInputElement;

    const badFile = new File(['MZ'], 'payload.exe', { type: 'application/octet-stream' });
    fireEvent.change(input, { target: { files: [badFile] } });
    expect(screen.getByRole('alert')).toHaveTextContent('Only .eml or .msg files are accepted');
    expect(onUpload).not.toHaveBeenCalled();

    const msgFile = new File(['From: a@b.com\nSubject: Hi\n\nBody'], 'sample.msg', {
      type: 'application/vnd.ms-outlook',
    });
    fireEvent.change(input, { target: { files: [msgFile] } });
    expect(onUpload).toHaveBeenCalledWith(msgFile);
  });
});
