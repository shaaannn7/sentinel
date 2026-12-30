import React, { useId } from 'react';
import { cn } from './cn';

export interface PageFrameProps {
  children: React.ReactNode;
  width?: 'default' | 'narrow' | 'wide';
  className?: string;
}

const WIDTH_CLASSES = {
  narrow: 'max-w-4xl',
  default: 'max-w-7xl',
  wide: 'max-w-[1440px]',
};

/**
 * Consistent responsive page frame enforcing readable max width and spacing rhythm.
 */
function PageFrame({ children, width = 'default', className }: PageFrameProps) {
  return (
    <div className={cn('mx-auto w-full px-4 sm:px-6 lg:px-8 py-5 space-y-5', WIDTH_CLASSES[width], className)}>
      {children}
    </div>
  );
}

export interface PageHeaderProps {
  title: string;
  description?: string;
  eyebrow?: string;
  actions?: React.ReactNode;
  className?: string;
}

function PageHeader({ title, description, eyebrow, actions, className }: PageHeaderProps) {
  return (
    <header className={cn('flex flex-col sm:flex-row sm:items-start sm:justify-between gap-4 pb-4 border-b border-line-subtle', className)}>
      <div className="space-y-0.5 min-w-0">
        {eyebrow && (
          <p className="text-xs font-medium text-ink-muted">{eyebrow}</p>
        )}
        <h1 className="text-xl font-semibold text-ink-primary tracking-tight">{title}</h1>
        {description && (
          <p className="text-xs sm:text-sm text-ink-secondary max-w-2xl leading-relaxed">{description}</p>
        )}
      </div>
      {actions && (
        <div className="flex flex-wrap items-center gap-2 shrink-0">{actions}</div>
      )}
    </header>
  );
}

function PageBody({ children, className }: { children: React.ReactNode; className?: string }) {
  return <div className={cn('space-y-5', className)}>{children}</div>;
}

export const Page = Object.assign(PageFrame, {
  Frame: PageFrame,
  Header: PageHeader,
  Body: PageBody,
});

export interface SectionProps {
  title: string;
  description?: string;
  actions?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
}

export function Section({ title, description, actions, children, className }: SectionProps) {
  const headingId = useId();
  return (
    <section aria-labelledby={headingId} className={cn('space-y-3', className)}>
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div className="space-y-0.5 min-w-0">
          <h2 id={headingId} className="text-sm font-semibold text-ink-primary">
            {title}
          </h2>
          {description && <p className="text-xs text-ink-secondary">{description}</p>}
        </div>
        {actions && <div className="flex items-center gap-2 shrink-0">{actions}</div>}
      </div>
      {children}
    </section>
  );
}
