import React from 'react';
import { cn } from './cn';

export interface CardProps {
  children: React.ReactNode;
  className?: string;
}

function CardRoot({ children, className }: CardProps) {
  return (
    <div
      className={cn(
        'rounded-lg border border-line-subtle bg-surface-raised text-ink-primary',
        className,
      )}
    >
      {children}
    </div>
  );
}

export interface CardHeaderProps extends CardProps {
  actions?: React.ReactNode;
}

function CardHeader({ children, actions, className }: CardHeaderProps) {
  if (actions) {
    return (
      <div
        className={cn(
          'flex flex-col sm:flex-row sm:items-start sm:justify-between gap-3 px-4 py-3 border-b border-line-subtle',
          className,
        )}
      >
        <div className="space-y-0.5 min-w-0">{children}</div>
        <div className="flex flex-wrap items-center gap-2 shrink-0">{actions}</div>
      </div>
    );
  }
  return (
    <div className={cn('space-y-0.5 px-4 py-3 border-b border-line-subtle', className)}>
      {children}
    </div>
  );
}

function CardTitle({ children, className }: CardProps) {
  return (
    <h2 className={cn('text-sm font-semibold text-ink-primary', className)}>
      {children}
    </h2>
  );
}

function CardDescription({ children, className }: CardProps) {
  return <p className={cn('text-xs text-ink-secondary', className)}>{children}</p>;
}

function CardBody({ children, className }: CardProps) {
  return <div className={cn('p-4', className)}>{children}</div>;
}

function CardFooter({ children, className }: CardProps) {
  return (
    <div
      className={cn(
        'flex flex-wrap items-center justify-between gap-3 px-4 py-2.5 border-t border-line-subtle bg-surface-elevated/30',
        className,
      )}
    >
      {children}
    </div>
  );
}

export const Card = Object.assign(CardRoot, {
  Header: CardHeader,
  Title: CardTitle,
  Description: CardDescription,
  Body: CardBody,
  Footer: CardFooter,
});
