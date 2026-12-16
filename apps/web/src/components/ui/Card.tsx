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
        'rounded-lg border border-line-subtle bg-surface-raised text-ink-primary shadow-subtle',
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
          'flex flex-col sm:flex-row sm:items-start sm:justify-between gap-3 px-5 py-4 border-b border-line-subtle',
          className,
        )}
      >
        <div className="space-y-1 min-w-0">{children}</div>
        <div className="flex flex-wrap items-center gap-2 shrink-0">{actions}</div>
      </div>
    );
  }
  return (
    <div className={cn('space-y-1 px-5 py-4 border-b border-line-subtle', className)}>
      {children}
    </div>
  );
}

function CardTitle({ children, className }: CardProps) {
  return (
    <h2 className={cn('text-base font-semibold text-ink-primary tracking-tight', className)}>
      {children}
    </h2>
  );
}

function CardDescription({ children, className }: CardProps) {
  return <p className={cn('text-sm text-ink-secondary', className)}>{children}</p>;
}

function CardBody({ children, className }: CardProps) {
  return <div className={cn('p-5', className)}>{children}</div>;
}

function CardFooter({ children, className }: CardProps) {
  return (
    <div
      className={cn(
        'flex flex-wrap items-center justify-between gap-3 px-5 py-3.5 border-t border-line-subtle bg-surface-elevated/40',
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
