import React from 'react';
import Link from 'next/link';
import { ShieldAlert } from 'lucide-react';
import { Page } from '../ui/Page';
import { Card } from '../ui/Card';
import { Chip } from '../ui/Chip';
import { KeyValueList } from '../ui/KeyValueList';

export interface ForbiddenViewProps {
  routeLabel?: string;
  currentRole?: string;
  requiredRoleLabel?: string;
  requiredPermission?: string;
}

/**
 * Designed access-denied view displayed inside the authenticated shell whenever a signed-in
 * user navigates directly to a route outside their RBAC role.
 */
export function ForbiddenView({
  routeLabel = 'this section',
  currentRole = 'viewer',
  requiredRoleLabel = 'Admin or Owner',
  requiredPermission,
}: ForbiddenViewProps) {
  return (
    <Page.Frame width="narrow">
      <Card className="mt-4">
        <Card.Body className="p-6 sm:p-8 space-y-6">
          <div className="flex items-start gap-4">
            <div className="w-11 h-11 rounded-lg bg-status-warning-bg border border-status-warning-border flex items-center justify-center text-status-warning-fg shrink-0">
              <ShieldAlert className="w-5 h-5" aria-hidden="true" />
            </div>
            <div className="space-y-1.5 min-w-0">
              <h1 className="text-xl sm:text-2xl font-semibold text-ink-primary tracking-tight">
                Access restricted
              </h1>
              <p className="text-sm text-ink-secondary max-w-xl leading-relaxed">
                Your current role does not permit viewing {routeLabel}. Contact a tenant owner or administrator if you need elevated privileges.
              </p>
            </div>
          </div>

          <KeyValueList columns={2} className="rounded-lg border border-line-subtle bg-surface-inset/50 p-4">
            <KeyValueList.Item label="Your current role">
              <Chip label="Role" value={currentRole} tone="neutral" />
            </KeyValueList.Item>
            <KeyValueList.Item label="Required role">
              <Chip label="Required" value={requiredRoleLabel} tone="warning" />
            </KeyValueList.Item>
            {requiredPermission && (
              <KeyValueList.Item label="Required permission" mono>
                {requiredPermission}
              </KeyValueList.Item>
            )}
          </KeyValueList>

          <div className="flex flex-wrap items-center gap-3 pt-1">
            <Link
              href="/"
              className="inline-flex items-center justify-center min-h-[40px] rounded-md bg-accent-fill px-4 py-2 text-sm font-semibold text-accent-fill-fg hover:bg-accent-fill-hover transition-colors"
            >
              Back to Overview
            </Link>
            <Link
              href="/investigations"
              className="inline-flex items-center justify-center min-h-[40px] rounded-md border border-line-control bg-surface-elevated px-4 py-2 text-sm font-medium text-ink-primary hover:bg-surface-raised transition-colors"
            >
              Open Investigations
            </Link>
          </div>
        </Card.Body>
      </Card>
    </Page.Frame>
  );
}
