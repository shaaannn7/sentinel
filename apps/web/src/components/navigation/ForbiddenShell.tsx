import React from 'react';
import Head from 'next/head';
import AppShell from '../AppShell';
import { ForbiddenView } from './ForbiddenView';

export interface ForbiddenShellProps {
  routeLabel: string;
  currentRole: string;
  requiredRoleLabel: string;
  requiredPermission?: string;
}

export function ForbiddenShell({
  routeLabel,
  currentRole,
  requiredRoleLabel,
  requiredPermission,
}: ForbiddenShellProps) {
  return (
    <AppShell routeLabel={routeLabel}>
      <Head>
        <title>Access Restricted — SENTINEL</title>
      </Head>
      <ForbiddenView
        routeLabel={routeLabel}
        currentRole={currentRole}
        requiredRoleLabel={requiredRoleLabel}
        requiredPermission={requiredPermission}
      />
    </AppShell>
  );
}
