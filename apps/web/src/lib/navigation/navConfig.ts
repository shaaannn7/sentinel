import type React from 'react';
import {
  Activity,
  Brain,
  FileSearch,
  Inbox,
  LayoutDashboard,
  Radar,
  Settings,
  Shield,
  Upload,
} from 'lucide-react';

export interface NavItemConfig {
  id: string;
  href: string;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
  shortcut?: string;
  requiredPermission?: string;
  requiredAnyPermissions?: string[];
  requiredRoleLabel?: string;
}

export interface NavGroupConfig {
  id: string;
  label: string;
  items: NavItemConfig[];
}

export const NAV_GROUPS: NavGroupConfig[] = [
  {
    id: 'triage',
    label: 'Triage',
    items: [
      {
        id: 'overview',
        href: '/',
        label: 'Overview',
        icon: LayoutDashboard,
        shortcut: 'g o',
        requiredPermission: 'investigations:read',
      },
      {
        id: 'inbox',
        href: '/inbox',
        label: 'Smart Inbox',
        icon: Inbox,
        requiredPermission: 'investigations:read',
      },
    ],
  },
  {
    id: 'investigate',
    label: 'Investigate',
    items: [
      {
        id: 'investigations',
        href: '/investigations',
        label: 'Investigations',
        icon: FileSearch,
        shortcut: 'g i',
        requiredPermission: 'investigations:read',
      },
      {
        id: 'upload',
        href: '/investigations/new',
        label: 'Upload Email',
        icon: Upload,
        shortcut: 'u',
        requiredPermission: 'investigations:create',
        requiredRoleLabel: 'Analyst, Admin, or Owner',
      },
      {
        id: 'indicators',
        href: '/indicators',
        label: 'Threat Indicators',
        icon: Radar,
        requiredPermission: 'investigations:read',
      },
      {
        id: 'reports',
        href: '/reports',
        label: 'Security Reports',
        icon: Activity,
        requiredPermission: 'investigations:read',
      },
    ],
  },
  {
    id: 'govern',
    label: 'Govern',
    items: [
      {
        id: 'brain',
        href: '/brain',
        label: 'Brain & Drift',
        icon: Brain,
        requiredPermission: 'brain:read',
      },
      {
        id: 'admin',
        href: '/admin',
        label: 'Admin Console',
        icon: Shield,
        requiredAnyPermissions: [
          'tenant:settings',
          'users:manage',
          'keys:manage',
          'connectors:manage',
          'integrations:manage',
          'audit:read',
        ],
        requiredRoleLabel: 'Admin or Owner',
      },
      {
        id: 'settings',
        href: '/settings',
        label: 'Workspace',
        icon: Settings,
        requiredAnyPermissions: ['investigations:create', 'tenant:settings', 'keys:manage'],
        requiredRoleLabel: 'Analyst, Admin, or Owner',
      },
    ],
  },
];

export const PUBLIC_ROUTES = new Set<string>(['/login', '/_design', '/404', '/_error']);

export interface RoutePolicy {
  label: string;
  requiredPermission?: string;
  requiredAnyPermissions?: string[];
  requiredRoleLabel: string;
}

const ROUTE_POLICIES: Array<{ match: (pathname: string) => boolean; policy: RoutePolicy }> = [
  {
    match: (p) => p === '/',
    policy: { label: 'Overview', requiredPermission: 'investigations:read', requiredRoleLabel: 'Viewer or above' },
  },
  {
    match: (p) => p.startsWith('/inbox'),
    policy: { label: 'Smart Inbox', requiredPermission: 'investigations:read', requiredRoleLabel: 'Viewer or above' },
  },
  {
    match: (p) => p === '/investigations/new',
    policy: {
      label: 'Upload Email',
      requiredPermission: 'investigations:create',
      requiredRoleLabel: 'Analyst, Admin, or Owner',
    },
  },
  {
    match: (p) => p.startsWith('/investigations'),
    policy: {
      label: 'Investigations',
      requiredPermission: 'investigations:read',
      requiredRoleLabel: 'Viewer or above',
    },
  },
  {
    match: (p) => p.startsWith('/indicators'),
    policy: {
      label: 'Threat Indicators',
      requiredPermission: 'investigations:read',
      requiredRoleLabel: 'Viewer or above',
    },
  },
  {
    match: (p) => p.startsWith('/reports'),
    policy: {
      label: 'Security Reports',
      requiredPermission: 'investigations:read',
      requiredRoleLabel: 'Viewer or above',
    },
  },
  {
    match: (p) => p.startsWith('/brain'),
    policy: { label: 'Brain & Drift', requiredPermission: 'brain:read', requiredRoleLabel: 'Viewer or above' },
  },
  {
    match: (p) => p.startsWith('/admin'),
    policy: {
      label: 'Admin Console',
      requiredAnyPermissions: [
        'tenant:settings',
        'users:manage',
        'keys:manage',
        'connectors:manage',
        'integrations:manage',
        'audit:read',
      ],
      requiredRoleLabel: 'Admin or Owner',
    },
  },
  {
    match: (p) => p.startsWith('/settings'),
    policy: {
      label: 'Workspace',
      requiredAnyPermissions: ['investigations:create', 'tenant:settings', 'keys:manage'],
      requiredRoleLabel: 'Analyst, Admin, or Owner',
    },
  },
];

export function isNavItemActive(href: string, pathname: string): boolean {
  if (href === '/') return pathname === '/';
  if (href === '/investigations') {
    return pathname === '/investigations' || pathname.startsWith('/investigations/[id]');
  }
  return pathname === href || pathname.startsWith(`${href}/`);
}

export function canAccessNavItem(item: NavItemConfig, hasPermission: (perm: string) => boolean): boolean {
  if (item.requiredPermission && !hasPermission(item.requiredPermission)) return false;
  if (item.requiredAnyPermissions && !item.requiredAnyPermissions.some((perm) => hasPermission(perm))) {
    return false;
  }
  return true;
}

export function checkRouteAccess(
  pathname: string,
  hasPermission: (perm: string) => boolean,
): { allowed: boolean; policy?: RoutePolicy } {
  if (PUBLIC_ROUTES.has(pathname)) return { allowed: true };
  const entry = ROUTE_POLICIES.find((item) => item.match(pathname));
  if (!entry) return { allowed: true };
  const { policy } = entry;
  if (policy.requiredPermission && !hasPermission(policy.requiredPermission)) {
    return { allowed: false, policy };
  }
  if (policy.requiredAnyPermissions && !policy.requiredAnyPermissions.some((p) => hasPermission(p))) {
    return { allowed: false, policy };
  }
  return { allowed: true, policy };
}

export interface BreadcrumbItem {
  label: string;
  href?: string;
}

const TAB_LABELS: Record<string, string> = {
  overview: 'Overview',
  email: 'Email Body',
  authentication: 'Authentication',
  indicators: 'Indicators',
  graph: 'Relationship Graph',
  timeline: 'Timeline',
  report: 'Report & Feedback',
};

export function buildBreadcrumbs(
  pathname: string,
  query: Record<string, string | string[] | undefined>,
): BreadcrumbItem[] {
  if (pathname === '/') {
    return [{ label: 'Overview' }];
  }
  if (pathname === '/investigations/new') {
    return [
      { label: 'Investigations', href: '/investigations' },
      { label: 'Upload Email' },
    ];
  }
  if (pathname.startsWith('/investigations/[id]')) {
    const rawId = typeof query.id === 'string' ? query.id : undefined;
    const rawTab = typeof query.tab === 'string' ? query.tab : undefined;
    const crumbs: BreadcrumbItem[] = [{ label: 'Investigations', href: '/investigations' }];
    if (rawId) {
      const shortId = rawId.length > 16 ? `${rawId.slice(0, 8)}…` : rawId;
      crumbs.push({
        label: shortId,
        href: rawTab ? `/investigations/${encodeURIComponent(rawId)}/overview` : undefined,
      });
    }
    if (rawTab) {
      crumbs.push({ label: TAB_LABELS[rawTab] || rawTab });
    }
    return crumbs;
  }

  for (const group of NAV_GROUPS) {
    const found = group.items.find((item) => item.href !== '/' && pathname.startsWith(item.href));
    if (found) {
      return [{ label: found.label }];
    }
  }

  return [{ label: 'Console' }];
}
