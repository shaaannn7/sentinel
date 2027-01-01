import { describe, expect, it } from 'vitest';
import { buildLoginHref, sanitizeNextPath } from './redirects';
import {
  NAV_GROUPS,
  buildBreadcrumbs,
  canAccessNavItem,
  checkRouteAccess,
  isNavItemActive,
} from '../navigation/navConfig';

describe('Redirect sanitization (CWE-601 guard)', () => {
  it('allows safe relative paths with query strings and fragments', () => {
    expect(sanitizeNextPath('/investigations/new')).toBe('/investigations/new');
    expect(sanitizeNextPath('/investigations?verdict=malicious&page=2')).toBe(
      '/investigations?verdict=malicious&page=2',
    );
    expect(sanitizeNextPath('/admin#audit')).toBe('/admin#audit');
  });

  it('rejects protocol-relative, external, backslash, control-char, and self-login redirects', () => {
    expect(sanitizeNextPath('//evil.com')).toBe('/');
    expect(sanitizeNextPath('https://evil.com/phish')).toBe('/');
    expect(sanitizeNextPath('http://127.0.0.1:9999/steal')).toBe('/');
    expect(sanitizeNextPath('/\\evil.com')).toBe('/');
    expect(sanitizeNextPath('///evil.com')).toBe('/');
    expect(sanitizeNextPath('/login')).toBe('/');
    expect(sanitizeNextPath('/login?next=/admin')).toBe('/');
    expect(sanitizeNextPath('/investigations\nHost:evil.com')).toBe('/');
    expect(sanitizeNextPath(undefined)).toBe('/');
  });

  it('builds safe login URLs only preserving non-root targets', () => {
    expect(buildLoginHref('/')).toBe('/login');
    expect(buildLoginHref('//evil.com')).toBe('/login');
    expect(buildLoginHref('/investigations/inv-1/email')).toBe(
      '/login?next=%2Finvestigations%2Finv-1%2Femail',
    );
  });
});

describe('Role-aware navigation and route access policy', () => {
  const viewerPerms = new Set(['investigations:read', 'brain:read']);
  const analystPerms = new Set([
    ...viewerPerms,
    'investigations:create',
    'investigations:analyze',
    'ai:run',
    'enrich:run',
  ]);
  const ownerPerms = new Set([
    ...analystPerms,
    'tenant:settings',
    'users:manage',
    'keys:manage',
    'connectors:manage',
    'integrations:manage',
    'audit:read',
    'brain:retrain',
  ]);

  const visibleHrefsFor = (perms: Set<string>) =>
    NAV_GROUPS.flatMap((g) => g.items)
      .filter((item) => canAccessNavItem(item, (p) => perms.has(p)))
      .map((i) => i.href);

  it('hides Admin Console, Workspace, and Upload Email for viewer role', () => {
    const hrefs = visibleHrefsFor(viewerPerms);
    expect(hrefs).toEqual(['/', '/inbox', '/investigations', '/indicators', '/reports', '/brain']);
    expect(hrefs).not.toContain('/admin');
    expect(hrefs).not.toContain('/settings');
    expect(hrefs).not.toContain('/investigations/new');
  });

  it('shows Upload Email and Workspace to analyst while keeping Admin Console hidden', () => {
    const hrefs = visibleHrefsFor(analystPerms);
    expect(hrefs).toContain('/investigations/new');
    expect(hrefs).toContain('/settings');
    expect(hrefs).not.toContain('/admin');
  });

  it('exposes Admin Console and all console sections for owner role', () => {
    const hrefs = visibleHrefsFor(ownerPerms);
    expect(hrefs).toContain('/admin');
    expect(hrefs).toContain('/settings');
    expect(hrefs).toContain('/investigations/new');
  });

  it('denies direct route access with clear required role labels', () => {
    const viewerAdmin = checkRouteAccess('/admin', (p) => viewerPerms.has(p));
    expect(viewerAdmin.allowed).toBe(false);
    expect(viewerAdmin.policy?.requiredRoleLabel).toBe('Admin or Owner');

    const viewerUpload = checkRouteAccess('/investigations/new', (p) => viewerPerms.has(p));
    expect(viewerUpload.allowed).toBe(false);
    expect(viewerUpload.policy?.requiredRoleLabel).toBe('Analyst, Admin, or Owner');

    const ownerAdmin = checkRouteAccess('/admin', (p) => ownerPerms.has(p));
    expect(ownerAdmin.allowed).toBe(true);
  });

  it('tracks active navigation item cleanly without false /investigations highlight on /new', () => {
    expect(isNavItemActive('/investigations', '/investigations/new')).toBe(false);
    expect(isNavItemActive('/investigations/new', '/investigations/new')).toBe(true);
    expect(isNavItemActive('/investigations', '/investigations/[id]/[tab]')).toBe(true);
    expect(
      buildBreadcrumbs('/investigations/[id]/[tab]', { id: 'inv-1234', tab: 'email' }).map((b) => b.label),
    ).toEqual(['Investigations', 'inv-1234', 'Email Body']);
  });
});
