const INTERNAL_ORIGIN = 'https://sentinel.local';

/**
 * Validate a `next` redirect target so authentication flows can only navigate
 * to same-origin relative paths (defending against CWE-601 open redirects).
 */
export function sanitizeNextPath(raw: string | string[] | undefined | null, fallback = '/'): string {
  const candidate = Array.isArray(raw) ? raw[0] : raw;
  if (!candidate || typeof candidate !== 'string') return fallback;

  const trimmed = candidate.trim();
  if (!trimmed.startsWith('/')) return fallback;
  if (trimmed.startsWith('//')) return fallback;
  if (/[\\\u0000-\u001F\u007F]/.test(trimmed)) return fallback;

  try {
    const parsed = new URL(trimmed, INTERNAL_ORIGIN);
    if (parsed.origin !== INTERNAL_ORIGIN) return fallback;
    if (!parsed.pathname.startsWith('/') || parsed.pathname.startsWith('//')) return fallback;
    if (parsed.pathname === '/login') return fallback;
    return `${parsed.pathname}${parsed.search}${parsed.hash}`;
  } catch {
    return fallback;
  }
}

/**
 * Build a safe `/login` URL preserving a validated `next` return destination.
 */
export function buildLoginHref(currentPath?: string | null): string {
  const safeNext = sanitizeNextPath(currentPath, '/');
  if (!safeNext || safeNext === '/') return '/login';
  return `/login?next=${encodeURIComponent(safeNext)}`;
}
