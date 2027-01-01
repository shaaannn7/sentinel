'use client';

import React, { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { api, setStoredAccessToken, setStoredApiKey, subscribeSessionExpired } from '../api/client';
import type { LoginRequest, MeResponse } from '../api/types';

const DEFAULT_TENANT_ID = '00000000-0000-0000-0000-000000000001';
const TENANT_SLUG_STORAGE_KEY = 'sentinel_tenant_slug';

interface AuthContextValue {
  principal: MeResponse | null;
  isLoading: boolean;
  isAuthenticated: boolean;
  sessionExpired: boolean;
  demoModeDetected: boolean;
  tenantLabel: string;
  hasPermission: (perm: string) => boolean;
  refreshPrincipal: () => Promise<MeResponse | null>;
  loginWithPassword: (payload: LoginRequest) => Promise<void>;
  loginWithApiKey: (apiKey: string) => Promise<void>;
  logout: () => Promise<void>;
  clearSessionExpired: () => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

function readStoredTenantSlug(): string {
  if (typeof window === 'undefined') return '';
  try {
    return window.sessionStorage.getItem(TENANT_SLUG_STORAGE_KEY) || '';
  } catch {
    return '';
  }
}

function writeStoredTenantSlug(slug: string | null): void {
  if (typeof window === 'undefined') return;
  try {
    if (slug && slug.trim()) {
      window.sessionStorage.setItem(TENANT_SLUG_STORAGE_KEY, slug.trim());
    } else {
      window.sessionStorage.removeItem(TENANT_SLUG_STORAGE_KEY);
    }
  } catch {
    // Ignore storage unavailability
  }
}

function resolveTenantLabel(principal: MeResponse | null, rememberedSlug: string): string {
  if (!principal) return 'Tenant';
  if (rememberedSlug) {
    return rememberedSlug.toLowerCase() === 'default' ? 'Default Workspace' : rememberedSlug;
  }
  if (principal.tenant_id === DEFAULT_TENANT_ID) {
    return 'Default Workspace';
  }
  return `Tenant ${principal.tenant_id.slice(0, 8)}`;
}

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const queryClient = useQueryClient();
  const [principal, setPrincipal] = useState<MeResponse | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [sessionExpired, setSessionExpired] = useState(false);
  const [rememberedSlug, setRememberedSlug] = useState('');
  const wasAuthenticatedRef = useRef(false);

  const applyPrincipal = useCallback((me: MeResponse | null) => {
    setPrincipal(me);
    setRememberedSlug(readStoredTenantSlug());
    if (me?.is_authenticated) {
      wasAuthenticatedRef.current = true;
      setSessionExpired(false);
    } else {
      wasAuthenticatedRef.current = false;
    }
  }, []);

  const refreshPrincipal = useCallback(async (): Promise<MeResponse | null> => {
    try {
      const me = await api.auth.me();
      applyPrincipal(me);
      return me;
    } catch {
      applyPrincipal(null);
      return null;
    } finally {
      setIsLoading(false);
    }
  }, [applyPrincipal]);

  useEffect(() => {
    let cancelled = false;
    api.auth
      .me()
      .then((me) => {
        if (!cancelled) applyPrincipal(me);
      })
      .catch(() => {
        if (!cancelled) applyPrincipal(null);
      })
      .finally(() => {
        if (!cancelled) setIsLoading(false);
      });

    const unsubscribe = subscribeSessionExpired(() => {
      if (!cancelled && wasAuthenticatedRef.current) {
        setSessionExpired(true);
      }
    });

    return () => {
      cancelled = true;
      unsubscribe();
    };
  }, [applyPrincipal]);

  const loginWithPassword = useCallback(
    async (payload: LoginRequest) => {
      await api.auth.login(payload);
      const slug = payload.tenant_slug?.trim() || 'default';
      writeStoredTenantSlug(slug);
      setRememberedSlug(slug);
      await refreshPrincipal();
      queryClient.invalidateQueries();
    },
    [queryClient, refreshPrincipal],
  );

  const loginWithApiKey = useCallback(
    async (rawKey: string) => {
      setStoredAccessToken(null);
      setStoredApiKey(rawKey.trim());
      try {
        const me = await api.auth.me();
        if (!me || !me.is_authenticated) {
          setStoredApiKey(null);
          throw new Error('API key authentication failed');
        }
        applyPrincipal(me);
        setIsLoading(false);
        queryClient.invalidateQueries();
      } catch (err) {
        setStoredApiKey(null);
        throw err;
      }
    },
    [applyPrincipal, queryClient],
  );

  const logout = useCallback(async () => {
    try {
      await api.auth.logout();
    } catch {
      setStoredAccessToken(null);
      setStoredApiKey(null);
    }
    writeStoredTenantSlug(null);
    setRememberedSlug('');
    wasAuthenticatedRef.current = false;
    setSessionExpired(false);
    setPrincipal(null);
    queryClient.clear();
  }, [queryClient]);

  const clearSessionExpired = useCallback(() => {
    setSessionExpired(false);
  }, []);

  const hasPermission = useCallback(
    (perm: string) => {
      if (!principal?.is_authenticated) return false;
      return principal.permissions.includes(perm);
    },
    [principal],
  );

  const demoModeDetected = Boolean(
    principal &&
      !principal.is_authenticated &&
      (principal.actor_type === 'system' || principal.key_name === 'demo-unauthenticated'),
  );

  const tenantLabel = useMemo(
    () => resolveTenantLabel(principal, rememberedSlug),
    [principal, rememberedSlug],
  );

  return (
    <AuthContext.Provider
      value={{
        principal,
        isLoading,
        isAuthenticated: Boolean(principal?.is_authenticated),
        sessionExpired,
        demoModeDetected,
        tenantLabel,
        hasPermission,
        refreshPrincipal,
        loginWithPassword,
        loginWithApiKey,
        logout,
        clearSessionExpired,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used inside AuthProvider');
  }
  return ctx;
}
