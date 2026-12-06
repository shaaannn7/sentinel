'use client';

import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { api, setStoredAccessToken, setStoredApiKey } from '../api/client';
import type { LoginRequest, MeResponse } from '../api/types';

interface AuthContextValue {
  principal: MeResponse | null;
  isLoading: boolean;
  isAuthenticated: boolean;
  hasPermission: (perm: string) => boolean;
  refreshPrincipal: () => Promise<MeResponse | null>;
  loginWithPassword: (payload: LoginRequest) => Promise<void>;
  loginWithApiKey: (apiKey: string) => Promise<void>;
  logout: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const queryClient = useQueryClient();
  const [principal, setPrincipal] = useState<MeResponse | null>(null);
  const [isLoading, setIsLoading] = useState(true);

  const refreshPrincipal = useCallback(async (): Promise<MeResponse | null> => {
    try {
      const me = await api.auth.me();
      setPrincipal(me);
      return me;
    } catch {
      setPrincipal(null);
      return null;
    } finally {
      setIsLoading(false);
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    api.auth
      .me()
      .then((me) => {
        if (!cancelled) setPrincipal(me);
      })
      .catch(() => {
        if (!cancelled) setPrincipal(null);
      })
      .finally(() => {
        if (!cancelled) setIsLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const loginWithPassword = useCallback(
    async (payload: LoginRequest) => {
      await api.auth.login(payload);
      await refreshPrincipal();
      queryClient.invalidateQueries();
    },
    [queryClient, refreshPrincipal],
  );

  const loginWithApiKey = useCallback(
    async (rawKey: string) => {
      setStoredAccessToken(null);
      setStoredApiKey(rawKey);
      const me = await refreshPrincipal();
      if (!me) {
        setStoredApiKey(null);
        throw new Error('API key authentication failed');
      }
      queryClient.invalidateQueries();
    },
    [queryClient, refreshPrincipal],
  );

  const logout = useCallback(async () => {
    try {
      await api.auth.logout();
    } catch {
      setStoredAccessToken(null);
      setStoredApiKey(null);
    }
    setPrincipal(null);
    queryClient.clear();
  }, [queryClient]);

  const hasPermission = useCallback(
    (perm: string) => {
      if (!principal) return false;
      return principal.permissions.includes(perm);
    },
    [principal],
  );

  return (
    <AuthContext.Provider
      value={{
        principal,
        isLoading,
        isAuthenticated: Boolean(principal?.is_authenticated),
        hasPermission,
        refreshPrincipal,
        loginWithPassword,
        loginWithApiKey,
        logout,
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
