import { useEffect, useRef, useState } from 'react';

export interface ViewTransitionDoc {
  startViewTransition?: (update: () => void | Promise<void>) => {
    finished: Promise<void>;
    ready: Promise<void>;
    updateCallbackDone: Promise<void>;
  };
}

export function prefersReducedMotion(): boolean {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
    return false;
  }
  return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
}

export function supportsViewTransitions(): boolean {
  if (typeof document === 'undefined') return false;
  const doc = document as unknown as ViewTransitionDoc;
  return typeof doc.startViewTransition === 'function';
}

/**
 * Executes a route/state update inside the browser View Transitions API when supported
 * and when the user has not requested reduced motion. Always resolves promptly without
 * blocking navigation on unsupported runtimes (such as React 18 SSR or JSDOM).
 */
export async function withViewTransition<T>(action: () => Promise<T> | T): Promise<T> {
  if (!supportsViewTransitions() || prefersReducedMotion()) {
    return action();
  }

  const doc = document as unknown as ViewTransitionDoc;
  let result!: T;
  let caught: unknown = null;
  let hasError = false;

  try {
    const transition = doc.startViewTransition?.(async () => {
      try {
        result = await action();
      } catch (err) {
        hasError = true;
        caught = err;
      }
    });
    if (transition?.finished) {
      await Promise.race([
        transition.finished,
        new Promise<void>((resolve) => window.setTimeout(resolve, 250)),
      ]);
    }
  } catch {
    if (!hasError) {
      result = await action();
    }
  }

  if (hasError) throw caught;
  return result;
}

/**
 * Tracks row IDs added after the initial data snapshot so live-polling tables can apply a single
 * non-looping entrance highlight without flashing on initial page mount.
 */
export function useNewlyArrivedIds(ids: string[]): Set<string> {
  const seenRef = useRef<Set<string> | null>(null);
  const [freshIds, setFreshIds] = useState<Set<string>>(() => new Set());

  useEffect(() => {
    if (ids.length === 0) return;
    if (seenRef.current === null) {
      seenRef.current = new Set(ids);
      return;
    }
    const added = ids.filter((id) => !seenRef.current!.has(id));
    for (const id of ids) seenRef.current.add(id);
    if (added.length === 0) return;

    const addTimer = window.setTimeout(() => {
      setFreshIds(new Set(added));
    }, 0);
    const clearTimer = window.setTimeout(() => {
      setFreshIds(new Set());
    }, 1700);

    return () => {
      window.clearTimeout(addTimer);
      window.clearTimeout(clearTimer);
    };
  }, [ids]);

  return freshIds;
}
