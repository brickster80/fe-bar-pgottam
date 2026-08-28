import { useCallback, useEffect, useState } from 'react';

// Typed JSON fetch: throws with the server's `error` field on a non-2xx.
export async function fetchJson<T>(path: string, signal?: AbortSignal): Promise<T> {
  const res = await fetch(path, { signal });
  if (!res.ok) {
    const body = (await res.json().catch(() => ({}))) as { error?: string };
    throw new Error(body.error ?? `Request failed (${res.status})`);
  }
  return (await res.json()) as T;
}

// ---- Response shapes (mirror server/routes/lakebase/dashboard-routes.ts) ----

export interface ClassCount {
  event_class: string;
  events: number;
  devices: number;
}

export interface Summary {
  totalEvents: number;
  byClass: ClassCount[];
  devices: number;
  mitreTechniques: number;
  window: { first_seen: string | null; last_seen: string | null };
}

export interface TimelinePoint {
  day: string;
  dns: number;
  file: number;
  network: number;
  process: number;
  [key: string]: unknown;
}

export interface MitreRow {
  technique: string;
  events: number;
  [key: string]: unknown;
}

export interface OsRow {
  os: string;
  events: number;
  [key: string]: unknown;
}

export interface ParentRow {
  parent: string;
  events: number;
  [key: string]: unknown;
}

export interface DeviceBreakdown {
  os: OsRow[];
  parents: ParentRow[];
}

export interface EventsPage {
  total: number;
  limit: number;
  offset: number;
  rows: Record<string, unknown>[];
}

// ---- Tiny fetch hook with loading / error / data states ---------------------

export interface QueryState<T> {
  data: T | null;
  loading: boolean;
  error: string | null;
  refetch: () => void;
}

export function useApi<T>(path: string): QueryState<T> {
  const [data, setData] = useState<T | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(() => {
    const controller = new AbortController();
    const run = async () => {
      setLoading(true);
      setError(null);
      try {
        const json = await fetchJson<T>(path, controller.signal);
        if (!controller.signal.aborted) setData(json);
      } catch (err) {
        if (!controller.signal.aborted) setError((err as Error).message);
      } finally {
        if (!controller.signal.aborted) setLoading(false);
      }
    };
    void run();
    return () => controller.abort();
  }, [path]);

  useEffect(() => load(), [load]);

  return { data, loading, error, refetch: load };
}

// ---- Formatting helpers -----------------------------------------------------

export const CLASS_LABELS: Record<string, string> = {
  dns: 'DNS Activity',
  file: 'File Activity',
  network: 'Network Activity',
  process: 'Process Activity',
};

export function fmtInt(n: number | null | undefined): string {
  if (n == null) return '—';
  return new Intl.NumberFormat('en-US').format(n);
}
