import { useCallback, useEffect, useRef, useState, useSyncExternalStore } from "react";
import { api, session } from "./api";

export function useSession() {
  return useSyncExternalStore(
    (cb) => { window.addEventListener("vms-session", cb); window.addEventListener("storage", cb); return () => { window.removeEventListener("vms-session", cb); window.removeEventListener("storage", cb); }; },
    () => localStorage.getItem("vms.session"),
  ) ? session.get() : null;
}

/** GET a resource; re-fetch with reload(). */
export function useApi<T>(path: string | null) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const seq = useRef(0);
  const reload = useCallback(async () => {
    if (!path) return;
    const n = ++seq.current;
    setLoading(true);
    try { const d = await api<T>(path); if (n === seq.current) { setData(d); setError(null); } }
    catch (e: any) { if (n === seq.current) setError(e.message); }
    finally { if (n === seq.current) setLoading(false); }
  }, [path]);
  useEffect(() => { reload(); }, [reload]);
  return { data, error, loading, reload, setData };
}

export function useDebounced<T>(value: T, ms = 250) {
  const [v, setV] = useState(value);
  useEffect(() => { const t = setTimeout(() => setV(value), ms); return () => clearTimeout(t); }, [value, ms]);
  return v;
}
