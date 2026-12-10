const BASE = (import.meta.env.VITE_API_URL || "").replace(/\/$/, "");
const KEY = "vms.session";

export type Role = "admin" | "employee" | "security";
export type User = {
  id: number; username: string; email: string; role: Role; display_name: string;
  must_change_password: boolean; is_demo: boolean; staff_id: string | null;
};
type Session = { access: string; refresh: string; user: User };

export class ApiError extends Error {
  status: number; data: any;
  constructor(status: number, data: any) {
    super(errorText(data) || `Request failed (${status})`);
    this.status = status; this.data = data;
  }
}

/** Turn DRF's error shapes ({detail}, {field: [msgs]}, [msgs]) into one readable sentence. */
export function errorText(data: any): string {
  if (!data) return "";
  if (typeof data === "string") return data.startsWith("<") ? "" : data;
  if (Array.isArray(data)) return data.map(errorText).join(" ");
  if (data.detail) return errorText(data.detail);
  return Object.entries(data).map(([k, v]) => (k === "non_field_errors" ? "" : `${k.replace(/_/g, " ")}: `) + errorText(v)).join(" ");
}

export const session = {
  get(): Session | null { try { return JSON.parse(localStorage.getItem(KEY) || "null"); } catch { return null; } },
  set(s: Session | null) { s ? localStorage.setItem(KEY, JSON.stringify(s)) : localStorage.removeItem(KEY); window.dispatchEvent(new Event("vms-session")); },
  setUser(user: User) { const s = session.get(); if (s) session.set({ ...s, user }); },
};

let refreshing: Promise<boolean> | null = null;
async function refresh(): Promise<boolean> {
  const s = session.get();
  if (!s) return false;
  refreshing ??= fetch(`${BASE}/api/auth/refresh/`, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ refresh: s.refresh }),
  }).then(async (r) => {
    if (!r.ok) { session.set(null); return false; }
    const { access } = await r.json();
    session.set({ ...s, access });
    return true;
  }).catch(() => false).finally(() => { refreshing = null; });
  return refreshing;
}

export async function api<T = any>(path: string, opts: { method?: string; body?: unknown; auth?: boolean } = {}): Promise<T> {
  const { method = opts.body ? "POST" : "GET", body, auth = true } = opts;
  const send = () => {
    const headers: Record<string, string> = { Accept: "application/json" };
    if (body !== undefined) headers["Content-Type"] = "application/json";
    const s = session.get();
    if (auth && s) headers.Authorization = `Bearer ${s.access}`;
    return fetch(`${BASE}/api/${path.replace(/^\//, "")}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  };
  let res: Response;
  try { res = await send(); } catch { throw new ApiError(0, "Can't reach the server. Check your connection and try again."); }
  if (res.status === 401 && auth && session.get() && (await refresh())) res = await send();
  if (res.status === 401 && auth) session.set(null);
  const text = await res.text();
  const data = text ? (() => { try { return JSON.parse(text); } catch { return text; } })() : null;
  if (!res.ok) throw new ApiError(res.status, data);
  return data as T;
}

export async function login(username: string, password: string): Promise<User> {
  const data = await api<Session>("auth/login/", { body: { username, password }, auth: false });
  session.set(data);
  return data.user;
}

export const logout = () => session.set(null);
