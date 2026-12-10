import { createContext, ReactNode, useCallback, useContext, useEffect, useState } from "react";
import { initials } from "../lib/format";
import Icon from "./Icon";

type Toast = { id: number; text: string; kind?: "error" };
const ToastCtx = createContext<(text: string, kind?: "error") => void>(() => {});
export const useToast = () => useContext(ToastCtx);

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([]);
  const push = useCallback((text: string, kind?: "error") => {
    const id = Date.now() + Math.random();
    setToasts((t) => [...t, { id, text, kind }]);
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), 3600);
  }, []);
  return (
    <ToastCtx.Provider value={push}>
      {children}
      <div className="toasts" role="status" aria-live="polite">
        {toasts.map((t) => <div key={t.id} className={`toast ${t.kind ?? ""}`}>{t.text}</div>)}
      </div>
    </ToastCtx.Provider>
  );
}

export function Avatar({ name, size, soft }: { name: string; size?: "lg"; soft?: boolean }) {
  return <span className={`avatar ${size ?? ""} ${soft ? "soft" : ""}`} aria-hidden="true">{initials(name)}</span>;
}

export function Drawer({ title, onClose, children, footer }: { title: string; onClose: () => void; children: ReactNode; footer?: ReactNode }) {
  useEscape(onClose);
  return (
    <div className="overlay" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <aside className="drawer" role="dialog" aria-modal="true" aria-label={title}>
        <header><h2>{title}</h2><span className="spacer" /><button className="btn ghost sm" onClick={onClose} aria-label="Close"><Icon name="x" size={18} /></button></header>
        <div className="body">{children}</div>
        {footer && <footer>{footer}</footer>}
      </aside>
    </div>
  );
}

export function Modal({ children, onClose, label }: { children: ReactNode; onClose?: () => void; label: string }) {
  useEscape(onClose);
  return (
    <div className="overlay center" onMouseDown={(e) => onClose && e.target === e.currentTarget && onClose()}>
      <div className="modal" role="dialog" aria-modal="true" aria-label={label}>{children}</div>
    </div>
  );
}

function useEscape(fn?: () => void) {
  useEffect(() => {
    if (!fn) return;
    const h = (e: KeyboardEvent) => e.key === "Escape" && fn();
    window.addEventListener("keydown", h);
    return () => window.removeEventListener("keydown", h);
  }, [fn]);
}

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return <div className="empty"><b>{title}</b>{children}</div>;
}

export function Loading({ rows = 4 }: { rows?: number }) {
  return <div className="stack" style={{ padding: 18 }} aria-label="Loading">{Array.from({ length: rows }, (_, i) => <div key={i} className="skeleton" style={{ width: `${90 - i * 12}%` }} />)}</div>;
}

export function ErrorNote({ error, retry }: { error: string; retry?: () => void }) {
  return <div className="alert error row" style={{ margin: 16 }}>{error}<span className="spacer" />{retry && <button className="btn sm" onClick={retry}>Try again</button>}</div>;
}

const GUEST_STATUS: Record<string, [string, string]> = {
  upcoming: ["Upcoming", "blue"], today: ["Expected today", "yellow"], checked_in: ["Arrived, left", "green"],
  on_site: ["On site", "green live"], visited: ["Visited", "plain"], expired: ["No-show", "amber"], cancelled: ["Cancelled", "red"],
};
export function GuestStatus({ status }: { status: string }) {
  const [label, cls] = GUEST_STATUS[status] ?? [status, ""];
  return <span className={`badge ${cls}`}>{label}</span>;
}

export function Stat({ label, value, hint, accent }: { label: string; value: ReactNode; hint?: ReactNode; accent?: boolean }) {
  return <div className={`card stat ${accent ? "accent" : ""}`}><div className="label">{label}</div><div className="value">{value}</div>{hint && <div className="hint">{hint}</div>}</div>;
}

export function PageHead({ title, sub, children }: { title: string; sub?: ReactNode; children?: ReactNode }) {
  return <div className="page-head"><div><h1>{title}</h1>{sub && <p>{sub}</p>}</div>{children && <div className="actions">{children}</div>}</div>;
}

export function Field({ label, error, hint, children }: { label: string; error?: string; hint?: string; children: ReactNode }) {
  return <label className="field"><span>{label}</span>{children}{error ? <span className="err">{error}</span> : hint && <small>{hint}</small>}</label>;
}

export async function copy(text: string, toast: (t: string) => void, what = "Copied") {
  try { await navigator.clipboard.writeText(text); toast(what); } catch { toast("Couldn't copy. Select and copy it manually."); }
}
