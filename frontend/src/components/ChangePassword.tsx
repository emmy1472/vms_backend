import { FormEvent, useState } from "react";
import { api, ApiError, logout, session, User } from "../lib/api";
import { Field, Modal } from "./ui";

export default function ChangePassword({ forced, onClose }: { forced?: boolean; onClose?: () => void }) {
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [confirm, setConfirm] = useState("");
  const [err, setErr] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (next !== confirm) return setErr({ confirm: "The two passwords don't match." });
    setBusy(true); setErr({});
    try {
      const r = await api<{ user: User }>("auth/change-password/", { body: { current_password: current, new_password: next } });
      session.setUser(r.user);
      onClose?.();
    } catch (e) {
      const d = (e as ApiError).data ?? {};
      setErr({ current: [d.current_password].flat().filter(Boolean).join(" "), next: [d.new_password].flat().filter(Boolean).join(" "), form: d.detail || (!d.current_password && !d.new_password ? (e as Error).message : "") });
    } finally { setBusy(false); }
  }

  return (
    <Modal label="Choose a new password" onClose={forced ? undefined : onClose}>
      <form className="stack" onSubmit={submit}>
        <div><h2>{forced ? "Choose your own password" : "Change password"}</h2>
          {forced && <p className="muted" style={{ marginTop: 6 }}>You signed in with a temporary password. Pick a new one to continue.</p>}</div>
        {err.form && <div className="alert error">{err.form}</div>}
        <Field label={forced ? "Temporary password" : "Current password"} error={err.current}>
          <input className="input" type="password" autoComplete="current-password" required value={current} onChange={(e) => setCurrent(e.target.value)} />
        </Field>
        <Field label="New password" error={err.next} hint="At least 8 characters, not too common, not all numbers.">
          <input className="input" type="password" autoComplete="new-password" required minLength={8} value={next} onChange={(e) => setNext(e.target.value)} />
        </Field>
        <Field label="Repeat new password" error={err.confirm}>
          <input className="input" type="password" autoComplete="new-password" required value={confirm} onChange={(e) => setConfirm(e.target.value)} />
        </Field>
        <div className="row">
          {forced ? <button type="button" className="btn ghost" onClick={logout}>Sign out</button> : <button type="button" className="btn ghost" onClick={onClose}>Cancel</button>}
          <span className="spacer" />
          <button className="btn primary" disabled={busy}>{busy ? "Saving…" : "Save password"}</button>
        </div>
      </form>
    </Modal>
  );
}
