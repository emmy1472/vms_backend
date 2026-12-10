import { FormEvent, useState } from "react";
import { api, ApiError } from "../../lib/api";
import { useApi } from "../../lib/hooks";
import { fmtDate } from "../../lib/format";
import { Avatar, copy, Drawer, Empty, ErrorNote, Field, Loading, Modal, PageHead, useToast } from "../../components/ui";

type Staff = {
  id: number; username: string; email: string; role: "admin" | "employee" | "security"; is_active: boolean;
  must_change_password: boolean; is_demo: boolean; last_login: string | null; date_joined: string; display_name: string;
  profile: { department: string; position: string; staff_id: string } | null;
};
const ROLES = [["", "All"], ["employee", "Employees"], ["security", "Security"], ["admin", "Admins"]] as const;
const blank = { username: "", email: "", role: "employee", full_name: "", department: "", position: "", staff_id: "", phone: "" };

export default function StaffPage() {
  const toast = useToast();
  const [role, setRole] = useState("");
  const [q, setQ] = useState("");
  const { data, error, loading, reload } = useApi<Staff[]>(`admin/staff/${role ? `?role=${role}` : ""}`);
  const [adding, setAdding] = useState(false);
  const [form, setForm] = useState(blank);
  const [errs, setErrs] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const [secret, setSecret] = useState<{ name: string; username: string; password: string; emailed?: boolean } | null>(null);

  const set = (k: keyof typeof blank) => (e: any) => setForm({ ...form, [k]: e.target.value });
  async function create(e: FormEvent) {
    e.preventDefault(); setBusy(true); setErrs({});
    const body: any = { ...form, first_name: form.full_name.split(" ")[0] ?? "", last_name: form.full_name.split(" ").slice(1).join(" ") };
    try {
      const r = await api("admin/staff/", { body });
      setAdding(false); setForm(blank); reload();
      setSecret({ name: r.display_name, username: r.username, password: r.temporary_password, emailed: r.emailed });
    } catch (e) {
      const d = (e as ApiError).data;
      if (d && typeof d === "object" && !d.detail) setErrs(Object.fromEntries(Object.entries(d).map(([k, v]) => [k, [v].flat().join(" ")])));
      else toast((e as Error).message, "error");
    } finally { setBusy(false); }
  }
  async function act(s: Staff, what: "deactivate" | "activate" | "reset-password") {
    try {
      const r = await api(`admin/staff/${s.id}/${what}/`, { method: "POST" });
      if (what === "reset-password") setSecret({ name: s.display_name, username: s.username, password: r.temporary_password });
      else toast(what === "deactivate" ? `${s.display_name} can no longer sign in` : `${s.display_name} reactivated`);
      reload();
    } catch (e) { toast((e as Error).message, "error"); }
  }

  const rows = (data ?? []).filter((s) => !q || `${s.display_name} ${s.username} ${s.profile?.staff_id ?? ""} ${s.profile?.department ?? ""}`.toLowerCase().includes(q.toLowerCase()));
  return (
    <>
      <PageHead title="Staff accounts" sub="Create sign-ins for employees, security officers and admins."><button className="btn primary" onClick={() => setAdding(true)}>Add staff</button></PageHead>
      <div className="card">
        <div className="toolbar">
          <div className="tabs">{ROLES.map(([v, l]) => <button key={v} className={role === v ? "on" : ""} onClick={() => setRole(v)}>{l}</button>)}</div>
          <span className="spacer" />
          <input className="input" type="search" placeholder="Search name, staff ID, department" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search staff" />
        </div>
        {loading && !data ? <Loading /> : error ? <ErrorNote error={error} retry={reload} /> : !rows.length ? <Empty title="No matching staff" /> : (
          <div className="table-wrap"><table className="table">
            <thead><tr><th>Name</th><th>Role</th><th className="hide-sm">Staff ID</th><th className="hide-sm">Department</th><th className="hide-sm">Last sign-in</th><th>Status</th><th></th></tr></thead>
            <tbody>{rows.map((s) => (
              <tr key={s.id}>
                <td><div className="person"><Avatar name={s.display_name} soft /><div><b>{s.display_name}</b><span>@{s.username}</span></div></div></td>
                <td style={{ textTransform: "capitalize" }}>{s.role}</td>
                <td className="hide-sm mono">{s.profile?.staff_id ?? "—"}</td>
                <td className="hide-sm">{s.profile ? <>{s.profile.department}<div className="small muted">{s.profile.position}</div></> : "—"}</td>
                <td className="hide-sm small">{s.last_login ? fmtDate(s.last_login) : <span className="muted">Never</span>}</td>
                <td>{s.is_demo ? <span className="badge yellow">Demo</span> : !s.is_active ? <span className="badge red">Deactivated</span> : s.must_change_password ? <span className="badge amber">Awaiting first sign-in</span> : <span className="badge green">Active</span>}</td>
                <td className="nowrap" style={{ textAlign: "right" }}>{!s.is_demo && <>
                  <button className="btn ghost sm" onClick={() => act(s, "reset-password")}>Reset password</button>
                  {s.is_active ? <button className="btn ghost sm danger" onClick={() => confirm(`Deactivate ${s.display_name}? They won't be able to sign in.`) && act(s, "deactivate")}>Deactivate</button>
                    : <button className="btn ghost sm" onClick={() => act(s, "activate")}>Reactivate</button>}
                </>}</td>
              </tr>))}</tbody>
          </table></div>
        )}
      </div>

      {adding && (
        <Drawer title="Add staff" onClose={() => setAdding(false)} footer={<><button className="btn" onClick={() => setAdding(false)}>Cancel</button><button className="btn primary" form="add-staff" disabled={busy}>{busy ? "Creating…" : "Create account"}</button></>}>
          <form id="add-staff" className="stack" onSubmit={create}>
            <Field label="Role"><div className="tabs">{(["employee", "security", "admin"] as const).map((r) => <button type="button" key={r} className={form.role === r ? "on" : ""} onClick={() => setForm({ ...form, role: r })} style={{ textTransform: "capitalize" }}>{r}</button>)}</div></Field>
            <Field label="Full name" error={errs.full_name}><input className="input" required value={form.full_name} onChange={set("full_name")} /></Field>
            <div className="grid2">
              <Field label="Username" error={errs.username}><input className="input" required value={form.username} onChange={set("username")} autoComplete="off" /></Field>
              <Field label="Email" error={errs.email} hint="Sign-in details are sent here when email is set up."><input className="input" type="email" value={form.email} onChange={set("email")} /></Field>
            </div>
            {form.role === "employee" && <>
              <div className="grid2">
                <Field label="Staff ID" error={errs.staff_id}><input className="input mono" required value={form.staff_id} onChange={set("staff_id")} placeholder="NT-10001" /></Field>
                <Field label="Phone" error={errs.phone}><input className="input" type="tel" value={form.phone} onChange={set("phone")} /></Field>
              </div>
              <Field label="Department" error={errs.department}><input className="input" required value={form.department} onChange={set("department")} /></Field>
              <Field label="Position" error={errs.position}><input className="input" required value={form.position} onChange={set("position")} /></Field>
            </>}
            <div className="alert info small">A temporary password is generated. They'll choose their own the first time they sign in.</div>
          </form>
        </Drawer>
      )}
      {secret && (
        <Modal label="Temporary password" onClose={() => setSecret(null)}>
          <div className="stack">
            <h2>Sign-in details for {secret.name}</h2>
            <p className="muted">{secret.emailed ? "We've emailed these to them as well. " : ""}This password is shown once. Hand it over securely; they'll replace it when they sign in.</p>
            <div className="secret"><div><div className="small muted">Username</div><code>{secret.username}</code></div></div>
            <div className="secret"><div style={{ flex: 1 }}><div className="small muted">Temporary password</div><code>{secret.password}</code></div><button className="btn sm" onClick={() => copy(secret.password, toast, "Password copied")}>Copy</button></div>
            <button className="btn primary" onClick={() => setSecret(null)}>Done</button>
          </div>
        </Modal>
      )}
    </>
  );
}
