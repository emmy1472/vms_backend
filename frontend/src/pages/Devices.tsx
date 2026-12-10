import { QRCodeSVG } from "qrcode.react";
import { FormEvent, useState } from "react";
import { api, ApiError, Role } from "../lib/api";
import { useApi, useDebounced } from "../lib/hooks";
import { fmtDate } from "../lib/format";
import { Drawer, Empty, ErrorNote, Field, Loading, Modal, PageHead, useToast } from "../components/ui";
import Icon from "../components/Icon";

type Device = { id: number; device_name: string; serial_number: string; is_verified: boolean; date_registered: string; owner_name: string; owner_type: "employee" | "guest"; qr_payload: string };

export default function Devices({ role }: { role: Role }) {
  const toast = useToast();
  const staffView = role !== "employee";
  const [q, setQ] = useState("");
  const dq = useDebounced(q);
  const { data, error, loading, reload } = useApi<Device[]>(`devices/${staffView && dq ? `?q=${encodeURIComponent(dq)}` : ""}`);
  const [adding, setAdding] = useState(false);
  const [qr, setQr] = useState<Device | null>(null);

  async function verify(d: Device) {
    try { await api(`devices/${d.id}/verify/`, { method: "POST" }); toast(`${d.device_name} verified`); reload(); } catch (e) { toast((e as Error).message, "error"); }
  }
  async function remove(d: Device) {
    if (!confirm(`Remove ${d.device_name} (${d.serial_number})?`)) return;
    try { await api(`devices/${d.id}/`, { method: "DELETE" }); reload(); } catch (e) { toast((e as Error).message, "error"); }
  }

  return (
    <>
      <PageHead title={staffView ? "Devices" : "My devices"} sub={staffView ? "Laptops and equipment registered to staff and guests." : "Register laptops you bring on site. Security verifies them the first time you pass the gate."}>
        <button className="btn primary" onClick={() => setAdding(true)}><Icon name="plus" size={16} />Register device</button>
      </PageHead>
      <div className="card">
        {staffView && <div className="toolbar"><span className="spacer" /><input className="input" type="search" placeholder="Search name or serial number" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search devices" /></div>}
        {loading && !data ? <Loading /> : error ? <ErrorNote error={error} retry={reload} /> : !data?.length ? <Empty title="No devices registered">{!staffView && <p>Add your work laptop so the gate can match it to you.</p>}</Empty> : (
          <div className="table-wrap"><table className="table">
            <thead><tr><th>Device</th><th>Serial number</th>{staffView && <th>Owner</th>}<th className="hide-sm">Registered</th><th>Status</th><th></th></tr></thead>
            <tbody>{data.map((d) => (
              <tr key={d.id}>
                <td><div className="person"><span className="avatar soft"><Icon name="laptop" size={18} /></span><b>{d.device_name}</b></div></td>
                <td className="mono">{d.serial_number}</td>
                {staffView && <td>{d.owner_name}<div className="small muted">{d.owner_type === "guest" ? "Guest" : "Staff"}</div></td>}
                <td className="hide-sm">{fmtDate(d.date_registered)}</td>
                <td>{d.is_verified ? <span className="badge green">Verified</span> : <span className="badge amber">Not verified yet</span>}</td>
                <td className="nowrap" style={{ textAlign: "right" }}>
                  <button className="btn ghost sm" onClick={() => setQr(d)}>QR tag</button>
                  {staffView && !d.is_verified && <button className="btn ghost sm" onClick={() => verify(d)}>Verify</button>}
                  {role !== "security" && <button className="btn ghost sm danger" onClick={() => remove(d)}>Remove</button>}
                </td>
              </tr>))}</tbody>
          </table></div>
        )}
      </div>
      {adding && <AddDevice staffView={staffView} onClose={() => setAdding(false)} onDone={() => { setAdding(false); reload(); toast("Device registered"); }} />}
      {qr && (
        <Modal label="Device QR tag" onClose={() => setQr(null)}>
          <div className="stack" style={{ textAlign: "center", justifyItems: "center" }}>
            <h2>{qr.device_name}</h2><p className="muted">Stick this tag on the device. Security can scan it to see who owns it.</p>
            <div style={{ padding: 14, border: "1px solid var(--line)", borderRadius: 14, lineHeight: 0 }}><QRCodeSVG value={qr.qr_payload} size={180} /></div>
            <div className="mono" style={{ fontWeight: 700 }}>{qr.serial_number}</div>
            <div className="row"><button className="btn" onClick={() => window.print()}>Print</button><button className="btn primary" onClick={() => setQr(null)}>Done</button></div>
          </div>
        </Modal>
      )}
    </>
  );
}

function AddDevice({ staffView, onClose, onDone }: { staffView: boolean; onClose: () => void; onDone: () => void }) {
  const [name, setName] = useState("");
  const [serial, setSerial] = useState("");
  const [ownerType, setOwnerType] = useState<"employee" | "guest">("employee");
  const [owner, setOwner] = useState("");
  const [errs, setErrs] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const people = useApi<any[]>(staffView ? (ownerType === "employee" ? "employees/directory/" : "guests/?scope=today") : null);

  async function submit(e: FormEvent) {
    e.preventDefault(); setBusy(true); setErrs({});
    const body: any = { device_name: name, serial_number: serial };
    if (staffView) body[ownerType === "employee" ? "owner_employee" : "owner_guest"] = Number(owner);
    try { await api("devices/", { body }); onDone(); }
    catch (e) { const d = (e as ApiError).data ?? {}; setErrs(Object.fromEntries(Object.entries(d).map(([k, v]) => [k, [v].flat().join(" ")]))); }
    finally { setBusy(false); }
  }
  return (
    <Drawer title="Register a device" onClose={onClose} footer={<><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" form="add-dev" disabled={busy}>{busy ? "Saving…" : "Register"}</button></>}>
      <form id="add-dev" className="stack" onSubmit={submit}>
        {errs.detail && <div className="alert error">{errs.detail}</div>}
        <Field label="Device" error={errs.device_name}><input className="input" required placeholder="e.g. Dell Latitude 5440" value={name} onChange={(e) => setName(e.target.value)} /></Field>
        <Field label="Serial number" error={errs.serial_number} hint="Usually on a sticker under the laptop."><input className="input mono" required value={serial} onChange={(e) => setSerial(e.target.value.toUpperCase())} /></Field>
        {staffView && <>
          <Field label="Belongs to"><div className="tabs"><button type="button" className={ownerType === "employee" ? "on" : ""} onClick={() => { setOwnerType("employee"); setOwner(""); }}>Employee</button><button type="button" className={ownerType === "guest" ? "on" : ""} onClick={() => { setOwnerType("guest"); setOwner(""); }}>Today's guest</button></div></Field>
          <Field label={ownerType === "employee" ? "Employee" : "Guest"} error={errs.owner_employee || errs.owner_guest}>
            <select className="input" required value={owner} onChange={(e) => setOwner(e.target.value)}>
              <option value="">Choose…</option>
              {(people.data ?? []).map((p) => <option key={p.id} value={p.id}>{p.full_name} {p.staff_id ? `(${p.staff_id})` : p.host_name ? `(guest of ${p.host_name})` : ""}</option>)}
            </select>
          </Field>
        </>}
      </form>
    </Drawer>
  );
}
