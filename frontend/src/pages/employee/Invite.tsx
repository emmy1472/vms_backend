import { QRCodeSVG } from "qrcode.react";
import { FormEvent, useState } from "react";
import { Link } from "react-router";
import { api, ApiError } from "../../lib/api";
import { addDaysISO, fmtDate, todayISO } from "../../lib/format";
import { copy, Field, PageHead, useToast } from "../../components/ui";
import Icon from "../../components/Icon";

const blank = { full_name: "", email: "", phone: "", company: "", purpose: "", visit_date: todayISO() };

export default function Invite() {
  const toast = useToast();
  const [form, setForm] = useState(blank);
  const [errs, setErrs] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState<any>(null);
  const set = (k: keyof typeof blank) => (e: any) => setForm({ ...form, [k]: e.target.value });

  async function submit(e: FormEvent) {
    e.preventDefault(); setBusy(true); setErrs({});
    try { setDone(await api("guests/", { body: form })); }
    catch (e) { const d = (e as ApiError).data ?? {}; setErrs(typeof d === "object" ? Object.fromEntries(Object.entries(d).map(([k, v]) => [k, [v].flat().join(" ")])) : { detail: String(d) }); }
    finally { setBusy(false); }
  }

  if (done) {
    const url = `${location.origin}${done.pass_path}`;
    const sent = [done.delivery?.email && "email", done.delivery?.sms && "SMS"].filter(Boolean).join(" and ");
    return (
      <>
        <PageHead title="Invitation created" sub={`${done.full_name} is expected on ${fmtDate(done.visit_date)}.`} />
        <div className="card card-body" style={{ maxWidth: 620 }}>
          <div className="row" style={{ alignItems: "flex-start", gap: 22, flexWrap: "wrap" }}>
            <div style={{ padding: 12, border: "1px solid var(--line)", borderRadius: 14, lineHeight: 0 }}><QRCodeSVG value={`VMS:G:${done.token}`} size={150} /></div>
            <div className="stack" style={{ flex: 1, minWidth: 220 }}>
              <div><div className="small muted">Access code</div><div className="mono" style={{ fontSize: 26, fontWeight: 700, letterSpacing: ".2em" }}>{done.token}</div></div>
              <div className={`alert ${sent ? "ok" : "info"} small`}>{sent ? `Pass sent by ${sent}.` : "Share the pass link with your guest. (Email and SMS aren't switched on in this demo.)"}</div>
              <div className="row wrap">
                <button className="btn primary" onClick={() => copy(url, toast, "Pass link copied")}><Icon name="copy" size={16} />Copy pass link</button>
                <a className="btn" href={done.pass_path} target="_blank" rel="noreferrer">Open pass</a>
              </div>
            </div>
          </div>
          <div className="row" style={{ marginTop: 22 }}><button className="btn" onClick={() => { setDone(null); setForm(blank); }}>Invite another guest</button><Link to="/me/guests" className="btn ghost">See my guests</Link></div>
        </div>
      </>
    );
  }

  return (
    <>
      <PageHead title="Invite a guest" sub="Your guest gets a QR pass that works at the gate on the day of the visit." />
      <form className="card card-body stack" style={{ maxWidth: 680 }} onSubmit={submit}>
        {errs.detail && <div className="alert error">{errs.detail}</div>}
        <div className="grid2">
          <Field label="Guest's full name" error={errs.full_name}><input className="input" required value={form.full_name} onChange={set("full_name")} /></Field>
          <Field label="Company (optional)" error={errs.company}><input className="input" value={form.company} onChange={set("company")} /></Field>
        </div>
        <div className="grid2">
          <Field label="Email" error={errs.email} hint="Email or phone is needed for the pass."><input className="input" type="email" value={form.email} onChange={set("email")} /></Field>
          <Field label="Phone" error={errs.phone}><input className="input" type="tel" placeholder="+234…" value={form.phone} onChange={set("phone")} /></Field>
        </div>
        <Field label="Purpose of visit" error={errs.purpose}><input className="input" required placeholder="e.g. Quarterly audit meeting" value={form.purpose} onChange={set("purpose")} /></Field>
        <Field label="Visit date" error={errs.visit_date}>
          <div className="row wrap">
            <input className="input" type="date" required style={{ width: 190 }} min={todayISO()} max={addDaysISO(todayISO(), 90)} value={form.visit_date} onChange={set("visit_date")} />
            {[["Today", 0], ["Tomorrow", 1]].map(([l, n]) => <button type="button" key={l} className="btn sm" onClick={() => setForm({ ...form, visit_date: addDaysISO(todayISO(), n as number) })}>{l}</button>)}
          </div>
        </Field>
        <div className="row"><span className="spacer" /><button className="btn primary lg" disabled={busy}>{busy ? "Creating pass…" : "Send invitation"}</button></div>
      </form>
    </>
  );
}
