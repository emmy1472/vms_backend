import QrScanner from "qr-scanner";
import { FormEvent, useCallback, useEffect, useRef, useState } from "react";
import { api, ApiError } from "../../lib/api";
import { useApi } from "../../lib/hooks";
import { fmtDate, fmtTime } from "../../lib/format";
import { Avatar, GuestStatus, PageHead } from "../../components/ui";
import Icon from "../../components/Icon";

type Lookup = {
  kind: "guest" | "employee" | "device"; on_site?: boolean; since?: string | null; problem: string | null;
  next_action: "in" | "out" | "verify" | null; guest?: any; employee?: any; device?: any; devices?: any[]; result?: string;
};

export default function Gate() {
  const video = useRef<HTMLVideoElement>(null);
  const scanner = useRef<QrScanner | null>(null);
  const busyRef = useRef(false);
  const [camera, setCamera] = useState<"off" | "on" | "denied" | "none">("off");
  const [code, setCode] = useState("");
  const [current, setCurrent] = useState<{ code: string; data: Lookup } | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [device, setDevice] = useState("");
  const today = useApi<any>("gate/today/");

  const lookup = useCallback(async (raw: string) => {
    if (busyRef.current || !raw.trim()) return;
    busyRef.current = true; setBusy(true); setError(""); setDevice("");
    try { setCurrent({ code: raw.trim(), data: await api<Lookup>("gate/lookup/", { body: { code: raw.trim() } }) }); scanner.current?.pause(); }
    catch (e) { setCurrent(null); setError((e as Error).message); }
    finally { busyRef.current = false; setBusy(false); }
  }, []);

  async function startCamera() {
    if (!video.current) return;
    if (!(await QrScanner.hasCamera())) return setCamera("none");
    scanner.current ??= new QrScanner(video.current, (r) => lookup(r.data), { returnDetailedScanResult: true, maxScansPerSecond: 4, preferredCamera: "environment" });
    try { await scanner.current.start(); setCamera("on"); } catch { setCamera("denied"); }
  }
  useEffect(() => () => { scanner.current?.destroy(); scanner.current = null; }, []);

  async function act(action: "in" | "out" | "verify") {
    if (!current) return;
    setBusy(true); setError("");
    try {
      const r = await api<Lookup>("gate/check/", { body: { code: current.code, action, device_serial: device || undefined } });
      setCurrent({ ...current, data: r }); today.reload();
    } catch (e) {
      const d = (e as ApiError).data;
      setError((e as Error).message);
      if (d?.kind) setCurrent({ ...current, data: d });
    } finally { setBusy(false); }
  }
  function next() { setCurrent(null); setError(""); setCode(""); if (camera === "on") scanner.current?.start(); }
  const submit = (e: FormEvent) => { e.preventDefault(); lookup(code); };

  const quick = [
    ...(today.data?.expected ?? []).filter((g: any) => g.status === "today").map((g: any) => ({ label: g.full_name, sub: "Expected guest", code: g.token })),
    ...(today.data?.on_site ?? []).slice(0, 6).map((l: any) => ({ label: l.person_name, sub: l.person_type === "guest" ? "Guest inside" : "Staff inside", code: null, log: l })),
  ];

  return (
    <>
      <PageHead title="Gate scanner" sub="Scan a guest pass, staff ID or device tag, or type the code.">
        {today.data && <><span className="badge green live">{today.data.counts.on_site} on site</span><span className="badge yellow">{today.data.counts.expected - today.data.counts.arrived} {today.data.counts.expected - today.data.counts.arrived === 1 ? "guest" : "guests"} still expected</span></>}
      </PageHead>
      <div className="gate">
        <div className="stack">
          <div className="scanner">
            <video ref={video} muted playsInline style={{ display: camera === "on" ? "block" : "none" }} />
            {camera === "on" ? <div className="frame" /> : (
              <div className="idle">
                <Icon name="camera" />
                {camera === "denied" ? <p>Camera permission was blocked. Allow it in your browser settings, or type the code below.</p>
                  : camera === "none" ? <p>No camera found on this device. Type the code below instead.</p>
                    : <p>Point the camera at a QR pass, staff ID or device tag.</p>}
                {camera !== "none" && <button className="btn primary" onClick={startCamera}>Start camera</button>}
              </div>
            )}
          </div>
          <form className="card card-body stack" onSubmit={submit}>
            <label className="field"><span>Or enter a code</span>
              <div className="row"><input className="input code" placeholder="Guest code, staff ID or serial" value={code} onChange={(e) => setCode(e.target.value)} autoCapitalize="characters" spellCheck={false} />
                <button className="btn primary" disabled={busy || !code.trim()}>Look up</button></div>
            </label>
          </form>
        </div>

        <div className="stack">
          {error && !current && <div className="verdict"><div className="band bad"><Icon name="x" />Not recognised</div><div className="content"><p>{error}</p><button className="btn" onClick={next}>Try again</button></div></div>}
          {current ? <Verdict data={current.data} error={error} busy={busy} device={device} setDevice={setDevice} act={act} next={next} /> : !error && (
            <div className="card">
              <div className="card-head"><h2>Quick look-up</h2><span className="spacer" /><span className="small muted">Today, {fmtDate(new Date().toISOString())}</span></div>
              <div className="list" style={{ marginTop: 8 }}>
                {!quick.length ? <div className="empty">Nobody expected or inside right now.</div> : quick.map((q: any, i: number) => (
                  <button key={i} className="list-item" style={{ border: 0, borderTop: i ? "1px solid var(--line-2)" : 0, background: "none", textAlign: "left", cursor: q.code ? "pointer" : "default", width: "100%" }}
                    onClick={() => q.code && lookup(q.code)} disabled={!q.code && !q.log}>
                    <Avatar name={q.label} soft />
                    <div className="person"><div><b>{q.label}</b><span>{q.sub}{q.log ? ` · since ${fmtTime(q.log.time_in)}` : ""}</span></div></div>
                    <span className="spacer" />{q.code ? <span className="mono small">{q.code}</span> : <span className="badge green">Inside</span>}
                  </button>))}
              </div>
              <div className="card-body small muted">Tap an expected guest to look up their pass (handy for trying the demo without a printed QR).</div>
            </div>
          )}
        </div>
      </div>
    </>
  );
}

function Verdict({ data, error, busy, device, setDevice, act, next }: { data: Lookup; error: string; busy: boolean; device: string; setDevice: (s: string) => void; act: (a: "in" | "out" | "verify") => void; next: () => void }) {
  const done = data.result;
  const band = done === "checked_in" ? ["ok", "check", "Checked in. Welcome!"]
    : done === "checked_out" ? ["out", "arrowOut", "Checked out. Goodbye!"]
      : done === "verified" ? ["ok", "check", "Device verified"]
        : data.problem ? ["bad", "alert", "Do not admit"]
          : data.next_action === "out" ? ["out", "arrowOut", "Inside: ready to check out"]
            : data.next_action === "in" ? ["ok", "shield", "Valid: ready to check in"]
              : ["info", "laptop", "Device found"];
  const person = data.guest ?? data.employee;
  return (
    <div className="verdict" aria-live="polite">
      <div className={`band ${band[0]}`}><Icon name={band[1]} />{band[2]}</div>
      <div className="content">
        {data.problem && !done && <div className="alert error">{data.problem}</div>}
        {error && data.kind && <div className="alert error">{error}</div>}
        {person && (
          <div className="who"><Avatar name={person.full_name} size="lg" soft={data.kind === "guest"} />
            <div><div className="small muted" style={{ textTransform: "uppercase", fontWeight: 800, letterSpacing: ".08em" }}>{data.kind === "guest" ? "Guest" : "Staff"}</div><h2>{person.full_name}</h2>
              {data.kind === "guest" ? <p className="muted">{person.company || "Private visitor"}</p> : <p className="muted">{person.position}, {person.department}</p>}</div></div>
        )}
        {data.kind === "guest" && <div className="kv">
          <div><span>Host</span><b>{data.guest.host_name}</b></div><div><span>Department</span><b>{data.guest.host_department}</b></div>
          <div><span>Visit date</span><b>{fmtDate(data.guest.visit_date)}</b></div><div><span>Purpose</span><b>{data.guest.purpose}</b></div>
          <div><span>Code</span><b className="mono">{data.guest.token}</b></div><div><span>Status</span><GuestStatus status={data.guest.status} /></div>
        </div>}
        {data.kind === "employee" && <div className="kv">
          <div><span>Staff ID</span><b className="mono">{data.employee.staff_id}</b></div>
          <div><span>Status</span><b>{data.on_site ? `Inside since ${fmtTime(data.since)}` : "Outside"}</b></div>
        </div>}
        {data.kind === "guest" && data.on_site && <div className="kv"><div><span>Inside since</span><b>{fmtTime(data.since)}</b></div></div>}
        {data.kind === "device" && <div className="kv">
          <div><span>Device</span><b>{data.device.device_name}</b></div><div><span>Serial</span><b className="mono">{data.device.serial_number}</b></div>
          <div><span>Owner</span><b>{data.device.owner_name}</b></div><div><span>Status</span><b>{data.device.is_verified ? "Verified" : "Not verified yet"}</b></div>
        </div>}
        {!done && data.next_action === "in" && !!data.devices?.length && (
          <div className="device-pick"><div className="small muted" style={{ fontWeight: 700 }}>Bringing a device in?</div>
            <label><input type="radio" name="dev" checked={!device} onChange={() => setDevice("")} />No device</label>
            {data.devices.map((d: any) => <label key={d.id}><input type="radio" name="dev" checked={device === d.serial_number} onChange={() => setDevice(d.serial_number)} />{d.device_name}<span className="mono small muted">{d.serial_number}</span>{!d.is_verified && <span className="badge amber">unverified</span>}</label>)}
          </div>
        )}
        <div className="row wrap">
          {!done && data.next_action === "in" && <button className="btn primary lg" disabled={busy} onClick={() => act("in")}><Icon name="arrowIn" size={18} />Check in</button>}
          {!done && data.next_action === "out" && <button className="btn primary lg" style={{ background: "var(--blue)", borderColor: "var(--blue)" }} disabled={busy} onClick={() => act("out")}><Icon name="arrowOut" size={18} />Check out</button>}
          {!done && data.next_action === "verify" && <button className="btn primary lg" disabled={busy} onClick={() => act("verify")}><Icon name="check" size={18} />Mark verified</button>}
          <button className="btn lg" onClick={next}>{done ? "Scan next" : "Cancel"}</button>
        </div>
      </div>
    </div>
  );
}
