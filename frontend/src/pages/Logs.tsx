import { useState } from "react";
import { useApi, useDebounced } from "../lib/hooks";
import { fmtDate, fmtDuration, fmtTime } from "../lib/format";
import { Avatar, Empty, ErrorNote, Loading, PageHead } from "../components/ui";

type Log = { id: number; person_type: string; person_name: string; status: "in" | "out"; time_in: string; time_out: string | null; duration_minutes: number | null; device_name: string | null; device_serial: string | null; scanned_by_name: string | null };
type Page = { count: number; results: Log[] };
const LIMIT = 25;

export default function Logs() {
  const [type, setType] = useState("");
  const [status, setStatus] = useState("");
  const [date, setDate] = useState("");
  const [q, setQ] = useState("");
  const [offset, setOffset] = useState(0);
  const dq = useDebounced(q);
  const params = new URLSearchParams({ limit: String(LIMIT), offset: String(offset), person_type: type, status, date, q: dq });
  const { data, error, loading, reload } = useApi<Page>(`access-logs/?${params}`);
  const reset = <T,>(fn: (v: T) => void) => (v: T) => { fn(v); setOffset(0); };
  return (
    <>
      <PageHead title="Access logs" sub="Every check-in and check-out at the gate." />
      <div className="card">
        <div className="toolbar">
          <div className="tabs">{[["", "Everyone"], ["employee", "Staff"], ["guest", "Guests"]].map(([v, l]) => <button key={v} className={type === v ? "on" : ""} onClick={() => reset(setType)(v)}>{l}</button>)}</div>
          <select className="input" style={{ width: 150 }} value={status} onChange={(e) => reset(setStatus)(e.target.value)} aria-label="Status">
            <option value="">Any status</option><option value="in">On site</option><option value="out">Left</option>
          </select>
          <input className="input" type="date" style={{ width: 170 }} value={date} onChange={(e) => reset(setDate)(e.target.value)} aria-label="Date" />
          <span className="spacer" />
          <input className="input" type="search" placeholder="Search by name" value={q} onChange={(e) => reset(setQ)(e.target.value)} aria-label="Search by name" />
        </div>
        {loading && !data ? <Loading /> : error ? <ErrorNote error={error} retry={reload} /> : !data?.results.length ? <Empty title="No gate activity matches" /> : (
          <>
            <div className="table-wrap"><table className="table">
              <thead><tr><th>Person</th><th>Date</th><th>In</th><th>Out</th><th className="hide-sm">Time on site</th><th className="hide-sm">Device</th><th className="hide-sm">Scanned by</th></tr></thead>
              <tbody>{data.results.map((l) => (
                <tr key={l.id}>
                  <td><div className="person"><Avatar name={l.person_name} soft={l.person_type === "guest"} /><div><b>{l.person_name}</b><span>{l.person_type === "guest" ? "Guest" : "Staff"}</span></div></div></td>
                  <td className="nowrap">{fmtDate(l.time_in)}</td>
                  <td className="mono">{fmtTime(l.time_in)}</td>
                  <td>{l.time_out ? <span className="mono">{fmtTime(l.time_out)}</span> : <span className="badge green live">On site</span>}</td>
                  <td className="hide-sm">{fmtDuration(l.duration_minutes)}</td>
                  <td className="hide-sm small">{l.device_name ? <>{l.device_name}<div className="mono muted">{l.device_serial}</div></> : <span className="muted">—</span>}</td>
                  <td className="hide-sm small">{l.scanned_by_name ?? "—"}</td>
                </tr>))}</tbody>
            </table></div>
            <div className="toolbar" style={{ borderTop: "1px solid var(--line)", borderBottom: 0 }}>
              <span className="small muted">{offset + 1}–{Math.min(offset + LIMIT, data.count)} of {data.count}</span><span className="spacer" />
              <button className="btn sm" disabled={offset === 0} onClick={() => setOffset(offset - LIMIT)}>Previous</button>
              <button className="btn sm" disabled={offset + LIMIT >= data.count} onClick={() => setOffset(offset + LIMIT)}>Next</button>
            </div>
          </>
        )}
      </div>
    </>
  );
}
