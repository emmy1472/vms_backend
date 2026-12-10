import { Link } from "react-router";
import { useApi } from "../../lib/hooks";
import { fmtTime } from "../../lib/format";
import { Avatar, Empty, ErrorNote, GuestStatus, Loading, PageHead, Stat } from "../../components/ui";

type Overview = {
  totals: Record<"employees" | "security" | "guests" | "devices" | "messages", number>;
  today: Record<"expected_guests" | "checked_in_guests" | "on_site" | "scans", number>;
  daily: { date: string; employee: number; guest: number }[];
  departments: { department: string; n: number }[];
};

export default function AdminOverview() {
  const { data, error, loading, reload } = useApi<Overview>("admin/overview/");
  const today = useApi<any>("gate/today/");
  if (loading && !data) return <Loading rows={8} />;
  if (error || !data) return <ErrorNote error={error ?? "Couldn't load"} retry={reload} />;
  const max = Math.max(1, ...data.daily.map((d) => d.employee + d.guest));
  const deptMax = Math.max(1, ...data.departments.map((d) => d.n));
  const day = (iso: string) => new Date(iso + "T12:00:00Z").toLocaleDateString("en-GB", { weekday: "narrow" });
  return (
    <>
      <PageHead title="Overview" sub={new Date().toLocaleDateString("en-GB", { weekday: "long", day: "numeric", month: "long", year: "numeric" })}>
        <Link to="/admin/staff" className="btn primary">Add staff</Link>
      </PageHead>
      <div className="stats">
        <Stat accent label="On site right now" value={data.today.on_site} hint="staff and guests inside" />
        <Stat label="Guests expected today" value={data.today.expected_guests} hint={`${data.today.checked_in_guests} arrived so far`} />
        <Stat label="Gate scans today" value={data.today.scans} hint="check-ins and check-outs" />
        <Stat label="Staff" value={data.totals.employees + data.totals.security} hint={`${data.totals.employees} employees · ${data.totals.security} security`} />
      </div>
      <div className="cards cols-2">
        <section className="card">
          <div className="card-head"><h2>Gate check-ins, last 14 days</h2><span className="spacer" />
            <div className="legend"><span><i style={{ background: "var(--green-700)" }} />Staff</span><span><i style={{ background: "#b88600" }} />Guests</span></div></div>
          <div className="card-body">
            <div className="chart" role="img" aria-label="Daily check-ins for staff and guests over the last 14 days">
              {data.daily.map((d) => (
                <div className="col" key={d.date} tabIndex={0}>
                  <span className="tip">{new Date(d.date + "T12:00:00Z").toLocaleDateString("en-GB", { day: "numeric", month: "short" })}: {d.employee} staff, {d.guest} guests</span>
                  {d.guest > 0 && <div className="seg gst" style={{ height: `${(d.guest / max) * 100}%` }} />}
                  {d.employee > 0 && <div className="seg emp" style={{ height: `${(d.employee / max) * 100}%` }} />}
                </div>
              ))}
            </div>
            <div className="chart-x" aria-hidden="true">{data.daily.map((d) => <span key={d.date}>{day(d.date)}</span>)}</div>
            <details className="small muted" style={{ marginTop: 10 }}><summary>Show as table</summary>
              <table className="table"><thead><tr><th>Date</th><th>Staff</th><th>Guests</th></tr></thead>
                <tbody>{data.daily.map((d) => <tr key={d.date}><td>{d.date}</td><td>{d.employee}</td><td>{d.guest}</td></tr>)}</tbody></table>
            </details>
          </div>
        </section>
        <section className="card">
          <div className="card-head"><h2>Staff by department</h2></div>
          <div className="card-body">
            {data.departments.map((d) => (
              <div className="bar-row" key={d.department}><span>{d.department}</span><b>{d.n}</b><div className="track"><i style={{ width: `${(d.n / deptMax) * 100}%` }} /></div></div>
            ))}
            <div className="row small muted" style={{ marginTop: 14 }}>{data.totals.guests} guests invited all time · {data.totals.devices} devices registered</div>
          </div>
        </section>
      </div>
      <div className="cards cols-even" style={{ marginTop: 18 }}>
        <section className="card">
          <div className="card-head"><h2>Expected today</h2><span className="spacer" /><Link to="/admin/guests" className="small">All guests</Link></div>
          <div className="list" style={{ marginTop: 8 }}>
            {!today.data ? <Loading /> : !today.data.expected.length ? <Empty title="No guests expected today" /> :
              today.data.expected.slice(0, 6).map((g: any) => (
                <div className="list-item" key={g.id}><Avatar name={g.full_name} soft />
                  <div className="person"><div><b>{g.full_name}</b><span>Host: {g.host_name}</span></div></div><span className="spacer" /><GuestStatus status={g.status} /></div>))}
          </div>
        </section>
        <section className="card">
          <div className="card-head"><h2>On site now</h2><span className="spacer" /><Link to="/admin/logs" className="small">Access logs</Link></div>
          <div className="list" style={{ marginTop: 8 }}>
            {!today.data ? <Loading /> : !today.data.on_site.length ? <Empty title="Nobody is checked in" /> :
              today.data.on_site.slice(0, 6).map((l: any) => (
                <div className="list-item" key={l.id}><Avatar name={l.person_name} soft={l.person_type === "guest"} />
                  <div className="person"><div><b>{l.person_name}</b><span>{l.person_type === "guest" ? "Guest" : "Staff"} · in since {fmtTime(l.time_in)}</span></div></div></div>))}
          </div>
        </section>
      </div>
    </>
  );
}
