import { QRCodeSVG } from "qrcode.react";
import { Link } from "react-router";
import { useApi } from "../../lib/hooks";
import { ago, fmtDate, fmtTime } from "../../lib/format";
import { Avatar, Empty, ErrorNote, GuestStatus, Loading, PageHead, Stat } from "../../components/ui";
import type { Guest } from "../../components/GuestTable";
import Icon from "../../components/Icon";

export default function EmployeeHome() {
  const { data, error, loading, reload } = useApi<any>("employee/dashboard/");
  const guests = useApi<Guest[]>("guests/?scope=upcoming");
  const msgs = useApi<any[]>("messages/");
  if (loading && !data) return <Loading rows={8} />;
  if (error || !data) return <ErrorNote error={error ?? "Couldn't load"} retry={reload} />;
  const p = data.profile;
  return (
    <>
      <PageHead title={`Good ${new Date().getHours() < 12 ? "morning" : new Date().getHours() < 17 ? "afternoon" : "evening"}, ${p.full_name.split(" ")[0]}`}
        sub={data.on_site ? `You're on site since ${fmtTime(data.on_site_since)}.` : "You're not checked in at the gate right now."}>
        <Link to="/me/invite" className="btn primary"><Icon name="invite" size={16} />Invite a guest</Link>
      </PageHead>
      <div className="cards" style={{ gridTemplateColumns: "minmax(280px, 360px) 1fr", alignItems: "start" }}>
        <div className="stack">
          <div className="idcard">
            <div className="top"><img src="/logo.png" alt="" />NETCO staff ID</div>
            <div className="who">
              <div className="qr"><QRCodeSVG value={p.qr_payload} size={108} /></div>
              <div><div className="name">{p.full_name}</div><div className="meta">{p.position}</div><div className="meta">{p.department}</div><div className="sid">{p.staff_id}</div></div>
            </div>
            <div className="small" style={{ color: "#bfe0cd", position: "relative" }}>Show this QR at the gate to check in and out.</div>
          </div>
          <div className="stats" style={{ gridTemplateColumns: "1fr 1fr", margin: 0 }}>
            <Stat label="Guests today" value={data.stats.guests_today} />
            <Stat label="Upcoming" value={data.stats.guests_upcoming} />
            <Stat label="Days on site" value={data.stats.days_on_site_30d} hint="last 30 days" />
            <Stat label="My devices" value={data.stats.devices} />
          </div>
        </div>
        <div className="stack">
          <section className="card">
            <div className="card-head"><h2>Upcoming guests</h2><span className="spacer" /><Link to="/me/guests" className="small">All my guests</Link></div>
            <div className="list" style={{ marginTop: 8 }}>
              {!guests.data ? <Loading /> : !guests.data.length ? <Empty title="No guests coming up"><Link to="/me/invite">Invite someone</Link></Empty> :
                guests.data.slice(0, 5).map((g) => (
                  <div className="list-item" key={g.id}><Avatar name={g.full_name} soft />
                    <div className="person"><div><b>{g.full_name}</b><span>{fmtDate(g.visit_date)} · {g.purpose}</span></div></div>
                    <span className="spacer" /><GuestStatus status={g.status} /></div>))}
            </div>
          </section>
          <section className="card">
            <div className="card-head"><h2>Announcements</h2><span className="spacer" /><Link to="/me/announcements" className="small">See all</Link></div>
            <div className="list" style={{ marginTop: 8 }}>
              {!msgs.data ? <Loading /> : !msgs.data.length ? <Empty title="Nothing new" /> : msgs.data.slice(0, 3).map((m) => (
                <div className="list-item" key={m.id} style={{ alignItems: "flex-start" }}><span className="avatar soft"><Icon name="megaphone" size={17} /></span>
                  <div><b>{m.subject}</b><p className="small muted" style={{ marginTop: 2 }}>{m.content.slice(0, 140)}{m.content.length > 140 ? "…" : ""}</p></div>
                  <span className="spacer" /><span className="small muted nowrap">{ago(m.created_at)}</span></div>))}
            </div>
          </section>
        </div>
      </div>
    </>
  );
}
