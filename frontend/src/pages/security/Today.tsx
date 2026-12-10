import { useApi } from "../../lib/hooks";
import { fmtTime } from "../../lib/format";
import { Avatar, Empty, ErrorNote, Loading, PageHead, Stat } from "../../components/ui";
import GuestTable from "../../components/GuestTable";

export default function Today() {
  const { data, error, loading, reload } = useApi<any>("gate/today/");
  if (loading && !data) return <Loading rows={8} />;
  if (error || !data) return <ErrorNote error={error ?? "Couldn't load"} retry={reload} />;
  return (
    <>
      <PageHead title="Today at the gate" sub="Who's expected and who's inside."><button className="btn" onClick={reload}>Refresh</button></PageHead>
      <div className="stats">
        <Stat accent label="On site now" value={data.counts.on_site} />
        <Stat label="Guests expected" value={data.counts.expected} />
        <Stat label="Guests arrived" value={data.counts.arrived} />
        <Stat label="Scans today" value={data.counts.scans_today} />
      </div>
      <div className="cards">
        <section className="card"><div className="card-head"><h2>Expected guests</h2></div><div style={{ marginTop: 10 }}>
          {!data.expected.length ? <Empty title="No guests expected today" /> : <GuestTable guests={data.expected} showHost />}</div></section>
        <section className="card"><div className="card-head"><h2>Inside right now</h2></div><div className="list" style={{ marginTop: 8 }}>
          {!data.on_site.length ? <Empty title="Nobody is checked in" /> : data.on_site.map((l: any) => (
            <div className="list-item" key={l.id}><Avatar name={l.person_name} soft={l.person_type === "guest"} />
              <div className="person"><div><b>{l.person_name}</b><span>{l.person_type === "guest" ? "Guest" : "Staff"}{l.device_name ? ` · with ${l.device_name}` : ""}</span></div></div>
              <span className="spacer" /><span className="small muted">since {fmtTime(l.time_in)}</span></div>))}
        </div></section>
      </div>
    </>
  );
}
