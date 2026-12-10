import { useState } from "react";
import { useApi, useDebounced } from "../../lib/hooks";
import { Empty, ErrorNote, Loading, PageHead } from "../../components/ui";
import GuestTable, { Guest } from "../../components/GuestTable";

const SCOPES = [["today", "Today"], ["upcoming", "Upcoming"], ["past", "Past"], ["", "All"]] as const;

export default function GuestsAll() {
  const [scope, setScope] = useState("today");
  const [q, setQ] = useState("");
  const dq = useDebounced(q);
  const { data, error, loading, reload } = useApi<Guest[]>(`guests/?scope=${scope}&q=${encodeURIComponent(dq)}`);
  return (
    <>
      <PageHead title="Guests" sub="Every invitation across the organisation." />
      <div className="card">
        <div className="toolbar">
          <div className="tabs">{SCOPES.map(([v, l]) => <button key={v} className={scope === v ? "on" : ""} onClick={() => setScope(v)}>{l}</button>)}</div>
          <span className="spacer" />
          <input className="input" type="search" placeholder="Search guest, company, host or code" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search guests" />
        </div>
        {loading && !data ? <Loading /> : error ? <ErrorNote error={error} retry={reload} /> : !data?.length ? <Empty title="No guests here" /> : <GuestTable guests={data} showHost />}
      </div>
    </>
  );
}
