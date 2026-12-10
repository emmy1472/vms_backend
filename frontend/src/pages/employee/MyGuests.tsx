import { useState } from "react";
import { Link } from "react-router";
import { api } from "../../lib/api";
import { useApi } from "../../lib/hooks";
import { copy, Empty, ErrorNote, Loading, PageHead, useToast } from "../../components/ui";
import GuestTable, { Guest } from "../../components/GuestTable";

export default function MyGuests() {
  const toast = useToast();
  const [scope, setScope] = useState("upcoming");
  const { data, error, loading, reload } = useApi<Guest[]>(`guests/?scope=${scope}`);
  async function cancel(g: Guest) {
    if (!confirm(`Cancel ${g.full_name}'s visit? Their pass will stop working.`)) return;
    try { await api(`guests/${g.id}/cancel/`, { method: "POST" }); toast("Invitation cancelled"); reload(); } catch (e) { toast((e as Error).message, "error"); }
  }
  return (
    <>
      <PageHead title="My guests" sub="People you've invited."><Link to="/me/invite" className="btn primary">Invite a guest</Link></PageHead>
      <div className="card">
        <div className="toolbar"><div className="tabs">{[["upcoming", "Upcoming"], ["past", "Past"], ["", "All"]].map(([v, l]) => <button key={v} className={scope === v ? "on" : ""} onClick={() => setScope(v)}>{l}</button>)}</div></div>
        {loading && !data ? <Loading /> : error ? <ErrorNote error={error} retry={reload} /> : !data?.length ? <Empty title="No guests here"><Link to="/me/invite">Invite someone</Link></Empty> : (
          <GuestTable guests={data} actions={(g) => !["upcoming", "today"].includes(g.status) ? null : <>
            <button className="btn ghost sm" onClick={() => copy(location.origin + g.pass_path, toast, "Pass link copied")}>Copy link</button>
            <button className="btn ghost sm danger" onClick={() => cancel(g)}>Cancel</button>
          </>} />
        )}
      </div>
    </>
  );
}
