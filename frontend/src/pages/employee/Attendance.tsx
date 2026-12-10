import { useApi } from "../../lib/hooks";
import { fmtDate, fmtDuration, fmtTime } from "../../lib/format";
import { Empty, ErrorNote, Loading, PageHead } from "../../components/ui";

export default function Attendance() {
  const { data, error, loading, reload } = useApi<any[]>("employee/attendance/");
  const mins = (data ?? []).reduce((s, l) => s + (l.duration_minutes ?? 0), 0);
  const days = new Set((data ?? []).map((l) => l.time_in.slice(0, 10))).size;
  return (
    <>
      <PageHead title="Attendance" sub={data ? `${days} days on site · average ${fmtDuration(days ? Math.round(mins / days) : 0)} a day` : "Your gate check-ins and check-outs."} />
      <div className="card">
        {loading && !data ? <Loading /> : error ? <ErrorNote error={error} retry={reload} /> : !data?.length ? <Empty title="No gate records yet">Scan your staff ID at the gate to start.</Empty> : (
          <div className="table-wrap"><table className="table">
            <thead><tr><th>Date</th><th>Checked in</th><th>Checked out</th><th>Time on site</th><th className="hide-sm">Device</th></tr></thead>
            <tbody>{data.map((l) => (
              <tr key={l.id}><td>{fmtDate(l.time_in)}</td><td className="mono">{fmtTime(l.time_in)}</td>
                <td>{l.time_out ? <span className="mono">{fmtTime(l.time_out)}</span> : <span className="badge green live">On site</span>}</td>
                <td>{fmtDuration(l.duration_minutes)}</td><td className="hide-sm small">{l.device_name ?? <span className="muted">—</span>}</td></tr>))}</tbody>
          </table></div>
        )}
      </div>
    </>
  );
}
