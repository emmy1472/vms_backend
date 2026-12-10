import { fmtDate } from "../lib/format";
import { Avatar, GuestStatus } from "./ui";

export type Guest = {
  id: number; full_name: string; email: string; phone: string; company: string; purpose: string; visit_date: string;
  token: string; is_verified: boolean; cancelled: boolean; host_name: string; host_department: string; status: string; pass_path: string;
};

export default function GuestTable({ guests, showHost, actions }: { guests: Guest[]; showHost?: boolean; actions?: (g: Guest) => React.ReactNode }) {
  return (
    <div className="table-wrap"><table className="table">
      <thead><tr><th>Guest</th><th>Visit date</th>{showHost && <th className="hide-sm">Host</th>}<th className="hide-sm">Purpose</th><th className="hide-sm">Code</th><th>Status</th>{actions && <th></th>}</tr></thead>
      <tbody>{guests.map((g) => (
        <tr key={g.id}>
          <td><div className="person"><Avatar name={g.full_name} soft /><div><b>{g.full_name}</b><span>{g.company || g.email || g.phone}</span></div></div></td>
          <td className="nowrap">{fmtDate(g.visit_date)}</td>
          {showHost && <td className="hide-sm">{g.host_name}<div className="small muted">{g.host_department}</div></td>}
          <td className="hide-sm">{g.purpose}</td>
          <td className="hide-sm mono">{g.token}</td>
          <td><GuestStatus status={g.status} /></td>
          {actions && <td className="nowrap" style={{ textAlign: "right" }}>{actions(g)}</td>}
        </tr>))}</tbody>
    </table></div>
  );
}
