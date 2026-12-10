import { QRCodeSVG } from "qrcode.react";
import { useParams } from "react-router";
import { useApi } from "../lib/hooks";
import { fmtDate } from "../lib/format";
import { copy, Loading, useToast } from "../components/ui";
import Icon from "../components/Icon";

type Pass = { full_name: string; company: string; purpose: string; visit_date: string; token: string; host_name: string; host_department: string; is_verified: boolean; cancelled: boolean; problem: string | null; qr_payload: string };

export default function GuestPass() {
  const { token = "" } = useParams();
  const toast = useToast();
  const { data: p, error, loading } = useApi<Pass>(`passes/${encodeURIComponent(token)}/`);
  const future = p?.problem?.includes("isn't valid yet");
  return (
    <div className="pass-page">
      {loading && !p ? <div className="pass"><Loading rows={6} /></div> : error || !p ? (
        <div className="card" style={{ padding: 28, maxWidth: 380, textAlign: "center" }}>
          <h2>Pass not found</h2><p className="muted" style={{ marginTop: 8 }}>Check the link in your invitation, or ask your host to resend it.</p>
        </div>
      ) : (
        <article className={`pass ${p.problem && !future ? "void" : ""}`}>
          <div className="head"><img src="/logo.png" alt="" /><div><b>NETCO Visitor Pass</b><div className="small" style={{ color: "#a9d1bb" }}>Show this at the gate</div></div></div>
          <div className="body">
            <h1 style={{ fontSize: 24 }}>{p.full_name}</h1>
            {p.company && <p className="muted">{p.company}</p>}
            <div className="qr-box"><QRCodeSVG value={p.qr_payload} size={210} level="M" marginSize={0} fgColor="#0b2a1b" /></div>
            <div className="code" aria-label={`Access code ${p.token.split("").join(" ")}`}>{p.token}</div>
            <p className="small muted">Access code (if the QR won't scan)</p>
            {p.problem ? <div className={`alert ${future ? "info" : "error"}`} style={{ marginTop: 14 }}>{p.problem}</div>
              : <div className="alert ok" style={{ marginTop: 14 }}>Valid today. Welcome!</div>}
            <dl>
              <dt>Date</dt><dd>{fmtDate(p.visit_date)}</dd>
              <dt>Host</dt><dd>{p.host_name}</dd>
              <dt>Department</dt><dd>{p.host_department}</dd>
              <dt>Purpose</dt><dd>{p.purpose}</dd>
            </dl>
          </div>
          <div className="foot no-print">
            <button className="btn block" onClick={() => window.print()}><Icon name="print" size={16} />Print</button>
            <button className="btn block" onClick={() => copy(location.href, toast, "Pass link copied")}><Icon name="link" size={16} />Copy link</button>
          </div>
        </article>
      )}
    </div>
  );
}
