import { FormEvent, useState } from "react";
import { api } from "../lib/api";
import { useApi } from "../lib/hooks";
import { ago } from "../lib/format";
import { Avatar, Empty, ErrorNote, Field, Loading, PageHead, useToast } from "../components/ui";

type Msg = { id: number; subject: string; content: string; created_at: string; sender_name: string };

export default function Announcements({ canPost }: { canPost?: boolean }) {
  const toast = useToast();
  const { data, error, loading, reload } = useApi<Msg[]>("messages/");
  const [subject, setSubject] = useState("");
  const [content, setContent] = useState("");
  const [busy, setBusy] = useState(false);

  async function post(e: FormEvent) {
    e.preventDefault(); setBusy(true);
    try { await api("messages/", { body: { subject, content } }); setSubject(""); setContent(""); toast("Announcement posted to all staff"); reload(); }
    catch (e) { toast((e as Error).message, "error"); } finally { setBusy(false); }
  }
  async function remove(m: Msg) {
    if (!confirm(`Delete "${m.subject}"?`)) return;
    try { await api(`messages/${m.id}/`, { method: "DELETE" }); reload(); } catch (e) { toast((e as Error).message, "error"); }
  }

  return (
    <>
      <PageHead title="Announcements" sub={canPost ? "Broadcast notices to every employee and security officer." : "Notices from the administration."} />
      <div className={`cards ${canPost ? "cols-2" : ""}`} style={canPost ? { gridTemplateColumns: "1fr 1.3fr", alignItems: "start" } : undefined}>
        {canPost && (
          <form className="card card-body stack" onSubmit={post}>
            <h2>New announcement</h2>
            <Field label="Subject"><input className="input" required maxLength={120} value={subject} onChange={(e) => setSubject(e.target.value)} /></Field>
            <Field label="Message"><textarea className="input" required rows={5} value={content} onChange={(e) => setContent(e.target.value)} /></Field>
            <button className="btn primary" disabled={busy}>{busy ? "Posting…" : "Post to all staff"}</button>
          </form>
        )}
        <div className="card">
          {loading && !data ? <Loading /> : error ? <ErrorNote error={error} retry={reload} /> : !data?.length ? <Empty title="No announcements yet" /> : (
            <div className="list">
              {data.map((m) => (
                <article key={m.id} className="list-item" style={{ alignItems: "flex-start", padding: "16px 18px" }}>
                  <Avatar name={m.sender_name} soft />
                  <div style={{ flex: 1 }}>
                    <div className="row"><h3>{m.subject}</h3><span className="spacer" /><span className="small muted nowrap">{ago(m.created_at)}</span></div>
                    <p style={{ marginTop: 4, color: "var(--ink-2)", whiteSpace: "pre-wrap" }}>{m.content}</p>
                    <div className="row small muted" style={{ marginTop: 6 }}>{m.sender_name}{canPost && <><span className="spacer" /><button className="btn ghost sm danger" onClick={() => remove(m)}>Delete</button></>}</div>
                  </div>
                </article>
              ))}
            </div>
          )}
        </div>
      </div>
    </>
  );
}
