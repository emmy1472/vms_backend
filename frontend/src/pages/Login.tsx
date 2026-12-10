import { FormEvent, useState } from "react";
import { Link } from "react-router";
import { login } from "../lib/api";
import { Field } from "../components/ui";

const DEMOS = [
  { username: "demo.admin", label: "Admin", who: "Halima · runs VMS" },
  { username: "demo.employee", label: "Employee", who: "Chinedu · hosts guests" },
  { username: "demo.security", label: "Security", who: "Musa · works the gate" },
];
const DEMO_PASSWORD = "netco-demo";

export default function Login() {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState<string | null>(null);

  async function go(u: string, p: string, key: string) {
    setBusy(key); setError("");
    try { await login(u, p); } catch (e) { setError((e as Error).message); setBusy(null); }
  }
  const submit = (e: FormEvent) => { e.preventDefault(); go(username.trim(), password, "form"); };

  return (
    <div className="auth">
      <section className="auth-art">
        <div className="stripe" />
        <div className="brand"><img src="/logo.png" alt="" /><div><b>NETCO</b><span>Visitor Management System</span></div></div>
        <h1>Every visitor <em>expected</em>, every exit <em>accounted for.</em></h1>
        <p>Staff invite guests ahead of time. Guests get a QR pass. Security scans it at the gate, and everyone on site is visible in real time.</p>
        <div className="flow">
          <div><span>1</span>Employee invites</div>
          <div><span>2</span>Guest gets a QR pass</div>
          <div><span>3</span>Gate scans in and out</div>
        </div>
        <footer>Built by Team techPeeps for NETCO. Portfolio deployment by Emmanuel Akinmolayan.</footer>
      </section>
      <section className="auth-form">
        <div className="box">
          <h2>Sign in</h2>
          <p className="muted" style={{ marginBottom: 22 }}>Use your staff account, or explore with a demo role.</p>
          <div className="demo-pick" role="group" aria-label="Demo accounts">
            {DEMOS.map((d) => (
              <button key={d.username} type="button" disabled={!!busy} onClick={() => go(d.username, DEMO_PASSWORD, d.username)}>
                <b>{busy === d.username ? "Signing in…" : d.label}</b><span>{d.who}</span>
              </button>
            ))}
          </div>
          <div className="divider">or with your account</div>
          <form className="stack" onSubmit={submit}>
            {error && <div className="alert error" role="alert">{error}</div>}
            <Field label="Username"><input className="input" autoComplete="username" required value={username} onChange={(e) => setUsername(e.target.value)} /></Field>
            <Field label="Password"><input className="input" type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} /></Field>
            <div className="row"><span className="spacer" /><Link to="/forgot-password" className="small">Forgot password?</Link></div>
            <button className="btn primary lg block" disabled={!!busy}>{busy === "form" ? "Signing in…" : "Sign in"}</button>
          </form>
        </div>
      </section>
    </div>
  );
}
