import { FormEvent, useState } from "react";
import { Link, useNavigate } from "react-router";
import { api } from "../lib/api";
import { Field } from "../components/ui";

export default function ForgotPassword() {
  const nav = useNavigate();
  const [step, setStep] = useState<"email" | "code" | "done">("email");
  const [email, setEmail] = useState("");
  const [otp, setOtp] = useState("");
  const [pw, setPw] = useState("");
  const [msg, setMsg] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function run(fn: () => Promise<void>) {
    setBusy(true); setError("");
    try { await fn(); } catch (e) { setError((e as Error).message); } finally { setBusy(false); }
  }
  const sendCode = (e: FormEvent) => { e.preventDefault(); run(async () => { const r = await api("auth/forgot-password/", { body: { email }, auth: false }); setMsg(r.detail); setStep("code"); }); };
  const reset = (e: FormEvent) => { e.preventDefault(); run(async () => { await api("auth/reset-password/", { body: { email, otp, new_password: pw }, auth: false }); setStep("done"); }); };

  return (
    <div className="pass-page">
      <div className="card" style={{ width: "min(420px,100%)", padding: 28 }}>
        <div className="row" style={{ marginBottom: 22, gap: 12 }}><img src="/logo.png" alt="" width={52} /><b style={{ fontSize: 22, fontWeight: 800, letterSpacing: ".02em" }}>NETCO VMS</b></div>
        {step === "done" ? (
          <div className="stack">
            <h2>Password reset</h2><p className="muted">You can sign in with your new password now.</p>
            <button className="btn primary block" onClick={() => nav("/login")}>Go to sign in</button>
          </div>
        ) : step === "email" ? (
          <form className="stack" onSubmit={sendCode}>
            <h2>Reset your password</h2>
            <p className="muted">Enter the email on your staff account and we'll send you a 6-digit code.</p>
            {error && <div className="alert error">{error}</div>}
            <Field label="Email"><input className="input" type="email" required autoComplete="email" value={email} onChange={(e) => setEmail(e.target.value)} /></Field>
            <button className="btn primary block" disabled={busy}>{busy ? "Sending…" : "Send code"}</button>
            <Link to="/login" className="small">Back to sign in</Link>
          </form>
        ) : (
          <form className="stack" onSubmit={reset}>
            <h2>Enter your code</h2>
            <div className="alert info">{msg} The code expires in 10 minutes.</div>
            {error && <div className="alert error">{error}</div>}
            <Field label="6-digit code"><input className="input code" inputMode="numeric" pattern="\d{6}" maxLength={6} required value={otp} onChange={(e) => setOtp(e.target.value.replace(/\D/g, ""))} /></Field>
            <Field label="New password" hint="At least 8 characters."><input className="input" type="password" minLength={8} required autoComplete="new-password" value={pw} onChange={(e) => setPw(e.target.value)} /></Field>
            <button className="btn primary block" disabled={busy}>{busy ? "Saving…" : "Reset password"}</button>
            <button type="button" className="btn ghost block" onClick={() => setStep("email")}>Use a different email</button>
          </form>
        )}
      </div>
    </div>
  );
}
