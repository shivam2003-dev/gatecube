"use client";
import Link from "next/link";
import { useState } from "react";
import { ago, call, num, plural, useApi, type System } from "@/lib/api";
import { Copy } from "@/lib/report";

const DATABASES: Record<string, string> = {
  vulnerabilities: "Known vulnerabilities (Grype)", malicious_packages: "Malicious packages (OpenSSF, through OSV)",
  malware_signatures: "Malware signatures (ClamAV)", update: "Download" };

export default function Page() {
  const { data, error, reload } = useApi<System>("/system", 5000);
  const [org, setOrg] = useState("");
  const [name, setName] = useState("");
  const [message, setMessage] = useState<{ text: string; id?: number } | null>(null);
  const [confirming, setConfirming] = useState(false);
  const attempt = async (work: () => Promise<{ text: string; id?: number } | void>) => {
    try { setMessage((await work()) ?? null); reload(); } catch (e) { setMessage({ text: (e as Error).message }); }
  };
  const connect = () => attempt(async () => {
    const { manifest, state } = await call<{ manifest: string; state: string }>("/github/manifest", "POST");
    const form = document.createElement("form");
    form.method = "post";
    form.action = `https://github.com/${org.trim() ? `organizations/${encodeURIComponent(org.trim())}/` : ""}settings/apps/new?state=${encodeURIComponent(state)}`;
    const field = Object.assign(document.createElement("input"), { type: "hidden", name: "manifest", value: manifest });
    form.append(field);
    document.body.append(form);
    form.submit();
  });
  if (!data) return error ? <p role="alert">{error}</p> : null;
  return (
    <>
      <h1>Settings</h1>
      {message && <p className="notice" role="status">{message.text} {message.id && <Link href={`/repo/?id=${message.id}`}>View repository</Link>}</p>}
      <section className="panel">
        <h2>GitHub</h2>
        {data.github ? (
          <>
            <p>Connected through the app <a href={data.github.url} target="_blank" rel="noreferrer">{data.github.name}</a>, owned by {data.github.owner}. {data.github_sync
              ? `It can read ${num(data.github_sync.repos)} repositories. Last checked ${ago(data.github_sync.at)}.` : "Checking which repositories it can read."}</p>
            {data.github_error && <p className="notice bad" role="alert">The last check failed: {data.github_error.detail}</p>}
            <div className="row">
              <a className="btn primary" href={`https://github.com/apps/${data.github.slug}/installations/new`}>Choose repositories</a>
              <button className="btn" onClick={() => attempt(async () => { await call("/github/sync", "POST"); return { text: "Checking GitHub for changes." }; })}>Check now</button>
              {confirming ? <>
                <button className="btn" onClick={() => attempt(async () => { await call("/github/disconnect", "POST"); setConfirming(false); return { text: "Disconnected. Delete the app on GitHub to remove its access completely." }; })}>Yes, disconnect</button>
                <button className="btn" onClick={() => setConfirming(false)}>Cancel</button></>
                : <button className="btn" onClick={() => setConfirming(true)}>Disconnect</button>}
            </div>
          </>
        ) : (
          <>
            <p style={{ maxWidth: "70ch" }}>GitHub will ask you to create an app that belongs to you, then to choose which repositories it can read. The app can read code and cannot change anything.</p>
            <label htmlFor="org">Organization name <span className="muted">(leave empty for your personal account)</span></label>
            <div className="row">
              <input id="org" className="input" value={org} onChange={(e) => setOrg(e.target.value)} autoComplete="off" />
              <button className="btn primary" onClick={connect}>Connect GitHub</button>
            </div>
          </>
        )}
      </section>
      <section className="panel">
        <h2>Public repository</h2>
        <p>Scan any public repository on github.com without connecting an account.</p>
        <form className="row" onSubmit={(e) => { e.preventDefault(); attempt(async () => { const { id } = await call<{ id: number }>("/repos", "POST", { name }); setName(""); return { text: "Repository added.", id }; }); }}>
          <label className="sr" htmlFor="name">Repository</label>
          <input id="name" className="input" style={{ flex: "0 1 320px" }} required placeholder="owner/repository" value={name} onChange={(e) => setName(e.target.value)} />
          <button className="btn">Add repository</button>
        </form>
      </section>
      <section className="panel">
        <h2>AI scans</h2>
        {data.ai.ready ? <p>Uses {data.ai.model} through {data.ai.host}. One scan costs at most ${data.ai.limit}. The last 30 days cost ${data.ai.spent.toFixed(2)} for {plural(data.ai.calls, "request")}. Start one on the AI scan tab of a repository.</p>
          : <p style={{ maxWidth: "70ch" }}>Not set up. Put OPENROUTER_KEY and AI_MODEL in the .env file, then run <code>docker compose up -d</code>. For a model on your own machine, set AI_BASE_URL too.</p>}
      </section>
      <Tokens />
      <section className="panel">
        <div className="row between"><h2>Security databases</h2>
          <button className="btn" onClick={() => attempt(async () => { await call("/system/update-databases", "POST"); return { text: "The databases will update after the current scan. This takes a few minutes." }; })}>Update now</button></div>
        <div style={{ overflowX: "auto" }}>{data.databases ? <table>
          <thead><tr><th scope="col">Database</th><th scope="col">Last updated</th><th scope="col">Details</th></tr></thead>
          <tbody>{Object.entries(data.databases).map(([k, d]) => (
            <tr key={k}><th scope="row">{DATABASES[k] ?? k}</th><td>{ago(d.good)}</td><td className="wrap small">{d.ok ? d.detail : `Update failed: ${d.detail}`}</td></tr>))}
          </tbody></table> : <p className="pad">The first download is running. Scans start when it finishes.</p>}
        </div>
      </section>
    </>
  );
}

type Token = { id: number; name: string; write: boolean; created_at: string; used_at: string | null };

function Tokens() {
  const { data, reload } = useApi<Token[]>("/tokens");
  const [name, setName] = useState(""), [write, setWrite] = useState(false), [fresh, setFresh] = useState(""), [error, setError] = useState("");
  const [removing, setRemoving] = useState(0);
  const here = typeof location === "undefined" ? "" : location.origin;
  const setup = `claude mcp add --transport http gatecube ${here}/api/mcp --header "Authorization: Bearer ${fresh || "TOKEN"}"`;
  return <section className="panel">
    <h2>Coding agents and builds</h2>
    <p style={{ maxWidth: "76ch" }}>Coding agents connect over MCP and can check a package before adding it, read findings and see the gate. Builds use the same tokens to read the gate and to send coverage.</p>
    <form className="row" onSubmit={(e) => { e.preventDefault(); call<{ token: string }>("/tokens", "POST", { name, write }).then((t) => { setFresh(t.token); setName(""); reload(); }, (x) => setError(x.message)); }}>
      <input className="input" required maxLength={100} aria-label="Name of the token" placeholder="Name, for example build server" value={name} onChange={(e) => setName(e.target.value)} style={{ flex: "0 1 300px" }} />
      <label className="check"><input type="checkbox" checked={write} onChange={(e) => setWrite(e.target.checked)} />May start scans and send reports</label>
      <button className="btn">Create token</button></form>
    {error && <p role="alert">{error}</p>}
    {fresh && <div className="notice"><p>Copy this token now. It is not shown again.</p><p><code className="wrap">{fresh}</code></p><div className="row"><Copy text={() => fresh}>Copy token</Copy><Copy text={() => setup}>Copy command for Claude Code</Copy></div></div>}
    {!!data?.length && <div style={{ overflowX: "auto" }}><table><thead><tr><th scope="col">Token</th><th scope="col">Access</th><th scope="col">Last used</th><th /></tr></thead><tbody>{data.map((t) => <tr key={t.id}><th scope="row">{t.name}</th><td>{t.write ? "Read, start scans, send reports" : "Read"}</td><td>{t.used_at ? ago(t.used_at) : "Never"}</td>
      <td className="n">{removing === t.id ? <button className="btn" onClick={() => call(`/tokens/${t.id}`, "DELETE").then(reload)}>Yes, remove</button> : <button className="btn" onClick={() => setRemoving(t.id)}>Remove</button>}</td></tr>)}</tbody></table></div>}
  </section>;
}
