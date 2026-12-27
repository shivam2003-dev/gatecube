"use client";
import { useEffect, useState } from "react";
import { call, num, plural, useApi, type Policy, type Rule, type System } from "@/lib/api";
import { Icon } from "@/lib/icons";

const COPYLEFT = ["GPL-*", "AGPL-*", "SSPL-*"];

function Gate() {
  const { data, reload } = useApi<Policy>("/policy"), [p, setP] = useState<Policy | null>(null), [text, setText] = useState(""), [said, setSaid] = useState("");
  useEffect(() => { if (data) { setP(data); setText(data.deny.join(", ")); } }, [data]);
  if (!p) return null;
  const save = (e: React.FormEvent) => { e.preventDefault(); call("/policy", "PUT", { scope: p.scope, days: p.days, coverage: p.coverage, strict_ai: p.strict_ai, deny: text.split(/[,\n]/).map((x) => x.trim()).filter(Boolean) }).then(() => { setSaid("Saved. Every repository was judged again."); reload(); }, (x) => setSaid(x.message)); };
  return <form className="panel form" onSubmit={save}>
    <h2>Quality gate</h2>
    <p style={{ maxWidth: "76ch" }}>Malware and secrets always block. AI findings never do, because the same code has to give the same answer every time.</p>
    <fieldset><legend>Which findings block a repository</legend>
      <label className="check"><input type="radio" name="scope" checked={p.scope === "all"} onChange={() => setP({ ...p, scope: "all" })} />Every critical finding, old or new</label>
      <label className="check"><input type="radio" name="scope" checked={p.scope === "new"} onChange={() => setP({ ...p, scope: "new" })} /><span>Only critical and high findings from the last <input className="input tiny" type="number" min={1} max={365} aria-label="Days" value={p.days} onChange={(e) => setP({ ...p, days: Number(e.target.value) })} /> days, so old debt does not stop anyone</span></label></fieldset>
    <fieldset><legend>Test coverage</legend>
      <label className="check"><input type="checkbox" checked={p.coverage !== null} onChange={(e) => setP({ ...p, coverage: e.target.checked ? 80 : null })} /><span>At least <input className="input tiny" type="number" min={1} max={100} aria-label="Percent" disabled={p.coverage === null} value={p.coverage ?? 80} onChange={(e) => setP({ ...p, coverage: Number(e.target.value) })} />% of lines covered. Repositories that send no report fail.</span></label></fieldset>
    <fieldset><legend>Code written with AI</legend>
      <label className="check"><input type="checkbox" checked={p.strict_ai} onChange={(e) => setP({ ...p, strict_ai: e.target.checked })} />A pull request whose commits name an AI tool may not add medium findings either</label></fieldset>
    <fieldset><legend>Licences you do not allow</legend>
      <div className="row"><input className="input" style={{ flex: "1 1 320px" }} aria-label="Licences, separated by commas" placeholder="For example GPL-*, AGPL-*" value={text} onChange={(e) => setText(e.target.value)} />
        <button type="button" className="btn" onClick={() => setText([...new Set([...text.split(",").map((x) => x.trim()).filter(Boolean), ...COPYLEFT])].join(", "))}>Add strong copyleft</button></div>
      <p className="small muted">A star stands for anything. A package offered under several licences is fine if one of them is allowed. Development packages do not count. {num(p.unstated)} packages do not state a licence.</p></fieldset>
    <div className="row"><button className="btn primary">Save</button><span role="status">{said}</span></div>
    {p.licences.length > 0 && <details><summary>Licences in use ({p.licences.length})</summary><div style={{ overflowX: "auto" }}><table><thead><tr><th scope="col">Licence</th><th scope="col">Packages</th><th scope="col">Repositories</th><th scope="col">Policy</th></tr></thead>
      <tbody>{p.licences.map((l) => <tr key={l.licence}><th scope="row" className="wrap">{l.licence}</th><td>{num(l.n)}</td><td>{num(l.repos)}</td><td>{l.denied ? "Not allowed" : "Allowed"}</td></tr>)}</tbody></table></div></details>}
  </form>;
}

const EMPTY = { name: "", body: "languages: [python]\nseverity: WARNING\nmessage: Use the logger instead of print, so messages reach the log.\npattern: print(...)\n", extension: "py", bad: ["print(\"started\")"], good: ["log.info(\"started\")"] };
const STATE: Record<Rule["status"], string> = { drafting: "Being written", checking: "Being tested", failed: "Fails its own examples", off: "Ready, off", on: "On" };

function Editor({ rule, done }: { rule: Rule | null; done: () => void }) {
  const [r, setR] = useState(rule ?? EMPTY), [error, setError] = useState("");
  const list = (key: "bad" | "good", name: string) => <fieldset><legend>{name}</legend>{r[key].map((x, i) => <textarea key={i} className="input code" rows={Math.min(12, x.split("\n").length + 1)} aria-label={`${name} ${i + 1}`} value={x} onChange={(e) => setR({ ...r, [key]: r[key].map((y, n) => (n === i ? e.target.value : y)) })} />)}
    <button type="button" className="link" onClick={() => setR({ ...r, [key]: [...r[key], ""] })}>Add an example</button></fieldset>;
  return <form className="form editor" onSubmit={(e) => { e.preventDefault(); const { name, body, extension } = r; call(rule ? `/rules/${rule.id}` : "/rules", rule ? "PUT" : "POST", { name, body, extension, bad: r.bad.filter((x) => x.trim()), good: r.good.filter((x) => x.trim()) }).then(done, (x) => setError(x.message)); }}>
    <div className="row"><input className="input" style={{ flex: "1 1 300px" }} required maxLength={150} aria-label="Name" placeholder="Name shown on findings" value={r.name} onChange={(e) => setR({ ...r, name: e.target.value })} />
      <label className="row">File ending <input className="input tiny" required pattern="[a-z0-9]{1,6}" value={r.extension} onChange={(e) => setR({ ...r, extension: e.target.value })} /></label></div>
    <fieldset><legend>Rule, in Semgrep format</legend><textarea className="input code" rows={12} required aria-label="Rule" value={r.body} onChange={(e) => setR({ ...r, body: e.target.value })} /></fieldset>
    <div className="cols">{list("bad", "Must be reported")}{list("good", "Must not be reported")}</div>
    {error && <p role="alert">{error}</p>}
    <div className="row"><button className="btn primary">Save and test</button><button type="button" className="btn" onClick={done}>Cancel</button></div></form>;
}

function Rules() {
  const { data, reload } = useApi<Rule[]>("/rules", 4000), { data: system } = useApi<System>("/system");
  const [wish, setWish] = useState(""), [open, setOpen] = useState<number | null>(null), [error, setError] = useState(""), [removing, setRemoving] = useState(0);
  const act = (work: Promise<unknown>) => work.then(() => { setError(""); reload(); }, (e) => setError(e.message));
  return <section className="panel"><div className="row between"><h2>Your own rules</h2><button className="btn" onClick={() => setOpen(0)}>Write a rule</button></div>
    <p style={{ maxWidth: "76ch" }}>Say what your team agreed on. AI turns it into a rule once, the rule is tested on examples, and after you switch it on it runs without AI like every other rule.</p>
    {system?.ai.ready && <form className="row" onSubmit={(e) => { e.preventDefault(); act(call("/rules/draft", "POST", { wish }).then(() => setWish(""))); }}>
      <input className="input" style={{ flex: "1 1 360px" }} required minLength={10} maxLength={2000} aria-label="What should be checked?" placeholder="Express routes must not build SQL with template strings" value={wish} onChange={(e) => setWish(e.target.value)} />
      <button className="btn primary"><Icon name="ai" size={16} />Draft the rule</button></form>}
    {error && <p role="alert">{error}</p>}
    {open === 0 && <Editor rule={null} done={() => { setOpen(null); reload(); }} />}
    {data?.length ? <ul className="plain">{data.map((r) => <li key={r.id} className="rule"><span><strong className="wrap">{r.name}</strong><span className="small muted">{STATE[r.status]}{r.status === "on" && `, ${plural(r.findings, "open finding")}`}{r.status === "failed" && `: ${r.result}`}</span></span>
      <span className="row">{(r.status === "off" || r.status === "on") && <button className={"btn" + (r.status === "off" ? " primary" : "")} onClick={() => act(call(`/rules/${r.id}/switch`, "POST", { on: r.status === "off" }))}>{r.status === "off" ? "Switch on" : "Switch off"}</button>}
        {r.body && <button className="btn" onClick={() => setOpen(open === r.id ? null : r.id)}>Edit</button>}
        <button className="btn" onClick={() => (removing === r.id ? act(call(`/rules/${r.id}`, "DELETE")) : setRemoving(r.id))}>{removing === r.id ? "Yes, delete" : "Delete"}</button></span>
      {open === r.id && <Editor rule={r} done={() => { setOpen(null); reload(); }} />}</li>)}</ul> : open === null && <p className="muted">No rules of your own yet.</p>}
  </section>;
}

export default function Page() { return <><div><h1>Policy</h1><p className="muted">What must be true before code is trusted.</p></div><Gate /><Rules /></>; }
