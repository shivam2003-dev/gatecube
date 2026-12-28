"use client";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, useEffect, useState } from "react";
import { ago, call, num, plural, STEPS, useApi, type OpenPull, type Overview, type Pull, type PullDetail } from "@/lib/api";
import { Sev } from "@/lib/cube";
import { Icon } from "@/lib/icons";
import { Rich } from "@/lib/report";

const GATE = { passed: "Passes", failed: "Does not pass", unknown: "Not decided" }, RISK = { low: "Low risk", medium: "Medium risk", high: "High risk" };
const INTENT = { matches: "Does what it says", partly: "Does only part of what it says", differs: "Does something else than it says", unclear: "The description says too little" };
const working = (p: { status: string }) => p.status === "queued" || p.status === "running";

function Verdict({ p }: { p: { status: Pull["status"]; gate?: Pull["gate"] } }) {
  if (working(p)) return <span className="muted">{p.status === "queued" ? "Waiting" : "Checking"}</span>;
  const g = p.status === "failed" ? "unknown" : p.gate ?? "unknown";
  return <span className={`verdict ${g}`}><Icon name={g === "passed" ? "check" : g === "failed" ? "cross" : "warn"} size={16} />{GATE[g]}</span>;
}

function Choose() {
  const router = useRouter(), { data } = useApi<Overview>("/overview"), [repo, setRepo] = useState(0);
  const { data: open, error } = useApi<OpenPull[]>(repo ? `/pulls/open/${repo}` : null), [problem, setProblem] = useState("");
  const name = data?.repos.find((r) => r.id === repo)?.full_name;
  return <section className="panel"><h2>Check a pull request</h2>
    <select className="input" aria-label="Repository" value={repo || ""} onChange={(e) => setRepo(Number(e.target.value))}><option value="">Choose a repository</option>{data?.repos.map((r) => <option key={r.id} value={r.id}>{r.full_name}</option>)}</select>
    {repo > 0 && (error ? <p role="alert">{error}</p> : !open ? <p className="muted">Asking GitHub.</p> : !open.length ? <p className="muted">No open pull requests.</p>
      : <ul className="plain">{open.map((p) => <li key={p.number}><span><span className="wrap">{p.title}</span><span className="small muted">#{p.number} by {p.author}{p.draft && ", draft"}</span></span>
        <button className="btn" onClick={() => call<{ id: number }>("/pulls", "POST", { repo: name, number: p.number }).then((r) => router.push(`/pulls/?id=${r.id}`), (e) => setProblem(e.message))}>Check</button></li>)}</ul>)}
    {problem && <p role="alert">{problem}</p>}
  </section>;
}

function All() {
  const { data } = useApi<Pull[]>("/pulls", 5000);
  return <>
    <div><h1>Pull requests</h1><p className="muted">Both sides are scanned, and only what the change adds counts. Old problems never block a new change.</p></div>
    {!!data?.length && <div className="sheet scans pulls">{data.map((p) => <Link key={p.id} href={`/pulls/?id=${p.id}`}>
      <span><strong className="wrap">{p.title}</strong><span className="small muted">{p.full_name} #{p.number} by {p.author}</span></span>
      <span className="row"><Verdict p={p} />{!!p.added && <span className="small muted">{plural(p.added, "finding")} added</span>}</span>
      <span className="small muted">{[p.risk && RISK[p.risk], p.assisted && "AI-assisted", ago(p.finished_at)].filter(Boolean).join(", ")}</span><Icon name="chevron" size={16} /></Link>)}</div>}
    <Choose />
    <p className="small muted">With GitHub connected, open pull requests are checked by themselves. Your build can read the result and stop the merge. See Policy for what the gate asks.</p>
  </>;
}

function One({ id }: { id: number }) {
  const [live, setLive] = useState(true), { data: p, error, reload } = useApi<PullDetail>(`/pulls/${id}`, live ? 3000 : 0), [problem, setProblem] = useState("");
  useEffect(() => { if (p) setLive(working(p)); }, [p]);
  if (!p) return <p role="alert">{error}</p>;
  const r = p.result;
  return <>
    <div className="row between"><div><Link href="/pulls/" className="small">Pull requests</Link><h1 className="wrap">{p.title}</h1>
      <p className="muted"><a href={`https://github.com/${p.full_name}/pull/${p.number}`} target="_blank" rel="noreferrer">{p.full_name} #{p.number}</a> by {p.author}, into {p.base_ref}, commit {p.head_sha.slice(0, 7)}</p></div>
      <button className="btn" disabled={working(p)} onClick={() => call("/pulls", "POST", { repo: p.full_name, number: p.number }).then(() => { setLive(true); reload(); }, (e) => setProblem(e.message))}><Icon name="play" size={16} />Check again</button></div>
    {problem && <p className="notice bad" role="alert">{problem}</p>}
    {p.status === "failed" && <p className="notice bad">The check failed: {p.error}</p>}
    {working(p) && <p className="panel">Scanning both sides of the change. This usually takes a few minutes.</p>}
    {r.conditions && r.risk && <>
      <div className="cols">
        <section className="panel"><h2><Verdict p={{ status: "done", gate: r.gate }} /></h2>
          <ul className="checks">{r.conditions.map((c) => <li key={c.name}><Icon name={c.found ? "cross" : "check"} size={16} />{c.name}{c.found > 0 && <strong>{num(c.found)}</strong>}</li>)}</ul>
          {!!r.failed_steps?.length && <p className="notice">These checks did not run: {r.failed_steps.map((s) => STEPS[s] ?? s).join(", ")}.</p>}
          <p className="small muted">{plural(r.commits ?? 0, "commit")}, {plural(r.files ?? 0, "file")}. {num(r.fixed ?? 0)} old findings go away.</p></section>
        <section className="panel"><h2>{RISK[r.risk.level]}</h2>
          <ul className="checks">{r.risk.reasons.map((x) => <li key={x}><Icon name={r.risk!.level === "low" ? "dash" : "warn"} size={16} /><span className="wrap">{x}</span></li>)}
            {!!r.source_files && !r.test_files && <li><Icon name="warn" size={16} />{plural(r.source_files, "source file")} changed and no test changed</li>}
            {r.contract_breaks?.map((x) => <li key={x}><Icon name="warn" size={16} /><span className="wrap">Breaks the API: {x}</span></li>)}</ul>
          {r.ai_evidence?.length ? <details><summary>AI helped to write this</summary><ul className="small">{r.ai_evidence.map((x) => <li key={x} className="wrap">{x}</li>)}</ul></details> : <p className="small muted">The commits do not say that AI helped. That is not proof.</p>}</section>
      </div>
      {r.intent && <section className="panel"><h2>{INTENT[r.intent.verdict]}</h2><Rich>{r.intent.summary}</Rich>
        {([["Not in the change", r.intent.missing], ["Not mentioned by the author", r.intent.extra], ["Read these first", r.intent.look_at]] as const).map(([name, list]) => list.length > 0 && <div key={name}><h3>{name}</h3><ul>{list.map((x) => <li key={x}><Rich>{x}</Rich></li>)}</ul></div>)}
        <p className="small muted">Read by AI, as advice. It does not affect the gate.{r.intent.cut && " The change was too large to read completely."}</p></section>}
      <section className="panel"><h2>{r.added ? `Adds ${plural(r.added, "finding")}` : "Adds no findings"}</h2>
        <div>{[...Map.groupBy(r.findings ?? [], (f) => f.title + f.severity).values()].map(([f, ...more]) => <details key={f.title + f.severity} className="added"><summary><Sev level={f.severity} /><span><strong>{f.title}</strong><span className="small muted wrap">{f.file}{f.line && `:${f.line}`}{more.length > 0 && ` and ${plural(more.length, "more place")}`}</span></span></summary>
          <div className="pad"><Rich>{f.description}</Rich>{more.length > 0 && <p className="small wrap">Also in {more.map((x) => x.file + (x.line ? `:${x.line}` : "")).join(", ")}</p>}{f.snippet && <pre className="snippet code" tabIndex={0} aria-label={`Code in ${f.file}`}>{f.snippet.lines.map((l, n) => <div key={n} className={f.snippet!.start + n === f.line ? "hit" : ""}><span>{f.snippet!.start + n}</span><span>{l || " "}</span></div>)}</pre>}</div></details>)}</div></section>
      {!!r.packages?.length && <section className="panel"><h2>Adds {plural(r.packages.length, "package")}</h2><div style={{ overflowX: "auto" }}><table><thead><tr><th scope="col">Package</th><th scope="col">Version</th><th scope="col">How</th><th scope="col">Licence</th></tr></thead>
        <tbody>{r.packages.map((x) => <tr key={x.ecosystem + x.name + x.version}><th scope="row" className="wrap">{x.name}</th><td>{x.version}</td><td>{x.scope === "direct" ? "Direct" : x.scope === "transitive" ? "Through another package" : "Unknown"}</td><td className="wrap">{x.licences.join(", ") || "Not stated"}</td></tr>)}</tbody></table></div></section>}
    </>}
  </>;
}

function Inner() { const id = Number(useSearchParams().get("id")); return id ? <One key={id} id={id} /> : <All />; }
export default function Page() { return <Suspense><Inner /></Suspense>; }
