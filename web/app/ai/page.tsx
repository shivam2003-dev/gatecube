"use client";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, useEffect, useRef, useState } from "react";
import { ago, call, listOf, num, plural, SEVERITIES, sum, took, useApi, type Overview, type Review, type ReviewDetail, type System } from "@/lib/api";
import { SevIcon, title as cap } from "@/lib/cube";
import { Tally } from "@/lib/findings";
import { Icon } from "@/lib/icons";
import { Copy, forAgent, Report, Rich } from "@/lib/report";

const STATUS: Record<Review["status"], string> = { queued: "Waiting", running: "Running", stopping: "Stopping", done: "Finished", partial: "Finished early", failed: "Failed" };
const busy = (v: Review) => ["queued", "running", "stopping"].includes(v.status);
const KIND = { plan: "Plan", hunt: "Look for flaws", check: "Try to disprove", join: "Tidy up" };

function Start({ system, first, done }: { system: System; first: number; done: (id: number) => void }) {
  const { data } = useApi<Overview>("/overview");
  const [repo, setRepo] = useState(first), [error, setError] = useState("");
  const chosen = data?.repos.find((r) => r.id === repo);
  return <form className="panel" onSubmit={(e) => { e.preventDefault(); call<{ id: number }>("/ai/reviews", "POST", { repo_id: repo }).then((r) => done(r.id), (x) => setError(x.message)); }}>
    <h2>New AI scan</h2>
    <div className="row"><select className="input" style={{ flex: "1 1 260px" }} required aria-label="Repository" value={repo || ""} onChange={(e) => setRepo(Number(e.target.value))}><option value="">Choose a repository</option>{data?.repos.map((r) => <option key={r.id} value={r.id}>{r.full_name}{r.private ? " (private)" : ""}</option>)}</select>
      <button className="btn primary" disabled={!repo}><Icon name="ai" size={17} />Send code and scan</button></div>
    <p className={chosen?.private ? "notice" : "small muted"}>{chosen?.private ? "This repository is private. Its" : "The"} source code is sent to {system.ai.host} for {system.ai.model}, with known secrets masked. One scan costs at most ${(system.ai.limit ?? 0).toFixed(2)}.</p>
    {chosen && <label className="check"><input type="checkbox" checked={chosen.ai} onChange={(e) => { const ai = e.target.checked; call(`/repos/${chosen.id}`, "PATCH", { ai }).then(() => location.reload(), (x) => setError(x.message)); }} />Also scan this repository by itself after new commits</label>}
    {error && <p className="notice bad" role="alert">{error}</p>}
  </form>;
}

function All() {
  const router = useRouter(), asked = Number(useSearchParams().get("repo"));
  const { data: system } = useApi<System>("/system"), { data, error } = useApi<Review[]>("/ai/reviews", 4000);
  if (!data || !system) return error ? <p role="alert">{error}</p> : null;
  return <>
    <div><h1>AI scans</h1><p className="muted">A model reads the code like a security reviewer. Every suspicion has to quote real code and survive a second review that tries to disprove it.</p></div>
    {system.ai.ready ? <Start system={system} first={asked} done={(id) => router.push(`/ai/?id=${id}`)} />
      : <p className="notice">Set OPENROUTER_KEY and AI_MODEL in the .env file, then run <code>docker compose up -d</code>.</p>}
    {data.length > 0 ? <div className="sheet scans">{data.map((v) => <Link key={v.id} href={`/ai/?id=${v.id}`}>
      <span><strong className="wrap">{v.full_name}</strong><span className="small muted">Scan {v.id}, {v.model.split("/").pop()}</span></span>
      <span>{busy(v) ? <><span className="small">{STATUS[v.status]}{v.total > 0 && `, ${v.finished} of ${v.total} steps`}</span><span className="meter" style={{ marginTop: 6, display: "block" }}><i style={{ width: `${v.total ? (100 * v.finished) / v.total : 3}%` }} /></span></>
        : sum(listOf(v.counts)) ? <Tally counts={listOf(v.counts)} /> : <span className="muted">{v.status === "failed" ? "Failed" : v.status === "partial" ? "Not finished, nothing found so far" : "Nothing open"}</span>}</span>
      <span className="small muted">{busy(v) ? took(v.started_at, null) : `${ago(v.finished_at)}, $${v.cost.toFixed(2)}`}</span><Icon name="chevron" size={16} /></Link>)}</div>
      : <p className="panel">No AI scans yet. Choose a repository above to start the first one.</p>}
  </>;
}

function One({ id }: { id: number }) {
  const router = useRouter(), params = useSearchParams();
  const [live, setLive] = useState(true), [tab, setTab] = useState<"found" | "out" | "steps" | null>(null);
  const { data: v, error, reload } = useApi<ReviewDetail>(`/ai/reviews/${id}`, live ? 2500 : 30000);
  const [q, setQ] = useState(""), [state, setState] = useState<"open" | "all">("open"), [problem, setProblem] = useState("");
  const pick = Number(params.get("finding")), list = useRef<HTMLDivElement>(null);
  useEffect(() => { if (v) setLive(busy(v)); }, [v]);
  if (!v) return <p role="alert">{error}</p>;
  const at = tab ?? (busy(v) ? "steps" : "found");
  const shown = v.findings.filter((f) => (state === "all" || f.status === "open") && `${f.title} ${f.file} ${f.meta.cwe}`.toLowerCase().includes(q.toLowerCase()));
  const chosen = shown.find((f) => f.id === pick) ?? shown[0], open = v.findings.filter((f) => f.status === "open");
  const go = (n: number) => router.replace(`/ai/?id=${id}&finding=${n}`, { scroll: false });
  const again = () => call<{ id: number }>("/ai/reviews", "POST", { repo_id: v.repo_id }).then((r) => router.push(`/ai/?id=${r.id}`), (e) => setProblem(e.message));
  return <>
    <div className="row between"><div><Link href="/ai/" className="small">AI scans</Link><h1 className="wrap">{v.full_name}</h1>
      <p className="muted">{[STATUS[v.status], v.model.split("/").pop(), took(v.started_at, v.finished_at), v.finished_at && ago(v.finished_at), `$${v.cost.toFixed(2)}`, v.sha && `commit ${v.sha.slice(0, 7)}`].filter(Boolean).join(", ")}</p></div>
      <div className="row">{busy(v) ? <button className="btn" disabled={v.status === "stopping"} onClick={() => call(`/ai/reviews/${id}/stop`, "POST").then(() => (v.status === "queued" ? router.push("/ai/") : reload()))}>{v.status === "stopping" ? "Stopping" : "Stop"}</button>
        : <button className="btn" onClick={again}><Icon name="play" size={16} />Run again</button>}
        {open.length > 0 && <Copy primary text={() => forAgent(open)}>{`Copy ${open.length} for agent`}</Copy>}</div></div>
    {problem && <p className="notice bad" role="alert">{problem}</p>}
    {v.error && <p className={"notice" + (v.status === "failed" ? " bad" : "")}>{v.status === "failed" ? "The scan failed: " : "Not everything was checked: "}{v.error}</p>}
    {v.summary && <details className="panel about-code"><summary>What the model understood about this program</summary><Rich>{v.summary}</Rich></details>}
    <div className="tabs" role="tablist">{([["found", "Findings", v.findings.length], ["out", "Ruled out", v.rejected.length], ["steps", "Progress", `${v.finished}/${v.total}`]] as const).map(([k, name, n]) => <button key={k} role="tab" aria-selected={at === k} onClick={() => setTab(k)}>{name} <span className="muted">{n}</span></button>)}</div>
    {at === "steps" && <ol className="sheet steps">{v.steps.map((s, i) => <li key={i} data-status={s.status}><Icon name={s.status === "done" ? "check" : s.status === "failed" ? "cross" : s.status === "running" ? "play" : "dash"} size={17} />
      <span><span className="wrap">{s.title.replace(/^Try to disprove: /, "")}</span><span className="small muted">{KIND[s.kind]}{s.detail && `. ${s.detail}`}</span></span></li>)}{!v.steps.length && <li><span /><span className="muted">{v.status === "queued" ? "Waiting for its turn." : "Fetching the code and masking secrets."}</span></li>}</ol>}
    {at === "out" && (v.rejected.length ? <div className="sheet steps">{v.rejected.map((r, i) => <div key={i}><Icon name="cross" size={17} /><span><strong className="wrap">{r.title}</strong><span className="small muted wrap">{r.file}:{r.line}, {r.cwe}</span><Rich>{r.reason}</Rich></span></div>)}</div>
      : <p className="panel">{busy(v) ? "Suspicions that do not hold will be listed here with the reason." : "Every suspicion held."}</p>)}
    {at === "found" && (!v.findings.length ? <p className="panel">{busy(v) ? "Findings appear when the second review is done. Follow the work under Progress." : "Nothing survived the second review. That does not prove the code is safe."}</p> : <div className="split">
      <div className="picker">
        <label className="field"><Icon name="search" size={17} /><span className="sr">Search this scan</span><input type="search" placeholder="Find in this scan" value={q} onChange={(e) => setQ(e.target.value)} /></label>
        <div className="segments" role="group" aria-label="Status"><button aria-pressed={state === "open"} onClick={() => setState("open")}>Open {open.length}</button><button aria-pressed={state === "all"} onClick={() => setState("all")}>All {v.findings.length}</button></div>
        <div ref={list} onKeyDown={(e) => {
          if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
          e.preventDefault(); const n = shown.findIndex((f) => f.id === chosen?.id) + (e.key === "ArrowDown" ? 1 : -1);
          if (shown[n]) { go(shown[n].id); list.current?.querySelector<HTMLElement>(`[data-id="${shown[n].id}"]`)?.focus(); }
        }}>{SEVERITIES.map((s) => { const some = shown.filter((f) => f.severity === s); return some.length > 0 && <section key={s} aria-label={cap(s)}><h3><SevIcon level={s} />{cap(s)}<span className="muted">{some.length}</span></h3>
          {some.map((f) => <button key={f.id} data-id={f.id} aria-current={chosen?.id === f.id} data-status={f.status} onClick={() => { go(f.id); if (innerWidth < 1000) document.querySelector(".report")?.scrollIntoView({ behavior: "smooth" }); }}><span>{f.title}</span><span className="small muted">{f.file}{f.line && `:${f.line}`}</span></button>)}</section>; })}
          {!shown.length && <p className="muted pad">Nothing matches.</p>}</div>
      </div>
      {chosen && <div className="panel"><Report key={chosen.id} f={chosen} heading changed={reload} /></div>}
    </div>)}
    <p className="small muted">{num(v.calls)} requests and {num(v.tokens)} tokens. {v.numbers.claims != null && `${plural(v.numbers.claims, "suspicion")}, ${num(v.numbers.checked)} checked again, ${num(v.numbers.kept)} kept.`}</p>
  </>;
}

function Inner() { const id = Number(useSearchParams().get("id")); return id ? <One key={id} id={id} /> : <All />; }
export default function Page() { return <Suspense><Inner /></Suspense>; }
