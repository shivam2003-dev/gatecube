"use client";
import { useRouter, useSearchParams } from "next/navigation";
import { useEffect, useRef, useState } from "react";
import { ago, call, listOf, num, plural, SEVERITIES, sum, took, useApi, type RepoDetail, type Review, type ReviewDetail, type System } from "@/lib/api";
import { SevIcon, title as cap } from "@/lib/cube";
import { Tally } from "@/lib/findings";
import { Icon } from "@/lib/icons";
import { Copy, forAgent, Report, Rich } from "@/lib/report";

const STATUS: Record<Review["status"], string> = { queued: "Waiting", running: "Running", stopping: "Stopping", done: "Finished", partial: "Finished early", failed: "Failed" };
const busy = (v: Review) => ["queued", "running", "stopping"].includes(v.status);
const KIND = { plan: "Plan", hunt: "Look for flaws", check: "Try to disprove", join: "Tidy up" };

/** The AI scan tab of one repository: start one, follow it, read the newest or an older report. */
export function AiScan({ r, changed }: { r: RepoDetail; changed: () => void }) {
  const router = useRouter(), asked = Number(useSearchParams().get("review"));
  const { data: system } = useApi<System>("/system"), { data: past, error, reload } = useApi<Review[]>(`/ai/reviews?repo=${r.id}`, 5000);
  const [asking, setAsking] = useState(false), [problem, setProblem] = useState("");
  if (!past || !system) return error ? <p role="alert">{error}</p> : null;
  const id = past.find((v) => v.id === asked)?.id ?? past[0]?.id, open = (n: number) => router.replace(`/repo/?id=${r.id}&tab=AI+scan&review=${n}`, { scroll: false });
  const start = () => call<{ id: number }>("/ai/reviews", "POST", { repo_id: r.id }).then((v) => { setAsking(false); setProblem(""); reload(); changed(); open(v.id); }, (e) => setProblem(e.message));
  const form = <section className="panel">
    <h2>{id ? "Run the AI scan again" : "Find what rules cannot see"}</h2>
    {!id && <p className="prose">A model reads the code like a security reviewer and looks for flaws such as a missing ownership check. Every suspicion has to quote real code and survive a second review that tries to disprove it.</p>}
    <p className={r.private ? "notice" : "small muted"}>{r.private ? "This repository is private. Its" : "The"} source code is sent to {system.ai.host} for {system.ai.model}, with known secrets masked. One scan costs at most ${(system.ai.limit ?? 0).toFixed(2)}.</p>
    <div className="row"><button className="btn primary" disabled={!r.connected} onClick={start}><Icon name="ai" size={17} />Send code and scan</button>{id && <button className="btn" onClick={() => setAsking(false)}>Cancel</button>}</div>
    <label className="check"><input type="checkbox" checked={r.ai} onChange={(e) => call(`/repos/${r.id}`, "PATCH", { ai: e.target.checked }).then(changed, (x) => setProblem(x.message))} />Also run it by itself after new commits</label>
    {problem && <p className="notice bad" role="alert">{problem}</p>}
  </section>;
  return <>
    {!system.ai.ready ? <p className="notice">AI scans need a model. Set OPENROUTER_KEY and AI_MODEL in the .env file, then run <code>docker compose up -d</code>.</p> : (!id || asking) && form}
    {id && <One key={id} id={id} again={system.ai.ready && !asking ? () => setAsking(true) : undefined} stopped={reload}>
      {past.length > 1 && <select className="input" aria-label="Scan" value={id} onChange={(e) => open(Number(e.target.value))}>{past.map((v, i) => <option key={v.id} value={v.id}>{i ? `Scan from ${ago(v.finished_at ?? v.created_at)}` : "Newest scan"}</option>)}</select>}</One>}
  </>;
}

/** The short version on the Summary tab. */
export function AiSummary({ r, open }: { r: RepoDetail; open: () => void }) {
  const v = r.review;
  return <section className="panel"><div className="row between"><h2>AI scan</h2><button className="btn" onClick={open}>{v ? "Open the report" : "Start an AI scan"}</button></div>
    {!v ? <p className="muted">Reads the code like a security reviewer and finds flaws that rules cannot describe, such as a missing ownership check.</p>
      : busy(v) ? <p className="muted">Running, {v.finished} of {v.total || 1} steps done.</p>
      : <div className="row"><Tally counts={listOf(v.counts)} /><span className="muted">{sum(listOf(v.counts)) ? "" : v.status === "done" ? "Nothing open. " : "Not finished, nothing found so far. "}Scanned {ago(v.finished_at)}</span></div>}
  </section>;
}

function One({ id, again, stopped, children }: { id: number; again?: () => void; stopped: () => void; children?: React.ReactNode }) {
  const router = useRouter(), params = useSearchParams();
  const [live, setLive] = useState(true), [tab, setTab] = useState<"found" | "out" | "steps" | null>(null);
  const { data: v, error, reload } = useApi<ReviewDetail>(`/ai/reviews/${id}`, live ? 2500 : 30000);
  const [q, setQ] = useState(""), [state, setState] = useState<"open" | "all">("open");
  const pick = Number(params.get("finding")), list = useRef<HTMLDivElement>(null);
  useEffect(() => { if (v) setLive(busy(v)); }, [v]);
  if (!v) return <p role="alert">{error}</p>;
  const at = tab ?? (busy(v) ? "steps" : "found");
  const shown = v.findings.filter((f) => (state === "all" || f.status === "open") && `${f.title} ${f.file} ${f.meta.cwe}`.toLowerCase().includes(q.toLowerCase()));
  const chosen = shown.find((f) => f.id === pick) ?? shown[0], open = v.findings.filter((f) => f.status === "open");
  const go = (n: number) => router.replace(`/repo/?id=${v.repo_id}&tab=AI+scan&review=${id}&finding=${n}`, { scroll: false });
  return <>
    <div className="row between"><div><h2>{STATUS[v.status]}{v.finished_at && ` ${ago(v.finished_at)}`}</h2>
      <p className="muted">{[v.model.split("/").pop(), took(v.started_at, v.finished_at), `$${v.cost.toFixed(2)}`, v.sha && `commit ${v.sha.slice(0, 7)}`].filter(Boolean).join(", ")}</p></div>
      <div className="row">{children}{busy(v) ? <button className="btn" disabled={v.status === "stopping"} onClick={() => call(`/ai/reviews/${id}/stop`, "POST").then(() => { stopped(); reload(); })}>{v.status === "stopping" ? "Stopping" : "Stop"}</button>
        : again && <button className="btn" onClick={again}><Icon name="play" size={16} />Run again</button>}
        {open.length > 0 && <Copy primary text={() => forAgent(open)}>{`Copy ${open.length} for agent`}</Copy>}</div></div>
    {v.error && <p className={"notice" + (v.status === "failed" ? " bad" : "")}>{v.status === "failed" ? "The scan failed: " : "Not everything was checked: "}{v.error}</p>}
    {v.summary && <details className="panel about-code"><summary>What the model understood about this program</summary><Rich>{v.summary}</Rich></details>}
    <div className="segments" role="group" aria-label="AI scan">{([["found", "Findings", v.findings.length], ["out", "Ruled out", v.rejected.length], ["steps", "Progress", `${v.finished}/${v.total}`]] as const).map(([k, name, n]) => <button key={k} aria-pressed={at === k} onClick={() => setTab(k)}>{name} <span className="muted">{n}</span></button>)}</div>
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
