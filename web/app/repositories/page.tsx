"use client";
import Link from "next/link";
import { useState } from "react";
import { ago, call, num, plural, SEVERITIES, useApi, type Overview, type Repo } from "@/lib/api";
import { Cube, gateText, isActive, Track } from "@/lib/cube";

const SORTS = { worst: "Worst first", name: "Name", recent: "Last scanned" } as const;
const weight = (r: Repo) => (r.counts.critical ?? 0) * 1e6 + (r.counts.high ?? 0) * 1e3 + (r.counts.medium ?? 0);

export default function Page() {
  const { data, error, reload } = useApi<Overview>("/overview", 4000);
  const [q, setQ] = useState("");
  const [sort, setSort] = useState<keyof typeof SORTS>("worst");
  const [problem, setProblem] = useState("");
  if (!data) return error ? <p role="alert">{error}</p> : null;
  const act = async (path: string, method: string, body?: unknown) => {
    try { setProblem(""); await call(path, method, body); reload(); } catch (e) { setProblem((e as Error).message); }
  };
  const state = (r: Repo) =>
    !r.connected ? "No access on GitHub" : r.scan_status === "running" ? "Scanning now" : r.scan_status === "queued" ? "Waiting to scan"
      : r.scan_status === "failed" ? "Last scan failed" : !r.enabled ? "Scanning is off" : `Scanned ${ago(r.finished_at)}`;
  const shown = data.repos.filter((r) => r.full_name.toLowerCase().includes(q.toLowerCase())).sort((a, b) =>
    sort === "worst" ? weight(b) - weight(a) : sort === "recent" ? Date.parse(b.finished_at ?? "0") - Date.parse(a.finished_at ?? "0") : a.full_name.localeCompare(b.full_name));
  return (
    <>
      <div className="row between"><h1>{plural(data.repos.length, "repository", "repositories")}</h1><Link className="btn primary" href="/settings/">Add repositories</Link></div>
      <div className="row">
        <input className="input" type="search" aria-label="Search repositories" placeholder="Search by name" style={{ flex: "1 1 240px" }} value={q} onChange={(e) => setQ(e.target.value)} />
        <select className="input" aria-label="Sort" value={sort} onChange={(e) => setSort(e.target.value as keyof typeof SORTS)}>{Object.entries(SORTS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select>
      </div>
      {problem && <p className="notice bad" role="alert">{problem}</p>}
      <div className="cards">{shown.map((r) => {
        const counts = SEVERITIES.map((s) => r.counts[s] ?? 0), total = counts.reduce((a, b) => a + b, 0);
        return (
          <article key={r.id} className={"card" + (r.enabled && r.connected ? "" : " off")}>
            <Link className="top" href={`/repo/?id=${r.id}`}>
              <Cube size={42} faces={r.grades?.faces} scanning={r.scan_status === "running"} />
              <span><strong className="wrap">{r.full_name}</strong><br /><span className="small muted">{gateText(r)}{r.private && ", private"}</span></span>
            </Link>
            <div className="stack" style={{ gap: 8 }}>
              <Track counts={counts} />
              <span className="small">{plural(total, "open finding")}{counts[0] > 0 && `, ${num(counts[0])} critical`}</span>
            </div>
            <div className="row between small"><span className="muted">{state(r)}</span><span className="row">
              <button className="link" disabled={isActive(r) || !r.connected} onClick={() => act(`/repos/${r.id}/scan`, "POST")}>Scan<span className="sr"> {r.full_name}</span></button>
              <button className="link" onClick={() => act(`/repos/${r.id}`, "PATCH", { enabled: !r.enabled })}>{r.enabled ? "Turn off" : "Turn on"}<span className="sr"> scanning for {r.full_name}</span></button></span></div>
          </article>);
      })}</div>
      {!shown.length && <p className="panel">{data.repos.length ? "No repository matches that name." : "No repositories yet. Add one to start scanning."}</p>}
    </>
  );
}
