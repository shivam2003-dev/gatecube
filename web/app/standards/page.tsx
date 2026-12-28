"use client";
import Link from "next/link";
import { useState } from "react";
import { listOf, num, sum, useApi, type Overview, type Standards } from "@/lib/api";
import { Track } from "@/lib/cube";
import { Tally } from "@/lib/findings";

export default function Page() {
  const [repo, setRepo] = useState("");
  const { data: all } = useApi<Overview>("/overview");
  const { data, error } = useApi<Standards>(`/standards${repo ? `?repo=${repo}` : ""}`);
  const [every, setEvery] = useState(false);
  if (!data) return error ? <p role="alert">{error}</p> : null;
  const link = (key: "owasp" | "cwe", id: string) => repo ? `/repo/?id=${repo}&tab=Findings&${key}=${id}` : `/findings/?${key}=${id}`;
  const peak = Math.max(1, ...data.owasp.map((o) => sum(listOf(o.counts))));
  const hit = data.top25.filter((w) => sum(listOf(w.counts))).length, list = every ? data.cwe : data.top25;
  return <>
    <div className="row between"><div><h1>Standards</h1><p className="muted">Open findings, sorted by the lists that auditors and customers ask about.</p></div>
      <select className="input" aria-label="Repository" value={repo} onChange={(e) => setRepo(e.target.value)}><option value="">All repositories</option>{all?.repos.map((r) => <option key={r.id} value={r.id}>{r.full_name}</option>)}</select></div>
    <section className="panel"><h2>OWASP Top 10, 2025</h2>
      <div className="bars wide">{data.owasp.map((o) => { const counts = listOf(o.counts), n = sum(counts); return (
        <Link key={o.id} href={link("owasp", o.id)}><span className="name"><span className="rank">{Number(o.id.slice(1, 3))}</span>{o.name}</span><Track counts={counts} width={n / peak} />{n ? <Tally counts={counts} /> : <span className="muted small">None found</span>}</Link>); })}</div>
      <p className="small muted">No finding does not prove a category is safe. Broken access control and insecure design in particular need a person, or tests that know your rules.</p>
    </section>
    <section className="panel">
      <div className="row between"><h2>{every ? "Every weakness found" : `CWE Top 25, 2025: ${hit} of 25 found`}</h2>
        <div className="segments" role="group" aria-label="List"><button aria-pressed={!every} onClick={() => setEvery(false)}>Top 25</button><button aria-pressed={every} onClick={() => setEvery(true)}>All found</button></div></div>
      <div className="weaknesses">{list.map((w) => { const counts = listOf(w.counts), n = sum(counts); return (
        <Link key={w.id} href={link("cwe", w.id)} data-none={!n}><span className="rank">{w.rank ? num(w.rank) : ""}</span><span><strong>{w.name}</strong><span className="small muted">{w.id}</span></span>{n > 0 && <Tally counts={counts} />}</Link>); })}</div>
    </section>
  </>;
}
