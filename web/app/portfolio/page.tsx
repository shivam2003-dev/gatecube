"use client";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, useState } from "react";
import { ago, call, compact, listOf, plural, useApi, type Portfolio, type PortfolioDetail } from "@/lib/api";
import { Cube, fill, LetterBox } from "@/lib/cube";
import { Tally } from "@/lib/findings";
import { before, EditPortfolio, RatingRow, RATINGS } from "@/lib/portfolio";

function Inner() {
  const id = Number(useSearchParams().get("id")), router = useRouter();
  const { data: p, error, reload } = useApi<PortfolioDetail>(id ? `/portfolios/${id}` : null, 15000);
  const { data: all } = useApi<Portfolio[]>("/portfolios");
  const [mode, setMode] = useState<"" | "edit" | "delete">("");
  if (!p) return <p role="alert">{id ? error : "Choose a portfolio first."}</p>;
  const bad = (r: PortfolioDetail["repos"][number]) => (r.grades?.gate === "failed" ? 1e6 : 0) + (r.counts.critical ?? 0) * 1e3 + (r.counts.high ?? 0);
  return <>
    <div className="row between"><div><Link href="/portfolios/" className="small">Portfolios</Link><h1 className="wrap">{p.name}</h1><p className="muted">{p.description || `${plural(p.repos.length, "repository", "repositories")}, ${compact(p.code)} lines of code`}</p></div>
      <div className="row">{mode === "delete" ? <><span>Delete this portfolio? Its repositories stay.</span><button className="btn" onClick={() => call(`/portfolios/${id}`, "DELETE").then(() => router.push("/portfolios/"))}>Yes, delete</button><button className="btn" onClick={() => setMode("")}>Keep it</button></>
        : <><button className="btn" onClick={() => setMode("edit")}>Change</button><button className="btn" onClick={() => setMode("delete")}>Delete</button></>}</div></div>
    {mode === "edit" && all && <EditPortfolio all={all} old={p} done={() => { setMode(""); reload(); }} cancel={() => setMode("")} />}
    <div className="scores">{RATINGS.map(([k, name, text]) => <section key={k} className="panel">
      <div className="row"><LetterBox value={p.ratings[k].letter} /><div><h2>{name}</h2><p className="small muted">{text(p.ratings[k].bad)}</p></div></div>
      <div className="past" aria-hidden="true">{p.history.map((h) => <i key={h.day} style={{ background: fill(h[k]) }} title={`${new Date(h.day).toLocaleDateString()}: ${h[k] ?? "not known"}`} />)}</div>
      <p className="small muted">{before(p.history, k, p.ratings[k].letter)}</p></section>)}</div>
    <p className="small muted">Ratings are averages, so one bad repository can hide behind good ones. The count under each rating shows how many do.</p>
    {p.children.length > 0 && <section className="stack"><h2>Portfolios inside</h2>{p.children.map((c) => <Link key={c.id} href={`/portfolio/?id=${c.id}`} className="folio"><span><strong>{c.name}</strong><span className="small muted">{plural(c.repos, "repository", "repositories")}</span></span><RatingRow ratings={c.ratings} /></Link>)}</section>}
    <section className="stack"><h2>Repositories</h2>
      {p.repos.length ? <div className="sheet"><table><thead><tr><th scope="col">Repository</th><th scope="col">Gate</th><th scope="col">Open findings</th><th scope="col" className="n">Lines</th><th scope="col">Scanned</th></tr></thead>
        <tbody>{[...p.repos].sort((a, b) => bad(b) - bad(a)).map((r) => <tr key={r.id}><th scope="row"><Link className="who" href={`/repo/?id=${r.id}`}><Cube size={17} faces={r.grades?.faces} /><span className="wrap">{r.full_name}</span></Link></th>
          <td>{r.grades ? { passed: "Passed", failed: "Failed", unknown: "Not decided" }[r.grades.gate] : "Not scanned"}</td><td><Tally counts={listOf(r.counts)} /></td><td className="n">{compact(r.code)}</td><td className="muted">{ago(r.finished_at)}</td></tr>)}</tbody></table></div>
        : <p className="panel">No repository belongs here yet. Choose Change to add some.</p>}</section>
  </>;
}
export default function Page() { return <Suspense><Inner /></Suspense>; }
