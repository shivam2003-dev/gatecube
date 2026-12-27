"use client";
import Link from "next/link";
import { useState } from "react";
import { compact, plural, useApi, type Portfolio } from "@/lib/api";
import { EditPortfolio, RatingRow } from "@/lib/portfolio";
import { Icon } from "@/lib/icons";

export default function Page() {
  const { data, error, reload } = useApi<Portfolio[]>("/portfolios", 15000);
  const [q, setQ] = useState(""), [adding, setAdding] = useState(false);
  if (!data) return error ? <p role="alert">{error}</p> : null;
  const depth = (p: Portfolio): number => { const up = data.find((x) => x.id === p.parent_id); return up ? 1 + depth(up) : 0; };
  // A portfolio directly under the one it belongs to.
  const tree = (id: number | null): Portfolio[] => data.filter((p) => p.parent_id === id).flatMap((p) => [p, ...tree(p.id)]);
  const shown = tree(null).filter((p) => p.name.toLowerCase().includes(q.toLowerCase()));
  return <>
    <div className="row between"><div><h1>Portfolios</h1><p className="muted">Repositories grouped by team, product or customer, with one rating for each group.</p></div>
      {!adding && <button className="btn primary" onClick={() => setAdding(true)}><Icon name="plus" size={17} />New portfolio</button>}</div>
    {adding && <EditPortfolio all={data} done={() => { setAdding(false); reload(); }} cancel={() => setAdding(false)} />}
    {data.length > 5 && <label className="field"><Icon name="search" size={17} /><span className="sr">Search portfolios</span><input type="search" placeholder="Search portfolios" value={q} onChange={(e) => setQ(e.target.value)} /></label>}
    <div className="stack">{shown.map((p) => (
      <Link key={p.id} href={`/portfolio/?id=${p.id}`} className="folio" style={{ marginLeft: q ? 0 : depth(p) * 28 }}>
        <span><strong>{p.name}</strong><span className="small muted">{p.repos ? `${plural(p.repos, "repository", "repositories")}, ${compact(p.code)} lines of code` : "No repositories yet"}{p.scanned < p.repos && `, ${p.repos - p.scanned} not scanned`}</span></span>
        {p.scanned > 0 && <RatingRow ratings={p.ratings} />}
      </Link>))}</div>
    {!data.length && !adding && <p className="panel">No portfolios yet. Create one and pick repositories by hand, or by a name pattern such as acme/payments-*.</p>}
  </>;
}
