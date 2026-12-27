"use client";
import Link from "next/link";
import { useEffect, useState } from "react";
import { ago, CATEGORIES, num, plural, SEVERITIES, STEPS, useApi, type Category, type Overview, type Repo } from "@/lib/api";
import { countOf, Cube, gateText, isActive, Scene, Sev, Track } from "@/lib/cube";
import { Icon } from "@/lib/icons";

const badness = (r: Repo) =>
  !r.grades ? -1 : (r.grades.gate === "failed" ? 1e6 : 0) + (r.counts.critical ?? 0) * 1e3 + (r.counts.high ?? 0);

function Activity({ data }: { data: Overview }) {
  const recent = data.repos.filter((r) => r.scan_id).sort((a, b) =>
    Number(isActive(b)) - Number(isActive(a)) || Number(b.scan_status === "running") - Number(a.scan_status === "running") || b.scan_id! - a.scan_id!).slice(0, 6);
  const total = Object.keys(STEPS).length;
  return (
    <section className="panel"><h2>Scans</h2>
      <div className="queue">{recent.map((r) => (
        <Link key={r.id} href={`/repo/?id=${r.id}`}>
          <Cube size={18} faces={r.grades?.faces} />
          <span><strong className="wrap">{r.full_name}</strong>
            {r.scan_status === "running"
              ? <span className="meter" style={{ display: "block", marginTop: 6 }} role="progressbar" aria-label="Scan progress" aria-valuemin={0} aria-valuemax={total} aria-valuenow={r.steps_done}><i style={{ width: `${(100 * r.steps_done) / total}%` }} /></span>
              : <span className="small muted">{gateText(r)}</span>}</span>
          <span className="small muted">{r.scan_status === "running" ? `Step ${Math.min(total, r.steps_done + 1)} of ${total}` : r.scan_status === "queued" ? "Waiting" : r.scan_status === "failed" ? "Failed" : ago(r.finished_at)}</span>
        </Link>))}
      </div>
    </section>
  );
}

export default function Page() {
  const [busy, setBusy] = useState(true);
  const { data, error } = useApi<Overview>("/overview", busy ? 2000 : 15000);
  const [pointed, setPointed] = useState<number | null>(null);
  const [category, setCategory] = useState<Category | null>(null);
  useEffect(() => { if (data) setBusy(data.repos.some(isActive)); }, [data]);
  if (!data) return error ? <p role="alert">{error}</p> : null;

  if (!data.repos.length) return (
    <section className="hero">
      <div className="say">
        <h1>Connect GitHub to scan your repositories</h1>
        <p>Access is read-only. Each repository is scanned in its own throwaway container, and again whenever new commits arrive.</p>
        <div className="row"><Link className="btn primary" href="/settings/">Connect GitHub</Link></div>
      </div>
      <Scene items={[{ id: 0, label: "" }]} />
    </section>
  );

  const graded = data.repos.filter((r) => r.grades && r.connected);
  const passed = graded.filter((r) => r.grades!.gate === "passed").length;
  const sums = (Object.keys(CATEGORIES) as Category[]).map((c) => ({ c, counts: SEVERITIES.map((s) => countOf(data.matrix, c, s)) }))
    .map((x) => ({ ...x, total: x.counts.reduce((a, b) => a + b, 0) })).sort((a, b) => b.total - a.total);
  const peak = Math.max(1, ...sums.map((x) => x.total));
  const tip = data.repos.find((r) => r.id === pointed);
  return (
    <>
      <section className="hero">
        <div className="say">
          <h1>{graded.length ? graded.length === 1 ? `Your repository ${passed ? "passes" : "does not pass"} the gate` : `${passed} of ${graded.length} repositories ${passed === 1 ? "passes" : "pass"} the gate` : "Running the first scans"}</h1>
          <div className="tallies">{SEVERITIES.map((s) => (
            <Link key={s} href={`/findings/?severity=${s}`}><span className="big nums">{num(countOf(data.matrix, null, s))}</span><Sev level={s} /></Link>))}</div>
          <p className="muted">{plural(data.fixed_30d, "finding")} fixed in the last 30 days.</p>
          <div className="row"><Link className="btn primary" href="/findings/">Review findings</Link><Link className="btn" href="/settings/">Add repositories</Link></div>
        </div>
        <Scene onPoint={setPointed} items={[...data.repos].sort((a, b) => badness(b) - badness(a)).map((r) => ({
          id: r.id, label: `${r.full_name}: ${gateText(r)}`, faces: r.grades?.faces, scanning: r.scan_status === "running", dim: !r.enabled || !r.connected, href: `/repo/?id=${r.id}` }))} />
        <div className="tip" aria-live="polite">{tip
          ? <><h3 className="wrap">{tip.full_name}</h3><p className="small muted">{gateText(tip)}. Scanned {ago(tip.finished_at)}.</p></>
          : <p className="small muted">Top is code security, left is supply chain, right is code quality. A is best.</p>}</div>
      </section>
      <div className="cols">
        <section className="panel">
          <h2>Fix first</h2>
          {data.first.length === 0 && <p className="muted">{busy ? "Findings appear here as scans finish." : "No critical or high findings are open."}</p>}
          <div className="queue">{data.first.map((f) => (
            <Link key={f.id} href={`/repo/?id=${f.repo_id}&finding=${f.id}&category=${f.category}`}>
              <span className="chip"><Icon name={f.category} color={`var(--${f.severity})`} /></span>
              <span><strong className="wrap">{f.title}</strong><span className="small muted wrap">{f.full_name}{f.meta.exploited && ", used in real attacks"}</span></span>
              <Sev level={f.severity} />
            </Link>))}</div>
        </section>
        <div className="stack" style={{ gap: 22 }}>
          <section className="panel">
            <h2>Open findings by type</h2>
            <div className="bars" onMouseLeave={() => setCategory(null)}>{sums.map(({ c, counts, total }) => (
              <Link key={c} href={`/findings/?category=${c}`} onMouseEnter={() => setCategory(c)} onFocus={() => setCategory(c)} onBlur={() => setCategory(null)}
                aria-label={`${CATEGORIES[c]}: ${SEVERITIES.map((s, i) => `${counts[i]} ${s}`).join(", ")}`}>
                <span className="name"><Icon name={c} size={18} />{CATEGORIES[c]}</span><Track counts={counts} width={total / peak} /><span className="nums" style={{ textAlign: "right" }}>{num(total)}</span>
              </Link>))}</div>
            <div className="legend">{SEVERITIES.map((s) => <Sev key={s} level={s} n={countOf(data.matrix, category, s)} />)}<span className="small muted">{category ? CATEGORIES[category] : "All types"}</span></div>
          </section>
          <Activity data={data} />
        </div>
      </div>
    </>
  );
}
