"use client";
import { useSearchParams } from "next/navigation";
import { Suspense, useEffect, useState } from "react";
import { ago, call, CATEGORIES, num, plural, SEVERITIES, STEPS, useApi, type Category, type RepoDetail, type Scan, type Stats } from "@/lib/api";
import { countOf, Cube, FACE_NAMES, gateText, isActive, LetterBox, Track } from "@/lib/cube";
import { Icon } from "@/lib/icons";
import { Findings } from "@/lib/findings";

const TABS = ["Findings", "Packages", "Cryptography", "Statistics", "Scan log"] as const;
type Component = {
  type: string; name: string; version?: string; purl?: string;
  licenses?: { license?: { id?: string; name?: string }; expression?: string }[];
  properties?: { name: string; value: string }[];
  cryptoProperties?: { assetType: string; certificateProperties?: { notValidAfter: string } };
  evidence?: { occurrences: { location: string; line?: number }[] };
};

function Bom({ id, kind, children }: { id: number; kind: "sbom" | "cbom"; children: (c: Component[]) => React.ReactNode }) {
  const { data, error } = useApi<{ components?: Component[] }>(`/repos/${id}/${kind}`);
  if (error) return <p role="alert">{error}</p>;
  if (!data) return null;
  return (
    <section className="stack">
      <div className="row between"><p className="muted">{kind === "sbom" ? "Software bill of materials: every package found in this repository." : "Cryptography bill of materials: algorithms, protocols and certificates named in the code."}</p>
        <a className="btn" href={`/api/repos/${id}/${kind}`} download>Download {kind.toUpperCase()}</a></div>
      {children(data.components ?? [])}
    </section>
  );
}

function Packages({ items }: { items: Component[] }) {
  const [q, setQ] = useState("");
  const all = items.filter((c) => c.type !== "file");
  const shown = all.filter((c) => `${c.name} ${c.version}`.toLowerCase().includes(q.toLowerCase()));
  if (!all.length) return <p className="sheet pad">No packages were found.</p>;
  const licence = (c: Component) => c.licenses?.map((l) => l.expression ?? l.license?.id ?? l.license?.name).filter(Boolean).join(", ");
  return <>
    <input className="input" type="search" aria-label="Search packages" placeholder={`Search ${num(all.length)} packages`} value={q} onChange={(e) => setQ(e.target.value)} />
    <div className="sheet"><table>
      <thead><tr><th scope="col">Package</th><th scope="col">Version</th><th scope="col">Source</th><th scope="col">Licence</th></tr></thead>
      <tbody>{shown.slice(0, 300).map((c, i) => <tr key={i}><th scope="row" className="wrap">{c.name}</th><td>{c.version ?? "Unknown"}</td><td>{c.purl?.match(/^pkg:([^/]+)/)?.[1] ?? c.type}</td><td className="wrap">{licence(c) || <span className="muted">Not stated</span>}</td></tr>)}</tbody>
    </table></div>
    {shown.length > 300 && <p className="muted">Showing 300 of {num(shown.length)}. Search or download the SBOM to see the rest.</p>}
  </>;
}

function Crypto({ items }: { items: Component[] }) {
  if (!items.length) return <p className="sheet pad">No cryptography was found.</p>;
  const prop = (c: Component, n: string) => c.properties?.find((p) => p.name === `gatecube:${n}`)?.value;
  const rank = (c: Component) => (prop(c, "weak") === "true" ? 0 : prop(c, "quantumVulnerable") === "true" ? 1 : 2);
  return <div className="sheet"><table>
    <thead><tr><th scope="col">Name</th><th scope="col">Kind</th><th scope="col">Assessment</th><th scope="col" className="n">Uses</th><th scope="col">First found in</th></tr></thead>
    <tbody>{[...items].sort((a, b) => rank(a) - rank(b)).map((c, i) => {
      const at = c.evidence?.occurrences[0];
      return <tr key={i}><th scope="row" className="wrap">{c.name}</th><td>{c.cryptoProperties?.assetType}</td>
        <td>{["Weak today", "Breakable by future quantum computers", "No known weakness"][rank(c)]}</td>
        <td className="n">{prop(c, "occurrences")}</td><td className="wrap small">{at?.location}{at?.line ? `, line ${at.line}` : ""}</td></tr>; })}</tbody>
  </table></div>;
}

function Statistics({ s }: { s: Stats }) {
  const [week, setWeek] = useState<number | null>(null);
  const figures: [string, string][] = [
    ["Lines of code", num(s.code)], ["Files", num(s.files)], ["Functions", num(s.functions)],
    ["Average complexity", String(s.avg_complexity ?? 0)], ["Complex functions", num(s.complex_functions)],
    ["Duplicated lines", `${s.duplication_pct ?? 0}%`], ["Packages", num(s.packages)], ["Commits", num(s.commits)], ["Contributors", num(s.contributors)]];
  const langs = s.languages ?? [], top = langs[0]?.code || 1, weeks = s.weekly_commits ?? [], peak = Math.max(1, ...weeks);
  const label = (i: number) => { const back = weeks.length - 1 - i; return `${plural(weeks[i], "commit")} ${back ? `${plural(back, "week")} ago` : "in the last 7 days"}`; };
  return (
    <div className="stack" style={{ gap: 22 }}>
      <dl className="figures panel">{figures.map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}</dl>
      <div className="cols">
        <section className="panel"><h2>Languages by lines of code</h2>
          <div>{langs.slice(0, 10).map((l) => <div className="lang" key={l.name} title={`${l.name}: ${num(l.code)} lines in ${plural(l.files, "file")}`}><span className="wrap">{l.name}</span><i style={{ width: `${(100 * l.code) / top}%` }} /><span className="nums" style={{ textAlign: "right" }}>{num(l.code)}</span></div>)}</div>
        </section>
        <section className="panel"><h2>Commits per week</h2>
          <div className="weeks" onMouseLeave={() => setWeek(null)}>{weeks.map((n, i) => (
            <button key={i} aria-label={label(i)} onMouseEnter={() => setWeek(i)} onFocus={() => setWeek(i)}><i style={{ height: n ? `max(3px, ${(100 * n) / peak}%)` : 0 }} /></button>))}</div>
          <p className="small muted" aria-live="polite">{week === null ? `Last 26 weeks. The busiest week had ${plural(Math.max(0, ...weeks), "commit")}.` : label(week)}</p>
        </section>
      </div>
      {!!s.unparsed_files && <p className="muted small">{plural(s.unparsed_files, "file")} could not be measured for complexity.</p>}
    </div>
  );
}

function ScanLog({ scans }: { scans: Scan[] }) {
  const word = { queued: "Waiting", running: "Running", done: "Finished", partial: "Finished with failed steps", failed: "Failed" } as Record<string, string>;
  return <div className="stack">{scans.map((s) => (
    <section className="panel" key={s.id}>
      <div className="row between"><h3>{word[s.status]}</h3><span className="small muted">{s.reason}, {ago(s.created_at)}{s.sha && `, commit ${s.sha.slice(0, 7)}`}</span></div>
      {s.error && <p className="notice bad wrap">{s.error}</p>}
      {s.steps.length > 0 && <table><tbody>{Object.keys(STEPS).map((k) => s.steps.find((t) => t.step === k)).filter((t) => !!t).map((t) => (
        <tr key={t.step}><td>{STEPS[t.step]}</td><td>{word[t.status]}{t.error && t.error !== s.error && <div className="small wrap">{t.error}</div>}</td><td className="n">{t.seconds != null && `${Math.round(t.seconds)} s`}</td></tr>))}</tbody></table>}
    </section>))}</div>;
}

function Inner() {
  const params = useSearchParams(), id = Number(params.get("id"));
  const [busy, setBusy] = useState(true);
  const { data: r, error, reload } = useApi<RepoDetail>(id ? `/repos/${id}` : null, busy ? 2000 : 15000);
  const [tab, setTab] = useState<(typeof TABS)[number]>("Findings");
  const [problem, setProblem] = useState("");
  const [category, setCategory] = useState(params.get("category") ?? "");
  useEffect(() => { if (r) setBusy(isActive(r)); }, [r]);
  if (!r) return <p role="alert">{id ? error : "Choose a repository first."}</p>;
  const running = r.scans.find((s) => s.status === "running");
  const steps = Object.keys(STEPS).length;
  const done = running?.steps.filter((s) => s.status !== "running").length ?? 0;
  const failed = r.grades && r.scans.find((s) => s.status === "partial" || s.status === "done")?.steps.filter((s) => s.status === "failed");
  const pick = (c: Category) => { setCategory(category === c ? "" : c); setTab("Findings"); };
  return (
    <>
      <section className="about">
        <Cube size={118} faces={r.grades?.faces} scanning={!!running} />
        <div>
          <div className="row between">
            <div><h1 className="wrap">{r.full_name}</h1>
              <p className="muted">{r.finished_at ? `Branch ${r.branch}, commit ${r.sha?.slice(0, 7)}, scanned ${ago(r.finished_at)}` : gateText(r)}</p></div>
            <div className="row">
              <a className="btn" href={`https://github.com/${r.full_name}`} target="_blank" rel="noreferrer">Open on GitHub</a>
              <button className="btn primary" disabled={isActive(r) || !r.connected} onClick={() => call(`/repos/${id}/scan`, "POST").then(() => { setProblem(""); setBusy(true); reload(); }, (e) => setProblem(e.message))}>
                <Icon name="play" size={16} />{running ? `Scanning, ${done} of ${steps} steps` : isActive(r) ? "Waiting to scan" : "Scan now"}</button>
            </div>
          </div>
          {running && <div className="meter" style={{ marginTop: 18 }} role="progressbar" aria-label="Scan progress" aria-valuemin={0} aria-valuemax={steps} aria-valuenow={done}><i style={{ width: `${(100 * done) / steps}%` }} /></div>}
          {r.grades && <div className="split">
            <div className="faces">{(Object.keys(FACE_NAMES) as (keyof typeof FACE_NAMES)[]).map((k) => <div key={k}><LetterBox value={r.grades!.faces[k]} /><span>{FACE_NAMES[k]}</span></div>)}</div>
            <div className="stack" style={{ gap: 10 }}><h2>{gateText(r)}</h2><ul className="gate">{r.grades.conditions.map((c) => (
              <li key={c.name}><Icon name={c.found ? "cross" : "check"} size={17} color={c.found ? "var(--e)" : "var(--a)"} />
                <span>{c.name}{c.found > 0 && <span className="muted">, {num(c.found)} found</span>}</span></li>))}</ul></div>
          </div>}
        </div>
      </section>
      <div className="kinds">{(Object.keys(CATEGORIES) as Category[]).map((c) => {
        const counts = SEVERITIES.map((s) => countOf(r.categories, c, s));
        return <button key={c} aria-pressed={category === c} onClick={() => pick(c)}><Icon name={c} /><span className="big nums">{num(counts.reduce((a, b) => a + b, 0))}</span><span className="small">{CATEGORIES[c]}</span><Track counts={counts} /></button>;
      })}</div>
      {problem && <p className="notice bad" role="alert">{problem}</p>}
      {r.scan_status === "failed" && <p className="notice bad" role="alert">The last scan failed: {r.scan_error}</p>}
      {!!failed?.length && <p className="notice">These checks failed, so the results are incomplete: {failed.map((s) => STEPS[s.step]).join(", ")}. See the scan log.</p>}
      <div className="tabs" role="tablist">{TABS.map((t) => <button key={t} role="tab" aria-selected={tab === t} onClick={() => setTab(t)}>{t}</button>)}</div>
      {tab === "Findings" && (r.finished_at ? <Findings key={category} repo={id} initial={new URLSearchParams({ category, finding: params.get("finding") ?? "" })} version={r.finished_at} changed={reload} /> : <ScanLog scans={r.scans} />)}
      {tab === "Packages" && <Bom key={r.finished_at} id={id} kind="sbom">{(c) => <Packages items={c} />}</Bom>}
      {tab === "Cryptography" && <Bom key={r.finished_at} id={id} kind="cbom">{(c) => <Crypto items={c} />}</Bom>}
      {tab === "Statistics" && (r.stats?.files != null ? <Statistics s={r.stats} /> : <p>Statistics appear when the first scan finishes.</p>)}
      {tab === "Scan log" && <ScanLog scans={r.scans} />}
    </>
  );
}
export default function Page() { return <Suspense><Inner /></Suspense>; }
