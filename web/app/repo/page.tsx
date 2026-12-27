"use client";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useEffect, useState } from "react";
import { ago, call, CATEGORIES, effort, listOf, num, plural, SEVERITIES, STEPS, sum, useApi, type Category, type Group, type Measure, type RepoDetail, type Scan, type Stats, type System } from "@/lib/api";
import { countOf, Cube, FACE_NAMES, gateText, isActive, LetterBox, Track } from "@/lib/cube";
import { Findings, FixFirst, Tally } from "@/lib/findings";
import { Icon } from "@/lib/icons";
import { Packages } from "@/lib/packages";

const TABS = ["Summary", "Findings", "Packages", "Quality", "Scan log"] as const;
type Tab = (typeof TABS)[number];
type Component = {
  type: string; name: string; properties?: { name: string; value: string }[]; cryptoProperties?: { assetType: string };
  evidence?: { occurrences: { location: string; line?: number }[] };
};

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

const FIELDS: Record<string, string> = { name: "Name", version: "Version", identifier: "Identifier", licence: "Licence", hash: "Hash", producer: "Producer", relationship: "Relationship" };

function Inventory({ r }: { r: RepoDetail }) {
  const [view, setView] = useState<"packages" | "images" | "crypto">("packages");
  const { data: cbom } = useApi<{ components?: Component[] }>(view === "crypto" && r.boms.includes("cbom") ? `/repos/${r.id}/cbom` : null);
  const s = r.stats ?? {}, total = s.sbom_components ?? 0, gaps = s.unresolved_manifests ?? [];
  return <div className="stack" style={{ gap: 20 }}>
    <div className="row between"><div className="segments" role="group" aria-label="What to list"><button aria-pressed={view === "packages"} onClick={() => setView("packages")}>Packages</button><button aria-pressed={view === "images"} onClick={() => setView("images")}>Container images</button><button aria-pressed={view === "crypto"} onClick={() => setView("crypto")}>Cryptography</button></div>
      <div className="row">{r.boms.map((k) => <a key={k} className="btn" href={`/api/repos/${r.id}/${k}`} download>Download {k.toUpperCase()}</a>)}</div></div>
    {view === "packages" && <>
      <div className="cols">
        <section className="panel"><h2>How packages get in</h2>
          <dl className="figures"><div><dt>Direct</dt><dd>{num(s.direct)}</dd></div><div><dt>Transitive</dt><dd>{num(s.transitive)}</dd></div><div><dt>Not known</dt><dd>{num(s.scope_unknown)}</dd></div></dl>
          {gaps.length ? <p className="notice">This list is not complete. {plural(gaps.length, "project file has", "project files have")} no lockfile, so what {gaps.length === 1 ? "it brings" : "they bring"} in is not known: {gaps.slice(0, 4).join(", ")}{gaps.length > 4 && ` and ${gaps.length - 4} more`}.</p> : <p className="muted">Every project file has a lockfile, so the list is complete as far as lockfiles say.</p>}</section>
        <section className="panel"><h2>How complete the SBOM is</h2>
          {total ? <div className="fields">{Object.entries(s.sbom_fields ?? {}).map(([k, n]) => <div key={k}><span>{FIELDS[k] ?? k}</span><span className="meter"><i style={{ width: `${(100 * n) / total}%` }} /></span><span className="nums small">{Math.round((100 * n) / total)}%</span></div>)}</div> : <p className="muted">No packages were found.</p>}
          <p className="small muted">Component fields from the 2026 joint guidance on SBOM minimum elements (CISA and partner agencies). The file is not signed.</p></section>
      </div>
      <Packages repo={r.id} /></>}
    {view === "images" && (r.images.length ? <div className="sheet"><table>
      <thead><tr><th scope="col">Image</th><th scope="col">System</th><th scope="col" className="n">Packages</th><th scope="col">Vulnerabilities</th><th scope="col" className="n">Have a fix</th></tr></thead>
      <tbody>{r.images.map((i) => <tr key={i.ref}><th scope="row"><span className="wrap">{i.ref.replace(/^docker\.io\/(library\/)?/, "")}</span><span className="small muted wrap" style={{ display: "block" }}>{i.file}{i.line && `, line ${i.line}`}</span></th>
        {i.status === "done" ? <><td>{i.info.os}{i.info.eol && <span className="tag hot" style={{ marginLeft: 8 }}>No longer supported</span>}</td><td className="n">{num(i.info.packages)}</td><td><Tally counts={listOf(i.counts)} /></td><td className="n">{num(i.fixable)}</td></>
          : <td colSpan={4} className="muted wrap">{i.status === "failed" ? "Could not be read. " : "Not scanned. "}{i.detail}</td>}</tr>)}</tbody></table></div>
      : <p className="panel">No container image is named in a Dockerfile, compose file or Kubernetes file here.</p>)}
    {view === "crypto" && (r.boms.includes("cbom") ? cbom && <Crypto items={cbom.components ?? []} /> : <p className="panel">Cryptography appears here after a scan.</p>)}
  </div>;
}

const STATE = { good: ["check", "var(--a)", "On target"], warn: ["warn", "var(--c)", "Close to the limit"], bad: ["cross", "var(--e)", "Off target"], unknown: ["dash", "var(--none)", "Not measured"] } as const;

function Quality({ r }: { r: RepoDetail }) {
  const s = r.stats!, g = r.grades, groups = [...new Set(r.measures.map((m) => m.group))];
  const [week, setWeek] = useState<number | null>(null);
  const langs = s.languages ?? [], top = langs[0]?.code || 1, weeks = s.weekly_commits ?? [], peak = Math.max(1, ...weeks);
  const label = (i: number) => { const back = weeks.length - 1 - i; return `${plural(weeks[i], "commit")} ${back ? `${plural(back, "week")} ago` : "in the last 7 days"}`; };
  const row = (m: Measure) => { const [icon, color, text] = STATE[m.state]; return (
    <details key={m.key} className="measure"><summary><Icon name={icon} size={17} color={color} /><span>{m.name}<span className="sr">, {text}</span></span><strong className="nums">{m.value === null ? "Not measured" : `${num(m.value)}${m.unit}`}</strong><Icon name="chevron" size={14} /></summary>
      <p>{m.meaning}</p><p className="muted">{m.target}</p></details>); };
  return <div className="stack" style={{ gap: 22 }}>
    <div className="scores">
      <section className="panel"><div className="row"><LetterBox value={g?.parts?.reliability ?? null} /><div><h2>Reliability</h2><p className="small muted">Set by the worst open reliability finding</p></div></div></section>
      <section className="panel"><div className="row"><LetterBox value={g?.parts?.maintainability ?? null} /><div><h2>Maintainability</h2><p className="small muted">{g?.debt_minutes != null ? `About ${effort(g.debt_minutes)} of repairs` : "From the time repairs would take"}</p></div></div></section>
      <section className="panel"><div className="row"><span className="bigicon"><Icon name="quality" /></span><div><h2>{num(s.code)} lines</h2><p className="small muted">{plural(s.files ?? 0, "file")}, {plural(s.functions ?? 0, "function")}{!!s.generated_files && `, ${plural(s.generated_files, "generated file")} left out`}</p></div></div></section>
    </div>
    <div className="measures">{groups.map((k) => <section key={k} className="panel"><h2>{k}</h2><div>{r.measures.filter((m) => m.group === k).map(row)}</div></section>)}
      {s.practices && <section className="panel"><h2>Project files</h2><ul className="gate">{Object.entries(s.practices).map(([k, has]) => <li key={k}><Icon name={has ? "check" : "cross"} size={17} color={has ? "var(--a)" : "var(--none)"} /><span className={has ? "" : "muted"}>{k}{!has && ", not found"}</span></li>)}</ul></section>}</div>
    {!!s.hotspots?.length && <section className="panel"><h2>Where to clean up first</h2><p className="muted">Files that are hard to follow and change often. Work here pays back soonest.</p>
      <div style={{ overflowX: "auto" }}><table><thead><tr><th scope="col">File</th><th scope="col">Priority</th><th scope="col" className="n">Commits this year</th><th scope="col" className="n">Complexity</th><th scope="col" className="n">Authors</th></tr></thead>
        <tbody>{s.hotspots.slice(0, 8).map((h) => <tr key={h.file}><th scope="row" className="wrap"><a href={`https://github.com/${r.full_name}/blob/${r.sha}/${h.file.split("/").map(encodeURIComponent).join("/")}`} target="_blank" rel="noreferrer">{h.file}</a></th><td><span className="meter" style={{ display: "block", width: 90 }}><i style={{ width: `${h.score}%` }} /></span></td><td className="n">{h.commits}</td><td className="n">{num(h.complexity)}</td><td className="n">{h.authors}</td></tr>)}</tbody></table></div></section>}
    {!!s.coupling?.length && <section className="panel"><h2>Files that change together</h2><p className="muted">A change to one usually needs a change to the other. If that is a surprise, they share something that should have one home.</p>
      <ul className="pairs">{s.coupling.slice(0, 6).map((c) => <li key={c.a + c.b}><strong className="nums">{c.share}%</strong><span className="wrap">{c.a}<br />{c.b}</span></li>)}</ul></section>}
    <div className="cols">
      <section className="panel"><h2>Languages by lines</h2><div>{langs.slice(0, 14).map((l) => <div className="lang" key={l.name} title={`${l.name}: ${num(l.code)} lines in ${plural(l.files, "file")}${l.data ? ", not counted as code" : ""}`}><span className="wrap">{l.name}</span><i style={{ width: `${(100 * l.code) / top}%`, opacity: l.data ? 0.45 : 1 }} /><span className="nums" style={{ textAlign: "right" }}>{num(l.code)}</span></div>)}</div>
        {langs.some((l) => l.data) && <p className="small muted">Pale bars are data and text. They do not count as code.</p>}</section>
      <section className="panel"><h2>Commits per week</h2>
        <div className="weeks" onMouseLeave={() => setWeek(null)}>{weeks.map((n, i) => <button key={i} aria-label={label(i)} onMouseEnter={() => setWeek(i)} onFocus={() => setWeek(i)}><i style={{ height: n ? `max(3px, ${(100 * n) / peak}%)` : 0 }} /></button>)}</div>
        <p className="small muted" aria-live="polite">{week === null ? `Last 26 weeks. The busiest week had ${plural(Math.max(0, ...weeks), "commit")}.` : label(week)}</p></section>
    </div>
  </div>;
}

function AiReview({ r, changed }: { r: RepoDetail; changed: () => void }) {
  const { data } = useApi<System>("/system");
  const [asking, setAsking] = useState(false), s = r.stats ?? {};
  if (!data) return null;
  const set = (ai: boolean) => call(`/repos/${r.id}`, "PATCH", { ai }).then(() => { setAsking(false); changed(); });
  return <section className="panel"><div className="row between"><h2>AI review</h2>
    {data.ai.ready && !asking && <button className="btn" aria-pressed={r.ai} onClick={() => (r.ai ? set(false) : setAsking(true))}>{r.ai ? "On" : "Turn on"}</button>}</div>
    {!data.ai.ready ? <p className="muted">Finds flaws that rules cannot describe, such as a missing ownership check. Set a key and a model to use it. <Link href="/settings/">See settings</Link></p>
      : asking ? <><p>The source code of this {r.private ? <strong>private</strong> : "public"} repository will be sent to {data.ai.host}, with known secrets masked. One review costs at most ${data.ai.limit}.</p>
        <div className="row"><button className="btn primary" onClick={() => set(true)}>Send code and turn on</button><button className="btn" onClick={() => setAsking(false)}>Cancel</button></div></>
      : r.ai && s.ai_tasks != null ? <p className="muted">{plural(s.ai_tasks, "question")} asked, {plural(s.ai_claims ?? 0, "flaw")} suspected, {num(s.ai_kept)} left after a second review tried to disprove them. Cost ${(s.ai_cost ?? 0).toFixed(2)}.</p>
      : <p className="muted">{r.ai ? "Runs with the next scan." : "Finds flaws that rules cannot describe, such as a missing ownership check. Results are advice and never affect the gate."}</p>}
  </section>;
}

function Summary({ r, open, changed }: { r: RepoDetail; open: (c: Category) => void; changed: () => void }) {
  const { data } = useApi<{ items: Group[] }>(`/findings/groups?repo=${r.id}&limit=6`);
  const kinds = (Object.keys(CATEGORIES) as Category[]).map((c) => ({ c, counts: SEVERITIES.map((s) => countOf(r.categories, c, s)) })), peak = Math.max(1, ...kinds.map((k) => sum(k.counts)));
  return <div className="cols">
    <section className="panel"><h2>Fix first</h2>{data && <FixFirst groups={data.items} repo={r.id} empty="Nothing to fix." />}</section>
    <div className="stack" style={{ gap: 22 }}>
      <section className="panel"><h2>{gateText(r)}</h2><ul className="gate">{r.grades!.conditions.map((c) => <li key={c.name}><Icon name={c.found ? "cross" : "check"} size={17} color={c.found ? "var(--e)" : "var(--a)"} /><span>{c.name}{c.found > 0 && <span className="muted">, {num(c.found)} found</span>}</span></li>)}</ul></section>
      <section className="panel"><h2>Open findings by type</h2><div className="bars">{kinds.map(({ c, counts }) => <Link key={c} href={`/repo/?id=${r.id}&tab=Findings&category=${c}`} onClick={() => open(c)} aria-label={`${CATEGORIES[c]}: ${SEVERITIES.map((s, i) => `${counts[i]} ${s}`).join(", ")}`}>
        <span className="name"><Icon name={c} size={18} />{CATEGORIES[c]}</span><Track counts={counts} width={sum(counts) / peak} /><span className="nums" style={{ textAlign: "right" }}>{num(sum(counts))}</span></Link>)}</div></section>
      <AiReview r={r} changed={changed} />
    </div>
  </div>;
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
  const params = useSearchParams(), id = Number(params.get("id")), asked = params.get("tab") as Tab;
  const [busy, setBusy] = useState(true);
  const { data: r, error, reload } = useApi<RepoDetail>(id ? `/repos/${id}` : null, busy ? 2000 : 15000);
  const [tab, setTab] = useState<Tab>(TABS.includes(asked) ? asked : "Summary");
  const [problem, setProblem] = useState("");
  useEffect(() => { if (r) setBusy(isActive(r)); }, [r]);
  useEffect(() => { if (TABS.includes(asked)) setTab(asked); }, [params, asked]);
  if (!r) return <p role="alert">{id ? error : "Choose a repository first."}</p>;
  const running = r.scans.find((s) => s.status === "running"), steps = Object.keys(STEPS).length;
  const done = running?.steps.filter((s) => s.status !== "running").length ?? 0;
  const failed = r.grades && r.scans.find((s) => s.status === "partial" || s.status === "done")?.steps.filter((s) => s.status === "failed");
  return (
    <>
      <section className="about">
        <Cube size={62} faces={r.grades?.faces} scanning={!!running} />
        <div>
          <h1 className="wrap">{r.full_name}</h1>
          <p className="muted">{r.finished_at ? `Branch ${r.branch}, commit ${r.sha?.slice(0, 7)}, scanned ${ago(r.finished_at)}` : gateText(r)}</p>
          {r.grades && <div className="faces">{(Object.keys(FACE_NAMES) as (keyof typeof FACE_NAMES)[]).map((k) => <div key={k}><LetterBox value={r.grades!.faces[k]} /><span>{FACE_NAMES[k]}</span></div>)}</div>}
        </div>
        <div className="row">
          <a className="btn" href={`https://github.com/${r.full_name}`} target="_blank" rel="noreferrer">Open on GitHub</a>
          <button className="btn primary" disabled={isActive(r) || !r.connected} onClick={() => call(`/repos/${id}/scan`, "POST").then(() => { setProblem(""); setBusy(true); reload(); }, (e) => setProblem(e.message))}>
            <Icon name="play" size={16} />{running ? `Scanning, ${done} of ${steps} steps` : isActive(r) ? "Waiting to scan" : "Scan now"}</button>
        </div>
      </section>
      {problem && <p className="notice bad" role="alert">{problem}</p>}
      {r.scan_status === "failed" && <p className="notice bad" role="alert">The last scan failed: {r.scan_error}</p>}
      {!!failed?.length && <p className="notice">These checks failed, so the results are incomplete: {failed.map((s) => STEPS[s.step]).join(", ")}. See the scan log.</p>}
      <div className="tabs" role="tablist">{TABS.map((t) => <button key={t} role="tab" aria-selected={tab === t} onClick={() => setTab(t)}>{t}</button>)}</div>
      {!r.finished_at && tab !== "Scan log" ? <p className="panel">Results appear here when the first scan finishes. The scan log shows how far it is.</p> : <>
        {tab === "Summary" && (r.grades ? <Summary key={r.finished_at} r={r} open={() => setTab("Findings")} changed={reload} /> : <p className="panel">{gateText(r)}</p>)}
        {tab === "Findings" && <Findings key={params.toString()} repo={id} initial={new URLSearchParams(params)} version={r.finished_at ?? 0} changed={reload} />}
        {tab === "Packages" && <Inventory key={r.finished_at} r={r} />}
        {tab === "Quality" && (r.stats?.files != null ? <Quality r={r} /> : <p className="panel">Quality results appear when a scan finishes.</p>)}</>}
      {tab === "Scan log" && <ScanLog scans={r.scans} />}
    </>
  );
}
export default function Page() { return <Suspense><Inner /></Suspense>; }
