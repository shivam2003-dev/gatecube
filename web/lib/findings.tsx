"use client";
import Link from "next/link";
import { useEffect, useState } from "react";
import { ago, call, CATEGORIES, effort, listOf, num, plural, SEVERITIES, useApi, type Category, type Finding, type Group, type Severity } from "./api";
import { Sev, SevIcon, title as cap } from "./cube";
import { Icon } from "./icons";
import { Repair, Report } from "./report";

const safe = (u: string) => /^https:\/\//.test(u);
const PAGE = 30;

export function sourceUrl(f: Finding) {
  const sha = f.category === "secret" && !f.meta.in_head ? f.meta.commit : f.sha;
  if (!f.file || !sha) return null;
  return `https://github.com/${f.full_name}/blob/${sha}/${f.file.split("/").map(encodeURIComponent).join("/")}${f.line ? `#L${f.line}` : ""}`;
}

function Detail({ f, changed }: { f: Finding; changed: () => void }) {
  const [reason, setReason] = useState<string | null>(null);
  const [error, setError] = useState("");
  const m = f.meta, url = sourceUrl(f);
  const set = async (status: "open" | "ignored", why = "") => {
    try { await call(`/findings/${f.id}`, "PATCH", { status, reason: why }); changed(); } catch (e) { setError((e as Error).message); }
  };
  const facts: [string, React.ReactNode][] = [];
  if ((f.category === "dependency" || f.category === "image") && m.package) {
    facts.push(["Installed", `${m.package} ${m.version}`]);
    facts.push(["Fixed in", m.fixed?.length ? m.fixed.join(", ") : m.wont_fix ? "The maker of this system will not fix it" : "No fixed version yet"]);
    const via = (m.path ?? []).filter((p) => typeof p === "string");
    if (via.length) facts.push(["Comes in through", <span key="p">{via.join(" > ")}. Update {via[0].replace(/@[^@]*$/, "")} first.</span>]);
    else if (m.scope === "direct") facts.push(["Comes in through", "Your own project file"]);
    if (m.used === false) facts.push(["Used", "No import of this package was found in the code"]);
    if (m.dev) facts.push(["Scope", "Development only"]);
    if (m.image) facts.push(["Image", <code key="i">{m.image}</code>]);
    if (m.exploited) facts.push(["Exploited", "Yes, listed by CISA as used in real attacks"]);
    if (m.epss) facts.push(["Chance of attack", `${(m.epss * 100).toFixed(m.epss < 0.01 ? 2 : 0)}% in the next 30 days (EPSS)`]);
    if (m.unrated) facts.push(["Severity", "Not rated yet by the advisory, shown as low"]);
  }
  if (f.category === "secret") {
    facts.push(["Value", <code key="v">{m.masked}</code>]);
    facts.push(["Seen", plural(m.occurrences ?? 1, "time") + (m.in_head ? ", still in the current code" : ", only in git history")]);
  }
  if (f.weaknesses.length) facts.push(["Weakness", <span key="w">{f.weaknesses.map((w) => <a key={w.id} style={{ display: "block" }} href={`https://cwe.mitre.org/data/definitions/${w.id.slice(4)}.html`} target="_blank" rel="noreferrer">{w.id}: {w.name}</a>)}</span>]);
  if (f.owasp.length) facts.push(["OWASP Top 10", f.owasp.map((o) => `${o.id.slice(0, 3)} ${o.name}`).join(", ")]);
  if (m.effort && f.category === "quality") facts.push(["Time to fix", `About ${effort(m.effort)}`]);
  if (f.category !== "ai" && m.confidence) facts.push(["Rule confidence", m.confidence]);
  facts.push(["Rule", <code key="r">{f.rule}</code>], ["First seen", ago(f.first_seen)]);
  if (f.ignore_reason) facts.push(["Ignored because", f.ignore_reason]);
  if (f.category === "ai") return <div className="detail"><Report f={f} changed={changed} /></div>;
  return (
    <div className="detail">
      {f.description && <p>{f.description}</p>}
      {m.snippet && (
        <pre className="snippet code" tabIndex={0} aria-label="Code around the finding">
          {m.snippet.lines.map((l, i) => { const n = m.snippet!.start + i; return <div key={n} className={n === f.line ? "hit" : ""}><span>{n}</span><span>{l || " "}</span></div>; })}
        </pre>
      )}
      <dl className="facts">{facts.map(([k, v]) => <div key={k} style={{ display: "contents" }}><dt>{k}</dt><dd>{v}</dd></div>)}</dl>
      {!!m.references?.filter(safe).length && (
        <ul className="small">{m.references.filter(safe).map((u) => <li key={u} className="wrap"><a href={u} target="_blank" rel="noreferrer">{u}</a></li>)}</ul>
      )}
      <div className="row">
        {url && <a className="btn" href={url} target="_blank" rel="noreferrer">Open on GitHub</a>}
        {f.status === "open" && reason === null && <button className="btn" onClick={() => setReason("")}>Ignore</button>}
        {f.status === "ignored" && <button className="btn" onClick={() => set("open")}>Reopen</button>}
      </div>
      {reason !== null && (
        <form className="row" onSubmit={(e) => { e.preventDefault(); set("ignored", reason); }}>
          <label className="sr" htmlFor={`why-${f.id}`}>Reason</label>
          <input id={`why-${f.id}`} className="input" style={{ flex: "1 1 260px" }} autoFocus required maxLength={500} placeholder="Why is this safe to ignore?" value={reason} onChange={(e) => setReason(e.target.value)} />
          <button className="btn primary">Ignore finding</button>
          <button type="button" className="btn" onClick={() => setReason(null)}>Cancel</button>
        </form>
      )}
      {error && <p role="alert">{error}</p>}
      {f.status === "open" && <Repair f={f} />}
    </div>
  );
}

const NOUN: Record<Category, string> = { dependency: "advisory", image: "vulnerability", secret: "secret", malware: "match", vulnerability: "place", ai: "place", iac: "place", crypto: "place", quality: "place" };
const many = (n: number, c: Category) => plural(n, NOUN[c], NOUN[c].endsWith("y") ? NOUN[c].slice(0, -1) + "ies" : NOUN[c] + (NOUN[c] === "match" ? "es" : "s"));

/** The parts of a group that say what it is, without repeating the severity. */
export function describe(g: Group, repo?: number) {
  const name = g.category === "dependency" ? g.package ?? g.title : g.category === "image" ? (g.image ?? "").replace(/^docker\.io\/(library\/)?/, "") : g.title;
  const where = repo ? (g.files === 1 ? g.file : plural(g.files, "file")) : g.repos === 1 ? g.full_name : plural(g.repos, "repository", "repositories");
  return { name, where: `${many(g.n, g.category)} in ${where || "the repository"}` };
}

export function Tally({ counts }: { counts: number[] }) {
  return <span className="tally" aria-label={SEVERITIES.map((s, i) => `${counts[i]} ${s}`).join(", ")}>{SEVERITIES.map((s, i) => counts[i] > 0 && <span key={s} title={`${counts[i]} ${s}`}><SevIcon level={s} />{num(counts[i])}</span>)}</span>;
}

function Inside({ query, only, changed }: { query: URLSearchParams; only?: number; changed: () => void }) {
  const [limit, setLimit] = useState(10);
  const [open, setOpen] = useState<number | null>(only ?? null);
  const q = new URLSearchParams(query);
  q.set("limit", String(limit));
  const { data, error, reload } = useApi<{ total: number; items: Finding[] }>(`/findings?${q}`);
  if (error) return <p role="alert" className="pad">{error}</p>;
  if (!data) return <p className="pad muted">Loading</p>;
  const single = data.total === 1;
  return <div className="inside">
    {data.items.map((f) => (
      <div className="finding" key={f.id} data-open={single || open === f.id}>
        {!single && <button aria-expanded={open === f.id} onClick={() => setOpen(open === f.id ? null : f.id)}><Sev level={f.severity} />
          <span><span className="title">{f.category === "dependency" || f.category === "image" ? `${f.meta.cve ?? f.rule} in ${f.meta.package} ${f.meta.version}` : f.file || f.title}</span>
            <span className="where">{f.category === "dependency" || f.category === "image" ? (f.meta.fixed?.length ? `Fixed in ${f.meta.fixed.join(", ")}` : "No fix yet") : f.line ? `Line ${f.line}` : ""}{f.title && NOUN[f.category] === "place" && `. ${f.title}`}</span></span>
          {f.meta.exploited ? <span className="tag hot">Used in attacks</span> : <span />}</button>}
        {(single || open === f.id) && <Detail f={f} changed={() => { setOpen(null); reload(); changed(); }} />}
      </div>))}
    {data.total > data.items.length && <button className="more" disabled={limit >= 200} onClick={() => setLimit(Math.min(200, limit * 4))}>{limit >= 200 ? `Showing 200 of ${num(data.total)}. Search to narrow it down.` : `Show more of ${num(data.total)}`}</button>}
  </div>;
}

export function Findings({ repo, initial, version = 0, changed }: {
  repo?: number; initial: URLSearchParams; version?: string | number; changed?: () => void;
}) {
  const [filter, setFilter] = useState({
    category: initial.get("category") ?? "", severity: initial.get("severity") ?? "", status: "open", q: initial.get("q") ?? "",
    cwe: initial.get("cwe") ?? "", owasp: initial.get("owasp") ?? "", fixable: "" });
  const [query, setQuery] = useState(initial.get("q") ?? "");
  const [page, setPage] = useState(0);
  const [open, setOpen] = useState<string | null>(initial.get("group"));
  useEffect(() => { const t = setTimeout(() => { setFilter((f) => (f.q === query ? f : { ...f, q: query })); }, 250); return () => clearTimeout(t); }, [query]);
  useEffect(() => setPage(0), [filter]);
  const base = new URLSearchParams(Object.entries(filter).filter(([, v]) => v));
  if (repo) base.set("repo", String(repo));
  const params = new URLSearchParams(base);
  params.set("limit", String(PAGE));
  params.set("offset", String(page * PAGE));
  const { data, error, reload } = useApi<{ total: number; findings: number; items: Group[] }>(`/findings/groups?${params}`);
  useEffect(() => { reload(); }, [version, reload]);
  const set = (change: Partial<typeof filter>) => setFilter({ ...filter, ...change });
  return (
    <section className="stack" aria-label="Findings">
      <div className="filters">
        <label className="field"><Icon name="search" size={17} /><span className="sr">Search findings</span><input type="search" placeholder="Search title, file or rule" value={query} onChange={(e) => setQuery(e.target.value)} /></label>
        <div className="segments" role="group" aria-label="Severity">{(["", ...SEVERITIES] as ("" | Severity)[]).map((s) => <button key={s} aria-pressed={filter.severity === s} onClick={() => set({ severity: s })}>{s ? <><SevIcon level={s} />{cap(s)}</> : "All"}</button>)}</div>
        <select className="input" aria-label="Type" value={filter.category} onChange={(e) => set({ category: e.target.value })}>
          <option value="">All types</option>{(Object.keys(CATEGORIES) as Category[]).map((c) => <option key={c} value={c}>{CATEGORIES[c]}</option>)}
        </select>
        <select className="input" aria-label="Status" value={filter.status} onChange={(e) => set({ status: e.target.value })}>
          <option value="open">Open</option><option value="ignored">Ignored</option><option value="fixed">Fixed</option>
        </select>
        <button className="btn" aria-pressed={!!filter.fixable} onClick={() => set({ fixable: filter.fixable ? "" : "true" })}>Has an update</button>
        {(filter.cwe || filter.owasp) && <button className="btn" aria-pressed="true" onClick={() => set({ cwe: "", owasp: "" })}>{filter.cwe || `OWASP ${filter.owasp.slice(0, 3)}`}<Icon name="cross" size={14} /><span className="sr">Remove this filter</span></button>}
      </div>
      {error && <p role="alert">{error}</p>}
      {data && (
        <>
          <p className="muted small" aria-live="polite">{data.total ? `${plural(data.total, "thing")} to fix, covering ${plural(data.findings, "finding")}` : ""}</p>
          {data.items.length > 0 ? (
            <div className="sheet groups">
              {data.items.map((g) => { const d = describe(g, repo), on = open === g.key, q = new URLSearchParams(base); q.set("group", g.key); return (
                <div className="group" key={g.key} data-open={on}>
                  <button aria-expanded={on} onClick={() => setOpen(on ? null : g.key)}>
                    <span className="chip"><Icon name={g.category} color={`var(--${SEVERITIES[g.worst - 1]})`} /></span>
                    <span className="what"><span className="title">{d.name}</span><span className="where">{d.where}{g.category === "dependency" && g.scope === "transitive" && ", brought in by another package"}{g.cwe_name && !["dependency", "image", "malware"].includes(g.category) && `. ${g.cwe}: ${g.cwe_name}`}</span></span>
                    <span className="tags">{g.exploited && <span className="tag hot">Used in attacks</span>}{g.fixable > 0 && <span className="tag">Update available</span>}</span>
                    <Tally counts={listOf(g)} />
                    <Icon name="chevron" size={17} />
                  </button>
                  {on && <Inside query={q} only={Number(initial.get("finding")) || undefined} changed={() => { reload(); changed?.(); }} />}
                </div>); })}
            </div>
          ) : <p className="sheet pad">{filter.status === "open" && !filter.q && !filter.category && !filter.severity && !filter.cwe && !filter.owasp && !filter.fixable ? "Nothing to fix." : "Nothing matches these filters."}</p>}
          {data.total > PAGE && (
            <div className="row">
              <button className="btn" disabled={!page} onClick={() => setPage(page - 1)}>Previous</button>
              <span className="nums">{num(page * PAGE + 1)} to {num(Math.min(data.total, (page + 1) * PAGE))} of {num(data.total)}</span>
              <button className="btn" disabled={(page + 1) * PAGE >= data.total} onClick={() => setPage(page + 1)}>Next</button>
            </div>
          )}
        </>
      )}
    </section>
  );
}

/** Short list for overview pages: the most urgent groups, each a link. */
export function FixFirst({ groups, repo, empty }: { groups: Group[]; repo?: number; empty: string }) {
  if (!groups.length) return <p className="muted">{empty}</p>;
  return <div className="queue">{groups.map((g) => { const d = describe(g, repo), one = repo ?? (g.repos === 1 ? g.repo_id : 0);
    return <Link key={g.key} href={one ? `/repo/?id=${one}&tab=Findings&category=${g.category}&group=${encodeURIComponent(g.key)}` : `/findings/?category=${g.category}&group=${encodeURIComponent(g.key)}`}>
      <span className="chip"><Icon name={g.category} color={`var(--${SEVERITIES[g.worst - 1]})`} /></span>
      <span><strong className="wrap">{d.name}</strong><span className="small muted wrap">{d.where}{g.exploited && ", used in real attacks"}</span></span>
      <Tally counts={listOf(g).slice(0, 2)} /></Link>; })}</div>;
}
