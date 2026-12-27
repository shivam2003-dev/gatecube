"use client";
import Link from "next/link";
import { useEffect, useState } from "react";
import { ago, call, CATEGORIES, num, plural, SEVERITIES, useApi, type Category, type Finding } from "./api";
import { Sev } from "./cube";

const safe = (u: string) => /^https:\/\//.test(u);
const PAGE = 50;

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
  if (f.category === "dependency" && m.package) {
    facts.push(["Installed", `${m.package} ${m.version}`]);
    facts.push(["Fixed in", m.fixed?.length ? m.fixed.join(", ") : "No fixed version yet"]);
    if (m.exploited) facts.push(["Exploited", "Yes, listed by CISA as used in real attacks"]);
    if (m.epss) facts.push(["Chance of attack", `${(m.epss * 100).toFixed(m.epss < 0.01 ? 2 : 0)}% in the next 30 days (EPSS)`]);
    if (m.unrated) facts.push(["Severity", "Not rated yet by the advisory, shown as low"]);
  }
  if (f.category === "secret") {
    facts.push(["Value", <code key="v">{m.masked}</code>]);
    facts.push(["Seen", plural(m.occurrences ?? 1, "time") + (m.in_head ? ", still in the current code" : ", only in git history")]);
  }
  if (m.cwe?.length) facts.push(["Weakness", m.cwe.join("; ")]);
  if (m.confidence) facts.push(["Rule confidence", m.confidence]);
  facts.push(["Rule", <code key="r">{f.rule}</code>], ["First seen", ago(f.first_seen)]);
  if (f.ignore_reason) facts.push(["Ignored because", f.ignore_reason]);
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
    </div>
  );
}

export function Findings({ repo, initial, version = 0, changed }: {
  repo?: number; initial: URLSearchParams; version?: string | number; changed?: () => void;
}) {
  const [filter, setFilter] = useState({
    category: initial.get("category") ?? "", severity: initial.get("severity") ?? "", status: "open", q: "" });
  const [query, setQuery] = useState("");
  const [page, setPage] = useState(0);
  const [open, setOpen] = useState<number | null>(Number(initial.get("finding")) || null);
  useEffect(() => { const t = setTimeout(() => { setFilter((f) => (f.q === query ? f : { ...f, q: query })); }, 250); return () => clearTimeout(t); }, [query]);
  useEffect(() => setPage(0), [filter]);
  const params = new URLSearchParams(Object.entries(filter).filter(([, v]) => v));
  if (repo) params.set("repo", String(repo));
  params.set("limit", String(PAGE));
  params.set("offset", String(page * PAGE));
  const { data, error, reload } = useApi<{ total: number; items: Finding[] }>(`/findings?${params}`);
  useEffect(() => { reload(); }, [version, reload]);
  const pick = (k: keyof typeof filter) => (e: React.ChangeEvent<HTMLSelectElement>) => setFilter({ ...filter, [k]: e.target.value });
  return (
    <section className="stack" aria-label="Findings">
      <div className="row">
        <input className="input" type="search" aria-label="Search findings" placeholder="Search title, file or rule" style={{ flex: "1 1 220px" }} value={query} onChange={(e) => setQuery(e.target.value)} />
        <select className="input" aria-label="Type" value={filter.category} onChange={pick("category")}>
          <option value="">All types</option>{(Object.keys(CATEGORIES) as Category[]).map((c) => <option key={c} value={c}>{CATEGORIES[c]}</option>)}
        </select>
        <select className="input" aria-label="Severity" value={filter.severity} onChange={pick("severity")}>
          <option value="">All severities</option>{SEVERITIES.map((s) => <option key={s} value={s}>{s[0].toUpperCase() + s.slice(1)}</option>)}
        </select>
        <select className="input" aria-label="Status" value={filter.status} onChange={pick("status")}>
          <option value="open">Open</option><option value="ignored">Ignored</option><option value="fixed">Fixed</option>
        </select>
      </div>
      {error && <p role="alert">{error}</p>}
      {data && (
        <>
          <p className="muted small" aria-live="polite">{plural(data.total, "finding")}</p>
          {data.items.length > 0 ? (
            <div className="sheet">
              {data.items.map((f) => (
                <div className="finding" key={f.id} data-open={open === f.id}>
                  <button aria-expanded={open === f.id} onClick={() => setOpen(open === f.id ? null : f.id)}>
                    <Sev level={f.severity} />
                    <span><span className="title">{f.title}</span><br />
                      <span className="where">{!repo && `${f.full_name}: `}{f.file}{f.line ? `, line ${f.line}` : ""}</span></span>
                    <span className="row">{f.meta.exploited && <span className="tag hot">Used in attacks</span>}
                      {!!f.meta.fixed?.length && <span className="tag">Fix available</span>}</span>
                  </button>
                  {open === f.id && <Detail f={f} changed={() => { setOpen(null); reload(); changed?.(); }} />}
                </div>
              ))}
            </div>
          ) : <p className="sheet pad">Nothing matches these filters.</p>}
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
