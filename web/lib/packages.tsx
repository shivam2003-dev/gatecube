"use client";
import Link from "next/link";
import { Fragment, useEffect, useState } from "react";
import { num, plural, useApi, type Package } from "./api";
import { SevIcon } from "./cube";
import { Icon } from "./icons";

const SCOPES = [["", "All"], ["direct", "Direct"], ["transitive", "Transitive"], ["image", "In images"]] as const;
const PAGE = 50;

function Why({ p }: { p: Package }) {
  if (p.image) return <p>Part of the image <code>{p.image}</code>. {p.places > 1 && `It is in ${p.places} places there. `}Update the image to update this package.</p>;
  if (p.scope === "direct") return <p>Your project asks for it in <code>{p.file || "its project file"}</code>.</p>;
  if (!p.path.length) return <p>{p.scope === "transitive" ? "Another package brings it in. The lockfile does not say which one." : "It is not known whether your project asks for this package or another package brings it in."}</p>;
  return <ol className="chain" aria-label="How this package gets in"><li>Your project</li>{p.path.map((x) => <li key={x}>{x}</li>)}<li><strong>{p.name}@{p.version}</strong></li></ol>;
}

export function Packages({ repo, initial = "" }: { repo?: number; initial?: string }) {
  const [q, setQ] = useState(initial), [query, setQuery] = useState(initial);
  const [scope, setScope] = useState(""), [risky, setRisky] = useState(false), [page, setPage] = useState(0), [open, setOpen] = useState("");
  useEffect(() => { const t = setTimeout(() => { setQuery(q); }, 250); return () => clearTimeout(t); }, [q]);
  useEffect(() => { setPage(0); setOpen(""); }, [query, scope, risky]);
  const params = new URLSearchParams({ q: query, limit: String(PAGE), offset: String(page * PAGE), ...(scope && { scope }), ...(risky && { vulnerable: "true" }), ...(repo && { repo: String(repo) }) });
  const { data, error } = useApi<{ total: number; items: Package[] }>(`/packages?${params}`);
  return (
    <section className="stack">
      <div className="filters">
        <label className="field"><Icon name="search" size={17} /><span className="sr">Search packages</span><input type="search" placeholder="Search by name or name@version" value={q} onChange={(e) => setQ(e.target.value)} /></label>
        <div className="segments" role="group" aria-label="How it gets in">{SCOPES.map(([k, v]) => <button key={k} aria-pressed={scope === k} onClick={() => setScope(k)}>{v}</button>)}</div>
        <button className="btn" aria-pressed={risky} onClick={() => setRisky(!risky)}>Vulnerable only</button>
      </div>
      {error && <p role="alert">{error}</p>}
      {data && <>
        <p className="muted small" aria-live="polite">{plural(data.total, "package")}</p>
        {data.items.length ? <div className="sheet"><table className="packages">
          <thead><tr><th scope="col">Package</th><th scope="col">Relationship</th>{!repo && <th scope="col">Repository</th>}<th scope="col">Licence</th><th scope="col">Vulnerabilities</th></tr></thead>
          <tbody>{data.items.map((p, i) => { const key = `${i}${p.name}`, on = open === key; return <Fragment key={key}>
            <tr data-open={on}>
              <th scope="row"><button className="open" aria-expanded={on} onClick={() => setOpen(on ? "" : key)}><Icon name="chevron" size={15} /><span className="wrap">{p.name} <span className="muted">{p.version}</span><span className="small muted" style={{ display: "block" }}>{p.ecosystem}{p.places > 1 && `, in ${p.places} places`}</span></span></button></th>
              <td>{p.image ? "In an image" : { direct: "Direct", transitive: "Transitive", unknown: "Not known" }[p.scope]}{p.dev && <span className="small muted" style={{ display: "block" }}>Development only</span>}</td>
              {!repo && <td className="wrap"><Link href={`/repo/?id=${p.repo_id}&tab=Packages`}>{p.full_name}</Link></td>}
              <td className="wrap small">{p.licences.join(", ") || <span className="muted">Not stated</span>}</td>
              <td>{p.vulnerabilities > 0 && p.worst ? <span className="sev"><SevIcon level={p.worst} />{num(p.vulnerabilities)}</span> : <span className="muted">None known</span>}</td>
            </tr>
            {on && <tr className="why"><td colSpan={repo ? 4 : 5}><Why p={p} /></td></tr>}
          </Fragment>; })}</tbody></table></div> : <p className="sheet pad">No package matches.</p>}
        {data.total > PAGE && <div className="row"><button className="btn" disabled={!page} onClick={() => setPage(page - 1)}>Previous</button>
          <span className="nums">{num(page * PAGE + 1)} to {num(Math.min(data.total, (page + 1) * PAGE))} of {num(data.total)}</span>
          <button className="btn" disabled={(page + 1) * PAGE >= data.total} onClick={() => setPage(page + 1)}>Next</button></div>}
      </>}
    </section>
  );
}
