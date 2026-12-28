"use client";
import { useState } from "react";
import { call, plural, useApi, type Letter, type Overview, type Portfolio, type PortfolioDetail, type Ratings } from "./api";
import { LetterBox } from "./cube";

export const RATINGS: [keyof Ratings, string, (n: number) => string][] = [
  ["releasability", "Release ready", (n) => (n ? `${n} ${n === 1 ? "fails" : "fail"} the gate` : "None fail the gate")], ["code", "Code security", (n) => (n ? `${n} at D or E` : "None at D or E")],
  ["supply", "Supply chain", (n) => (n ? `${n} at D or E` : "None at D or E")], ["quality", "Code quality", (n) => (n ? `${n} at D or E` : "None at D or E")]];

export function RatingRow({ ratings }: { ratings: Ratings }) {
  return <span className="ratings">{RATINGS.map(([k, name, bad]) => <span key={k}><LetterBox value={ratings[k].letter} /><span><span>{name}</span><span className="small muted">{bad(ratings[k].bad)}</span></span></span>)}</span>;
}

/** What the rating was before its last change, for example "was B until 3 weeks ago". */
export function before(history: PortfolioDetail["history"], key: keyof Ratings, now: Letter) {
  for (let i = history.length - 1; i >= 0; i--) if (history[i][key] !== now) return history[i][key] ? `Was ${history[i][key]} ${plural(history.length - 1 - i || 1, "week")} ago` : "New";
  return history.length > 1 ? `${now} for ${plural(history.length - 1, "week")}` : "First week";
}

export function EditPortfolio({ all, old, done, cancel }: { all: Portfolio[]; old?: PortfolioDetail; done: (id: number) => void; cancel: () => void }) {
  const { data } = useApi<Overview>("/overview");
  const [form, setForm] = useState({ name: old?.name ?? "", description: old?.description ?? "", parent_id: old?.parent_id ?? null, pattern: old?.pattern ?? "" });
  const [byName, setByName] = useState(!!old?.pattern);
  const [picked, setPicked] = useState(new Set(old && !old.pattern ? old.repos.map((r) => r.id) : []));
  const [q, setQ] = useState(""), [error, setError] = useState("");
  const globs = form.pattern.split(",").map((g) => g.trim().toLowerCase()).filter(Boolean).map((g) => new RegExp("^" + g.replace(/[.+^${}()|\\[\]]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".") + "$"));
  const matching = data?.repos.filter((r) => globs.some((g) => g.test(r.full_name.toLowerCase()))) ?? [];
  return (
    <form className="panel" onSubmit={async (e) => {
      e.preventDefault();
      try { const { id } = await call<{ id: number }>(old ? `/portfolios/${old.id}` : "/portfolios", old ? "PUT" : "POST", { ...form, pattern: byName ? form.pattern : "", repos: byName ? [] : [...picked] }); done(id); } catch (x) { setError((x as Error).message); }
    }}>
      <h2>{old ? "Change portfolio" : "New portfolio"}</h2>
      <div className="formgrid">
        <label>Name<input className="input" required maxLength={100} autoFocus value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} /></label>
        <label>Inside<select className="input" value={form.parent_id ?? ""} onChange={(e) => setForm({ ...form, parent_id: Number(e.target.value) || null })}><option value="">Nothing, it stands alone</option>{all.filter((p) => p.id !== old?.id).map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}</select></label>
        <label style={{ gridColumn: "1 / -1" }}>Description<input className="input" maxLength={500} value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} /></label>
      </div>
      <div className="segments" role="group" aria-label="How repositories are chosen"><button type="button" aria-pressed={!byName} onClick={() => setByName(false)}>Pick repositories</button><button type="button" aria-pressed={byName} onClick={() => setByName(true)}>Match by name</button></div>
      {byName ? <label>Name pattern<input className="input" required placeholder="acme/payments-*, acme/billing" value={form.pattern} onChange={(e) => setForm({ ...form, pattern: e.target.value })} />
        <span className="small muted">{form.pattern ? `Matches ${plural(matching.length, "repository", "repositories")} now. New ones that match join by themselves.` : "Use * for any text. Separate patterns with commas."}</span></label>
        : <div className="stack"><input className="input" type="search" aria-label="Search repositories" placeholder="Search repositories" value={q} onChange={(e) => setQ(e.target.value)} />
          <div className="picks">{data?.repos.filter((r) => r.full_name.toLowerCase().includes(q.toLowerCase())).map((r) => <label key={r.id}><input type="checkbox" checked={picked.has(r.id)} onChange={(e) => { const next = new Set(picked); if (e.target.checked) next.add(r.id); else next.delete(r.id); setPicked(next); }} /><span className="wrap">{r.full_name}</span></label>)}</div></div>}
      {error && <p className="notice bad" role="alert">{error}</p>}
      <div className="row"><button className="btn primary">{old ? "Save changes" : "Create portfolio"}</button><button type="button" className="btn" onClick={cancel}>Cancel</button></div>
    </form>
  );
}
