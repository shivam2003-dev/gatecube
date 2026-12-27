"use client";
import { useState } from "react";
import { num, plural, SEVERITIES, useApi, type Trend } from "./api";
import { Sev } from "./cube";

const day = (d: string) => new Date(d + "T00:00").toLocaleDateString(undefined, { day: "numeric", month: "short" });

/** Are we getting better? New against repaired findings, repair time, and how often people said "not a problem". */
export function Trends({ repo }: { repo?: number }) {
  const { data } = useApi<Trend>("/trend" + (repo ? `?repo=${repo}` : ""), 60000), [at, setAt] = useState<number | null>(null);
  if (!data) return null;
  const top = Math.max(1, ...data.weeks.flatMap((w) => [w.opened, w.fixed])), w = data.weeks[at ?? data.weeks.length - 1];
  const judged = data.judged.fixed + data.judged.ignored, speeds = SEVERITIES.filter((s) => data.repair_days[s] != null);
  return <section className="panel trend">
    <div className="row between"><h2>New and repaired findings</h2><p className="small" aria-live="polite"><strong>Week of {day(w.week)}:</strong> {num(w.opened)} new, {num(w.fixed)} repaired</p></div>
    <div className="bars12" onMouseLeave={() => setAt(null)}>{data.weeks.map((x, i) => <button key={x.week} aria-label={`Week of ${day(x.week)}: ${x.opened} new, ${x.fixed} repaired`} onMouseEnter={() => setAt(i)} onFocus={() => setAt(i)} onBlur={() => setAt(null)}>
      <span className="up"><i style={{ height: Math.round((86 * x.opened) / top) }} /></span><span className="down"><i style={{ height: x.fixed ? Math.max(3, Math.round((86 * x.fixed) / top)) : 0 }} /></span><span className="small muted">{i % 3 === 2 ? day(x.week) : ""}</span></button>)}</div>
    <div className="legend"><span className="key"><i className="new" />New, above the line</span><span className="key"><i className="gone" />Repaired, below the line</span></div>
    <dl className="strip">
      <div><dt>Half are repaired within</dt><dd>{speeds.length ? <span className="row">{speeds.map((s) => <span key={s} className="row" style={{ gap: 6 }}><Sev level={s} />{data.repair_days[s]! < 1 ? "a day" : plural(data.repair_days[s]!, "day")}</span>)}</span> : "Not known yet"}</dd></div>
      <div><dt>Dismissed as no problem</dt><dd>{judged ? `${Math.round((100 * data.judged.ignored) / judged)}% of ${num(judged)} closed` : "None closed yet"}</dd></div></dl>
  </section>;
}
