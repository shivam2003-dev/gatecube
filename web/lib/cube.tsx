import Link from "next/link";
import type { Category, Count, Grades, Letter, Repo, Severity } from "./api";
import { SEVERITIES } from "./api";

type Faces = Partial<Grades["faces"]>;
export const fill = (l: Letter | undefined) => (l ? `var(--${l.toLowerCase()})` : "var(--none)");
export const FACE_NAMES = { code: "Code security", supply: "Supply chain", quality: "Code quality" } as const;
const K = 0.866;

/** Lit cube drawn around its centre. Top is code security, left is supply chain, right is code quality. */
function Body({ s, faces, scanning }: { s: number; faces?: Faces; scanning?: boolean }) {
  const w = s * K, h = s / 2, f = faces ?? {}, t = s * 0.54;
  const top = `0,${-s} ${w},${-h} 0,0 ${-w},${-h}`;
  const left = `${-w},${-h} 0,0 0,${s} ${-w},${h}`, right = `${w},${-h} 0,0 0,${s} ${w},${h}`;
  const hull = `0,${-s} ${w},${-h} ${w},${h} 0,${s} ${-w},${h} ${-w},${-h}`;
  return (
    <g>
      <polygon points={top} fill={fill(f.code)} /><polygon points={top} fill="url(#lit)" />
      <polygon points={left} fill={fill(f.supply)} /><polygon points={left} fill="url(#side)" />
      <polygon points={right} fill={fill(f.quality)} /><polygon points={right} fill="url(#shade)" />
      <path d={`M${-w} ${-h}L0 0L${w} ${-h}M0 0V${s}`} fill="none" stroke="#fff" strokeOpacity=".55" strokeWidth={Math.max(1, s * 0.022)} strokeLinecap="round" />
      {s >= 24 && <>
        {f.code && <text fontSize={t} transform={`matrix(.866 .5 -.866 .5 0 ${-h})`}>{f.code}</text>}
        {f.supply && <text fontSize={t} transform={`matrix(.866 .5 0 1 ${-w / 2} ${s / 4})`}>{f.supply}</text>}
        {f.quality && <text fontSize={t} transform={`matrix(.866 -.5 0 1 ${w / 2} ${s / 4})`}>{f.quality}</text>}
      </>}
      {scanning && (
        <g className="beam" style={{ ["--drop" as string]: `${s}px` }}>
          <polygon points={`0,${-s * 1.08} ${w * 1.12},${-h} 0,${s * 0.08} ${-w * 1.12},${-h}`} fill="var(--accent)" fillOpacity=".35" stroke="var(--accent)" strokeWidth={s * 0.03} />
        </g>
      )}
      <polygon className="rim" points={hull} fill="none" />
    </g>
  );
}

function Light() {
  return (
    <defs>
      <linearGradient id="lit" x1="0" y1="0" x2="1" y2="1"><stop stopColor="#fff" stopOpacity=".42" /><stop offset="1" stopColor="#fff" stopOpacity=".04" /></linearGradient>
      <linearGradient id="side" x1="0" y1="0" x2=".4" y2="1"><stop stopColor="#fff" stopOpacity=".1" /><stop offset="1" stopColor="#050a1c" stopOpacity=".2" /></linearGradient>
      <linearGradient id="shade" x1="1" y1="0" x2=".5" y2="1"><stop stopColor="#050a1c" stopOpacity=".1" /><stop offset="1" stopColor="#050a1c" stopOpacity=".32" /></linearGradient>
    </defs>
  );
}

export function Cube({ size, faces, scanning }: { size: number; faces?: Faces; scanning?: boolean }) {
  const p = size * (scanning ? 1.14 : 1.02);
  return (
    <svg className="cube" width={2 * p * K} height={2 * p} viewBox={`${-p * K} ${-p} ${2 * p * K} ${2 * p}`} aria-hidden="true">
      <Light /><Body s={size} faces={faces} scanning={scanning} />
    </svg>
  );
}

type Item = { id: number; label: string; faces?: Faces; scanning?: boolean; dim?: boolean; href?: string };

/** Cubes standing on an isometric floor. The drawing scales to its container, whatever the count. */
export function Scene({ items, onPoint }: { items: Item[]; onPoint?: (id: number | null) => void }) {
  const s = 50, gap = 1.34, side = Math.max(1, Math.ceil(Math.sqrt(items.length))), edge = side < 3 ? 2 : 1, n = side + edge * 2;
  const at = (x: number, y: number) => [(x - y) * s * K * gap, ((x + y) * s * gap) / 2];
  const tw = s * K * gap * 0.94, th = (s / 2) * gap * 0.94;
  const cells = Array.from({ length: n * n }, (_, i) => [i % n, Math.floor(i / n)]);
  const halfW = n * s * K * gap, height = n * s * gap;
  // Fill from the back corner so nearer cubes cover farther ones.
  const slots = Array.from({ length: side * side }, (_, i) => [i % side, Math.floor(i / side)])
    .sort((a, b) => a[0] + a[1] - (b[0] + b[1]) || a[0] - b[0]).slice(0, items.length);
  const crop = side === 1 ? 0.62 : side < 3 ? 0.76 : 0.94;
  const cy = height / 2 - (s * gap) / 2 - s * 0.7;
  return (
    <svg className="scene" viewBox={`${-halfW * crop} ${cy - (height / 2 + s) * crop} ${2 * halfW * crop} ${(height + 2 * s) * crop}`} role={onPoint ? "group" : undefined} aria-label={onPoint ? "Repositories" : undefined} aria-hidden={onPoint ? undefined : true}>
      <Light />
      <defs><radialGradient id="fade"><stop offset=".45" stopColor="#fff" /><stop offset="1" stopColor="#fff" stopOpacity="0" /></radialGradient>
        <mask id="floor" maskUnits="userSpaceOnUse" x={-halfW} y={-height} width={2 * halfW} height={3 * height}><ellipse cx="0" cy={height / 2 - (s * gap) / 2} rx={halfW} ry={height / 1.7} fill="url(#fade)" /></mask></defs>
      <g mask="url(#floor)">{cells.map(([x, y]) => { const [px, py] = at(x, y); return <polygon key={`${x}.${y}`} className="tile" points={`${px},${py - th} ${px + tw},${py} ${px},${py + th} ${px - tw},${py}`} />; })}</g>
      {items.map((it, i) => {
        const [px, py] = at(slots[i][0] + edge, slots[i][1] + edge);
        const drawn = <>
          <ellipse cx="0" cy="2" rx={s * 0.98} ry={s * 0.54} className="ground" />
          <g className="drop" style={{ animationDelay: `${Math.min(i * 45, 900)}ms` }}><g className="body"><g transform={`translate(0 ${-s / 2})`} opacity={it.dim ? 0.45 : 1}><Body s={s} faces={it.faces} scanning={it.scanning} /></g></g></g>
        </>;
        return (
          <g key={it.id} transform={`translate(${px} ${py})`}>
            {it.href ? <Link href={it.href} aria-label={it.label} onMouseEnter={() => onPoint?.(it.id)} onMouseLeave={() => onPoint?.(null)} onFocus={() => onPoint?.(it.id)} onBlur={() => onPoint?.(null)}>{drawn}</Link> : drawn}
          </g>
        );
      })}
    </svg>
  );
}

export function LetterBox({ value }: { value: Letter | undefined }) {
  return <span className={"letter" + (value ? "" : " none")} style={{ background: fill(value) }}>{value ?? "?"}</span>;
}

const SHAPES: Record<Severity, string> = {
  critical: "M4 0h4l4 4v4l-4 4H4L0 8V4z", high: "M6 0l6 12H0z", medium: "M6 0l6 6-6 6-6-6z", low: "M1 4h10v4H1z" };
export const title = (s: string) => s[0].toUpperCase() + s.slice(1);
export const SevIcon = ({ level }: { level: Severity }) => <svg width="12" height="12" aria-hidden="true"><path d={SHAPES[level]} fill={`var(--${level})`} /></svg>;
export function Sev({ level, n }: { level: Severity; n?: number }) {
  return <span className="sev"><SevIcon level={level} />{title(level)}{n != null && <span className="nums muted">{n.toLocaleString("en")}</span>}</span>;
}

export const countOf = (m: Count[], c: Category | null, s: Severity) =>
  m.reduce((a, x) => a + (x.severity === s && (!c || x.category === c) ? x.n : 0), 0);
/** Stacked severity bar. width is a share of the track, 0 to 1. */
export function Track({ counts, width = 1 }: { counts: number[]; width?: number }) {
  return <span className="track" style={{ width: `${width * 100}%` }} aria-hidden="true">{counts.map((n, i) => n > 0 && <i key={i} style={{ flex: `${n} 0 0`, background: `var(--${SEVERITIES[i]})` }} />)}</span>;
}

const GATE = { passed: "Gate passed", failed: "Gate failed", unknown: "Gate not decided" } as const;
export function gateText(r: Repo) {
  if (!r.grades) return r.scan_status === "failed" ? "Scan failed" : r.scan_status === "running" ? "Running the first scan" : r.scan_status ? "Waiting for first scan" : "Not scanned";
  return GATE[r.grades.gate];
}
export const isActive = (r: Repo) => r.scan_status === "queued" || r.scan_status === "running";
