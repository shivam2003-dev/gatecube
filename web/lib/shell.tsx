"use client";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useRef, useState } from "react";
import { call, STEPS, useApi, type Overview, type System } from "./api";
import { Cube, Scene } from "./cube";
import { Icon, type IconName } from "./icons";

const LINKS: [string, string, IconName][] = [
  ["/", "Overview", "overview"], ["/portfolios/", "Portfolios", "portfolios"], ["/repositories/", "Repositories", "repositories"],
  ["/findings/", "Findings", "findings"], ["/ai/", "AI scans", "ai"], ["/pulls/", "Pull requests", "pull"], ["/packages/", "Packages", "dependency"], ["/standards/", "Standards", "standards"], ["/policy/", "Policy", "policy"], ["/settings/", "Settings", "settings"]];
const PARENT: Record<string, string> = { "/repo/": "/repositories/", "/portfolio/": "/portfolios/" };

function flipTheme() {
  const root = document.documentElement, next = root.dataset.theme === "light" ? "dark" : "light";
  root.dataset.theme = next;
  try { localStorage.theme = next; } catch { /* private window: the choice lasts until reload */ }
}

/** Jump to any page or repository from the keyboard. */
function Jump({ box }: { box: React.RefObject<HTMLDialogElement | null> }) {
  const router = useRouter();
  const [q, setQ] = useState("");
  const [at, setAt] = useState(0);
  const [on, setOn] = useState(false);
  const { data } = useApi<Overview>(on ? "/overview" : null);
  useEffect(() => {
    const key = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") { e.preventDefault(); if (box.current?.open) box.current.close(); else { setOn(true); box.current?.showModal(); } }
    };
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, [box]);
  const all = [...LINKS.map(([href, name, icon]) => ({ href, name, icon })), ...(data?.repos ?? []).map((r) => ({ href: `/repo/?id=${r.id}`, name: r.full_name, icon: "repositories" as IconName }))];
  const hits = all.filter((x) => x.name.toLowerCase().includes(q.toLowerCase())).slice(0, 9);
  const more = q.trim() ? [{ href: `/packages/?q=${encodeURIComponent(q.trim())}`, name: `Find package “${q.trim()}”`, icon: "dependency" as IconName }, { href: `/findings/?q=${encodeURIComponent(q.trim())}`, name: `Find findings with “${q.trim()}”`, icon: "findings" as IconName }] : [];
  const list = [...hits, ...more], go = (href: string) => { box.current?.close(); router.push(href); };
  return (
    <dialog ref={box} className="jump" aria-label="Search" onToggle={(e) => { const open = (e.target as HTMLDialogElement).open; setOn(open); if (!open) { setQ(""); setAt(0); } }} onClick={(e) => { if (e.target === box.current) box.current?.close(); }}>
      <label className="field"><Icon name="search" /><span className="sr">Search</span>
        <input autoFocus placeholder="Search repositories, packages and findings" value={q} onChange={(e) => { setQ(e.target.value); setAt(0); }} onKeyDown={(e) => {
          if (e.key === "ArrowDown" || e.key === "ArrowUp") { e.preventDefault(); setAt((at + (e.key === "ArrowDown" ? 1 : list.length - 1)) % Math.max(1, list.length)); }
          if (e.key === "Enter" && list[at]) go(list[at].href);
        }} /></label>
      <ul>{list.map((x, i) => <li key={x.href}><button data-on={i === at} onMouseMove={() => setAt(i)} onClick={() => go(x.href)}><Icon name={x.icon} size={18} /><span className="wrap">{x.name}</span></button></li>)}</ul>
    </dialog>
  );
}

function Working({ data }: { data: System & { running?: { id: number; full_name: string; steps_done: number } | null; waiting?: number } }) {
  const r = data.running, total = Object.keys(STEPS).length;
  if (!data.worker_alive) return <p className="working"><strong>Scanner is stopped</strong><span className="small muted">Scans wait until it runs again.</span></p>;
  if (!r) return <p className="working idle"><span className="pulse on">Scanner is ready</span></p>;
  return (
    <Link href={`/repo/?id=${r.id}`} className="working">
      <span className="row" style={{ flexWrap: "nowrap" }}><Cube size={15} scanning /><strong className="clip">{r.full_name.split("/")[1]}</strong></span>
      <span className="meter" role="progressbar" aria-label="Scan progress" aria-valuemin={0} aria-valuemax={total} aria-valuenow={r.steps_done}><i style={{ width: `${Math.max(4, (100 * r.steps_done) / total)}%` }} /></span>
      <span className="small muted">Scanning{data.waiting ? `, ${data.waiting} waiting` : ""}</span>
    </Link>
  );
}

export default function Shell({ children }: { children: React.ReactNode }) {
  const [signedIn, setSignedIn] = useState<boolean | null>(null);
  const box = useRef<HTMLDialogElement>(null);
  const { data, error, reload } = useApi<System & { critical?: number }>(signedIn === false ? null : "/system", 4000);
  const raw = usePathname().replace(/\/?$/, "/"), path = PARENT[raw] ?? raw;
  useEffect(() => {
    const out = () => setSignedIn(false);
    window.addEventListener("signed-out", out);
    return () => window.removeEventListener("signed-out", out);
  }, []);
  useEffect(() => { if (data) setSignedIn((s) => (s === null ? true : s)); }, [data]);

  if (signedIn === false) return <SignIn done={() => { setSignedIn(true); reload(); }} />;
  if (signedIn === null) return error ? <p className="pad" role="alert">{error}</p> : null;
  return (
    <div className="shell">
      <header className="side">
        <Link href="/" className="brand"><Cube size={17} faces={{ code: "A", supply: "C", quality: "E" }} />Gatecube</Link>
        <button className="find" onClick={() => box.current?.showModal()}><Icon name="search" size={17} /><span>Search</span><kbd>⌘K</kbd></button>
        <nav aria-label="Main">
          {LINKS.map(([href, name, icon]) => (
            <Link key={href} href={href} aria-current={path === href ? "page" : undefined}><Icon name={icon} size={19} /><span>{name}</span>
              {href === "/findings/" && !!data?.critical && <b title="Critical findings">{data.critical}<span className="sr"> critical</span></b>}</Link>
          ))}
        </nav>
        <div className="foot">
          {data && <Working data={data} />}
          <div className="tools">
            <a href="/docs/" title="Manual"><Icon name="book" size={18} /><span className="sr">Manual</span></a>
            <button onClick={flipTheme} title="Switch theme"><Icon name="sun" size={18} /><span className="sr">Switch theme</span></button>
            <button onClick={() => call("/logout", "POST").finally(() => setSignedIn(false))} title="Sign out"><Icon name="exit" size={18} /><span className="sr">Sign out</span></button>
          </div>
        </div>
      </header>
      <main className="main">
        {data && !data.worker_alive && <p className="notice bad" role="alert">The scanner is stopped, so queued scans will wait. Start it with <code>docker compose up -d worker</code>.</p>}
        {error && <p className="notice bad" role="alert">{error}</p>}
        {children}
      </main>
      <Jump box={box} />
    </div>
  );
}

const SAMPLE = ["AAA", "BAC", "AAB", "CEB", "ABA", "AAA", "DCB", "BAA", "ACA"].map((g, id) => ({
  id, label: "", faces: { code: g[0], supply: g[1], quality: g[2] } as never }));

function SignIn({ done }: { done: () => void }) {
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  return (
    <div className="gatehouse">
      <form onSubmit={async (e) => {
        e.preventDefault();
        try { await call("/login", "POST", { password }); done(); } catch (x) { setError((x as Error).message); }
      }}>
        <h1>Gatecube</h1>
        <p className="muted" style={{ marginBottom: 12 }}>See every repository from three sides: code security, supply chain and code quality.</p>
        <label htmlFor="pw">Password</label>
        <input id="pw" className="input" type="password" autoComplete="current-password" autoFocus value={password} onChange={(e) => setPassword(e.target.value)} />
        {error && <p role="alert">{error}</p>}
        <button className="btn primary">Sign in</button>
        <p className="small muted">The password is ADMIN_PASSWORD in the .env file.</p>
      </form>
      <aside><Scene items={SAMPLE} /></aside>
    </div>
  );
}
