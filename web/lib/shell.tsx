"use client";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useState } from "react";
import { call, useApi, type System } from "./api";
import { Cube, Scene } from "./cube";
import { Icon, type IconName } from "./icons";

const LINKS: [string, string, IconName][] = [["/", "Overview", "overview"], ["/repositories/", "Repositories", "repositories"], ["/findings/", "Findings", "findings"], ["/settings/", "Settings", "settings"]];

function flipTheme() {
  const root = document.documentElement, next = root.dataset.theme === "light" ? "dark" : "light";
  root.dataset.theme = next;
  try { localStorage.theme = next; } catch { /* private window: the choice lasts until reload */ }
}

export default function Shell({ children }: { children: React.ReactNode }) {
  const [signedIn, setSignedIn] = useState<boolean | null>(null);
  const { data, error, reload } = useApi<System>(signedIn === false ? null : "/system", 15000);
  const path = usePathname().replace(/\/?$/, "/");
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
        <Link href="/" className="brand"><Cube size={16} faces={{ code: "A", supply: "C", quality: "E" }} />Gatecube</Link>
        <nav aria-label="Main">
          {LINKS.map(([href, name, icon]) => (
            <Link key={href} href={href} aria-current={path === href || (href === "/repositories/" && path === "/repo/") ? "page" : undefined}><Icon name={icon} />{name}</Link>
          ))}
        </nav>
        <div className="foot">
          <span className={"pulse" + (data?.worker_alive ? " on" : "")}>{data?.worker_alive ? "Scanner is running" : "Scanner is stopped"}</span>
          <button onClick={flipTheme}><Icon name="sun" size={17} />Switch theme</button>
          <button onClick={() => call("/logout", "POST").finally(() => setSignedIn(false))}><Icon name="exit" size={17} />Sign out</button>
        </div>
      </header>
      <main className="main">
        {data && !data.worker_alive && <p className="notice bad" role="alert">The scanner is stopped, so queued scans will wait. Start it with <code>docker compose up -d worker</code>.</p>}
        {error && <p className="notice bad" role="alert">{error}</p>}
        {children}
      </main>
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
