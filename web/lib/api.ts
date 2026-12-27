"use client";
import { useCallback, useEffect, useRef, useState } from "react";

export type Severity = "critical" | "high" | "medium" | "low";
export type Category = "vulnerability" | "secret" | "malware" | "dependency" | "iac" | "crypto" | "quality";
export type Letter = "A" | "B" | "C" | "D" | "E" | null;
export type Count = { category: Category; severity: Severity; n: number };
export type Grades = {
  faces: { code: Letter; supply: Letter; quality: Letter };
  density: number;
  gate: "passed" | "failed" | "unknown";
  conditions: { name: string; found: number }[];
};
export type Stats = Partial<{
  code: number; comment: number; files: number; functions: number; avg_complexity: number; complex_functions: number;
  duplication_pct: number; commits: number; contributors: number; last_commit: number; weekly_commits: number[];
  packages: number; files_scanned: number; unparsed_files: number; rule_errors: number;
  languages: { name: string; files: number; code: number; comment: number }[];
}>;
export type Repo = {
  id: number; full_name: string; private: boolean; enabled: boolean; connected: boolean; default_branch: string | null;
  grades: Grades | null; stats: Stats | null; sha: string | null; branch: string | null; finished_at: string | null;
  scan_id: number | null; scan_status: "queued" | "running" | "done" | "partial" | "failed" | null;
  scan_error: string | null; scan_reason: string | null; scan_created: string | null;
  counts: Partial<Record<Severity, number>>; steps_done: number;
};
export type Step = { step: string; status: "running" | "done" | "failed"; seconds: number | null; error: string | null };
export type Scan = {
  id: number; status: string; reason: string; sha: string | null; error: string | null;
  created_at: string; started_at: string | null; finished_at: string | null; steps: Step[];
};
export type RepoDetail = Repo & { categories: Count[]; boms: string[]; scans: Scan[] };
export type Finding = {
  id: number; repo_id: number; full_name: string; category: Category; severity: Severity; rule: string; title: string;
  description: string; file: string; line: number | null; status: "open" | "ignored" | "fixed"; ignore_reason: string | null;
  first_seen: string; sha: string | null; step: string;
  meta: {
    snippet?: { start: number; lines: string[] } | null; cwe?: string[]; owasp?: string[]; references?: string[];
    package?: string; version?: string; ecosystem?: string; cve?: string; fixed?: string[]; epss?: number;
    exploited?: boolean; unrated?: boolean; masked?: string; commit?: string; in_head?: boolean; occurrences?: number;
    confidence?: string;
  };
};
export type System = {
  databases: Record<string, { ok: boolean; at: number; detail: string; good: number | null }> | null;
  worker_alive: boolean;
  github: { name: string; slug: string; url: string; owner: string } | null;
  github_sync: { at: number; repos: number } | null;
  github_error: { at: number; detail: string } | null;
};
export type Overview = System & { repos: Repo[]; matrix: Count[]; first: Finding[]; fixed_30d: number };

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];
export const CATEGORIES: Record<Category, string> = {
  vulnerability: "Code vulnerabilities", secret: "Secrets", malware: "Malware", dependency: "Dependencies",
  iac: "Infrastructure config", crypto: "Cryptography", quality: "Code quality",
};
export const STEPS: Record<string, string> = {
  clone: "Clone repository", sast: "Code and config rules", secrets: "Secrets in code and history",
  deps: "Dependencies and SBOM", malware: "Malware", stats: "Size, complexity, duplication", cbom: "Cryptography and CBOM",
};

export class ApiError extends Error {
  constructor(message: string, public status: number) { super(message); }
}

export async function call<T = unknown>(path: string, method = "GET", body?: unknown): Promise<T> {
  let r: Response;
  try {
    r = await fetch("/api" + path, {
      method,
      headers: { "X-Gatecube": "1", ...(body ? { "Content-Type": "application/json" } : {}) },
      body: body ? JSON.stringify(body) : undefined,
    });
  } catch {
    throw new ApiError("Gatecube is not answering. Check that its containers are running.", 0);
  }
  if (!r.ok) {
    const detail = (await r.json().catch(() => null))?.detail;
    if (r.status === 401 && path !== "/login") window.dispatchEvent(new Event("signed-out"));
    throw new ApiError(typeof detail === "string" ? detail : `Request failed (${r.status})`, r.status);
  }
  return r.json();
}

/** Load a path and refresh it on an interval while the tab is visible. */
export function useApi<T>(path: string | null, everyMs = 0) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const current = useRef(path);
  const load = useCallback(async () => {
    if (!path) return;
    try {
      const next = await call<T>(path);
      if (current.current === path) { setData(next); setError(null); }
    } catch (e) {
      if (current.current === path) setError((e as Error).message);
    }
  }, [path]);
  useEffect(() => {
    current.current = path;
    load();
    if (!everyMs) return;
    const t = setInterval(() => { if (!document.hidden) load(); }, everyMs);
    return () => clearInterval(t);
  }, [path, load, everyMs]);
  return { data, error, reload: load };
}

export const num = (n: number | undefined | null) => (n ?? 0).toLocaleString("en");
export const plural = (n: number, one: string, many = one + "s") => `${num(n)} ${n === 1 ? one : many}`;
export function ago(value: string | number | null | undefined) {
  if (!value) return "never";
  const s = (Date.now() - (typeof value === "number" ? value * 1000 : Date.parse(value))) / 1000;
  if (s < 60) return "just now";
  const [n, unit] = s < 3600 ? [s / 60, "minute"] : s < 86400 ? [s / 3600, "hour"] : s < 86400 * 60 ? [s / 86400, "day"] : [s / 2629800, "month"];
  return `${plural(Math.floor(n as number), unit as string)} ago`;
}
