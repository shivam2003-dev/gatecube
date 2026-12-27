"use client";
import { useCallback, useEffect, useRef, useState } from "react";

export type Severity = "critical" | "high" | "medium" | "low";
export type Category = "vulnerability" | "secret" | "malware" | "dependency" | "image" | "ai" | "iac" | "crypto" | "quality";
export type Letter = "A" | "B" | "C" | "D" | "E" | null;
export type Count = { category: Category; severity: Severity; n: number };
export type Grades = {
  faces: { code: Letter; supply: Letter; quality: Letter };
  parts?: { reliability: Letter; maintainability: Letter };
  debt_minutes?: number; debt_ratio?: number;
  gate: "passed" | "failed" | "unknown";
  conditions: { name: string; found: number }[];
};
export type Stats = Partial<{
  code: number; comment: number; files: number; functions: number; avg_complexity: number; complex_functions: number;
  duplication_pct: number; commits: number; contributors: number; last_commit: number; weekly_commits: number[];
  ai_tasks: number; ai_claims: number; ai_kept: number; ai_cost: number; ai_model: string; avg_cognitive: number; test_files: number; generated_files: number; direct: number; transitive: number; scope_unknown: number;
  unresolved_manifests: string[]; sbom_fields: Record<string, number>; sbom_components: number; bus_factor: number;
  hotspots: { file: string; commits: number; complexity: number; authors: number; score: number }[];
  coupling: { a: string; b: string; together: number; share: number }[]; practices: Record<string, boolean>;
  packages: number; files_scanned: number; unparsed_files: number; rule_errors: number;
  languages: { name: string; files: number; code: number; comment: number; data?: boolean }[];
}>;
export type Repo = {
  id: number; full_name: string; private: boolean; enabled: boolean; ai: boolean; connected: boolean; default_branch: string | null;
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
export type RepoDetail = Repo & { categories: Count[]; boms: string[]; scans: Scan[]; measures: Measure[]; images: Image[]; review: Review | null };
export type Review = {
  id: number; repo_id: number; full_name: string; private: boolean; status: "queued" | "running" | "stopping" | "done" | "partial" | "failed"; reason: string; model: string;
  sha: string | null; branch: string | null; error: string | null; numbers: { tasks?: number; claims?: number; checked?: number; kept?: number }; cost: number; tokens: number; calls: number;
  created_at: string; started_at: string | null; finished_at: string | null; total: number; finished: number; counts: Counts;
};
export type ReviewDetail = Review & { summary: string; steps: { kind: "plan" | "hunt" | "check" | "join"; title: string; status: "waiting" | "running" | "done" | "failed"; detail: string }[];
  rejected: { title: string; cwe: string; severity: string; file: string; line: number; reason: string }[]; findings: Finding[] };
export type Measure = { key: string; group: string; name: string; unit: string; value: number | null; state: "good" | "warn" | "bad" | "unknown"; meaning: string; target: string };
export type Counts = Partial<Record<Severity, number>>;
export type Image = { ref: string; file: string; line: number | null; final: boolean; status: "done" | "failed" | "skipped"; detail: string | null; counts: Counts | null; fixable: number;
  info: { os?: string; digest?: string; size?: number; packages?: number; eol?: boolean } };
export type Group = Record<Severity, number> & {
  key: string; category: Category; n: number; repos: number; full_name: string; repo_id: number; files: number; file: string; title: string; package: string | null;
  image: string | null; exploited: boolean; epss: number; fixable: number; worst: number; cwe: string | null; cwe_name: string | null; scope: string | null;
};
export type Package = { repo_id: number; full_name: string; ecosystem: string; name: string; version: string; scope: "direct" | "transitive" | "unknown"; dev: boolean | null; used: boolean | null;
  path: string[]; licences: string[]; file: string; image: string; vulnerabilities: number; worst: Severity | null; places: number };
export type Rating = { letter: Letter; bad: number };
export type Ratings = Record<"releasability" | "code" | "supply" | "quality", Rating>;
export type Portfolio = { id: number; name: string; description: string; parent_id: number | null; pattern: string | null; repos: number; scanned: number; code: number; ratings: Ratings };
export type PortfolioDetail = Omit<Portfolio, "repos"> & {
  repos: { id: number; full_name: string; grades: Grades | null; finished_at: string | null; code: number; counts: Counts }[];
  children: { id: number; name: string; repos: number; ratings: Ratings }[]; history: (Record<keyof Ratings, Letter> & { day: string; scanned: number })[] };
export type Standards = { owasp: { id: string; name: string; counts: Counts }[]; top25: Weakness[]; cwe: Weakness[] };
export type Weakness = { id: string; name: string; counts: Counts; rank: number | null };
export type Finding = {
  id: number; repo_id: number; full_name: string; category: Category; severity: Severity; rule: string; title: string;
  description: string; file: string; line: number | null; status: "open" | "ignored" | "fixed"; ignore_reason: string | null;
  first_seen: string; sha: string | null; step: string; weaknesses: { id: string; name: string }[]; owasp: { id: string; name: string }[];
  meta: {
    snippet?: { start: number; lines: string[] } | null; cwe?: string[]; owasp?: string[]; references?: string[];
    package?: string; version?: string; ecosystem?: string; cve?: string; fixed?: string[]; epss?: number;
    exploited?: boolean; unrated?: boolean; masked?: string; commit?: string; in_head?: boolean; occurrences?: number;
    confidence?: string; scope?: string; path?: (string | { file: string; line: number; what: string })[]; dev?: boolean | null; used?: boolean | null; image?: string; inside?: string; wont_fix?: boolean; effort?: number; fix?: string; review?: string; model?: string; attack?: string; impact?: string; fixed_code?: string; quote?: string; end?: number;
    also?: { title: string; file: string; line: number }[];
  };
};
export type System = {
  ai: { ready: boolean; model?: string; host?: string; limit?: number; spent: number; calls: number };
  databases: Record<string, { ok: boolean; at: number; detail: string; good: number | null }> | null;
  worker_alive: boolean;
  github: { name: string; slug: string; url: string; owner: string } | null;
  github_sync: { at: number; repos: number } | null;
  github_error: { at: number; detail: string } | null;
};
export type Overview = System & { repos: Repo[]; matrix: Count[]; first: Group[]; fixed_30d: number };

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];
export const CATEGORIES: Record<Category, string> = {
  vulnerability: "Code vulnerabilities", secret: "Secrets", malware: "Malware", dependency: "Dependencies", image: "Container images", ai: "AI scans",
  iac: "Infrastructure config", crypto: "Cryptography", quality: "Code quality",
};
export const STEPS: Record<string, string> = {
  clone: "Clone repository", sast: "Code and config rules", secrets: "Secrets in code and history",
  deps: "Dependencies and SBOM", malware: "Malware", stats: "Quality, tests and history", lint: "C, C++ and shell checks", images: "Container images", cbom: "Cryptography and CBOM", registry: "Packages exist and are established",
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
export const compact = (n: number | undefined | null) => Intl.NumberFormat("en", { notation: "compact", maximumFractionDigits: 1 }).format(n ?? 0);
export const listOf = (c: Counts | null | undefined) => SEVERITIES.map((s) => c?.[s] ?? 0);
export const sum = (a: number[]) => a.reduce((x, y) => x + y, 0);
export const effort = (minutes: number) => minutes < 60 ? `${minutes} min` : minutes < 480 ? `${Math.round(minutes / 60)} h` : plural(Math.round(minutes / 480), "day");
export const took = (from: string | null, to: string | null) => {
  if (!from) return "";
  const s = Math.max(0, Math.round((Date.parse(to ?? new Date().toISOString()) - Date.parse(from)) / 1000));
  return s < 60 ? `${s} s` : `${Math.floor(s / 60)} min ${s % 60} s`;
};

export type Gate = "passed" | "failed" | "unknown";
export type Pull = { id: number; repo_id: number; full_name: string; number: number; title: string; author: string; status: "queued" | "running" | "done" | "partial" | "failed"; error: string | null;
  head_sha: string; finished_at: string | null; gate: Gate | null; risk: "low" | "medium" | "high" | null; added: number | null; assisted: boolean };
export type PullDetail = Omit<Pull, "risk" | "gate" | "added" | "assisted"> & { body: string; base_ref: string; result: {
  gate?: Gate; conditions?: { name: string; found: number }[]; risk?: { level: "low" | "medium" | "high"; reasons: string[] }; ai_evidence?: string[]; contract_breaks?: string[]; source_files?: number; test_files?: number;
  commits?: number; files?: number; failed_steps?: string[]; fixed?: number; added?: number; packages?: { ecosystem: string; name: string; version: string; scope: string; licences: string[] }[];
  findings?: { category: Category; rule: string; severity: Severity; file: string; line: number | null; title: string; description: string; cwe: string[]; snippet?: { start: number; lines: string[] } }[];
  intent?: { summary: string; verdict: "matches" | "partly" | "differs" | "unclear"; missing: string[]; extra: string[]; look_at: string[]; cut: boolean } } };
export type OpenPull = { number: number; title: string; author: string; draft: boolean; head_sha: string; updated_at: string };
export type Fix = { status: "queued" | "running" | "ready" | "failed"; error: string | null; explanation: string; diff: string; checks: { name: string; ok: boolean | null }[]; sha: string | null; model: string | null; cost: number | null };
export type Policy = { scope: "all" | "new"; days: number; coverage: number | null; deny: string[]; strict_ai: boolean; licences: { licence: string; n: number; repos: number; denied: boolean }[]; unstated: number };
export type Rule = { id: number; name: string; wish: string; body: string; extension: string; bad: string[]; good: string[]; status: "drafting" | "checking" | "failed" | "off" | "on"; result: string; findings: number };
export type Trend = { weeks: { week: string; opened: number; fixed: number }[]; judged: { ignored: number; fixed: number }; repair_days: Partial<Record<Severity, number>> };
