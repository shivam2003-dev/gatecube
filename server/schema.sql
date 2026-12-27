create table if not exists settings (key text primary key, value jsonb not null);

create table if not exists repos (
  id bigserial primary key,
  github_id bigint unique,
  full_name text not null unique,
  private boolean not null default false,
  default_branch text,
  installation_id bigint,
  size_kb bigint not null default 0,
  pushed_at timestamptz,
  enabled boolean not null default true,
  connected boolean not null default true,
  created_at timestamptz not null default now()
);

create table if not exists scans (
  id bigserial primary key,
  repo_id bigint not null references repos on delete cascade,
  status text not null default 'queued' check (status in ('queued','running','done','partial','failed')),
  reason text not null,
  sha text, branch text, error text,
  stats jsonb not null default '{}',
  grades jsonb,
  created_at timestamptz not null default now(),
  started_at timestamptz, finished_at timestamptz
);
create unique index if not exists one_active_scan on scans (repo_id) where status in ('queued','running');
create index if not exists scans_repo on scans (repo_id, id desc);

create table if not exists scan_steps (
  scan_id bigint not null references scans on delete cascade,
  step text not null, status text not null, seconds real, error text,
  primary key (scan_id, step)
);

create table if not exists findings (
  id bigserial primary key,
  repo_id bigint not null references repos on delete cascade,
  fingerprint text not null,
  step text not null,
  category text not null, rule text not null, severity text not null,
  title text not null, description text not null default '',
  file text not null default '', line int,
  meta jsonb not null default '{}',
  status text not null default 'open' check (status in ('open','ignored','fixed')),
  ignore_reason text,
  first_scan bigint, last_scan bigint,
  first_seen timestamptz not null default now(), fixed_at timestamptz,
  unique (repo_id, fingerprint)
);
create index if not exists findings_list on findings (status, repo_id, category, severity);

create table if not exists boms (
  repo_id bigint not null references repos on delete cascade,
  kind text not null check (kind in ('sbom','cbom')),
  scan_id bigint not null, content jsonb not null,
  primary key (repo_id, kind)
);
