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

create table if not exists packages (
  repo_id bigint not null references repos on delete cascade,
  ecosystem text not null, name text not null, version text not null, purl text not null default '',
  scope text not null check (scope in ('direct','transitive','unknown')), dev boolean, used boolean,
  path jsonb not null default '[]', licences jsonb not null default '[]', file text not null default '',
  image text not null default ''  -- empty: from the repository itself
);
create index if not exists packages_repo on packages (repo_id);
create index if not exists packages_name on packages (lower(name));

-- Hashes of whole functions, to find the same function in two repositories.
create table if not exists blocks (
  repo_id bigint not null references repos on delete cascade,
  hash text not null, file text not null, line int not null, name text not null, lines int not null
);
create index if not exists blocks_hash on blocks (hash);
create index if not exists blocks_repo on blocks (repo_id);

create table if not exists portfolios (
  id bigserial primary key,
  name text not null unique, description text not null default '',
  parent_id bigint references portfolios on delete set null,
  pattern text,  -- for example acme/payments-*, acme/billing. Empty means repositories are picked by hand.
  created_at timestamptz not null default now()
);
create table if not exists portfolio_repos (
  portfolio_id bigint not null references portfolios on delete cascade,
  repo_id bigint not null references repos on delete cascade,
  primary key (portfolio_id, repo_id)
);

create table if not exists images (
  repo_id bigint not null references repos on delete cascade,
  ref text not null, file text not null, line int, final boolean not null, status text not null, detail text,
  info jsonb not null default '{}',
  primary key (repo_id, ref)
);
-- Many repositories share a base image. One pull a day is enough.
create table if not exists image_cache (ref text primary key, result jsonb not null, at timestamptz not null default now());

alter table repos add column if not exists ai boolean not null default false;

-- Every request to an AI model. What was sent is not kept, only what it was for and what it cost.
create table if not exists ai_calls (
  id bigserial primary key,
  repo_id bigint not null references repos on delete cascade, scan_id bigint not null,
  at timestamptz not null default now(), purpose text not null, model text not null,
  input_tokens int, output_tokens int, cost double precision, seconds real, status text not null
);
create index if not exists ai_calls_repo on ai_calls (repo_id, id desc);
