-- Decoy core schema: signed scan reports, their findings, private evidence storage, live updates.

create table public.scans (
  id            uuid primary key default gen_random_uuid(),
  run_id        text not null unique,                 -- id used by the local Decoy app
  owner         uuid references auth.users (id) on delete cascade default auth.uid(),
  kind          text not null check (kind in ('link', 'file')),
  target        text not null,                        -- the link, or the file name
  decision      text not null check (decision in ('ALLOW', 'WARN', 'BLOCK', 'INCONCLUSIVE')),
  reason        text,
  report        jsonb not null,                       -- the full signed report, as produced by the app
  report_sha256 text not null,
  signature     text not null,                        -- Ed25519 signature over the report
  created_at    timestamptz not null default now()
);
create index scans_owner_created on public.scans (owner, created_at desc);
create index scans_target on public.scans (target);

create table public.findings (
  id        bigint generated always as identity primary key,
  scan_id   uuid not null references public.scans (id) on delete cascade,
  rule      text not null,
  severity  text not null check (severity in ('block', 'warn', 'info')),
  level     text not null check (level in ('observed', 'inferred', 'not_verified')),
  title     text not null,
  detail    text,
  -- Decoy's core promise, enforced by the database itself: a BLOCK must rest on something we actually observed.
  constraint block_needs_observed_evidence check (severity <> 'block' or level = 'observed')
);
create index findings_scan on public.findings (scan_id);

alter table public.scans    enable row level security;
alter table public.findings enable row level security;

-- Each signed-in person sees only their own scans. Writing is done by the Decoy app with the service key (which bypasses RLS).
create policy "own scans are readable"    on public.scans    for select to authenticated using (owner = auth.uid());
create policy "own findings are readable" on public.findings for select to authenticated using (
  exists (select 1 from public.scans s where s.id = findings.scan_id and s.owner = auth.uid()));
create policy "own scans can be deleted"  on public.scans    for delete to authenticated using (owner = auth.uid());

-- Live results: the extension / dashboard hear about a finished scan the moment it is saved.
alter publication supabase_realtime add table public.scans;

-- Private bucket for screenshots and evidence. Files live under "<user id>/...", and only that user can read them.
insert into storage.buckets (id, name, public, file_size_limit)
values ('evidence', 'evidence', false, 10485760)
on conflict (id) do nothing;

create policy "own evidence is readable" on storage.objects for select to authenticated
  using (bucket_id = 'evidence' and (storage.foldername(name))[1] = auth.uid()::text);
