-- NOVA CHAT: initialize direct-message privacy preferences
-- Safe to run more than once.
create table if not exists public.dm_preferences (
  user_id uuid primary key references auth.users(id) on delete cascade,
  require_request boolean not null default false,
  updated_at timestamptz not null default now()
);

alter table public.dm_preferences enable row level security;

drop policy if exists "authenticated users can read dm privacy preferences" on public.dm_preferences;
create policy "authenticated users can read dm privacy preferences"
on public.dm_preferences
for select to authenticated
using (true);

drop policy if exists "users manage own dm privacy preference" on public.dm_preferences;
create policy "users manage own dm privacy preference"
on public.dm_preferences
for all to authenticated
using (user_id = auth.uid())
with check (user_id = auth.uid());

grant select, insert, update, delete on public.dm_preferences to authenticated;

notify pgrst, 'reload schema';
