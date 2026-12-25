-- NOVA CHAT: saved-message likes
-- Run once in Supabase SQL Editor.
alter table public.saved_messages
  add column if not exists is_liked boolean not null default false;

grant update on public.saved_messages to authenticated;

drop policy if exists "users update own saved message likes" on public.saved_messages;
create policy "users update own saved message likes"
on public.saved_messages
for update to authenticated
using (auth.uid() = user_id)
with check (auth.uid() = user_id);
