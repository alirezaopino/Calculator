-- NOVA CHAT: secure public username lookup for the Travel feature.
-- This exposes only the fields needed to open a private conversation.
create or replace function public.nova_find_profile_by_username(p_username text)
returns table (
  id uuid,
  username text,
  bio text,
  avatar_path text
)
language sql
stable
security definer
set search_path = public, pg_temp
as $$
  select p.id, p.username, p.bio, p.avatar_path
  from public.profiles as p
  where auth.uid() is not null
    and lower(p.username) = lower(trim(p_username))
  limit 1;
$$;

revoke all on function public.nova_find_profile_by_username(text) from public, anon;
grant execute on function public.nova_find_profile_by_username(text) to authenticated;

notify pgrst, 'reload schema';
