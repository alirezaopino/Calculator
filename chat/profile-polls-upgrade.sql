-- NOVA CHAT: profile names and secure group/channel polls
-- Run once in Supabase SQL Editor. Safe to re-run.
alter table public.profiles add column if not exists first_name text not null default '';
alter table public.profiles add column if not exists last_name text not null default '';
alter table public.profiles drop constraint if exists profiles_first_name_length;
alter table public.profiles drop constraint if exists profiles_last_name_length;
alter table public.profiles add constraint profiles_first_name_length check(char_length(first_name)<=40);
alter table public.profiles add constraint profiles_last_name_length check(char_length(last_name)<=40);

create or replace function public.nova_space_can_moderate(p_space_id uuid)
returns boolean language sql stable security definer set search_path=public,pg_temp
as $$
 select public.nova_is_app_owner()
 or exists(select 1 from public.nova_spaces s where s.id=p_space_id and s.owner_id=auth.uid())
 or exists(select 1 from public.nova_space_members m where m.space_id=p_space_id and m.user_id=auth.uid() and m.role in ('admin','moderator','teacher'));
$$;
revoke all on function public.nova_space_can_moderate(uuid) from public,anon;
grant execute on function public.nova_space_can_moderate(uuid) to authenticated;

create table if not exists public.nova_polls(
 id uuid primary key default gen_random_uuid(),
 space_id uuid not null references public.nova_spaces(id) on delete cascade,
 created_by uuid not null references auth.users(id) on delete cascade,
 title text not null check(char_length(title) between 2 and 180),
 template text not null default 'custom' check(template in ('custom','attendance','yes_no')),
 created_at timestamptz not null default now()
);
create index if not exists nova_polls_space_created_idx on public.nova_polls(space_id,created_at desc);
create table if not exists public.nova_poll_options(
 id uuid primary key default gen_random_uuid(),
 poll_id uuid not null references public.nova_polls(id) on delete cascade,
 label text not null check(char_length(label) between 1 and 80),
 sort_order integer not null default 0
);
create index if not exists nova_poll_options_poll_idx on public.nova_poll_options(poll_id,sort_order);
create table if not exists public.nova_poll_votes(
 id uuid primary key default gen_random_uuid(),
 poll_id uuid not null references public.nova_polls(id) on delete cascade,
 option_id uuid not null references public.nova_poll_options(id) on delete cascade,
 user_id uuid not null references auth.users(id) on delete cascade,
 created_at timestamptz not null default now(),
 unique(poll_id,user_id)
);
create index if not exists nova_poll_votes_poll_idx on public.nova_poll_votes(poll_id,option_id);
alter table public.nova_polls enable row level security;
alter table public.nova_poll_options enable row level security;
alter table public.nova_poll_votes enable row level security;

drop policy if exists "nova members read polls" on public.nova_polls;
create policy "nova members read polls" on public.nova_polls for select to authenticated using(
 exists(select 1 from public.nova_space_members m where m.space_id=nova_polls.space_id and m.user_id=auth.uid())
 or public.nova_space_can_moderate(space_id));
drop policy if exists "nova moderators create polls" on public.nova_polls;
create policy "nova moderators create polls" on public.nova_polls for insert to authenticated with check(
 created_by=auth.uid() and public.nova_space_can_moderate(space_id));

drop policy if exists "nova members read poll options" on public.nova_poll_options;
create policy "nova members read poll options" on public.nova_poll_options for select to authenticated using(
 exists(select 1 from public.nova_polls p join public.nova_space_members m on m.space_id=p.space_id where p.id=nova_poll_options.poll_id and m.user_id=auth.uid())
 or exists(select 1 from public.nova_polls p where p.id=nova_poll_options.poll_id and public.nova_space_can_moderate(p.space_id)));
drop policy if exists "nova moderators create poll options" on public.nova_poll_options;
create policy "nova moderators create poll options" on public.nova_poll_options for insert to authenticated with check(
 exists(select 1 from public.nova_polls p where p.id=nova_poll_options.poll_id and public.nova_space_can_moderate(p.space_id)));

drop policy if exists "users read own poll vote" on public.nova_poll_votes;
create policy "users read own poll vote" on public.nova_poll_votes for select to authenticated using(user_id=auth.uid());
grant select on public.nova_poll_votes to authenticated;
drop policy if exists "nova members vote once in polls" on public.nova_poll_votes;
create policy "nova members vote once in polls" on public.nova_poll_votes for insert to authenticated with check(
 user_id=auth.uid() and exists(select 1 from public.nova_polls p
 join public.nova_space_members m on m.space_id=p.space_id
 join public.nova_poll_options o on o.poll_id=p.id
 where p.id=nova_poll_votes.poll_id and o.id=nova_poll_votes.option_id and m.user_id=auth.uid()));

drop policy if exists "nova moderators delete polls" on public.nova_polls;
create policy "nova moderators delete polls" on public.nova_polls for delete to authenticated using(public.nova_space_can_moderate(space_id));
grant select,insert,delete on public.nova_polls to authenticated;
grant select,insert on public.nova_poll_options to authenticated;
grant insert on public.nova_poll_votes to authenticated;

create or replace function public.nova_poll_counts(p_poll_id uuid)
returns table(option_id uuid,vote_count bigint)
language sql stable security definer set search_path=public,pg_temp as $$
 select o.id,count(v.id)::bigint from public.nova_poll_options o
 join public.nova_polls p on p.id=o.poll_id
 left join public.nova_poll_votes v on v.option_id=o.id and v.poll_id=p.id
 where p.id=p_poll_id and (exists(select 1 from public.nova_space_members m where m.space_id=p.space_id and m.user_id=auth.uid()) or public.nova_space_can_moderate(p.space_id))
 group by o.id order by min(o.sort_order),min(o.label);
$$;
revoke all on function public.nova_poll_counts(uuid) from public,anon;
grant execute on function public.nova_poll_counts(uuid) to authenticated;

create or replace function public.nova_poll_roster(p_poll_id uuid)
returns table(option_id uuid,username text,first_name text,last_name text)
language sql stable security definer set search_path=public,pg_temp as $$
 select v.option_id,pr.username,pr.first_name,pr.last_name
 from public.nova_poll_votes v join public.nova_polls p on p.id=v.poll_id
 join public.profiles pr on pr.id=v.user_id
 where p.id=p_poll_id and public.nova_space_can_moderate(p.space_id)
 order by pr.last_name,pr.first_name,pr.username;
$$;
revoke all on function public.nova_poll_roster(uuid) from public,anon;
grant execute on function public.nova_poll_roster(uuid) to authenticated;


-- Only the space owner or app owner can appoint/remove teachers.
create or replace function public.nova_set_space_teacher(p_space_id uuid,p_username text,p_make_teacher boolean)
returns void
language plpgsql
security definer
set search_path=public,pg_temp
as $$
declare
 v_target uuid;
begin
 if auth.uid() is null then raise exception 'ورود لازم است.'; end if;
 if not (public.nova_is_app_owner() or exists(select 1 from public.nova_spaces s where s.id=p_space_id and s.owner_id=auth.uid())) then
  raise exception 'فقط مالک گروه می‌تواند معلم تعیین کند.';
 end if;
 select id into v_target from public.profiles where lower(username)=lower(trim(p_username)) limit 1;
 if v_target is null then raise exception 'این نام کاربری پیدا نشد.'; end if;
 if not exists(select 1 from public.nova_space_members where space_id=p_space_id and user_id=v_target) then
  raise exception 'این کاربر عضو گروه نیست؛ ابتدا او را اضافه کن.';
 end if;
 update public.nova_space_members
 set role=case when p_make_teacher then 'teacher' else 'member' end
 where space_id=p_space_id and user_id=v_target;
end;
$$;
revoke all on function public.nova_set_space_teacher(uuid,text,boolean) from public,anon;
grant execute on function public.nova_set_space_teacher(uuid,text,boolean) to authenticated;

do $$ begin
 if not exists(select 1 from pg_publication_tables where pubname='supabase_realtime' and schemaname='public' and tablename='nova_polls') then alter publication supabase_realtime add table public.nova_polls; end if;
 if not exists(select 1 from pg_publication_tables where pubname='supabase_realtime' and schemaname='public' and tablename='nova_poll_votes') then alter publication supabase_realtime add table public.nova_poll_votes; end if;
end $$;
notify pgrst,'reload schema';
