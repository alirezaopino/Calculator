-- NOVA CHAT anti-spam moderation v1
-- Transparent automated checks only. Message bodies are NOT copied to a moderation log.
-- Applies to public, private, and group/channel message inserts.

create or replace function public.nova_anti_spam_guard()
returns trigger
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  v_actor uuid;
  v_actor_column text;
  v_body text;
  v_hash text;
  v_recent_count integer := 0;
  v_duplicate_count integer := 0;
begin
  if tg_table_name = 'messages' then
    v_actor := new.user_id;
    v_actor_column := 'user_id';
  else
    v_actor := new.sender_id;
    v_actor_column := 'sender_id';
  end if;

  if v_actor is null then
    return new;
  end if;

  v_body := lower(regexp_replace(trim(coalesce(new.content, '')), '\s+', ' ', 'g'));
  v_hash := md5(v_body);

  -- Maximum five messages in ten seconds in each conversation type.
  execute format(
    'select count(*) from public.%I where %I = $1 and created_at > now() - interval ''10 seconds''',
    tg_table_name, v_actor_column
  ) into v_recent_count using v_actor;

  if v_recent_count >= 5 then
    raise exception '🤖 NOVA BOT: ارسال بیش از حد مجاز است. ۱۰ ثانیه صبر کن.'
      using errcode = 'P0001';
  end if;

  -- Repeating the same text four times in one minute is treated as spam.
  if length(v_body) >= 8 then
    execute format(
      'select count(*) from public.%I where %I = $1 and md5(lower(regexp_replace(trim(coalesce(content, '''')), ''\s+'', '' '', ''g''))) = $2 and created_at > now() - interval ''60 seconds''',
      tg_table_name, v_actor_column
    ) into v_duplicate_count using v_actor, v_hash;

    if v_duplicate_count >= 3 then
      raise exception '🤖 NOVA BOT: پیام تکراری شناسایی شد. تا پایان محدودیت ۶۰ ثانیه‌ای صبر کن.'
        using errcode = 'P0001';
    end if;
  end if;

  return new;
end;
$$;

revoke all on function public.nova_anti_spam_guard() from public, anon, authenticated;

drop trigger if exists nova_anti_spam_public on public.messages;
create trigger nova_anti_spam_public
before insert on public.messages
for each row execute function public.nova_anti_spam_guard();

drop trigger if exists nova_anti_spam_private on public.private_messages;
create trigger nova_anti_spam_private
before insert on public.private_messages
for each row execute function public.nova_anti_spam_guard();

drop trigger if exists nova_anti_spam_spaces on public.nova_space_messages;
create trigger nova_anti_spam_spaces
before insert on public.nova_space_messages
for each row execute function public.nova_anti_spam_guard();

notify pgrst, 'reload schema';
