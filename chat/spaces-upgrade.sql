-- NOVA CHAT: group/channel media and own-message deletion
-- Run once in Supabase SQL Editor.
drop policy if exists "nova users delete own space messages" on public.nova_space_messages;
create policy "nova users delete own space messages"
on public.nova_space_messages
for delete to authenticated
using (auth.uid() = sender_id);
grant delete on public.nova_space_messages to authenticated;

drop policy if exists "nova space members read shared media" on storage.objects;
create policy "nova space members read shared media"
on storage.objects
for select to authenticated
using (
  bucket_id = 'nova-media'
  and exists (
    select 1
    from public.nova_space_members m
    where m.user_id = auth.uid()
      and name like (auth.uid()::text || '/spaces/' || m.space_id::text || '/%')
  )
);
