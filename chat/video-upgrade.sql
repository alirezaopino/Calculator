-- NOVA CHAT video upload upgrade
-- Allows MP4/WebM/QuickTime videos up to 100 MiB in private chats and spaces.
-- Uploaded video objects are retained when their chat message is deleted.
alter table public.private_messages
  drop constraint if exists private_messages_media_type_check;
alter table public.private_messages
  add constraint private_messages_media_type_check
  check (media_type in ('image','audio','video') or media_type is null);

update storage.buckets
set file_size_limit = 104857600,
    allowed_mime_types = array[
      'image/jpeg','image/png','image/webp','image/gif',
      'audio/webm','audio/ogg','audio/mp4','audio/mpeg',
      'video/mp4','video/webm','video/quicktime'
    ]
where id = 'nova-media';

notify pgrst, 'reload schema';
