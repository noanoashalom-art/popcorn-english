-- Popcorn English · words on the lock screen (web push)
-- Run once in Supabase → SQL Editor. Safe to run again.

create extension if not exists pg_cron;
create extension if not exists pg_net;

-- one row per device that turned on lock-screen words
create table if not exists public.push_subs (
  endpoint   text primary key,
  sub        jsonb not null,
  words      jsonb not null default '[]'::jsonb,
  idx        int not null default 0,
  updated_at timestamptz not null default now(),
  last_sent  timestamptz
);
alter table public.push_subs enable row level security;  -- no policies: only the functions below can touch it

-- a random key that only the hourly job knows
create table if not exists public.push_cfg (id int primary key default 1, key text not null);
alter table public.push_cfg enable row level security;
insert into public.push_cfg (id, key) values (1, encode(extensions.gen_random_bytes(24), 'hex')) on conflict (id) do nothing;

-- the app saves the device and its current words to learn
create or replace function public.push_save(p_sub jsonb, p_words jsonb) returns void
language plpgsql security definer set search_path = public as $$
begin
  if p_sub->>'endpoint' is null or p_sub->>'endpoint' !~ '^https://' or length(p_sub::text) > 4000
     or jsonb_typeof(p_words) <> 'array' or jsonb_array_length(p_words) > 40 or length(p_words::text) > 20000 then
    raise exception 'bad_input';
  end if;
  insert into push_subs (endpoint, sub, words, updated_at) values (p_sub->>'endpoint', p_sub, p_words, now())
  on conflict (endpoint) do update set sub = excluded.sub, words = excluded.words, idx = 0, updated_at = now();
end $$;

-- the app turns it off
create or replace function public.push_remove(p_endpoint text) returns void
language sql security definer set search_path = public as $$ delete from push_subs where endpoint = p_endpoint $$;

-- the hourly job: next word for every device (only with the right key)
create or replace function public.push_batch(p_key text)
returns table (endpoint text, sub jsonb, word jsonb)
language plpgsql security definer set search_path = public as $$
begin
  if p_key is distinct from (select c.key from push_cfg c where c.id = 1) then raise exception 'denied'; end if;
  delete from push_subs s where s.updated_at < now() - interval '30 days';  -- app not opened for a month: stop
  return query
    update push_subs s set idx = s.idx + 1, last_sent = now()
    where jsonb_array_length(s.words) > 0
    returning s.endpoint, s.sub, s.words -> ((s.idx - 1) % jsonb_array_length(s.words));
end $$;

create or replace function public.push_gone(p_key text, p_endpoint text) returns void
language plpgsql security definer set search_path = public as $$
begin
  if p_key is distinct from (select c.key from push_cfg c where c.id = 1) then raise exception 'denied'; end if;
  delete from push_subs where endpoint = p_endpoint;
end $$;

revoke all on function public.push_save(jsonb, jsonb), public.push_remove(text), public.push_batch(text), public.push_gone(text, text) from public;
grant execute on function public.push_save(jsonb, jsonb), public.push_remove(text), public.push_batch(text), public.push_gone(text, text) to anon, authenticated;

-- every hour on the hour; the function itself decides whether this hour sends (and skips Shabbat)
select cron.unschedule('popcorn-words') where exists (select 1 from cron.job where jobname = 'popcorn-words');
select cron.schedule('popcorn-words', '0 * * * *', $job$
  select net.http_post(
    url := 'https://fstvghnkdgtmliqjyxpg.supabase.co/functions/v1/send-words',
    headers := jsonb_build_object('Content-Type', 'application/json', 'x-push-key', (select key from public.push_cfg where id = 1)),
    body := '{}'::jsonb
  );
$job$);
