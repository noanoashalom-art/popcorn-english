-- Popcorn English · number of submissions per assignment (separate from "test")
-- Run AFTER teacher-v5.sql. Paste the whole file in Supabase: SQL Editor → New query → Run. Safe to run again.

alter table public.assignments add column if not exists max_tries int;
-- tests made before this change counted only the first attempt: keep that as "1 submission"
update public.assignments set max_tries = 1 where is_test and max_tries is null;

-- student list of assignments, now with the number of submissions allowed (empty = unlimited)
drop function if exists public.my_assignments(uuid);
create function public.my_assignments(p_token uuid)
returns table(id uuid, kind text, ref text, title text, due date, is_test boolean, created_at timestamptz, class_name text, color text, max_tries int)
language sql security definer set search_path = public as $$
  select a.id, a.kind, a.ref, a.title, a.due, a.is_test, a.created_at, c.name, c.color, a.max_tries
    from students s join classes c on c.id = s.class_id join assignments a on a.class_id = c.id
   where s.token = p_token and s.approved order by a.created_at desc;
$$;

drop function if exists public.t_asg_list(text, uuid);
create function public.t_asg_list(p_key text, p_class uuid)
returns table(id uuid, kind text, ref text, title text, due date, is_test boolean, created_at timestamptz, max_tries int)
language plpgsql security definer set search_path = public as $$
begin
  if not k_class_ok(p_key, p_class) then raise exception 'no_access'; end if;
  return query select a.id, a.kind, a.ref, a.title, a.due, a.is_test, a.created_at, a.max_tries from assignments a where a.class_id = p_class order by a.created_at desc;
end $$;

drop function if exists public.t_asg_add(text, uuid, text, text, text, date, boolean);
drop function if exists public.t_asg_add(text, uuid, text, text, text, date, boolean, int);
create function public.t_asg_add(p_key text, p_class uuid, p_kind text, p_ref text, p_title text, p_due date, p_test boolean, p_tries int default null) returns uuid
language plpgsql security definer set search_path = public as $$
declare i uuid;
begin
  if not k_class_ok(p_key, p_class) then raise exception 'no_access'; end if;
  insert into assignments(class_id, kind, ref, title, due, is_test, max_tries)
    values (p_class, p_kind, p_ref, p_title, p_due, coalesce(p_test, false), case when p_tries > 0 then p_tries else null end) returning id into i;
  return i;
end $$;

-- change the number of submissions at any time (empty / 0 = unlimited)
create or replace function public.t_asg_set_tries(p_key text, p_id uuid, p_tries int) returns void
language plpgsql security definer set search_path = public as $$
declare c uuid;
begin
  select class_id into c from assignments where id = p_id;
  if c is null or not k_class_ok(p_key, c) then raise exception 'no_access'; end if;
  update assignments set max_tries = case when p_tries > 0 then p_tries else null end where id = p_id;
end $$;

revoke all on function public.my_assignments(uuid) from public;
revoke all on function public.t_asg_list(text, uuid) from public;
revoke all on function public.t_asg_add(text, uuid, text, text, text, date, boolean, int) from public;
revoke all on function public.t_asg_set_tries(text, uuid, int) from public;
grant execute on function public.my_assignments(uuid) to anon, authenticated;
grant execute on function public.t_asg_list(text, uuid) to anon, authenticated;
grant execute on function public.t_asg_add(text, uuid, text, text, text, date, boolean, int) to anon, authenticated;
grant execute on function public.t_asg_set_tries(text, uuid, int) to anon, authenticated;
