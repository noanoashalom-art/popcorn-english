-- Popcorn English · an assignment for one student only; per assignment: translation on/off, read-aloud on/off
-- Run AFTER teacher-v5-v7.sql. Paste the whole file in Supabase: SQL Editor → New query → Run. Safe to run again.

alter table public.assignments add column if not exists student_id uuid references public.students(id) on delete cascade;
alter table public.assignments add column if not exists no_tr boolean not null default true;
alter table public.assignments add column if not exists no_tts boolean not null default false;

drop function if exists public.t_asg_add(text, uuid, text, text, text, date, boolean, int);
drop function if exists public.t_asg_add(text, uuid, text, text, text, date, boolean, int, uuid);
drop function if exists public.t_asg_add(text, uuid, text, text, text, date, boolean, int, uuid, boolean, boolean);
create function public.t_asg_add(p_key text, p_class uuid, p_kind text, p_ref text, p_title text, p_due date, p_test boolean, p_tries int default null, p_student uuid default null, p_no_tr boolean default true, p_no_tts boolean default false) returns uuid
language plpgsql security definer set search_path = public as $$
declare i uuid;
begin
  if not k_class_ok(p_key, p_class) then raise exception 'no_access'; end if;
  if p_student is not null and not exists (select 1 from students where id = p_student and class_id = p_class) then raise exception 'no_access'; end if;
  insert into assignments(class_id, kind, ref, title, due, is_test, max_tries, student_id, no_tr, no_tts)
    values (p_class, p_kind, p_ref, p_title, p_due, coalesce(p_test, false), case when p_tries > 0 then p_tries else null end, p_student, coalesce(p_no_tr, true), coalesce(p_no_tts, false)) returning id into i;
  return i;
end $$;

drop function if exists public.t_asg_list(text, uuid);
create function public.t_asg_list(p_key text, p_class uuid)
returns table(id uuid, kind text, ref text, title text, due date, is_test boolean, created_at timestamptz, max_tries int, student_id uuid, no_tr boolean, no_tts boolean)
language plpgsql security definer set search_path = public as $$
begin
  if not k_class_ok(p_key, p_class) then raise exception 'no_access'; end if;
  return query select a.id, a.kind, a.ref, a.title, a.due, a.is_test, a.created_at, a.max_tries, a.student_id, a.no_tr, a.no_tts from assignments a where a.class_id = p_class order by a.created_at desc;
end $$;

drop function if exists public.my_assignments(uuid);
create function public.my_assignments(p_token uuid)
returns table(id uuid, kind text, ref text, title text, due date, is_test boolean, created_at timestamptz, class_name text, color text, max_tries int, personal boolean, no_tr boolean, no_tts boolean)
language sql security definer set search_path = public as $$
  select a.id, a.kind, a.ref, a.title, a.due, a.is_test, a.created_at, c.name, c.color, a.max_tries, a.student_id is not null, a.no_tr, a.no_tts
    from students s join classes c on c.id = s.class_id join assignments a on a.class_id = c.id
   where s.token = p_token and s.approved
     and (a.student_id is null or a.student_id = s.id)
     and not exists (select 1 from asg_exempt e where e.assignment_id = a.id and e.student_id = s.id)
   order by a.created_at desc;
$$;

-- change translation / read-aloud of an assignment at any time
create or replace function public.t_asg_set_opts(p_key text, p_id uuid, p_no_tr boolean, p_no_tts boolean) returns void
language plpgsql security definer set search_path = public as $$
declare c uuid;
begin
  select class_id into c from assignments where id = p_id;
  if c is null or not k_class_ok(p_key, c) then raise exception 'no_access'; end if;
  update assignments set no_tr = coalesce(p_no_tr, no_tr), no_tts = coalesce(p_no_tts, no_tts) where id = p_id;
end $$;

revoke all on function public.t_asg_set_opts(text, uuid, boolean, boolean) from public;
grant execute on function public.t_asg_set_opts(text, uuid, boolean, boolean) to anon, authenticated;
revoke all on function public.t_asg_add(text, uuid, text, text, text, date, boolean, int, uuid, boolean, boolean) from public;
revoke all on function public.t_asg_list(text, uuid) from public;
revoke all on function public.my_assignments(uuid) from public;
grant execute on function public.t_asg_add(text, uuid, text, text, text, date, boolean, int, uuid, boolean, boolean) to anon, authenticated;
grant execute on function public.t_asg_list(text, uuid) to anon, authenticated;
grant execute on function public.my_assignments(uuid) to anon, authenticated;
