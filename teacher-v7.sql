-- Popcorn English · exempt one student from an assignment
-- Run AFTER teacher-v6.sql. Paste the whole file in Supabase: SQL Editor → New query → Run. Safe to run again.

create table if not exists public.asg_exempt (
  assignment_id uuid not null references public.assignments(id) on delete cascade,
  student_id uuid not null references public.students(id) on delete cascade,
  created_at timestamptz not null default now(),
  primary key (assignment_id, student_id)
);
alter table public.asg_exempt enable row level security;
revoke all on public.asg_exempt from anon, authenticated;

-- teacher: exempt (or un-exempt) a student of her class from one assignment
create or replace function public.t_exempt_set(p_key text, p_asg uuid, p_student uuid, p_on boolean) returns void
language plpgsql security definer set search_path = public as $$
declare c uuid;
begin
  select class_id into c from assignments where id = p_asg;
  if c is null or not k_class_ok(p_key, c) or not k_student_ok(p_key, p_student) then raise exception 'no_access'; end if;
  if p_on then insert into asg_exempt(assignment_id, student_id) values (p_asg, p_student) on conflict do nothing;
  else delete from asg_exempt where assignment_id = p_asg and student_id = p_student; end if;
end $$;

-- teacher: all exemptions in a class
create or replace function public.t_exempt_list(p_key text, p_class uuid)
returns table(assignment_id uuid, student_id uuid)
language plpgsql security definer set search_path = public as $$
begin
  if not k_class_ok(p_key, p_class) then raise exception 'no_access'; end if;
  return query select e.assignment_id, e.student_id from asg_exempt e join assignments a on a.id = e.assignment_id where a.class_id = p_class;
end $$;

-- student: her assignments, without the ones she is exempt from
drop function if exists public.my_assignments(uuid);
create function public.my_assignments(p_token uuid)
returns table(id uuid, kind text, ref text, title text, due date, is_test boolean, created_at timestamptz, class_name text, color text, max_tries int)
language sql security definer set search_path = public as $$
  select a.id, a.kind, a.ref, a.title, a.due, a.is_test, a.created_at, c.name, c.color, a.max_tries
    from students s join classes c on c.id = s.class_id join assignments a on a.class_id = c.id
   where s.token = p_token and s.approved
     and not exists (select 1 from asg_exempt e where e.assignment_id = a.id and e.student_id = s.id)
   order by a.created_at desc;
$$;

revoke all on function public.t_exempt_set(text, uuid, uuid, boolean) from public;
revoke all on function public.t_exempt_list(text, uuid) from public;
revoke all on function public.my_assignments(uuid) from public;
grant execute on function public.t_exempt_set(text, uuid, uuid, boolean) to anon, authenticated;
grant execute on function public.t_exempt_list(text, uuid) to anon, authenticated;
grant execute on function public.my_assignments(uuid) to anon, authenticated;
