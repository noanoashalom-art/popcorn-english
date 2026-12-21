
-- sign-up with a correct class code: approved at once and logged in. Without a code: waits for the teacher, as before.
create or replace function public.sign_up(p_name text, p_pin text, p_class text default null) returns uuid
language plpgsql security definer set search_path = public, extensions as $$
declare k text := lower(btrim(p_name)); c uuid; t uuid;
begin
  if length(k) < 2 or length(k) > 24 then raise exception 'bad_name'; end if;
  if p_pin !~ '^[0-9]{4}$' then raise exception 'bad_pin'; end if;
  if exists (select 1 from students where name_key = k) then raise exception 'name_taken'; end if;
  if coalesce(btrim(p_class), '') <> '' then
    select id into c from classes where code = upper(btrim(p_class));
    if c is null then raise exception 'bad_class'; end if;
  end if;
  insert into students(name, name_key, pin_hash, approved, class_id)
    values (btrim(p_name), k, crypt(p_pin, gen_salt('bf')), c is not null, c)
    returning token into t;
  return case when c is not null then t else null end;
end $$;

-- a signed-in student joins (or moves to) a class with its code
create or replace function public.join_class(p_token uuid, p_code text) returns text
language plpgsql security definer set search_path = public as $$
declare c classes;
begin
  select * into c from classes where code = upper(btrim(p_code));
  if c.id is null then raise exception 'bad_class'; end if;
  update students set class_id = c.id, approved = true where token = p_token;
  if not found then raise exception 'no_student'; end if;
  return c.name;
end $$;

-- the class a student is in (name only)
create or replace function public.my_class(p_token uuid) returns text
language sql security definer set search_path = public as $$
  select c.name from students s join classes c on c.id = s.class_id where s.token = p_token;
$$;

-- switch an assignment to a test (or back) at any time
create or replace function public.t_asg_set_test(p_key text, p_id uuid, p_test boolean) returns void
language plpgsql security definer set search_path = public as $$
declare c uuid;
begin
  select class_id into c from assignments where id = p_id;
  if c is null or not k_class_ok(p_key, c) then raise exception 'no_access'; end if;
  update assignments set is_test = coalesce(p_test, false) where id = p_id;
end $$;

revoke all on function public.sign_up(text, text, text) from public;
revoke all on function public.join_class(uuid, text) from public;
revoke all on function public.my_class(uuid) from public;
revoke all on function public.t_asg_set_test(text, uuid, boolean) from public;
grant execute on function public.sign_up(text, text, text) to anon, authenticated;
grant execute on function public.join_class(uuid, text) to anon, authenticated;
grant execute on function public.my_class(uuid) to anon, authenticated;
grant execute on function public.t_asg_set_test(text, uuid, boolean) to anon, authenticated;

-- ===== forgotten code (PIN): the student asks, the teacher sets a new one =====
alter table public.students add column if not exists pin_req timestamptz;

-- student: "I forgot my code" (says nothing about whether the nickname exists)
create or replace function public.pin_help(p_name text) returns void
language plpgsql security definer set search_path = public as $$
begin
  update students set pin_req = now() where name_key = lower(btrim(p_name)) and (pin_req is null or pin_req < now() - interval '1 minute');
  perform pg_sleep(0.3);
end $$;

-- teacher: set a new 4-digit code for a student in her class
create or replace function public.t_set_pin(p_key text, p_id uuid, p_pin text) returns void
language plpgsql security definer set search_path = public, extensions as $$
begin
  if not k_student_ok(p_key, p_id) then raise exception 'no_access'; end if;
  if p_pin !~ '^[0-9]{4}$' then raise exception 'bad_pin'; end if;
  update students set pin_hash = crypt(p_pin, gen_salt('bf')), pin_req = null where id = p_id;
end $$;

-- the student list now also says who asked for a new code
drop function if exists public.t_students(text);
create function public.t_students(p_key text)
returns table(id uuid, name text, stars int, level int, approved boolean, class_id uuid, created_at timestamptz, updated_at timestamptz, pin_req timestamptz)
language plpgsql security definer set search_path = public as $$
declare r record;
begin
  select * into r from k_role(p_key);
  return query select s.id, s.name, s.stars, s.level, s.approved, s.class_id, s.created_at, s.updated_at, s.pin_req from students s
    where r.role = 'admin' or s.class_id in (select c.id from classes c where c.teacher_id = r.tid)
    order by s.approved, s.name_key;
end $$;

revoke all on function public.pin_help(text) from public;
revoke all on function public.t_set_pin(text, uuid, text) from public;
revoke all on function public.t_students(text) from public;
grant execute on function public.pin_help(text) to anon, authenticated;
grant execute on function public.t_set_pin(text, uuid, text) to anon, authenticated;
grant execute on function public.t_students(text) to anon, authenticated;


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
