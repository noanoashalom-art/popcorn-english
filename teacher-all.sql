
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

create or replace function public.my_class(p_token uuid) returns text
language sql security definer set search_path = public as $$
  select c.name from students s join classes c on c.id = s.class_id where s.token = p_token;
$$;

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

alter table public.students add column if not exists pin_req timestamptz;

create or replace function public.pin_help(p_name text) returns void
language plpgsql security definer set search_path = public as $$
begin
  update students set pin_req = now() where name_key = lower(btrim(p_name)) and (pin_req is null or pin_req < now() - interval '1 minute');
  perform pg_sleep(0.3);
end $$;

create or replace function public.t_set_pin(p_key text, p_id uuid, p_pin text) returns void
language plpgsql security definer set search_path = public, extensions as $$
begin
  if not k_student_ok(p_key, p_id) then raise exception 'no_access'; end if;
  if p_pin !~ '^[0-9]{4}$' then raise exception 'bad_pin'; end if;
  update students set pin_hash = crypt(p_pin, gen_salt('bf')), pin_req = null where id = p_id;
end $$;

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
update public.assignments set max_tries = 1 where is_test and max_tries is null;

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

create or replace function public.t_exempt_set(p_key text, p_asg uuid, p_student uuid, p_on boolean) returns void
language plpgsql security definer set search_path = public as $$
declare c uuid;
begin
  select class_id into c from assignments where id = p_asg;
  if c is null or not k_class_ok(p_key, c) or not k_student_ok(p_key, p_student) then raise exception 'no_access'; end if;
  if p_on then insert into asg_exempt(assignment_id, student_id) values (p_asg, p_student) on conflict do nothing;
  else delete from asg_exempt where assignment_id = p_asg and student_id = p_student; end if;
end $$;

create or replace function public.t_exempt_list(p_key text, p_class uuid)
returns table(assignment_id uuid, student_id uuid)
language plpgsql security definer set search_path = public as $$
begin
  if not k_class_ok(p_key, p_class) then raise exception 'no_access'; end if;
  return query select e.assignment_id, e.student_id from asg_exempt e join assignments a on a.id = e.assignment_id where a.class_id = p_class;
end $$;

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
