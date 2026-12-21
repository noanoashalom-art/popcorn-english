-- Popcorn English · class code = entry without waiting for the teacher; join a class any time; switch an assignment to a test
-- Run AFTER teacher-v3.sql. Paste the whole file in Supabase: SQL Editor → New query → Run. Safe to run again.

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
