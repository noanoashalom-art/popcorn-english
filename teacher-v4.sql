-- Popcorn English · change an assignment to a test (or back to practice) at any time
-- Run AFTER teacher-v3.sql. Paste the whole file in Supabase: SQL Editor → New query → Run. Safe to run again.

create or replace function public.t_asg_set_test(p_key text, p_id uuid, p_test boolean) returns void
language plpgsql security definer set search_path = public as $$
declare c uuid;
begin
  select class_id into c from assignments where id = p_id;
  if c is null or not k_class_ok(p_key, c) then raise exception 'no_access'; end if;
  update assignments set is_test = coalesce(p_test, false) where id = p_id;
end $$;

revoke all on function public.t_asg_set_test(text, uuid, boolean) from public;
grant execute on function public.t_asg_set_test(text, uuid, boolean) to anon, authenticated;
