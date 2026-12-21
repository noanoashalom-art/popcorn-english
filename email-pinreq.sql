-- Popcorn English · e-mail to the admin when a student asks for a new code ("שכחתי את הקוד")
-- Uses the same e-mail settings as email-notify.sql (run that one first, once). Safe to run again.

create or replace function public.pe_mail_pinreq() returns trigger
language plpgsql security definer set search_path = public, extensions as $$
declare m record; cls text;
begin
  if new.pin_req is null or new.pin_req is not distinct from old.pin_req then return new; end if;
  begin
    select email, apikey into m from pe_mail where id = 1;
    if m.email is null then return new; end if;
    select name into cls from classes where id = new.class_id;
    perform net.http_post(
      url := 'https://api.resend.com/emails',
      headers := jsonb_build_object('Authorization', 'Bearer ' || m.apikey, 'Content-Type', 'application/json'),
      body := jsonb_build_object(
        'from', 'Popcorn English <onboarding@resend.dev>',
        'to', jsonb_build_array(m.email),
        'subject', '🔑 ' || new.name || ' ביקשה קוד חדש',
        'html', '<div dir="rtl" style="font-family:Arial,sans-serif;font-size:16px">' ||
                '<p>🔑 <b>' || replace(replace(new.name, '<', ''), '>', '') || '</b> שכחה את הקוד וביקשה קוד חדש.</p>' ||
                '<p>כיתה: ' || coalesce(replace(replace(cls, '<', ''), '>', ''), 'בלי כיתה') || '</p>' ||
                '<p>לקביעת קוד: באתר ← כניסת צוות ← ממתינות לאישור ← "ביקשו קוד חדש" ← קביעת קוד.</p>' ||
                '<p><a href="https://noanoashalom-art.github.io/popcorn-english/">לאתר</a></p></div>'));
  exception when others then null;  -- a message that fails never blocks the request
  end;
  return new;
end $$;

drop trigger if exists pe_mail_pinreq on public.students;
create trigger pe_mail_pinreq after update of pin_req on public.students
  for each row execute function public.pe_mail_pinreq();
