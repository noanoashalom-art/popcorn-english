// Popcorn English · words on the lock screen
// Called every hour by pg_cron (see push-setup.sql). Sends one word to every subscribed device
// at set hours, Israel time, and never from candle lighting on Friday until Shabbat ends on Saturday night.
// Secrets to set in Supabase (Edge Functions → Secrets): VAPID_PUBLIC, VAPID_PRIVATE, VAPID_SUBJECT (mailto:you@example.com)
import webpush from "npm:web-push@3.6.7";

const SB_URL = Deno.env.get("SUPABASE_URL")!;
const ANON = Deno.env.get("SUPABASE_ANON_KEY")!;
webpush.setVapidDetails(Deno.env.get("VAPID_SUBJECT")!, Deno.env.get("VAPID_PUBLIC")!, Deno.env.get("VAPID_PRIVATE")!);

const rpc = async (fn: string, args: unknown) => {
  const r = await fetch(`${SB_URL}/rest/v1/rpc/${fn}`, { method: "POST", headers: { "Content-Type": "application/json", apikey: ANON, Authorization: `Bearer ${ANON}` }, body: JSON.stringify(args) });
  return r.ok ? r.json() : null;
};

/* hours (Israel time) per weekday, 0 = Sunday */
const SLOTS: Record<number, number[]> = { 0: [16, 19, 21], 1: [16, 19, 21], 2: [16, 19, 21], 3: [16, 19, 21], 4: [16, 19, 21], 5: [11, 13], 6: [21] };
const SAFETY_MIN = 10; // extra minutes of margin on both sides of Shabbat

/* sunset in Jerusalem (UTC ms) for a calendar date: standard sunrise equation, zenith 90.833° */
function sunsetUTC(y: number, m: number, d: number, lat = 31.778, lon = 35.235): number {
  const rad = Math.PI / 180, N = Math.floor((Date.UTC(y, m - 1, d) - Date.UTC(y, 0, 0)) / 864e5);
  const lngHour = lon / 15, t = N + (18 - lngHour) / 24, M = 0.9856 * t - 3.289;
  let L = (M + 1.916 * Math.sin(M * rad) + 0.02 * Math.sin(2 * M * rad) + 282.634 + 360) % 360;
  let RA = (Math.atan(0.91764 * Math.tan(L * rad)) / rad + 360) % 360;
  RA = (RA + Math.floor(L / 90) * 90 - Math.floor(RA / 90) * 90) / 15;
  const sinDec = 0.39782 * Math.sin(L * rad), cosDec = Math.cos(Math.asin(sinDec));
  const cosH = (Math.cos(90.833 * rad) - sinDec * Math.sin(lat * rad)) / (cosDec * Math.cos(lat * rad));
  const H = Math.acos(cosH) / rad / 15, T = H + RA - 0.06571 * t - 6.622;
  const UT = ((T - lngHour) % 24 + 24) % 24;
  return Date.UTC(y, m - 1, d) + UT * 3600e3;
}
function israelNow(now: Date) {
  const p = Object.fromEntries(new Intl.DateTimeFormat("en-US", { timeZone: "Asia/Jerusalem", year: "numeric", month: "numeric", day: "numeric", hour: "numeric", hour12: false, weekday: "short" }).formatToParts(now).map(x => [x.type, x.value]));
  const dow = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"].indexOf(p.weekday as string);
  return { y: +p.year, m: +p.month, d: +p.day, h: +p.hour % 24, dow };
}
/* Shabbat: from candle lighting (sunset − 40 min, Jerusalem custom) to Shabbat's end (sunset + 40 min) */
function isShabbat(now: Date): boolean {
  const il = israelNow(now), ms = now.getTime(), pad = SAFETY_MIN * 60e3;
  if (il.dow === 5) return ms >= sunsetUTC(il.y, il.m, il.d) - 40 * 60e3 - pad;
  if (il.dow === 6) return ms <= sunsetUTC(il.y, il.m, il.d) + 40 * 60e3 + pad;
  return false;
}

Deno.serve(async (req) => {
  const key = req.headers.get("x-push-key");
  if (!key) return new Response("no key", { status: 401 });
  const now = new Date(), il = israelNow(now), test = new URL(req.url).searchParams.get("test") === "1";
  if (isShabbat(now)) return new Response("shabbat");
  if (!test && !(SLOTS[il.dow] || []).includes(il.h)) return new Response("not now");
  const rows = await rpc("push_batch", { p_key: key });
  if (!Array.isArray(rows)) return new Response("denied", { status: 403 });
  let sent = 0;
  for (const r of rows) {
    const w = r.word || {};
    const payload = JSON.stringify({ title: `${w.en} · ${w.he}`, body: w.ex || "", url: w.u || "./" });
    try { await webpush.sendNotification(r.sub, payload, { TTL: 3 * 3600, urgency: "normal" }); sent++; }
    catch (e) { const s = (e as { statusCode?: number }).statusCode; if (s === 404 || s === 410) await rpc("push_gone", { p_key: key, p_endpoint: r.endpoint }); }
  }
  return new Response(`sent ${sent}`);
});
