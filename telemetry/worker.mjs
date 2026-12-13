// @ts-check
// This module is also the complete dashboard deployment artifact. No dependencies.
const digest = async id => {
  const bytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(id));
  return Array.from(new Uint8Array(bytes), x => x.toString(16).padStart(2, "0")).join("");
};

async function parse(request) {
  if (request.headers.get("content-type") !== "application/json" ||
      request.headers.has("content-encoding") || !request.body) return 415;
  if (Number(request.headers.get("content-length")) > 128) return 413;
  const reader = request.body.getReader();
  const bytes = new Uint8Array(128);
  let size = 0;
  for (;;) {
    const {done, value} = await reader.read();
    if (done) break;
    if (size + value.length > bytes.length) {
      await reader.cancel();
      return 413;
    }
    bytes.set(value, size);
    size += value.length;
  }
  // Exact canonical Rust payload. Also excludes duplicate keys and escaped fields.
  const match = /^\{"v":1,"kind":"(session|download)","id":"([0-9a-f]{32})"\}$/.exec(
    new TextDecoder("utf-8", {ignoreBOM:true}).decode(bytes.subarray(0, size)));
  return match ? {kind:match[1], hash:await digest(match[2])} : 400;
}

async function ingest(db, event, now) {
  const day = now.toISOString().slice(0,10);
  const minute = Math.floor(now.getTime()/60000);
  // D1 batch executes in a single transaction on the same connection.
  // changes() is 1 only for a newly accepted digest. Limits are shared globally.
  const [seen] = await db.batch([
    db.prepare(`INSERT OR IGNORE INTO seen(digest,day)
      SELECT ?,? WHERE NOT EXISTS (
        SELECT 1 FROM totals WHERE day=? AND
          (session+download>=4000 OR (minute=? AND burst>=30)))`)
      .bind(event.hash,day,day,minute),
    db.prepare(`INSERT INTO totals(day,session,download,minute,burst)
      SELECT ?,?,?,?,1 WHERE changes()=1
      ON CONFLICT(day) DO UPDATE SET
        session=session+excluded.session, download=download+excluded.download,
        burst=CASE WHEN minute=excluded.minute THEN burst+1 ELSE 1 END,
        minute=excluded.minute`)
      .bind(day,Number(event.kind==="session"),Number(event.kind==="download"),minute)
  ]);
  return new Response(null, {status:seen.meta.changes ? 204 : 429});
}

async function stats(db, now) {
  const end = now.toISOString().slice(0,7)+"-01";
  const previous = new Date(end+"T00:00:00Z");
  previous.setUTCMonth(previous.getUTCMonth()-1);
  const start = previous.toISOString().slice(0,10);
  const row = await db.prepare(`SELECT SUM(session) AS sessions, SUM(download) AS downloads
    FROM totals WHERE day>=? AND day<?`).bind(start,end).first();
  const safe = n => Number.isSafeInteger(n) && n>=20 ? n : null;
  return Response.json({v:1,start,end,sessions:safe(row.sessions),downloads:safe(row.downloads)},
    {headers:{"Cache-Control":"public, max-age=3600","X-Content-Type-Options":"nosniff"}});
}

export default {
  async fetch(request, env) {
    try {
      const url = new URL(request.url);
      if (url.protocol!=="https:" || url.search) return new Response(null,{status:400});
      if (url.pathname==="/v1/stats" && request.method==="GET")
        return await stats(env.DB, new Date());
      if (url.pathname!=="/v1/events" || request.method!=="POST")
        return new Response(null,{status:404});
      const event = await parse(request);
      if (typeof event==="number") return new Response(null,{status:event});
      return await ingest(env.DB,event,new Date());
    } catch {
      return new Response(null,{status:503});
    }
  },
  async scheduled(controller, env) {
    const today = new Date(controller.scheduledTime).toISOString().slice(0,10);
    // Expire on day 29, leaving one day of margin for delayed triggers.
    await env.DB.batch([
      env.DB.prepare("DELETE FROM seen WHERE day<=date(?,'-29 days')").bind(today),
      env.DB.prepare("DELETE FROM totals WHERE day<date(?,'-3 months')").bind(today)
    ]);
  }
};
