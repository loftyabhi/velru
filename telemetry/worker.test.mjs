import test from "node:test";
import assert from "node:assert/strict";
import {DatabaseSync} from "node:sqlite";
import {readFileSync} from "node:fs";
import worker from "./worker.mjs";

function fixture() {
  const sql = new DatabaseSync(":memory:");
  const schema = readFileSync(new URL("schema.sql", import.meta.url),"utf8");
  sql.exec(schema);
  sql.exec(schema);
  const DB = {
    prepare(query) {
      const statement = sql.prepare(query);
      return {bind:(...args)=>({
        run:()=>({meta:statement.run(...args)}),
        first:()=>statement.get(...args)
      })};
    },
    batch(stmts) {
      sql.exec("BEGIN");
      try {
        const results = stmts.map(s=>s.run());
        sql.exec("COMMIT");
        return results;
      } catch (e) {
        sql.exec("ROLLBACK");
        throw e;
      }
    }
  };
  return {DB,sql};
}
const base = "https://example.org/v1/";
const send = (env,body,headers={})=>worker.fetch(new Request(base+"events",{
  method:"POST",body,headers:{"content-type":"application/json",...headers}
}),env);
const event = (i,kind="session")=>JSON.stringify({v:1,kind,id:i.toString(16).padStart(32,"0")});
const get = async env=>(await worker.fetch(new Request(base+"stats"),env)).json();

test("only exact, bounded payloads reach D1",async()=>{
  for (const body of ["", "null", "[]", event(1,"terminal"), event(1).replace("1,","2,"),
    event(1).replace("{", '{"v":1,'), event(1).replace("{",'{"ip":"x",'),event(1)+"\n", "\uFEFF"+event(1)])
    assert.equal((await send({},body)).status,400);
  assert.equal((await send({},"z".repeat(129),{"content-length":"1"})).status,413);
  assert.equal((await send({},event(1),{"content-type":"text/plain"})).status,415);
  assert.equal((await send({},event(1))).status,503);
  assert.equal((await worker.fetch(new Request(base+"stats?filter=id"),{})).status,400);
  assert.equal((await worker.fetch(new Request(base+"events"),{})).status,404);
});
test("atomic deduplication, rollup, shared minute and day caps",async()=>{
  const env = fixture();
  const {sql}=env;
  assert.equal((await send(env,event(1))).status,204);
  assert.equal((await send(env,event(1,"download"))).status,429);
  assert.equal((await send(env,event(2,"download"))).status,204);
  sql.exec("UPDATE totals SET burst=30, minute=CAST(unixepoch()/60 AS INTEGER)");
  assert.equal((await send(env,event(3))).status,429);
  sql.exec("UPDATE totals SET minute=0");
  assert.equal((await send(env,event(3))).status,204);
  assert.deepEqual({...sql.prepare("SELECT session,download,burst FROM totals").get()},
    {session:2,download:1,burst:1});
  sql.exec("UPDATE totals SET session=3999,minute=0");
  assert.equal((await send(env,event(4))).status,429);
  assert.equal(sql.prepare("SELECT count(*) n FROM seen").get().n,3);
  assert.equal(sql.prepare("SELECT length(digest) n FROM seen").get().n,64);
});
test("empty, small, open and expired cells stay private; export and cleanup are idempotent",async()=>{
  const env=fixture();
  const {sql}=env;
  const {start,end}=await get(env);
  const empty={v:1,start,end,sessions:null,downloads:null};
  assert.deepEqual(await get(env),empty);
  sql.prepare("INSERT INTO totals VALUES (?,19,20,0,1),(?,80,80,0,1)").run(start,end);
  for (let i=0;i<2;i++) assert.deepEqual(await get(env),{...empty,downloads:20});
  sql.exec("INSERT INTO seen VALUES ('old',date('now','-29 days')),('new',date('now','-28 days'))");
  for (let i=0;i<2;i++) await worker.scheduled({scheduledTime:Date.now()},env);
  assert.deepEqual(sql.prepare("SELECT digest FROM seen").all().map(x=>x.digest),["new"]);
});
