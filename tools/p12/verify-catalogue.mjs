// Verify the original bytes before generating any public content.
import { readFileSync } from "node:fs";
import { signed, valid } from "../../telemetry/admin-security.mjs";

const row = JSON.parse(readFileSync(0,"utf8"));
const env = {CATALOGUE_PUBLIC_KEY_B64:"T7rpcujoO6x7E96MfTRJFpV9Q8d3Pcl11AXfVa8RrKw="};
if (!await signed(row,env)) throw Error("Catalogue signature invalid");
const manifest = JSON.parse(row.manifest_json);
if (row.revision !== manifest.catalogue_version || row.revision < 2 || !valid(manifest))
  throw Error("Catalogue expired or invalid");
process.stdout.write(row.manifest_json);
