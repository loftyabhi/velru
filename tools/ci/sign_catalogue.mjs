// Offline only. Input is the exact compact manifest copied from the confirmation dialog.
import {readFileSync} from "node:fs";
import {createPrivateKey, sign} from "node:crypto";
import {valid} from "../../telemetry/admin-security.mjs";
const raw = readFileSync(process.argv[2],"utf8").trim();
const m = JSON.parse(raw);
if (raw !== JSON.stringify(m) || !valid(m)) throw new Error("Invalid manifest or non-canonical input");
const key = createPrivateKey(readFileSync(process.argv[3] === "-" ? 0 : process.argv[3]));
if (key.asymmetricKeyType !== "ed25519") throw new Error("Expected Ed25519");
console.log(sign(null,Buffer.from("Velru catalogue v1\n"+raw),key).toString("base64"));
