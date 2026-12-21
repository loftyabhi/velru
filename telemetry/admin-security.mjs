// Trust comes exclusively from deployment configuration and reviewed publisher pins.
const bytes = (value) => Uint8Array.from(atob(value), c => c.charCodeAt(0));
const urlBytes = value => bytes(value.replaceAll("-", "+").replaceAll("_", "/"));
const decode = value => JSON.parse(new TextDecoder().decode(urlBytes(value)));

export async function identity(request, env) {
  try {
    const url = new URL(request.url);
    if (url.origin !== env.ADMIN_ORIGIN || (request.method !== "GET" &&
        (request.headers.get("origin") !== url.origin ||
         request.headers.get("content-type")?.split(";")[0] !== "application/json"))) return null;
    const jwt = request.headers.get("cf-access-jwt-assertion");
    if (!jwt || jwt.length > 16384 || !/^[\w-]+\.[\w-]+\.[\w-]+$/.test(jwt)) return null;
    const [header, payload, sig] = jwt.split(".");
    const h = decode(header);
    const jwk = JSON.parse(env.ACCESS_PUBLIC_JWK);
    if (h.alg !== "RS256" || !jwk.kid || h.kid !== jwk.kid || jwk.kty !== "RSA") return null;
    const alg = {name:"RSASSA-PKCS1-v1_5", hash:"SHA-256"};
    const key = await crypto.subtle.importKey("jwk", jwk, alg, false, ["verify"]);
    if (!await crypto.subtle.verify(alg, key, urlBytes(sig), new TextEncoder().encode(header+"."+payload))) return null;
    const c = decode(payload);
    const now = Math.floor(Date.now()/1000);
    if (!env.ACCESS_ISSUER || !env.ACCESS_AUD || c.iss !== env.ACCESS_ISSUER ||
        !Array.isArray(c.aud) || !c.aud.includes(env.ACCESS_AUD) || c.type !== "app" ||
        !Number.isSafeInteger(c.exp) || c.exp <= now || !Number.isSafeInteger(c.iat) || c.iat > now ||
        (c.nbf !== undefined && (!Number.isSafeInteger(c.nbf) || c.nbf > now))) return null;
    const actor = c.email.toLowerCase();
    return actor && env.ADMIN_EMAILS.split(",").map(x => x.trim().toLowerCase()).includes(actor) ? actor : null;
  } catch { return null; }
}

export async function catalogueKey(env) {
  try {
    const raw = bytes(env.CATALOGUE_PUBLIC_KEY_B64);
    if (raw.length !== 32 || !raw.some(Boolean)) return null;
    return await crypto.subtle.importKey("raw", raw, "Ed25519", false, ["verify"]);
  } catch { return null; }
}

export async function signed(row, env) {
  try {
    if (!/^[A-Za-z0-9+/]{86}==$/.test(row.signature_b64)) return false;
    const key = await catalogueKey(env);
    if (!key) return false;
    return await crypto.subtle.verify("Ed25519", key, bytes(row.signature_b64),
      new TextEncoder().encode("Velru catalogue v1\n" + row.manifest_json));
  } catch { return false; }
}

const publishers = {
  "debian": {
    "mirrors": [
      "cdimage.debian.org",
      "chuangtzu.ftp.acc.umu.se"
    ],
    "notes": "www.debian.org",
    "checksum": "cdimage.debian.org",
    "fingerprint": "DF9B9C49EAA9298432589D76DA87E80D6294BE9B",
    "method": "trusted-catalogue-digest"
  },
  "linuxmint": {
    "mirrors": [
      "mirrors.edge.kernel.org"
    ],
    "notes": "linuxmint.com",
    "checksum": "mirrors.edge.kernel.org",
    "fingerprint": "27DEB15644C6B3CF3BD7D291300F846BA25BAE09",
    "method": "openpgp-checksum-file"
  },
  "ubuntu": {
    "mirrors": [
      "releases.ubuntu.com"
    ],
    "notes": "discourse.ubuntu.com",
    "checksum": "releases.ubuntu.com",
    "fingerprint": "843938DF228D22F7B3742BC0D94AA3F0EFE21092",
    "method": "openpgp-checksum-file"
  },
  "fedora": {
    "mirrors": [
      "dl.fedoraproject.org",
      "mirrors.kernel.org"
    ],
    "notes": "docs.fedoraproject.org",
    "checksum": "dl.fedoraproject.org",
    "fingerprint": "36F612DCF27F7D1A48A835E4DBFCF71C6D9F90A6",
    "method": "openpgp-clearsigned-checksum"
  }
};
function fields(obj, names) {
  return obj && typeof obj === "object" && !Array.isArray(obj) &&
    Object.keys(obj).sort().join(" ") === names.split(" ").sort().join(" ") &&
    names.split(" ").every(k => Object.hasOwn(obj,k));
}
function safe(url, hosts, file) {
  if (typeof url !== "string" || url.length > 1024 || !/^https:\/\/[a-z0-9.-]+\/[A-Za-z0-9._+/-]+$/.test(url)) return false;
  const u = new URL(url);
  const allowed = hosts ? hosts.includes(u.hostname) :
    /^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,63}$/.test(u.hostname) &&
    !/\.(?:localhost|local|internal|lan|home|arpa|invalid|example|test|onion)$/.test(u.hostname);
  return url === u.href && allowed && (!file || !/\/latest(?:\/|$)/i.test(u.pathname)) && (!file || u.pathname.endsWith("/"+file));
}
const positive = n => Number.isSafeInteger(n) && n > 0;
const text = (x,re) => typeof x === "string" && re.test(x) && !/[\r\n]/.test(x);
export function valid(m, now = Math.floor(Date.now()/1000)) {
  try {
    if (new TextEncoder().encode(JSON.stringify(m)).length > 96*1024 || !fields(m,"schema_version catalogue_version published_at_unix expires_at_unix releases") ||
        m.schema_version !== 1 || !positive(m.catalogue_version) || !positive(m.published_at_unix) ||
        !positive(m.expires_at_unix) || m.published_at_unix > now || m.expires_at_unix <= now ||
        m.expires_at_unix - m.published_at_unix > 400*86400 ||
        !Array.isArray(m.releases) || !m.releases.length || m.releases.length > 100) return false;
    const ids = new Set(), files = new Set();
    for (const r of m.releases) {
      if (!fields(r,"architecture display_name distribution image installation publisher_requirements publisher_verification release_id release_notes_url schema_version tested_compatibility trusted_catalogue_version version")
          || !text(r.distribution,/^[a-z][a-z0-9-]{0,39}$/)) return false;
      const pinned = Object.hasOwn(publishers,r.distribution);
      const p = pinned ? publishers[r.distribution] : {method:"trusted-catalogue-digest",fingerprint:null};
      const i = r.image, v = r.publisher_verification;
      const checks = pinned ? [p.checksum] : null;
      const q = r.publisher_requirements, t = r.tested_compatibility;
      if (r.architecture !== "x86_64" || r.schema_version !== 1 || r.trusted_catalogue_version !== m.catalogue_version ||
          !text(r.version,/^[a-zA-Z0-9._-]{1,40}$/) || r.version.toLowerCase()==="latest" || !text(r.display_name,/^[a-zA-Z0-9][a-zA-Z0-9 ._()+-]{0,99}$/) ||
          !text(r.release_id,/^[a-z0-9][a-z0-9._-]{0,79}$/) || ids.has(r.release_id) ||
          !safe(r.release_notes_url,pinned ? [p.notes] : null) || !fields(i,"filename format mirrors sha256 size_bytes") ||
          !text(i.filename,/^[A-Za-z0-9][A-Za-z0-9._+-]{1,150}\.iso$/) || files.has(i.filename.toLowerCase()) ||
          i.format !== "iso" || !positive(i.size_bytes) || i.size_bytes > 64*2**30 ||
          !text(i.sha256,/^[a-f0-9]{64}$/) || /^0+$/.test(i.sha256) ||
          !Array.isArray(i.mirrors) || !i.mirrors.length || i.mirrors.length > 8 ||
          new Set(i.mirrors).size !== i.mirrors.length || !i.mirrors.every(u => safe(u,p.mirrors,i.filename)) ||
          !fields(v,"checksum_url signature_url key_fingerprint method") ||
          v.method !== p.method || v.key_fingerprint !== p.fingerprint || !safe(v.checksum_url,checks) ||
          (pinned && p.method === "openpgp-clearsigned-checksum" ? v.signature_url !== null :
            (pinned || v.signature_url !== null) && !safe(v.signature_url,checks)) ||
          !fields(r.installation,"mode strategy") || r.installation.mode !== "guided" || r.installation.strategy !== "ventoy-iso" ||
          !fields(q,"firmware minimum_disk_bytes minimum_ram_mib") || ![q.minimum_disk_bytes,q.minimum_ram_mib].every(n=>positive(n)||(!pinned && n===null)) ||
          !Array.isArray(q.firmware) || (pinned && !q.firmware.length) || q.firmware.length > 2 || !q.firmware.every(f => ["uefi","legacy-bios"].includes(f)) ||
          !fields(t,"evidence_ids legacy_bios secure_boot_strict uefi ventoy_version") ||
          !Array.isArray(t.evidence_ids) || t.evidence_ids.length > 50 || !t.evidence_ids.every(e => text(e,/^EXP-\d{8}-\d{2}$/)) ||
          !(t.ventoy_version === null || text(t.ventoy_version,/^\d+\.\d+\.\d+$/)) ||
          ![t.legacy_bios,t.secure_boot_strict,t.uefi].every(x => x === "untested" ||
            (["supported","incompatible","not_recommended"].includes(x) && t.evidence_ids.length && t.ventoy_version))) return false;
      ids.add(r.release_id);
      files.add(i.filename.toLowerCase());
    }
    return true;
  } catch { return false; }
}
