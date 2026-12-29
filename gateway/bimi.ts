// Fetch a domain's BIMI Mark Certificate chain and its embedded logo.
// Nothing here is trusted by the resolver: it re-verifies the chain, the domain and the logo hash.
import { gunzipSync } from "node:zlib";

export type Mark = { chain: Uint8Array[]; svg: Uint8Array };

const DOH = process.env.DOH_URL ?? "https://cloudflare-dns.com/dns-query";
const MAX_PEM = 256 * 1024;

export async function bimiRecord(domain: string): Promise<Record<string, string> | undefined> {
  const url = `${DOH}?name=${encodeURIComponent(`default._bimi.${domain}`)}&type=TXT`;
  const res = await fetch(url, { headers: { accept: "application/dns-json" }, signal: AbortSignal.timeout(5000) });
  if (!res.ok) throw new Error(`DoH ${res.status}`);
  const json = (await res.json()) as { Answer?: { type: number; data: string }[] };
  for (const a of json.Answer ?? []) {
    if (a.type !== 16) continue; // TXT (CNAMEs are followed by the resolver)
    const txt = [...a.data.matchAll(/"((?:[^"\\]|\\.)*)"/g)].map((m) => m[1]).join("") || a.data;
    if (!/^v=BIMI1\s*(;|$)/i.test(txt)) continue;
    const tags: Record<string, string> = {};
    for (const part of txt.split(";")) {
      const i = part.indexOf("=");
      if (i > 0) tags[part.slice(0, i).trim().toLowerCase()] = part.slice(i + 1).trim();
    }
    return tags;
  }
}

export async function fetchMark(domain: string): Promise<Mark | undefined> {
  const rec = await bimiRecord(domain);
  const a = rec?.a;
  if (!a || !a.startsWith("https://")) return;
  const res = await fetch(a, { signal: AbortSignal.timeout(10000), redirect: "follow" });
  if (!res.ok) return;
  const pem = new TextDecoder().decode(new Uint8Array(await res.arrayBuffer()).slice(0, MAX_PEM));
  const certs = [...pem.matchAll(/-----BEGIN CERTIFICATE-----([\s\S]+?)-----END CERTIFICATE-----/g)].map((m) =>
    Uint8Array.from(Buffer.from(m[1].replace(/\s+/g, ""), "base64")),
  );
  if (!certs.length) return;
  const chain = orderChain(certs);
  const svg = logoOf(chain[0]);
  if (!svg) return;
  return { chain, svg };
}

// ---- minimal DER ----

type Node = { tag: number; header: number; start: number; end: number };

function at(b: Uint8Array, p: number): Node {
  const tag = b[p];
  let len = b[p + 1];
  let s = p + 2;
  if (len & 0x80) {
    const k = len & 0x7f;
    len = 0;
    for (let i = 0; i < k; i++) len = len * 256 + b[s + i];
    s += k;
  }
  if (s + len > b.length) throw new Error("DER overflow");
  return { tag, header: p, start: s, end: s + len };
}

function children(b: Uint8Array, n: Node): Node[] {
  const out: Node[] = [];
  for (let p = n.start; p < n.end; ) {
    const c = at(b, p);
    out.push(c);
    p = c.end;
  }
  return out;
}

const hex = (b: Uint8Array, n: Node) => Buffer.from(b.subarray(n.header, n.end)).toString("hex");

function names(der: Uint8Array) {
  const tbs = children(der, at(der, 0))[0];
  const f = children(der, tbs);
  const i = f[0].tag === 0xa0 ? 1 : 0; // version
  return { issuer: hex(der, f[i + 2]), subject: hex(der, f[i + 4]), fields: f };
}

/** Leaf first, then each issuer; self-signed roots are left out (the resolver pins its own). */
function orderChain(certs: Uint8Array[]): Uint8Array[] {
  const info = certs.map((c) => ({ c, ...names(c) }));
  const nonRoots = info.filter((x) => x.issuer !== x.subject);
  const issuedBy = new Set(nonRoots.map((x) => x.issuer));
  const leaf = nonRoots.find((x) => !issuedBy.has(x.subject)) ?? nonRoots[0];
  const chain = [leaf];
  for (let cur = leaf; chain.length < 4; ) {
    const next = nonRoots.find((x) => x.subject === cur.issuer && !chain.includes(x));
    if (!next) break;
    chain.push((cur = next));
  }
  return chain.map((x) => x.c);
}

const OID_LOGOTYPE = "06082b0601050507010c";

/** RFC 3709 subject logo: LogotypeExtn → [2] → [0] → image SEQ → LogotypeImage → details → URI. */
export function logoOf(der: Uint8Array): Uint8Array | undefined {
  const { fields } = names(der);
  const exts = fields.find((n) => n.tag === 0xa3);
  if (!exts) return;
  for (const ext of children(der, children(der, exts)[0])) {
    const parts = children(der, ext);
    if (hex(der, parts[0]) !== OID_LOGOTYPE) continue;
    const octet = parts[parts.length - 1];
    let n = at(der, octet.start); // LogotypeExtn
    n = children(der, n).find((c) => c.tag === 0xa2)!; // subjectLogo
    n = children(der, n)[0]; // direct [0]
    n = children(der, n)[0]; // image SEQUENCE OF
    n = children(der, n)[0]; // LogotypeImage
    const details = children(der, children(der, n)[0]);
    const uri = children(der, details[2])[0];
    const s = new TextDecoder().decode(der.subarray(uri.start, uri.end));
    const m = s.match(/^data:image\/svg\+xml;base64,(.+)$/);
    if (!m) return;
    const raw = Buffer.from(m[1], "base64");
    return new Uint8Array(raw[0] === 0x1f && raw[1] === 0x8b ? gunzipSync(raw) : raw);
  }
}
