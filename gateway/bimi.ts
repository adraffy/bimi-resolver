// Fetch a domain's BIMI Mark Certificate chain, the CRLs covering it, and its embedded logo.
// Nothing here is trusted by the resolver: it re-verifies the chain, CRLs, domain and logo hash.
import { gunzipSync } from "node:zlib";

/** `crls[i]` is the CRL that covers `chain[i]`. */
export type Mark = { chain: Uint8Array[]; crls: Uint8Array[]; svg: Uint8Array };

const DOH = process.env.DOH_URL ?? "https://cloudflare-dns.com/dns-query";
const MAX_PEM = 256 * 1024;
const MAX_CRL = 1024 * 1024;
const CRL_TTL = 60 * 60 * 1000;
// CRL URLs come from a certificate the queried domain chose, so only the CAs behind the
// resolver's pinned roots are fetched. Adding a root to the resolver means adding its hosts here.
const CRL_HOSTS = new Set(["crl3.digicert.com", "crl4.digicert.com", "crl.globalsign.com", "crls.ssl.com"]);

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
  return { chain, crls: await Promise.all(chain.map(crlFor)), svg };
}

const crlCache = new Map<string, { at: number; value: Promise<Uint8Array> }>();

/** The CRL covering a certificate, from the first of its distribution points that answers. */
async function crlFor(cert: Uint8Array): Promise<Uint8Array> {
  const urls = crlUrls(cert).filter((u) => URL.canParse(u) && CRL_HOSTS.has(new URL(u).hostname));
  for (const url of urls) {
    try {
      return await fetchCrl(url);
    } catch (e: any) {
      console.error(`${url}: ${e?.message ?? e}`);
    }
  }
  throw new Error("no CRL available");
}

function fetchCrl(url: string): Promise<Uint8Array> {
  const hit = crlCache.get(url);
  if (hit && Date.now() - hit.at < CRL_TTL) return hit.value;
  const value = (async () => {
    const res = await fetch(url, { signal: AbortSignal.timeout(10000), redirect: "error" });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const crl = new Uint8Array(await res.arrayBuffer());
    if (crl.length > MAX_CRL) throw new Error("CRL too large");
    if (at(crl, 0).tag !== 0x30) throw new Error("not a DER CRL");
    return crl;
  })();
  crlCache.set(url, { at: Date.now(), value });
  value.catch(() => crlCache.delete(url));
  return value;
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
const OID_CRL_DP = "0603551d1f";

/** The DER value inside the extension `oid`, if the certificate has it. */
function extension(der: Uint8Array, oid: string): Node | undefined {
  const exts = names(der).fields.find((n) => n.tag === 0xa3);
  if (!exts) return;
  for (const ext of children(der, children(der, exts)[0])) {
    const parts = children(der, ext);
    if (hex(der, parts[0]) === oid) return at(der, parts[parts.length - 1].start);
  }
}

/** cRLDistributionPoints → DistributionPoint → [0] → fullName [0] → URI [6]. */
export function crlUrls(der: Uint8Array): string[] {
  const points = extension(der, OID_CRL_DP);
  if (!points) return [];
  return children(der, points)
    .flatMap((p) => children(der, p).filter((c) => c.tag === 0xa0))
    .flatMap((dp) => children(der, dp).filter((c) => c.tag === 0xa0))
    .flatMap((full) => children(der, full).filter((c) => c.tag === 0x86))
    .map((u) => new TextDecoder().decode(der.subarray(u.start, u.end)));
}

/** RFC 3709 subject logo: LogotypeExtn → [2] → [0] → image SEQ → LogotypeImage → details → URI. */
export function logoOf(der: Uint8Array): Uint8Array | undefined {
  const logotype = extension(der, OID_LOGOTYPE);
  if (!logotype) return;
  let n = children(der, logotype).find((c) => c.tag === 0xa2); // subjectLogo
  if (!n) return;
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
