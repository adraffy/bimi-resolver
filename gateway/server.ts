// CCIP-Read (ERC-3668) gateway for BIMIResolver.
// Answers fetchMark(domain) with abi.encode(bytes[] chain, bytes[] crls, bytes svg), or 0x if there is none.
import { decodeFunctionData, encodeAbiParameters, parseAbi, toHex, type Hex } from "viem";
import { fetchMark, type Mark } from "./bimi.ts";

const abi = parseAbi(["function fetchMark(string domain) view returns (bytes[] chain, bytes[] crls, bytes svg)"]);
const TTL = 60 * 60 * 1000;
const RETRY = 60 * 1000; // after a failure, so an outage doesn't blank a domain for a full TTL
const cache = new Map<string, { at: number; value: Promise<Hex> }>();
const DOMAIN = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/i;

function answer(domain: string): Promise<Hex> {
  const key = domain.toLowerCase();
  const hit = cache.get(key);
  if (hit && Date.now() - hit.at < TTL) return hit.value;
  const value = fetchMark(key)
    .catch((e) => {
      console.error(`${key}: ${e?.message ?? e}`);
      cache.set(key, { at: Date.now() - TTL + RETRY, value });
      return undefined;
    })
    .then((m: Mark | undefined): Hex => {
      console.log(`${key}: ${m ? `chain=${m.chain.length} svg=${m.svg.length}B` : "none"}`);
      return m
        ? encodeAbiParameters(
            [{ type: "bytes[]" }, { type: "bytes[]" }, { type: "bytes" }],
            [m.chain.map((c) => toHex(c)), m.crls.map((c) => toHex(c)), toHex(m.svg)],
          )
        : "0x";
    });
  cache.set(key, { at: Date.now(), value });
  return value;
}

async function handle(data: Hex): Promise<Response> {
  let domain: string;
  try {
    const call = decodeFunctionData({ abi, data });
    domain = call.args[0];
  } catch {
    return json({ message: "unsupported call" }, 400);
  }
  if (!DOMAIN.test(domain)) return json({ data: "0x" });
  return json({ data: await answer(domain) });
}

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", "access-control-allow-origin": "*" },
  });

const port = Number(process.env.PORT ?? 8787);
Bun.serve({
  port,
  async fetch(req) {
    const url = new URL(req.url);
    if (req.method === "OPTIONS") {
      return new Response(null, {
        headers: { "access-control-allow-origin": "*", "access-control-allow-headers": "content-type" },
      });
    }
    if (req.method === "POST") {
      const body = (await req.json().catch(() => ({}))) as { data?: Hex };
      return body.data ? handle(body.data) : json({ message: "missing data" }, 400);
    }
    // GET /{sender}/{data}.json
    const m = url.pathname.match(/^\/0x[0-9a-fA-F]{40}\/(0x[0-9a-fA-F]*)(?:\.json)?$/);
    if (m) return handle(m[1] as Hex);
    return json({ message: "not found" }, 404);
  },
});
console.log(`BIMI gateway on http://localhost:${port}`);
