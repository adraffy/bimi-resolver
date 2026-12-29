// Resolve <domain>.<base> text records through ENS's UniversalResolver (CCIP-Read included).
// RPC=http://127.0.0.1:8545 BASE=raffy.eth bun scripts/e2e.ts paypal.com cloudflare.com
import { createPublicClient, http } from "viem";
import { mainnet } from "viem/chains";
import { normalize } from "viem/ens";

const client = createPublicClient({ chain: mainnet, transport: http(process.env.RPC ?? "http://127.0.0.1:8545") });
const base = process.env.BASE ?? "raffy.eth";
const keys = ["avatar", "name", "url", "description", "location", "bimi.mark_type", "bimi.trademark_id", "bimi.expiry"];
const domains = process.argv.slice(2);

for (const d of domains.length ? domains : ["paypal.com", "cloudflare.com"]) {
  const name = normalize(`${d}.${base}`);
  console.log(`\n${name}`);
  for (const key of keys) {
    const t0 = performance.now();
    try {
      const v = (await client.getEnsText({ name, key })) ?? "";
      const shown = v.length > 90 ? `${v.slice(0, 90)}… (${v.length} chars)` : v;
      console.log(`  ${key.padEnd(18)} ${shown || "∅"}  [${Math.round(performance.now() - t0)}ms]`);
    } catch (e: any) {
      console.log(`  ${key.padEnd(18)} ERROR ${e.shortMessage ?? e.message}`);
    }
  }
}
