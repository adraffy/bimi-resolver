import { createPublicClient, http } from "viem";
import { mainnet } from "viem/chains";
import { writeFileSync } from "node:fs";
const c = createPublicClient({ chain: mainnet, transport: http("http://127.0.0.1:8545") });
const ds = ["paypal.com","cloudflare.com","amazon.com","apple.com","x.com","bestbuy.com","visa.com","chase.com","metamask.io","kraken.com","binance.com","shopify.com"];
const rows = await Promise.all(ds.map(async d => {
  const n = `${d}.raffy.eth`;
  const [a, name] = await Promise.all([c.getEnsAvatar({ name: n }), c.getEnsText({ name: n, key: "name" })]);
  return `<figure><img src="${a}"><figcaption><b>${n}</b><br>${name}</figcaption></figure>`;
}));
writeFileSync(new URL("../gallery.html", import.meta.url), `<!doctype html><meta charset=utf-8><title>BIMI avatars</title><style>body{font:13px system-ui;display:grid;grid-template-columns:repeat(4,1fr);gap:16px;padding:16px}figure{margin:0;text-align:center}img{width:96px;height:96px;border-radius:50%;background:#eee}</style>${rows.join("")}`);
console.log("ok");
