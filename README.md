# bimi-resolver

An ENSIP-10 wildcard resolver that turns BIMI **Verified Mark Certificates** into ENS records.
Set it as the resolver of any name, e.g. `raffy.eth`, and then:

```
paypal.com.raffy.eth   avatar      = data:image/svg+xml;base64,…   (PayPal's trademarked logo)
                       name        = PayPal, Inc.
                       description = PayPal, Inc. · Registered Mark BX #1510250 · verified by DigiCert, Inc.
                       url         = https://paypal.com
```

The labels in front of the closest ancestor that uses this resolver are the DNS name
(`a.b.paypal.co.uk.raffy.eth` → `a.b.paypal.co.uk`). If no ancestor uses it, or it is set on
the name itself (for example on a DNS name imported into ENS), the whole name is used.

## How it works

1. `resolve(name, text(node, key))` reverts with `OffchainLookup` (ERC-3668) and asks the gateway for `fetchMark(domain)`.
2. The gateway (`gateway/`) reads `default._bimi.<domain>` over DoH, downloads the `a=` PEM, and returns the chain (leaf first, root excluded) plus the SVG unzipped from the leaf's logotype extension.
3. `resolveCallback` checks all of it on-chain, inside the `eth_call`:
   - RSA PKCS#1 v1.5 signatures (SHA-256 or SHA-384) up to a **pinned root**: DigiCert, GlobalSign R42 and SSL.com 2024 (`roots/`)
   - every certificate is within its validity window at `block.timestamp`, and each intermediate is a CA
   - the leaf has the BIMI EKU (`1.3.6.1.5.5.7.3.31`)
   - the domain is an exact SAN `dNSName` (case-insensitive; no subdomain match)
   - the mark type is `Registered Mark` or `Government Mark`, so CMCs (`Prior Use Mark`) are rejected
   - the SVG matches the hash in the RFC 3709 logotype extension (SHA-1 or SHA-256)

   If any check fails, the record resolves to `""`. The gateway is untrusted: the worst it can do is withhold.

Text keys: `avatar`, `name`, `url`, `description`, `location`, `bimi.mark_type`, `bimi.trademark_country`,
`bimi.trademark_office`, `bimi.trademark_id`, `bimi.issuer`, `bimi.expiry` (unix seconds).
For any other key, and for `addr`/`contenthash`, it returns empty without contacting the gateway.

`verifyMark(domain, chain, svg)` is public, so a UI can call it directly for a "verified brand" badge,
regardless of what the name's own resolver says.

## Run

```bash
bun install
forge test -vv                                   # real certificates from 40 brands
PORT=8787 bun gateway/server.ts                  # CCIP-Read gateway
GATEWAY_URL='https://…/{sender}/{data}.json' forge script script/Deploy.s.sol --rpc-url $RPC --broadcast
RPC=http://127.0.0.1:8545 BASE=raffy.eth bun scripts/e2e.ts paypal.com x.com
```

## Known limits

- **Revocation isn't checked.** These CAs publish CRLs only (no OCSP), so a revoked VMC still resolves until it expires (VMCs last about a year). A CRL is signed by the intermediate, so the gateway could supply one and the contract could verify it.
- **Gas.** A typical VMC costs 1.5–2.5M gas per lookup. GlobalSign's SHA-384 chains cost about 9M, and very large logos cost more (MetaMask's 30 KB SVG takes about 16M for the Solidity SHA-1). That's fine for `eth_call`, but stay under your RPC's call gas cap.
- **SHA-1 logo hashes.** DigiCert certificates hash the logo with SHA-1. A forged logo would need a second preimage, but a brand could try a collision against its own certificate.
- **Root list.** The DigiCert root was checked against DigiCert's published copy. The GlobalSign and SSL.com roots were taken from the brands' PEMs, so check them against the CAs before deploying. Entrust/Sectigo VMC roots aren't included.
- Names are compared byte for byte, and wildcard SANs aren't supported (VMCs don't use them).
