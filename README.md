# bimi-resolver

An ENSIP-10 wildcard resolver that turns BIMI **Verified Mark Certificates** into ENS records.
Set it as the resolver of any ENS name, and any domain with a VMC resolves under it:

```
paypal.com.<your-ens-name>   avatar      = data:image/svg+xml;base64,…   (PayPal's trademarked logo)
                             name        = PayPal, Inc.
                             description = PayPal, Inc. · Registered Mark BX #1510250 · verified by DigiCert, Inc.
                             url         = https://paypal.com
```

The labels in front of the closest ancestor that uses this resolver are the DNS name
(`a.b.paypal.co.uk.<your-ens-name>` → `a.b.paypal.co.uk`). If no ancestor uses it, or it is set on
the name itself (for example on a DNS name imported into ENS), the whole name is used.

## How it works

1. `resolve(name, text(node, key))` reverts with `OffchainLookup` (ERC-3668) and asks the gateway for `fetchMark(domain)`.
2. The gateway (`gateway/`) reads `default._bimi.<domain>` over DoH, downloads the `a=` PEM, and returns the chain (leaf first, root excluded), the CRL covering each certificate, and the SVG unzipped from the leaf's logotype extension.
3. `resolveCallback` checks all of it on-chain, inside the `eth_call`:
   - RSA PKCS#1 v1.5 signatures (SHA-256 or SHA-384) up to a **pinned root**: DigiCert, GlobalSign R42 and SSL.com 2024 (`roots/`)
   - every certificate is within its validity window at `block.timestamp`, and each intermediate is a CA
   - no certificate is revoked: each needs a complete CRL, signed by its issuer and current at `block.timestamp`
   - the leaf has the BIMI EKU (`1.3.6.1.5.5.7.3.31`)
   - the domain is an exact SAN `dNSName` (case-insensitive; no subdomain match)
   - the mark type is `Registered Mark` or `Government Mark`, so CMCs (`Prior Use Mark`) are rejected
   - the SVG matches the hash in the RFC 3709 logotype extension (SHA-1 or SHA-256)

   If any check fails, the record resolves to `""`. The gateway is untrusted: the worst it can do is withhold a record, or replay a CRL until it expires.

Text keys: `avatar`, `name`, `url`, `description`, `location`, `bimi.mark_type`, `bimi.trademark_country`,
`bimi.trademark_office`, `bimi.trademark_id`, `bimi.issuer`, `bimi.expiry` (unix seconds).
For any other key, and for `addr`/`contenthash`, it returns empty without contacting the gateway.

`verifyMark(domain, chain, crls, svg)` is public, so a UI can call it directly for a "verified brand" badge,
regardless of what the name's own resolver says.

## Run

```bash
bun install
forge test -vv                                   # real certificates from 40 brands
PORT=8787 bun gateway/server.ts                  # CCIP-Read gateway
GATEWAY_URL='https://…/{sender}/{data}.json' forge script script/Deploy.s.sol --rpc-url $RPC --broadcast
RPC=http://127.0.0.1:8545 BASE=your-name.eth bun scripts/e2e.ts paypal.com x.com
```

## Known limits

- **Revocation is only as fresh as the CRL.** The gateway can keep serving a CRL until its `nextUpdate`, so it can hide a new revocation for that long: about 7 days for a brand's certificate. Lists of revoked intermediates run longer (3 weeks for DigiCert, about 3 months for GlobalSign, a year for SSL.com).
- **No CRL, no records.** If a CA's CRL server is down for longer than the gateway's one-hour cache, its brands resolve to empty.
- **Gas.** A typical DigiCert lookup costs 2.5–4M gas, of which about 1.2M is the CRL check, and that part grows with the list. GlobalSign's SHA-384 signatures bring bestbuy.com to about 11M, and MetaMask's 30 KB logo takes about 18M, mostly SHA-1 in Solidity. That's fine for `eth_call`, but stay under your RPC's call gas cap.
- **SHA-1 logo hashes.** DigiCert certificates hash the logo with SHA-1. A forged logo would need a second preimage, but a brand could try a collision against its own certificate.
- **Root list.** All three pinned roots match the copies their CAs publish. Entrust/Sectigo VMC roots aren't included.
- Names are compared byte for byte, and wildcard SANs aren't supported (VMCs don't use them).

## License

[MIT](LICENSE). The logos and certificates in `test/fixtures` belong to their owners and are only there as test data.
