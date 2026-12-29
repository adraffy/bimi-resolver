# AGENTS.md

ENS wildcard resolver that serves text records from BIMI Verified Mark Certificates (VMCs).
[README.md](README.md) covers what it does and how a lookup flows; this file is for changing it.

## Layout

| Path | What |
| --- | --- |
| `src/BIMIResolver.sol` | Resolver, record mapping, policy checks (`verifyMark`), pinned roots, admin |
| `src/X509.sol` | Certificate parsing, `verifySigned` (shared by certificates and CRLs), logotype |
| `src/CRL.sol` | Revocation: signature, freshness, scope, serial lookup |
| `src/DER.sol`, `RSA.sol`, `SHA384.sol`, `Base64.sol` | Primitives |
| `gateway/` | CCIP-Read server (Bun): BIMI record → PEM, CRLs, SVG |
| `roots/` | Mark Certificate roots passed to the constructor by `script/Deploy.s.sol` |
| `test/fixtures/<domain>/` | Real chains and logos; `crls/` real CRLs; `synthetic/` made-up CA |

## Commands

```bash
bun install
forge test                          # offline, a few seconds
forge build src --sizes             # runtime must stay under 24,576 bytes
PORT=8787 bun gateway/server.ts
```

To check the whole path, fork mainnet with `anvil`, deploy with `script/Deploy.s.sol`, point a name you
impersonate at the resolver, and run `scripts/e2e.ts`. Unit tests don't cover the gateway, so do this after
changing it.

## Rules that matter

- **The gateway is untrusted.** Anything it returns must be proven in `verifyMark`. Never add a record whose
  value comes from the gateway without a signature or hash covering it.
- **Fail closed.** If a certificate or CRL has something the code can't interpret, revert. `resolveCallback`
  turns a `verifyMark` revert into an empty record. Never treat a missing or stale CRL as "not revoked".
- **Trademarks only.** CMCs come from the same CA, under the same policy OIDs, as VMCs. Only the mark type
  in the subject tells them apart, so keep that an allowlist.
- **`fetchMark`'s return type is defined in three places:** `IBIMIGateway`, the `abi.decode` in
  `resolveCallback`, and `gateway/server.ts`. The selector doesn't change when the return type does, so a
  mismatch only shows up at runtime. Deploy the gateway and the resolver together.
- **Adding a root** takes the DER in `roots/`, checked against the CA's published copy; the deploy script and
  test `setUp`; and the CA's CRL hosts in `CRL_HOSTS` in `gateway/bimi.ts`. That allowlist exists because
  CRL URLs come from a certificate chosen by whoever is being looked up. Only RSA roots are supported.

## Gotchas

- `via_ir` is required; without it `X509.sol` fails with "stack too deep".
- The contract is about 1.7 KB under the size limit. Check `--sizes` after any change in `src/`.
- Tests warp to a fixed `NOW` that has to fall inside every CRL fixture's window. If you refresh
  `test/fixtures/crls/`, update `NOW` and the times in `test_crl_stale`, and expect some brands' certificates
  to have expired.
- `scripts/make_fixtures.py <pem-dir> test/fixtures` splits downloaded PEMs into fixtures. It writes roots to
  `test/fixtures/roots`, which must exist; the ones in use are in `roots/`.
- `scripts/make_test_pki.py test/fixtures/synthetic` rebuilds the synthetic CA with new keys each time
  (OpenSSL 3.4+), so commit all of its output together.
- In tests, `vm.expectRevert` catches the next external call. Fixture reads are calls too, so go through the
  external wrappers `verify` and `synthetic`.
