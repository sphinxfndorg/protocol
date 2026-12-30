# SPIF ownership proof

This package links an SPX ICO investor record to a USI SPIF identity without
exporting the investor's private key. Signing and verification reuse
`usi/core/sign` and `usi/core/key`; this package adds no cryptographic
implementation.

## Flow and signed message

The portal Worker issues a 15-minute challenge. USI accepts only this exact
UTF-8 line format, with no CR characters, extra lines, repeated fields, or
reordered fields:

```text
SPHINX:SPIF-OWNERSHIP:V1
site=<environment-specific allowlisted site domain>
chain_id=7331
investor_id=<canonical UUID>
spif_address=<canonical SPIF address>
challenge_id=<canonical UUID>
nonce=<32-byte base64url without padding>
expires_at=<canonical Unix seconds>
```

The site domain is selected per environment and is allowlisted as exactly
`investor.sphinxfnd.org` for production or `investor-staging.sphinxfnd.org` for staging.
USI reads `SPIF_ENVIRONMENT` (`production` by default); its optional
`SPIF_SITE_DOMAIN` must match that environment. Any other environment or
domain disables ownership signing. For staging, launch USI with
`SPIF_ENVIRONMENT=staging SPIF_SITE_DOMAIN=investor-staging.sphinxfnd.org`.

The USI screen displays every field and asks for confirmation before it signs
the exact challenge bytes. `SignOwnershipChallenge` calls the existing
`sign.Sign`, derives the address from the returned public key with
`GetPublicKeyFingerprintFromBytes(..., OrgSPIF)`, and refuses to output proof
if it does not match the challenge. The output is a purpose-marked JSON object
with the challenge ID, signature, and public key only. It is not a transaction
envelope. Transaction authorization in the pool uses a different transaction
auth message and requires the full transaction authorization bundle, so this
domain-separated challenge signature is not a spend authorization.

## Worker to Go verifier

`SPIF_VERIFIER` is not a binding to a Go process. Cloudflare service bindings
connect Worker services. The portal instead calls the fixed HTTPS URL in
`SPIF_VERIFIER_URL` and sends `Authorization: Bearer <token>`. Configure the
same random secret in the website Worker (`SPIF_VERIFIER_TOKEN`) and the Go
process (`SPIF_VERIFIER_TOKEN`). The Worker checks HTTPS, refuses redirects,
uses a 15-second request timeout, and fails closed when either setting is
missing or the service fails.

Run the Go process on a server with a persistent disk, listening on loopback,
and route an HTTPS hostname to it using Cloudflare Tunnel. The Go server checks
the bearer token in constant time before reading the body. Do not expose its
loopback listener directly. This portal caller currently sends the bearer
token only; do not put a Cloudflare Access service-token policy in front of
the hostname until the Worker is also configured to send Access service-token
headers. The application bearer check remains required either way.

Example single-instance setup:

```sh
openssl rand -base64 48
SPHINX_CHAIN_ID=7331 \
SPIF_ENVIRONMENT=production \
SPIF_SITE_DOMAIN=investor.sphinxfnd.org \
SPIF_VERIFIER_TOKEN='<same high-entropy value configured as the Worker secret>' \
SPIF_VERIFIER_ADDR=127.0.0.1:8787 \
SPIF_REPLAY_DB=/var/lib/sphinx/spif-proof/replay \
go run ./src/usi/spif-proof-verifier
```

The staging verifier must be a separate process with its own token and replay
database, configured as `SPIF_ENVIRONMENT=staging` and
`SPIF_SITE_DOMAIN=investor-staging.sphinxfnd.org`. The executable validates that
pair at startup. A production verifier therefore rejects staging proofs even
when their signature and SPIF key are valid.

Set the Worker URL to the Tunnel hostname as a non-secret variable and store
the bearer token with `npx wrangler secret put SPIF_VERIFIER_TOKEN`. Do not
check the token into either repository. The service returns only generic
verification errors. Request bodies are capped at 256 KiB; challenge text,
signature, and public-key fields have independent size caps. The persistent
LevelDB replay store rejects reuse and is pruned hourly. Run a single verifier
instance per replay DB; use a shared atomic replay store before scaling to
multiple instances.

Endpoint:

```http
POST /v1/verify-ownership
Authorization: Bearer <secret>
Content-Type: application/json
```

```json
{
  "challenge": "<exact challenge bytes as text>",
  "signature": "<USI signature, standard base64>",
  "publicKey": "<USI public key, standard base64>",
  "expectedAddress": "<canonical SPIF address>"
}
```

Success is returned only after strict challenge parsing, chain/domain/expiry
checks, public-key-derived address equality, SPHINCS+ signature verification,
and atomic replay consumption.

## Verification

Run the real-key integration tests from the protocol repository root:

```sh
go test -v ./src/usi/spifproof ./src/usi/spif-proof-verifier
```

The end-to-end test creates an actual USI SPHINCS+ key in an isolated
temporary keystore, signs through the same `SignOwnershipChallenge` path used
by the GUI, and sends that proof through the HTTP verifier. It checks tampered
text, a valid signature from the wrong key, wrong address, expiry, replay,
missing authentication, and oversized requests. Its output reports the
signature byte count and measured verification time.

Claims remain disabled in the website portal. This proof only establishes
control of the linked SPIF address; it does not authorize payment, allocate
tokens, or claim/distribute SPX.
