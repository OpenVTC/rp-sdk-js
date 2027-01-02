# Changelog

## Unreleased

### Proof sets

- **A document may carry a list of proofs** (Trust Tasks SPEC §4.7.4), in
  `verifyConfirmResponse`, `verifyDataIntegrityProof` and every `verifyOob*`
  function. Every proof must verify, be of a suite the SDK knows, and be by
  the one expected signer; one that is not refuses the document.
- **ML-DSA proofs are verified** (`mldsa44-jcs-2024`, `mldsa65-jcs-2024`,
  `mldsa87-jcs-2024`) beside the Ed25519 proof, which stays required. They
  need a `DidDocumentResolver`; with a `DidResolver`, which answers one
  Ed25519 key, such a proof is `unsupported_suite`. New dependency:
  `@noble/post-quantum`, pinned to 0.7.1.
- **The signer is compared before its DID is resolved** in
  `verifyConfirmResponse`. A response by another subject is now
  `subject_mismatch` whether or not its proof verifies.
- **A proof made more than a minute in the future, or at or past its `expires`, is
  refused** (`proof_invalid`). A test with a fixed `now` must sign with a
  `created` no later than that.
- **`verifyConfirmResponse` and `verifyDataIntegrityProof` take a
  `DidDocumentResolver` too.** With it the key must be listed for the proof's
  purpose, and a signer that declares the `pq` posture must send a proof for
  each ML-DSA suite it lists a key for. `DidResolver` keeps working.
- **Lengths and lists are limited.** A document may carry at most 8 proofs, and
  a `proofValue` no more characters than its suite's signature can have. A
  multikey may have at most 3,544 characters, those of an ML-DSA-87 key. For a
  signer that declares the `pq` posture, at most 64 keys may be listed for the
  proof's purpose, one listed twice counting twice, and at most 8 of them may be
  longer than 200 characters. More than that is refused.

### Breaking

- **`auth/oob` moves to the task versions VTI Appendix J requires
  (VTI-KEY-087, VTI-KEY-088, VTI-KEY-089, VTI-KEY-234, VTI-OPS-030).** The SDK
  now speaks `request/0.3`, `claim/0.4`, `identify/0.2`, `prove/0.6`,
  `respond/0.5`, `grant/0.5`, `redeem/0.7` and `cancel/0.1`, and nothing
  earlier. Browser starter, wallet and service must all speak these versions;
  a wallet still on the 0.1 family cannot sign in to a service built on this
  release, and a starter from this release cannot sign in at a 0.1 service.
  - **Step 1 and step 2 are signed for `authentication`.** `OobSignInService`
    signs the `claim` and `prove` responses with `proofPurpose:
    authentication`. Pass your service's `operational` key, the one its DID
    document lists under `authentication`, as `responseSigner` — not the key
    under `assertionMethod` (on a level-2 or level-3 identity that is the
    `attestation` key, which the service process must not hold).
  - **The grant is `grant/0.5`, verified under `authentication`.**
    `verifyOobGrant` checks the proof against the issuer's `authentication`
    relationship with `proofPurpose: authentication`, requires `purpose:
    login` and an RFC 3339 `sessionEndsAt`, and refuses every other grant
    version, `0.1` included. It refuses a grant whose `signingScope` differs
    from the one step 2 offered (none, for the reference service), and one
    whose issuer is the starter or lock key (VTI-KEY-235). `VerifiedGrant`
    has `sessionEndsAt: Date` in place of `notAfter`.
  - **Earlier versions are refused**, with the framework code
    `unsupportedVersion` (HTTP 422). No transition window is kept: every
    earlier `claim`, `prove` and `grant` requires an `assertionMethod` proof,
    which VTI-KEY-087 forbids a level-2 or level-3 responder to serve, and
    `respond/0.5` refuses a carried grant of any other version.
  - **Instants are RFC 3339.** `RequestResponse.claimClosesAt`,
    `Step1Response.decisionClosesAt`, `GrantPayload.sessionEndsAt` and
    `RedeemResponse.sessionEndsAt` replace the integer-seconds
    `claimDeadline`, `decisionDeadline` and `notAfter`. The trigger link's
    `_exp` is still integer seconds, computed from `claimClosesAt`.
  - **`redeem/0.7`: "not yet" is a next step, a decline is a response.**
    Before approval the service answers with a `trust-task-next-step/0.1`
    whose hint carries `state` and `matchNumber`; a declined or cancelled
    request is the response `{ state }`; a member no longer active at redeem
    is `{ state: "declined" }`. `OobSignInService.redeem()` now returns an
    `OobRedeemOutcome`. `OOB_ERRORS.pending` and `OOB_ERRORS.declined` are
    gone. The browser starter validates the hint before showing the number,
    refuses a next step naming any other task, and surfaces
    `{ status: "declined", reason: "notAdministrator" }` when the service gives
    that reason. `SignInState.notAfter` keeps its name, read from
    `sessionEndsAt`.
  - A `deviceEnrol` request (`request/0.3`) is refused with
    `purposeUnsupported`.

- **Node 20.19 or later is required.** `package.json` said Node 18, but
  `@noble/curves` and `@noble/hashes` need 20.19 in every version this SDK
  accepts.

### Documentation

- **README: resolving untrusted DIDs safely (VTI-LNK-061).** The DIDs handed
  to a resolver come from unauthenticated messages, so a network resolver
  must check every address at connect time, after DNS: globally reachable
  unicast only, IPv4-mapped, IPv4-compatible and `64:ff9b::/96` addresses
  normalised first, the connection made to the checked address, and no
  redirect to an unchecked host. The SDK ships no network resolver.

### Added

- `isDelegatedTaskPermitted(typeUri, signingScope)`,
  `isExcludedFromDelegation(family)` and `DELEGATION_EXCLUDED_FAMILIES`, for a
  site that accepts documents signed by the starter key under a grant's
  `signingScope`: approval tasks (`auth/oob/grant`,
  `auth/step-up/approve-response`, `task-consent/decision`,
  `confirm/response`) and the `auth`, `acl`, `consent`, `task-consent` and
  `confirm` families are never delegated, whatever proof purpose they carry
  (`grant/0.5` consumer item 6).

### Fixed

- **Packing builds first.** `npm pack` and `npm publish` remove `dist` and build
  it from the source, so a package can't ship the output of an earlier build.

## 0.4.1 — 2027-01-01

Released from the 0.4 line. The package of 0.4.0 on npm holds the code of
0.3.1, so 0.4.1 is the first package with the changes listed under 0.4.0.

### Changed

- **Values in base58 have a maximum length.** Every place that reads one now
  says how many bytes it can have, and refuses a longer one. A `did:key`, an
  Ed25519 multikey and a hash may have at most 47 characters after the `z`, an
  Ed25519 signature 88.

**If you come from the package of 0.4.0,** read the entry for 0.4.0 too. One
change can affect wallets: a `did:key` named with a fragment that is not its own
key, such as `#key-1`, is refused. A website does not have to change its starter.

## 0.4.0 — 2026-12-14

The package on npm with this number holds the code of 0.3.1. The changes below
are in 0.4.1.

### Added

- **did:scid services (VTI-KEY-160, VTI-LNK-119).** A `did:scid:vh:1` DID URL
  with a `?src=` locator is a host-named contact, named by its src host, so
  `buildTriggerLink` accepts it as `_from`. A bare did:scid, or one with any
  other query, names no host and is refused with `bad-from`, as other
  non-host-named DIDs are. `verifyOobClaim` and the other OOB verifiers match
  `recipient` to `serviceDid` by DID, ignoring a did:scid `src`, so a holder
  that addresses the bare DID is accepted. A did:scid and its did:webvh log are
  still different services.
- **`knownSubject` on `createSignIn`: no "Continue as …?" for a known
  identity.** With a `KnownSubjectStore` (`localStorageKnownSubject(key)` is
  the usual one), `confirm()` remembers the subject it confirms, and a later
  redeem for that same subject goes straight to `signedIn`. Any other subject
  still stops at `confirm`, so someone signing the browser in as themselves
  is still caught; `notMe()` leaves the remembered subject alone. Without the
  option nothing changes.

### Security

- **A did:key verification method must be the did:key's own key.** A did:key
  has one verification method, `did:key:z…#z…`.
  - `verifyConfirmResponse` used to keep only the part of the proof's
    `verificationMethod` before `#`, so a proof naming `did:key:z…#key-1`
    verified. It now refuses that with `proof_invalid`.
  - `KeyResolver.resolveAuthenticationKey` used to drop any fragment. It now
    refuses one that isn't the key's multibase value. A bare DID is still
    accepted.

  Other verifiers reject these proofs, as `verifyOobClaim` and the other OOB
  verifiers here already did. The did:key spec (w3c-ccg/did-key-spec#78)
  gives `#vm` only to ML-DSA and SLH-DSA keys, which this SDK does not
  accept, so an Ed25519 did:key's fragment is always its multibase value.

## 0.3.1 — 2026-10-11

0.3.0 was never published to npm. 0.3.1 is the first published release with
wallet sign-in with a trigger link; see 0.3.0 below for everything it adds.

### Fixed

- **Trigger links are built only for host-named DID contacts
  (VTI-LNK-102).** `buildTriggerLink` (and so `createSignIn`'s
  `serviceDid`) used to refuse only `did:key`; it now accepts a contact
  only if its DID method names the host serving its document, can list
  services, and is verified — `did:webvh` and `did:web` today. `did:peer`,
  `did:key` and any unlisted method throw `TriggerLinkError` with reason
  `bad-from`. The rule is the capability table
  `CONTACT_METHOD_CAPABILITIES`, mirroring the plugin's reader, and is
  exposed as `isHostNamedServiceContact`.

## 0.3.0 — 2026-10-11

### Added

- **Wallet sign-in with a trigger link (`auth/oob/*`).**
  - New entry point `@openvtc/rp-sdk/browser`: `createSignIn` generates a
    non-extractable WebCrypto Ed25519 key `K_b`, sends
    `auth/oob/request`, builds the trigger link (ASCII only, at most 251
    bytes, link host never on the page's domain), renders it as a
    clickable SVG QR code at level M, hides it on `visibilitychange`, and
    long-polls `auth/oob/redeem` with a fresh signed document each time.
    States: waiting, claimed (with the number), confirm, signed in,
    declined, cancelled, expired. `cancel`, `notMe` and `signOut` (which
    deletes `K_b`).
  - Server side: `verifyOobClaim`, `verifyOobIdentify` (against
    `authentication`), `verifyOobGrant` (against `assertionMethod`),
    `verifyDidKeyDocument`, `computeContextDigest`, and
    `OobSignInService`, a reference state machine over a pluggable
    `OobRequestStore`.
  - `DidDocumentResolver` / `DidKeyDocumentResolver` for checks that need
    a verification relationship, not just a key.
  - Wire types are local until the trust-tasks bindings are published.
  - Wire format follows contract C9 and the `auth/oob/*` schemas: integer
    epoch-second deadlines and `notAfter`, multibase `contextDigest`,
    two-digit match numbers, prefixed error codes (`OOB_ERRORS`), and
    `authentication` proofs from the starter and lock keys.
  - `trustTaskEndpoint(didDocument)` returns the POST URL for the
    `TrustTaskHTTPS` service: its `serviceEndpoint` (a base URL, such as
    `…/v1` or `…/api`) with one trailing slash removed and `/trust-tasks`
    appended (HTTPS binding 0.2 §6). `signInPortalOrigin(didDocument)`.
  - A bearer-token service can return tokens to the starter in the redeem
    response's `ext` (`redeemExt`); the starter exposes it as `state.ext`.
  - QR rendering: `renderQrSvg` and `renderTriggerLinkHtml`. From the main
    entry point they take a required `encoder` (`QrEncoder`); from
    `@openvtc/rp-sdk/browser` the encoder defaults to `defaultQrEncoder`,
    and `createTriggerLinkElement` builds DOM nodes.
- New dependency: `qrcode-generator` 2.0.4 (MIT, no dependencies), pinned,
  for the default QR encoder. It sits behind the `QrEncoder` interface and
  is loaded only by `@openvtc/rp-sdk/browser`: importing the main entry
  point loads no QR library and uses no DOM API.

### Deprecated

- The SIOPv2 helpers, in JSDoc only: `verifyIdToken`,
  `IdTokenVerificationError`, `VerifyIdTokenParams`, `VerifiedIdToken`,
  `IdTokenVerificationReason` and `establishSession`. Their names,
  signatures and behaviour are unchanged; removal will be scheduled later.

### Security

- **`jcsCanonicalize` now bounds its input.** Canonicalization
  recurses once per nesting level, so a `confirm/response` body of
  ~6 KB nested a few thousand levels deep made verification throw
  `RangeError: Maximum call stack size exceeded` — an untyped crash of
  the RP's verify call on a pre-authentication, attacker-influenced
  document. Nesting deeper than `JCS_MAX_DEPTH` (100) or a canonical
  form larger than `JCS_MAX_BYTES` (1 MiB) is now rejected with the
  typed `JcsLimitExceededError`; both bounds are overridable per call
  (`jcsCanonicalize(value, { maxDepth, maxBytes })`). Inside
  `verifyConfirmResponse` / `verifyDataIntegrityProof` the rejection
  surfaces as `ConfirmVerificationError` with the new
  `document_too_complex` reason. Canonical output for every
  in-spec document is byte-identical to before.

- **Audience binding is now enforced whenever `audience` is passed.**
  `verifyConfirmResponse` skipped the `recipient` cross-check when the
  document carried no `recipient` at all, so a response bound to no RP
  was accepted — and could be re-presented to a different RP that does
  not bind the challenge server-side. Passing `audience` now requires a
  `recipient` equal to it; a missing or different `recipient` fails with
  the existing `audience_mismatch` reason. Callers that omit `audience`
  are unaffected, and should start passing it.
- **`expiresAt` / `issuedAt` are now checked.** Both fields were part
  of the document type and signed by the wallet, but never read during
  verification, so an indefinitely old decision verified fine.
  `verifyConfirmResponse` now rejects a document whose `expiresAt` has
  passed with the new `expired` reason, and takes two optional
  parameters: `maxAgeSecs`, which bounds how far `issuedAt` may lie
  behind now, and `now`, the clock reading to compare against
  (defaults to the current time). Both checks run after the proof
  verifies. They are defense in depth only — single use and the
  authoritative freshness window still come from the caller's
  server-side challenge binding, as the API docs say.
- **The `confirm/response` challenge echo is compared in constant
  time.** `verifyConfirmResponse` used `!==` while the SIOPv2 nonce
  check already used `constantTimeEqual`, leaving one byte-timing
  oracle on a secret the RP issued. The challenge is single-use and
  ≥128 bits, so this was not meaningfully exploitable — the two
  comparisons are now simply consistent.

### Added

- **`confirm/{request,response}/0.1` support** — the RP side of the
  wallet consent protocol (trusttasks-tf). `verifyConfirmResponse`
  verifies the wallet's `eddsa-jcs-2022` Data Integrity proof (the
  proof *is* the consent record) and enforces the spec's consumer
  checks: `subject === issuer === signer`, the challenge echo, and an
  optional `recipient` audience binding. Failures surface as the typed
  `ConfirmVerificationError`.
- **`buildConfirmRequest` / `signConfirmRequest`** — construct a
  spec-shaped `confirm/request` document and attach an `eddsa-jcs-2022`
  proof via a caller-supplied `ConfirmSigner` (key management stays out
  of the SDK).
- **`verifyDataIntegrityProof`** and a `jcsCanonicalize` (RFC 8785)
  helper — the byte-exact canonicalization the wallet and VTA use, so
  proofs round-trip across implementations (covered by a
  cross-implementation fixture signed by `@openvtc/pnm-core`).

## 0.2.0 — 2026-06-07

### Security

- **Resolved all 4 open Dependabot advisories** (1 critical, 3
  moderate) in the dev-dependency tree by upgrading `vitest`
  `1.x → 4.1.8`, which pulls in patched `vite`/`vite-node`/`esbuild`:
  - `GHSA-5xrq-8626-4rwp` (critical) — Vitest UI arbitrary file
    read / exec.
  - `GHSA-4w7w-66w2-5vf9` (moderate) — Vite `.map` path traversal.
  - `GHSA-67mh-4wv8-2f99` (moderate) — esbuild dev-server CORS.
  - `npm audit` now reports 0 vulnerabilities.

### Changed

- **BREAKING (packaging): removed the `./express` subpath export.**
  It pointed at `dist/express.js`, which never existed — any
  `import … from "@openvtc/rp-sdk/express"` failed with
  module-not-found. The Express adapter remains on the roadmap; the
  export will return when the adapter ships. The orphaned `express`
  peer dependency and `@types/express` dev dependency were removed
  with it.
- **Updated runtime dependencies to v2**: `@noble/curves`,
  `@noble/hashes`, and `@scure/base` `1.x → 2.x`. The verification
  API and behaviour are unchanged; v2 only altered the import
  subpaths (`@noble/hashes/sha256` → `@noble/hashes/sha2.js`).
- `verifyIdToken` now decodes JWS segments with `@scure/base`'s
  vetted `base64urlnopad` codec instead of hand-rolled base64url +
  `Buffer`/`atob` branching. Behaviour is identical; the audited
  path carries less custom code.
- Updated dev toolchain: `typescript 5.x → 6.x`,
  `@types/node 20.x → 25.x`, `prettier 3.x → latest`.

### Added

- Direct test coverage for `KeyResolver` (`did-resolver.ts`) and the
  session-cookie helpers (`session.ts`) — including the load-bearing
  `HttpOnly` / `Secure` / `SameSite=Strict` cookie flags, which were
  previously untested.

## 0.1.1 — 2026-05-28

### Fixed

- **`package.json` repository URL** now points at
  `https://github.com/OpenVTC/rp-sdk-js.git` instead of the
  non-existent `OpenVTC/rp-sdk`. The "Repository" link on the
  [npmjs.com landing page](https://www.npmjs.com/package/@openvtc/rp-sdk)
  now resolves; the 0.1.0 link 404'd.

### Added (to tarball)

- `CHANGELOG.md` — present in the source tree since shortly after
  the 0.1.0 publish but never shipped to the registry. 0.1.0's
  release notes are captured below.

### Unchanged

Runtime code (`src/`, generated `dist/`) is byte-identical to the
0.1.0 release. This is a metadata-only patch — consumers of the
verification API see no behaviour change.

## 0.1.0 — 2026-05-24

### Added

Initial release. Server-side SDK for Relying Parties consuming
SIOPv2 `id_token`s from the OpenVTC browser plugin.

- **`verifyIdToken({ idToken, audience, nonce, resolver })`** —
  SIOPv2 verification with the OIDC Core §3.1.3.7 + SIOPv2 §6
  checks:
  - `alg` pinned to `EdDSA` (no `none`, no algorithm
    substitution).
  - Self-issued constraint (`iss === sub`).
  - Audience pinned (exact match, no leniency).
  - Nonce pinned, constant-time match.
  - `iat` / `exp` within configurable clock-skew window.
  - DID-resolved Ed25519 JWS signature.
- **`IdTokenVerificationError`** with typed `reason` —
  `malformed` / `wrong_algorithm` / `self_issued_check_failed`
  / `audience_mismatch` / `nonce_mismatch` / `issued_in_future`
  / `expired` / `iat_after_exp` / `resolver_failed` /
  `signature_invalid`. Log the `reason` so audit pipelines
  can distinguish misconfigured audience from forged tokens.
- **`KeyResolver`** — in-process `did:key:z6Mk…` (Ed25519
  multikey) resolver. No network round-trip, no cache
  invalidation concern.
- **`DidResolver`** interface — bring-your-own for `did:peer:2`,
  `did:webvh`, `did:web`. Typical impl wraps
  `affinidi-did-resolver-cache-sdk`.
- **`establishSession(verified, accessToken)`** — returns the
  subject DID + a `SessionCookieDescriptor` with HttpOnly +
  Secure + SameSite=Strict applied by default. Pass to
  `res.cookie(name, value, opts)` or your framework's
  equivalent.
- **`buildSessionCookie`** — lower-level cookie helper for
  callers that need to override the defaults.

### Why this exists

The browser-plugin demo accepts whatever the wallet POSTs
without verifying the `id_token` signature. Production RPs
that copy-paste from the demo inherit the gap. This SDK is the
audited path — every login goes through `verifyIdToken`.

Closes H2 from the May 2026 cross-system auth security review
of the OpenVTC stack.

### Roadmap

Planned for follow-up minor versions:

- `requireStepUp()` middleware — gates routes behind `acr=aal2`.
- `refreshProxy()` middleware — drop-in `/auth/refresh` proxy.
- Express + Fastify + Hono framework adapters.
- DIDComm-transport variant for RPs that prefer the wallet's
  authcrypt flow over the REST SIOPv2 flow.
