# RFC: `signPayload` — Bound Verification Across Platforms

**Status:** Locked for v1 (2026-05-10)
**Owner:** Bento
**Affects:** `@vouchflow/web`, `Vouchflow/ios-sdk`, `dev.vouchflow:android-sdk`, `api.vouchflow.dev`
**Supersedes:** Implicit primitive design in Web SDK build spec §4.3, §6.2

---

## Summary

Add `signPayload` as a first-class primitive in all three Vouchflow SDKs (Web, iOS, Android). `signPayload` cryptographically binds a verification ceremony to specific payload content — proving not just "a trusted device approved something just now" but "this trusted device approved *this exact thing* just now."

This RFC defines the on-the-wire contract, the server endpoint, the platform-specific binding mechanisms, and the rollout sequencing so all three SDKs converge on identical semantics.

## Why this primitive

The existing `verify` answers "is the device present, with user confirmation?" That's right for SMS-OTP replacement and presence-check use cases. It's insufficient for high-assurance authorization — mandate signing, transaction approval, key release, identity disclosure consent — where the proof must be cryptographically bound to *what* was authorized, not just that an authorization occurred.

Today, customers wanting this layer it themselves: they pass content through `context` strings (truncated, lossy), or rely on application-level state to bind the verification to an intended action (race-prone, replayable). Both are vectors for exactly the kind of UI-redress and confused-deputy attacks WebAuthn and App Attest were designed to prevent.

`signPayload` makes bound verification the primitive instead of the workaround. The customer hands the SDK a payload. The SDK ensures the user's biometric confirmation results in a signature over that payload combined with a server-issued nonce. The signature is verifiable against the device's previously-attested public key. The result is a Vouchflow-attested bundle the customer's backend can trust without implementing platform cryptography itself.

This is the primitive that supports Trusty Squire's mandate signing, and it's what the long-term-vision section of the Vouchflow marketing site has been alluding to (step-up authentication, trust reuse, sensitive actions). It also broadens Vouchflow's commercial positioning — from verification-API to authorization-primitive, which addresses a different (higher-value) customer segment without leaving the existing one behind.

## Non-goals

- **Replacing `verify`.** `verify` stays as the simple primitive for presence checks. `signPayload` is purely additive.
- **Becoming an identity provider.** `signPayload` doesn't issue user identities, manage sessions, or replace OAuth. It's a signing primitive — what the customer does with the resulting bundle is their concern.
- **Multi-party signing.** Single-device, single-user signature in v1. Multi-sig, threshold, and witness flows are explicitly v2+.
- **Long-lived signatures.** Each `signPayload` ceremony is single-use and tied to a fresh server challenge. No persistent "signing identity" that could outlive the ceremony.

## The primitive, abstractly

`signPayload(payload, context) → SignedBundle`

The SDK guarantees, on successful return:

1. **User intent.** A user verification gesture (biometric, PIN, security key tap) occurred between call and return.
2. **Payload integrity.** The signature binds exactly the bytes of the canonicalized payload — modification invalidates it.
3. **Liveness.** A server-issued, single-use challenge was incorporated. Replay is structurally impossible.
4. **Device identity.** The signature is verifiable against a public key previously attested by hardware (Apple, Google, or a WebAuthn authenticator).
5. **Confidence tier.** A `high` / `medium` / `low` signal reflects attestation level, device history, and biometric type.
6. **Server attestation.** The returned bundle is a JWS signed by Vouchflow over (payload hash, device token, confidence, signing device ID, timestamp). Customer backends verify Vouchflow's signature, not the platform's.

This shape is identical across Web, iOS, and Android. The platform-specific mechanics are encapsulated.

## On-the-wire contract

### Request to the SDK (identical across platforms)

```typescript
interface SignPayloadInput {
  context: string;                // 'mandate_signing' | 'approval' | 'transaction' | etc.
  payload: unknown;               // JSON-serializable
  userHandle?: string;            // Web only; ignored on mobile
  minConfidence?: 'high' | 'medium' | 'low';  // default: 'high'
  signal?: AbortSignal;
}
```

### Response from the SDK (identical across platforms)

```typescript
interface SignedBundle {
  payload: string;                // Canonicalized JSON of the input payload
  context: string;
  
  assertion: string;              // JWS, signed by Vouchflow's verifier key
  
  signingDeviceId: string;        // Stable per-device, per-customer
  deviceToken: string;            // Same as verify() — for reputation queries
  confidence: 'high' | 'medium' | 'low';
  signedAt: string;               // ISO 8601, from Vouchflow's server
  
  platform: 'ios' | 'android' | 'web';
}
```

### The JWS payload (verified by customer backends)

```json
{
  "v": 1,
  "iss": "https://vouchflow.dev",
  "aud": "<customer_id>",
  "iat": 1715350212,
  "exp": 1715350272,
  "context": "mandate_signing",
  "device_token": "dvt_01HZX...",
  "signing_device_id": "sdv_01HZX...",
  "confidence": "high",
  "platform": "ios",
  "payload_sha256": "abcdef0123...",
  "session_id": "ses_01HZX..."
}
```

Customer backends verify by:
1. Fetching Vouchflow's JWKs from `https://vouchflow.dev/.well-known/jwks.json` (cached, rotated quarterly)
2. Verifying the JWS signature
3. Checking `iss`, `aud`, `iat`, `exp`, and freshness
4. Recomputing `SHA-256(canonicalized_payload_bytes)` and comparing to `payload_sha256`
5. Trusting the `confidence`, `device_token`, `signing_device_id` fields

Customer backends never parse WebAuthn assertions, App Attest CBOR, or Keystore Attestation chains. That's Vouchflow's job.

## Canonicalization

All three SDKs and the server use RFC 8785 JSON Canonicalization Scheme (JCS). Pure-function implementation, ~150 lines per platform.

The canonical bytes are what gets hashed for `payload_sha256` and incorporated into the signing challenge. No newlines, no insignificant whitespace, sorted object keys, normalized number representations.

Validation of the canonical form happens server-side: the server recomputes canonicalization on the received payload and rejects requests where the SDK-canonicalized bytes don't match. This catches SDK bugs and adversarial payload manipulation.

## The signing challenge

For all three platforms, the bytes the device signs are:

```
signing_input = SHA-256(canonical_payload_bytes || vouchflow_challenge_bytes)
```

Where `vouchflow_challenge_bytes` is a fresh 32-byte server-issued nonce, returned from a new SDK-internal `requestSigningChallenge` call before the ceremony begins. The challenge:

- Is single-use (enforced server-side via the existing `UsedNonce` table)
- Expires after 5 minutes
- Is bound to the requesting device's `device_id`
- Is bound to the requested `context` and the `payload_sha256` at issuance time

This binding-at-issuance is important: a challenge issued for context A and payload P cannot be redirected to context B or used to sign payload Q. The server pre-commits to what the challenge authorizes.

## Platform-specific implementation

### Web

Already specified in detail in `vouchflow-web-sdk-spec.md` §4.3 and §5. Brief recap of the binding:

- The SDK constructs `clientDataJSON` per WebAuthn spec
- The `challenge` field of `clientDataJSON` is set to base64url(`signing_input`)
- The WebAuthn ceremony produces an assertion over `authenticatorData || SHA-256(clientDataJSON)`
- The server verifies the WebAuthn ceremony in full, then verifies the embedded `signing_input` matches its expected value, then verifies `signing_input`'s hash matches the canonicalized payload + challenge

The Web SDK ships the assertion bundle (`clientDataJSON`, `authenticatorData`, `signature`, `credentialId`) to `POST /v1/sign`. Server does all parsing.

### iOS

The iOS SDK already manages a Secure Enclave keypair (the one used for `verify()`) and an App Attest credential (used for hardware attestation at enrollment). `signPayload` reuses both.

```swift
public func signPayload(
  payload: Encodable,
  context: String,
  minConfidence: ConfidenceLevel = .high
) async throws -> SignedBundle
```

Implementation:

```swift
// 1. Canonicalize payload (RFC 8785)
let canonical = try JCSCanonicalizer.canonicalize(payload)

// 2. Request signing challenge from Vouchflow
//    POST /v1/challenges { type: "sign", context, device_id, payload_sha256 }
let challenge = try await api.requestSigningChallenge(
  context: context,
  payloadHash: sha256(canonical)
)

// 3. Compute signing input
let signingInput = sha256(canonical + challenge.bytes)

// 4. Biometric-gated signature with the existing Secure Enclave key
//    The key's access control was set at enrollment to require biometric
let signature = try await secureEnclave.sign(
  data: signingInput,
  key: enrolledPrivateKey,
  reason: humanReadableReason(context, payload)
)

// 5. Optionally re-attest for high-assurance contexts via App Attest
//    Re-attestation uses generateAssertion(_:clientDataHash:)
let appAttestAssertion: Data?
if requiresHighConfidence(minConfidence) {
  appAttestAssertion = try await appAttest.generateAssertion(
    keyId: enrolledAppAttestKeyId,
    clientDataHash: signingInput
  )
} else {
  appAttestAssertion = nil
}

// 6. Submit to Vouchflow
//    POST /v1/sign { device_id, session_id, context, canonical_payload,
//                    signature, app_attest_assertion?, platform: "ios" }
let bundle = try await api.sign(...)

return bundle
```

The biometric gate comes from the key's existing `kSecAccessControlBiometryCurrentSet` flag set at enrollment — no additional prompting logic is needed. The user sees a Face ID prompt; signature is produced on success; everything else is server-side verification.

**App Attest re-attestation.** App Attest's `generateAssertion` API is specifically designed for signing arbitrary client data hashes — exactly what we need. This is what unlocks `high` confidence for the bundle: the assertion proves the signing key is the same hardware-attested key from enrollment, providing fresh proof of integrity at sign time.

For `medium`-confidence contexts (or when App Attest is unavailable, e.g., on Mac Catalyst), the bundle ships without the App Attest assertion. The server still verifies the Secure Enclave signature against the enrolled public key — that's strong already — but caps `confidence` at `medium` per attestation-tier policy.

**Code surface.** ~120 lines added to the iOS SDK plus ~150 lines for the JCS canonicalizer. The Secure Enclave and App Attest plumbing already exists. The hardest part is the canonicalizer; the cryptographic glue is small.

### Android

The Android SDK has a Keystore-stored EC P-256 key with biometric authentication and a one-time Keystore Attestation chain captured at enrollment. `signPayload` reuses both.

```kotlin
suspend fun signPayload(
  payload: Any,
  context: String,
  minConfidence: ConfidenceLevel = ConfidenceLevel.HIGH
): SignedBundle
```

Implementation:

```kotlin
// 1. Canonicalize payload (RFC 8785)
val canonical = JCSCanonicalizer.canonicalize(payload)

// 2. Request signing challenge from Vouchflow
val challenge = api.requestSigningChallenge(
  context = context,
  payloadHash = sha256(canonical)
)

// 3. Compute signing input
val signingInput = sha256(canonical + challenge.bytes)

// 4. Biometric-gated signature with the enrolled Keystore key
//    The key's KeyGenParameterSpec at enrollment required setUserAuthenticationRequired(true)
val biometricPrompt = BiometricPrompt(activity, executor, callback)
val cryptoObject = BiometricPrompt.CryptoObject(
  Signature.getInstance("SHA256withECDSA").apply {
    initSign(enrolledPrivateKey)
    update(signingInput)
  }
)
val signature = biometricPrompt.authenticate(promptInfo, cryptoObject)
  .cryptoObject.signature.sign()

// 5. Submit to Vouchflow with the Keystore Attestation chain from enrollment cached server-side
val bundle = api.sign(
  device_id = deviceId,
  session_id = challenge.sessionId,
  context = context,
  canonical_payload = canonical,
  signature = signature,
  platform = "android"
)

return bundle
```

**No re-attestation needed.** Unlike iOS App Attest, Keystore Attestation is fundamentally one-time at enrollment — the certificate chain is captured then and verified server-side once. Subsequent signatures from the same Keystore key are cryptographically tied to that previously-attested key by virtue of using the same private key. The server verifies signatures against the public key it stored at enrollment.

This means Android `signPayload` is simpler than iOS — no second cryptographic operation, just the Keystore-gated signature. Confidence tiering happens server-side based on the original enrollment attestation level: hardware-backed Keystore (Tegra TEE, Pixel Titan M, etc.) → `high`; software keystore on older devices → `medium`.

**OEM variance note.** Some OEM Keystore implementations don't return strict-mode hardware attestation on `signPayload` re-checks. The existing Android SDK already handles this gracefully at enrollment, and the same logic applies here.

**Code surface.** ~100 lines added to the Android SDK plus ~150 lines for the JCS canonicalizer. The BiometricPrompt + Keystore plumbing already exists.

## Server changes

The `POST /v1/sign` endpoint needs to handle three platforms. Implementation outline:

```
POST /v1/sign

Inputs (platform-specific):
  - platform: "ios" | "android" | "web"
  - device_id: required
  - session_id: required (from prior /challenges call)
  - context: required
  - canonical_payload: required (string)
  - idempotency_key: optional
  
  Web:
    - credential_id: required
    - client_data_json: required
    - authenticator_data: required
    - signature: required
  
  iOS:
    - signature: required (Secure Enclave signature over signing_input)
    - app_attest_assertion: optional (boosts confidence to high if valid)
  
  Android:
    - signature: required (Keystore signature over signing_input)
```

Server-side verification logic:

```
1. Validate session_id is from a /challenges call of type "sign"
2. Validate challenge has not expired and not been used
3. Mark challenge as used (atomic)
4. Recompute SHA-256(canonical_payload) and compare to challenge.payload_sha256
   - Reject if mismatch (catches payload tampering)
5. Recompute signing_input = SHA-256(canonical_payload || challenge.bytes)
6. Platform-specific signature verification:
   - Web: full WebAuthn verification (clientDataJSON, authenticatorData, signature)
     - clientData.challenge MUST equal base64url(signing_input)
     - origin MUST match RP
     - User verification flag MUST be set
     - Signature verified against enrolled public key
   - iOS: ECDSA-P256 signature over signing_input verified against enrolled SE public key
     - If app_attest_assertion present: verify via Apple's attestation chain
   - Android: ECDSA-P256 signature over signing_input verified against enrolled Keystore public key
7. Compute confidence:
   - Web: highest of (attestation level at enroll, assertion freshness, device history)
   - iOS: high if app_attest_assertion valid, else medium
   - Android: based on enrollment attestation level (hardware/software/none)
8. Issue JWS bundle and return
```

The endpoint can be implemented in ~250 lines across the verification dispatch and the JWS issuance.

### `POST /v1/challenges` extension

The existing endpoint already returns single-use challenges for verify. Extend with `type: "sign"`:

```
POST /v1/challenges
{
  "type": "sign",
  "context": "mandate_signing",
  "device_id": "dvc_...",
  "payload_sha256": "abcdef0123..."
}

→
{
  "challenge": "ch_9f2a8e1b...",
  "session_id": "ses_...",
  "expires_at": "2026-05-10T14:35:00Z"
}
```

The server stores the `payload_sha256` against the challenge so step 4 of the verification can reject mismatched payloads.

### JWKs publication

Vouchflow publishes a JWKs document at `https://vouchflow.dev/.well-known/jwks.json` with:

```json
{
  "keys": [
    {
      "kty": "OKP",
      "crv": "Ed25519",
      "kid": "vf-2026-q2",
      "use": "sig",
      "alg": "EdDSA",
      "x": "...",
      "not_before": "2026-04-01T00:00:00Z",
      "not_after": "2027-04-01T00:00:00Z"
    },
    {
      "kty": "OKP",
      "crv": "Ed25519",
      "kid": "vf-2026-q1",
      "use": "sig",
      "alg": "EdDSA",
      "x": "...",
      "not_before": "2026-01-01T00:00:00Z",
      "not_after": "2026-04-01T00:00:00Z"
    }
  ]
}
```

Quarterly key rotation. Old keys remain in the document for one quarter past `not_after` so customers verifying old JWS bundles can still find the verifier key. Customers cache the document with `Cache-Control: max-age=3600` headers respected.

Key generation, storage, and rotation operations live in Vouchflow's HSM (or KMS-backed equivalent). Signing private keys never appear outside the HSM.

## Confidence tiering

Unified across platforms:

| Confidence | iOS | Android | Web |
|---|---|---|---|
| `high` | App Attest assertion valid + Secure Enclave signature | Hardware Keystore Attestation at enrollment + Keystore-backed signature | Attested platform authenticator (apple, android-key, tpm) |
| `medium` | Secure Enclave signature without App Attest re-attestation | Software Keystore at enrollment | Unattested platform authenticator (Touch ID + 1Password, etc.) |
| `low` | (not reachable for signPayload — falls back to error) | (not reachable) | (not reachable; email OTP fallback doesn't apply to signPayload) |

`signPayload` differs from `verify` in that `low` is not a valid outcome. Either the signature is hardware-attested at some level (≥ medium) or the call fails. There is no email-OTP fallback for signPayload — bound verification of a payload via email would be cryptographically meaningless.

If a customer wants a "best-effort sign" that gracefully degrades to verify-only on incapable devices, that's an application-level concern: catch the `signPayloadUnsupported` error and call `verify` instead, documenting the security difference to the user.

## API surface across SDKs

| Capability | Web | iOS | Android |
|---|---|---|---|
| `configure` | ✓ | ✓ | ✓ |
| `verify` | ✓ | ✓ | ✓ |
| `requestFallback` / `completeFallback` | ✓ | ✓ | ✓ |
| `signPayload` | ✓ (Phase 1) | ✓ (Phase 2) | ✓ (Phase 2) |
| `checkSupport` | ✓ | ✓ (limited) | ✓ (limited) |
| `getEnrollmentState` | ✓ | ✓ | ✓ |
| `forget` | ✓ | ✓ | ✓ |
| `verifyConditional` (passkey autofill) | ✓ | n/a | n/a |
| Multi-user per device | ✓ | n/a | n/a |
| React hooks | ✓ | n/a | n/a |

The mobile SDKs gain `signPayload`. They do not gain multi-user-per-device, conditional UI, or web-specific lifecycle helpers — those are web-platform constraints, not gaps.

## Rollout sequencing

### Phase 1: Web SDK ships with signPayload

Already in progress per the Web SDK build spec. Goose is implementing. No changes to this phase from this RFC — the contract defined here matches what's being built.

Server endpoint `POST /v1/sign` ships first (without mobile platform support — only Web initially). JWKs publication ships with the endpoint. Trusty Squire's PWA (chunks 10, 12) consumes Web `signPayload`.

**Exit criteria:** Web SDK in production at v0.x with Trusty Squire using `signPayload` for mandate signing in production. Server endpoint stable, JWKs rotating quarterly, no breaking changes to the bundle format.

### Phase 2: iOS and Android signPayload

Begins after Phase 1 exits. The mobile SDKs add `signPayload` per the implementations described above. The server endpoint extends to accept `platform: ios` and `platform: android` inputs.

Important sequencing: the bundle format defined in this RFC must not change between Phase 1 and Phase 2. The mobile additions are platform-specific input fields and signature verification paths — they don't alter the JWS output customers verify. This means customer backends written against Phase 1 work unchanged with mobile-signed bundles in Phase 2.

The mobile SDKs ship `signPayload` marked `@available(experimental)` (iOS) and `@RequiresOptIn` (Android) for one minor version. The annotation prevents accidental customer adoption while real customers (Trusty Squire mobile app, internal harness apps) shake out API rough edges.

**Exit criteria:** Both mobile SDKs at a stable minor version with `signPayload` removed from experimental, Trusty Squire's mobile app shipping with mandate signing on mobile, no breaking changes to the bundle format from Phase 1.

### Phase 3: Documentation and positioning shift

Update the marketing site and docs to position `signPayload` as the recommended primitive for high-assurance use cases across all platforms. `verify` stays as the entry-level primitive for SMS-OTP replacement; `signPayload` is the upgrade path for customers needing bound verification.

The Vouchflow pricing model gets a second axis: verification volume (existing) and signature volume (new, premium-priced). Pricing details TBD; the technical primitive being unified across platforms is what makes the pricing change feasible.

**Exit criteria:** Marketing site and docs updated, pricing announced, public reference customers (Trusty Squire and ideally one more) named.

### Phase 4: signPayload becomes the canonical primitive

`verify` becomes a convenience wrapper around `signPayload({ payload: null, context })` internally. Customers don't see a difference; the public API stays. The SDKs internally consolidate around a single signing path, simplifying maintenance.

This is a far-future cleanup, not a milestone with a date. Mentioned here for completeness so the eventual consolidation isn't a surprise.

## Backward compatibility

The mobile SDKs at Phase 2 introduction must not break existing customers. The new `signPayload` method is additive. The existing `verify` method is unchanged in behavior and signature. Customers ignoring `signPayload` continue working exactly as today.

The server endpoint changes (new `/v1/sign`, extended `/v1/challenges`) are additive. Existing customers using `verify` are unaffected.

The JWS bundle format is versioned via the `v: 1` field. If we ever need a `v: 2` (unlikely if this RFC is well-designed), customers can verify both versions during the transition window.

## Testing across SDKs

Each SDK has a test harness that exercises `signPayload` against the sandbox API:

- **Web:** existing Playwright harness extended with `signPayload` tests, mandate-shaped payloads, end-to-end JWS verification using a test Vouchflow JWKs document
- **iOS:** UI test in the existing harness app calling `signPayload` and verifying the returned bundle against the test JWKs
- **Android:** instrumented test in the existing harness app, same pattern

A new **cross-platform integration test** lives in a separate repo (`vouchflow/integration-tests`): it runs all three SDKs (or simulators thereof) against a common test backend and verifies that a payload signed on any platform produces an identical-shape JWS bundle that any customer-side verifier can validate. This is the regression guard against the platforms drifting.

## Versioning strategy

Each SDK independently versions but follows shared rules:

- The `v` field in the JWS bundle is the contract version, not the SDK version. v1 means "this RFC's contract." A v2 would require this RFC to be superseded.
- SDKs publish the supported contract versions in their public API:
  ```typescript
  Vouchflow.SUPPORTED_CONTRACT_VERSIONS // [1]
  ```
- Server-side, `POST /v1/sign` supports all contract versions currently in customer use. The endpoint may sunset old versions only after public deprecation notice (12 months minimum).
- SDK minor version bumps add features; major bumps may change SDK API but cannot change the JWS contract.

## Security review checklist

Before each SDK ships its `signPayload` implementation, security review covers:

- [ ] Canonicalization is deterministic and matches the server's canonicalization
- [ ] Payload bytes signed are exactly `SHA-256(canonical_payload || challenge)` — no concatenation bugs, no off-by-one
- [ ] Server-issued challenge is freshly generated per call (no client-side challenge generation)
- [ ] Server records and rejects reused challenges (atomic check)
- [ ] Server rejects mismatched payload (recomputes `payload_sha256`)
- [ ] User verification is required for the platform signature (UV flag, biometric prompt, or platform equivalent)
- [ ] iOS: App Attest assertion verified against Apple's attestation root when present
- [ ] iOS: Secure Enclave key access control requires biometry
- [ ] Android: Keystore key access control requires user authentication
- [ ] Android: signature uses SHA256withECDSA, not the legacy NONEwithECDSA
- [ ] Web: WebAuthn user verification flag verified server-side, not trusted from client
- [ ] Web: WebAuthn origin verified server-side against the customer's registered RP origin
- [ ] JWS signing key is HSM-backed; private key never exported
- [ ] JWKs document served with proper cache headers; CDN cannot tamper with key material (signed manifest)
- [ ] Customer-side verification examples in docs are correct (use vetted JWT libraries, not hand-rolled)

## What this RFC does not specify

A few things deliberately left for follow-on work:

- **Multi-device signing.** If a customer wants "this payload was signed by any device authorized by this user" — useful for team workflows — that's an extension of the primitive into a different shape. Out of scope; covered by a future RFC.
- **Witness signatures.** Where a second device co-signs a high-value action (think: phone + laptop both confirming a wire transfer). Adjacent primitive; not in this RFC.
- **Long-running signing sessions.** A "signing context" that authorizes multiple operations over a bounded time window without re-prompting. Useful for batch workflows; explicitly not in v1 because of replay-window concerns.
- **Custom attestation conveyance.** Customers wanting to require specific attestation formats (e.g., "only accept TPM-backed credentials") for compliance reasons. Configuration concern; can be added as a dashboard setting later without changing the SDK contract.

## Resolved design questions

The following design questions were considered and resolved during RFC review. They are locked for v1; revisiting requires a superseding RFC.

### 1. Bundle format: hash only, not full canonical payload

The JWS bundle contains `payload_sha256` in the claims but does **not** embed the canonicalized payload bytes. The canonical payload string travels alongside the JWS as a separate top-level field (`bundle.payload`), and customer backends recompute SHA-256 over those bytes to verify the hash claim.

**Rationale:**
- **Audit-log redaction.** Mandates and other authorized payloads contain sensitive policy data (spending limits, allowed services, identity fields). Keeping payload contents outside the signed envelope means customer logging pipelines can redact a single field (`payload`) rather than parse JWS claims to redact. Most production logging captures full request/response bodies; this matters.
- **Bundle size.** A typical mandate is 2-4KB. Embedding it in the JWS inflates the bundle to ~3x its raw size after base64url encoding. Hash-only keeps bundles uniformly small.
- **Reversibility.** Shipping with hash-only is forward-compatible: a future `embed_payload: true` option could add inline payloads if customers genuinely need them. Going the other way (removing inlined payloads from existing bundles) would be breaking.

**Implementation note:** SDKs return both `bundle.payload` (the canonical string) and `bundle.assertion` (the JWS) as top-level fields. The customer-side verification example in Appendix A demonstrates the canonical pattern: hash `bundle.payload`, compare to `claims.payload_sha256`, then `JSON.parse(bundle.payload)` for application use.

### 2. WebAuthn Secure Payment Confirmation (SPC) — deferred to v2

The Web SDK's `signPayload` does **not** include a `paymentRequest` extension in v1. SPC is a known v2 enhancement, tracked on the Web SDK roadmap.

**Rationale:**
- **Browser parity.** Chrome and Edge ship SPC; Safari has partial support; Firefox does not ship it. A primitive that produces materially different ceremony UX across browsers creates uneven customer experience and undermines the "single API, every platform" pitch.
- **Cryptographic strength is sufficient without SPC.** SPC adds user-intent binding (the user sees and confirms specific payment details inside the browser's trusted ceremony UI). The cryptographic binding `signPayload` provides — signature over `SHA-256(canonical_payload || challenge)` — is already strong. SPC is a UX enhancement on top of an already-strong primitive, not a primitive shift.
- **Trusty Squire's payment authorization happens at signup time in active context**, mitigating the spoofing risk SPC was designed to address via other means (named subscriptions, in-context confirmation, post-action visible audit).
- **Re-evaluation cadence:** Quarterly review of Safari and Firefox SPC support. When both ship stable support and the standard has consolidated, this RFC will be superseded with SPC support.

### 3. iOS `signPayload` defaults to medium confidence; opt-in to high

iOS `signPayload` does **not** perform App Attest re-attestation by default. The default behavior signs the canonicalized-payload-plus-challenge hash using the enrolled Secure Enclave key with biometric gating. Confidence defaults to `medium`. Customers requiring fresh device-integrity attestation pass `minConfidence: .high`, which triggers an App Attest assertion alongside the Secure Enclave signature.

**Rationale:**
- **Mobile platform alignment.** Android Keystore Attestation is fundamentally one-time at enrollment; subsequent Android signatures rely on the previously-attested key without re-attestation. If iOS re-attested by default while Android did not, identical `signPayload` calls would produce materially different security properties across platforms. Both platforms now default to "enrolled-and-attested key, fresh signature, no re-attestation"; both upgrade to `high` via the same explicit opt-in.
- **Latency and reliability.** App Attest re-attestation adds ~200ms latency and introduces a dependency on Apple's attestation service. Making this the default for every call (including frequent or low-stakes ones) imposes overhead that most signatures don't need.
- **Explicit opt-in matches the use case.** High-stakes signing operations (mandate signing, large transactions, key release) are deliberate ceremonies where customers consciously choose strong guarantees. Routine signing operations don't need re-attestation. Letting customers express which one they want is the right design.
- **Documentation requirement:** SDK quickstart and per-platform docs must clearly state that `minConfidence: .high` is required for mandate-signing-class operations. The SDK does not infer high-confidence requirements from context strings — the customer must opt in explicitly.

**Trusty Squire integration consequence:** Trusty Squire's mandate-signing code on iOS (chunk 18) and the PWA's mandate-signing code (chunk 12) must explicitly pass `minConfidence: 'high'` to `signPayload`. The mandate validator (chunk 4) enforces this by rejecting any bundle with `confidence < high` for `context: 'mandate_signing'`. Both ends of the contract enforce the requirement; defaults remain conservative.

---

These three decisions complete the v1 contract. Phase 1 (Web SDK) and Phase 2 (iOS, Android) work proceeds against this contract without further design dependencies.

— Bento (proposal author)

---

**Decision needed before kicking off Phase 2:** Bento approves this RFC as-written, or proposes changes. Phase 1 (Web SDK) work continues unblocked regardless — this RFC documents the contract Web is already building toward, so its approval status doesn't gate Web SDK shipping.

— Bento (proposal author)

---

## Appendix A: Customer-side verification examples

These examples show what a customer's backend looks like when verifying a `signPayload` bundle. They're written to be the docs.vouchflow.dev/concepts/signpayload reference content — copy-paste-ready for customer engineers integrating against Vouchflow.

The verification logic is identical regardless of which SDK produced the bundle. The platform field is informational; the customer trusts Vouchflow's JWS signature, not platform-specific parsing.

### Node.js / TypeScript

Using `jose` (the recommended JOSE library — stable, audited, ESM-first):

```typescript
import { createRemoteJWKSet, jwtVerify, errors as joseErrors } from 'jose';
import { createHash } from 'node:crypto';

// Module-level: created once, caches JWKs with revalidation
const VOUCHFLOW_JWKS = createRemoteJWKSet(
  new URL('https://vouchflow.dev/.well-known/jwks.json'),
  {
    cacheMaxAge: 60 * 60 * 1000,        // 1 hour
    cooldownDuration: 30 * 1000,         // 30s between revalidations on miss
  }
);

const CUSTOMER_ID = process.env.VOUCHFLOW_CUSTOMER_ID!;

interface SignedBundle {
  payload: string;          // canonicalized JSON, sent by client
  context: string;
  assertion: string;        // the JWS — this is what we verify
  signingDeviceId: string;
  deviceToken: string;
  confidence: 'high' | 'medium' | 'low';
  signedAt: string;
  platform: 'ios' | 'android' | 'web';
}

interface VerifiedSignature {
  context: string;
  device_token: string;
  signing_device_id: string;
  confidence: 'high' | 'medium' | 'low';
  platform: 'ios' | 'android' | 'web';
  signed_at: string;
  session_id: string;
  payload: unknown;         // the parsed payload bytes the user actually signed
}

export async function verifyBundle(
  bundle: SignedBundle,
  expectedContext: string,
  options: { minConfidence?: 'high' | 'medium' | 'low' } = {}
): Promise<VerifiedSignature> {
  // 1. Verify the JWS signature against Vouchflow's published keys
  const { payload: claims } = await jwtVerify(bundle.assertion, VOUCHFLOW_JWKS, {
    issuer: 'https://vouchflow.dev',
    audience: CUSTOMER_ID,
    // jose enforces iat/exp automatically
  });

  // 2. Verify the context matches what the application expects
  //    A bundle authorizing 'mandate_signing' MUST NOT be accepted
  //    by an endpoint expecting 'transaction_approval'
  if (claims.context !== expectedContext) {
    throw new Error(
      `Context mismatch: bundle authorized '${claims.context}', expected '${expectedContext}'`
    );
  }

  // 3. Recompute payload hash and verify against the claim
  const computedHash = sha256Hex(bundle.payload);
  if (computedHash !== claims.payload_sha256) {
    throw new Error('Payload tampering detected: hash mismatch');
  }

  // 4. Enforce minimum confidence
  const minConfidence = options.minConfidence ?? 'high';
  if (!confidenceMeetsMinimum(claims.confidence as string, minConfidence)) {
    throw new Error(
      `Confidence ${claims.confidence} below required minimum ${minConfidence}`
    );
  }

  // 5. Parse the canonicalized payload bytes — only after verification
  //    Customer code uses these parsed values as the authorized intent
  return {
    context: claims.context as string,
    device_token: claims.device_token as string,
    signing_device_id: claims.signing_device_id as string,
    confidence: claims.confidence as 'high' | 'medium' | 'low',
    platform: claims.platform as 'ios' | 'android' | 'web',
    signed_at: new Date((claims.iat as number) * 1000).toISOString(),
    session_id: claims.session_id as string,
    payload: JSON.parse(bundle.payload),
  };
}

function sha256Hex(input: string): string {
  return createHash('sha256').update(input, 'utf8').digest('hex');
}

function confidenceMeetsMinimum(
  actual: string,
  required: 'high' | 'medium' | 'low'
): boolean {
  const rank = { low: 0, medium: 1, high: 2 };
  return rank[actual as keyof typeof rank] >= rank[required];
}
```

Customer integration example (a Fastify route accepting a signed mandate):

```typescript
fastify.post('/mandates', async (request, reply) => {
  const bundle = request.body.assertion_bundle as SignedBundle;
  
  try {
    const verified = await verifyBundle(bundle, 'mandate_signing', {
      minConfidence: 'high',
    });
    
    // verified.payload is now the canonical mandate JSON, trustable
    const mandate = verified.payload as Mandate;
    await mandateStore.insert({
      ...mandate,
      signed_by_device: verified.signing_device_id,
      vouchflow_device_token: verified.device_token,
      session_id: verified.session_id,
    });
    
    return { status: 'ok', mandate_id: mandate.id };
  } catch (err) {
    if (err instanceof joseErrors.JWTExpired) {
      reply.code(401).send({ error: 'assertion_expired' });
      return;
    }
    if (err instanceof joseErrors.JWSSignatureVerificationFailed) {
      reply.code(401).send({ error: 'invalid_signature' });
      return;
    }
    reply.code(400).send({ error: String(err) });
  }
});
```

### Go

Using `github.com/lestrrat-go/jwx/v2/jwt`:

```go
package vouchflow

import (
    "context"
    "crypto/sha256"
    "encoding/hex"
    "fmt"
    "time"

    "github.com/lestrrat-go/jwx/v2/jwk"
    "github.com/lestrrat-go/jwx/v2/jwt"
)

type SignedBundle struct {
    Payload         string `json:"payload"`
    Context         string `json:"context"`
    Assertion       string `json:"assertion"`
    SigningDeviceID string `json:"signingDeviceId"`
    DeviceToken     string `json:"deviceToken"`
    Confidence      string `json:"confidence"`
    SignedAt        string `json:"signedAt"`
    Platform        string `json:"platform"`
}

type VerifiedSignature struct {
    Context         string
    DeviceToken     string
    SigningDeviceID string
    Confidence      string
    Platform        string
    SignedAt        time.Time
    SessionID       string
    PayloadJSON     []byte
}

var jwks jwk.Set // initialize once at startup via jwk.NewCachedSet

func VerifyBundle(
    ctx context.Context,
    bundle *SignedBundle,
    expectedContext string,
    customerID string,
    minConfidence string,
) (*VerifiedSignature, error) {
    token, err := jwt.Parse(
        []byte(bundle.Assertion),
        jwt.WithKeySet(jwks),
        jwt.WithIssuer("https://vouchflow.dev"),
        jwt.WithAudience(customerID),
        jwt.WithValidate(true),
    )
    if err != nil {
        return nil, fmt.Errorf("jws verification failed: %w", err)
    }

    claims, _ := token.AsMap(ctx)

    if claims["context"] != expectedContext {
        return nil, fmt.Errorf(
            "context mismatch: got %q, expected %q",
            claims["context"], expectedContext,
        )
    }

    sum := sha256.Sum256([]byte(bundle.Payload))
    if hex.EncodeToString(sum[:]) != claims["payload_sha256"] {
        return nil, fmt.Errorf("payload tampering detected")
    }

    if !confidenceMeets(claims["confidence"].(string), minConfidence) {
        return nil, fmt.Errorf(
            "confidence %s below minimum %s",
            claims["confidence"], minConfidence,
        )
    }

    return &VerifiedSignature{
        Context:         claims["context"].(string),
        DeviceToken:     claims["device_token"].(string),
        SigningDeviceID: claims["signing_device_id"].(string),
        Confidence:      claims["confidence"].(string),
        Platform:        claims["platform"].(string),
        SessionID:       claims["session_id"].(string),
        PayloadJSON:     []byte(bundle.Payload),
    }, nil
}

func confidenceMeets(actual, required string) bool {
    rank := map[string]int{"low": 0, "medium": 1, "high": 2}
    return rank[actual] >= rank[required]
}
```

### Python

Using `python-jose` (or `authlib` — both are fine):

```python
import hashlib
import json
from datetime import datetime
from typing import Literal, TypedDict

from jose import jwt, JWTError
from cachetools import TTLCache
import requests

JWKS_URL = "https://vouchflow.dev/.well-known/jwks.json"
_jwks_cache: TTLCache = TTLCache(maxsize=1, ttl=3600)

Confidence = Literal["high", "medium", "low"]
Platform = Literal["ios", "android", "web"]


class SignedBundle(TypedDict):
    payload: str
    context: str
    assertion: str
    signingDeviceId: str
    deviceToken: str
    confidence: Confidence
    signedAt: str
    platform: Platform


class VerifiedSignature(TypedDict):
    context: str
    device_token: str
    signing_device_id: str
    confidence: Confidence
    platform: Platform
    signed_at: datetime
    session_id: str
    payload: dict


def _get_jwks() -> dict:
    if "keys" not in _jwks_cache:
        response = requests.get(JWKS_URL, timeout=5)
        response.raise_for_status()
        _jwks_cache["keys"] = response.json()
    return _jwks_cache["keys"]


def verify_bundle(
    bundle: SignedBundle,
    expected_context: str,
    customer_id: str,
    min_confidence: Confidence = "high",
) -> VerifiedSignature:
    try:
        claims = jwt.decode(
            bundle["assertion"],
            _get_jwks(),
            issuer="https://vouchflow.dev",
            audience=customer_id,
            algorithms=["EdDSA"],
        )
    except JWTError as e:
        raise ValueError(f"JWS verification failed: {e}")

    if claims["context"] != expected_context:
        raise ValueError(
            f"Context mismatch: got {claims['context']!r}, "
            f"expected {expected_context!r}"
        )

    computed_hash = hashlib.sha256(bundle["payload"].encode("utf-8")).hexdigest()
    if computed_hash != claims["payload_sha256"]:
        raise ValueError("Payload tampering detected: hash mismatch")

    rank = {"low": 0, "medium": 1, "high": 2}
    if rank[claims["confidence"]] < rank[min_confidence]:
        raise ValueError(
            f"Confidence {claims['confidence']} below required {min_confidence}"
        )

    return VerifiedSignature(
        context=claims["context"],
        device_token=claims["device_token"],
        signing_device_id=claims["signing_device_id"],
        confidence=claims["confidence"],
        platform=claims["platform"],
        signed_at=datetime.fromtimestamp(claims["iat"]),
        session_id=claims["session_id"],
        payload=json.loads(bundle["payload"]),
    )
```

### Common pitfalls

A short list of things customer engineers get wrong, surfaced here so the docs warn explicitly:

**1. Trusting the bundle's top-level fields instead of the JWS claims.** The `confidence`, `deviceToken`, etc. fields outside `assertion` are conveniences for client-side UI rendering. They are NOT authoritative — only the claims inside the verified JWS are. A malicious client could ship a bundle with `confidence: 'high'` at the top level while the JWS contains `low`. Always read from `claims`, never from `bundle.confidence`.

**2. Not enforcing the context match.** A bundle valid for `mandate_signing` can be replayed against a `transaction_approval` endpoint if the customer doesn't enforce the context. The SDK doesn't enforce this — only the customer knows what context their endpoint expects. Always pass `expectedContext` and compare against `claims.context`.

**3. Re-canonicalizing instead of comparing canonical bytes.** The bundle ships the canonical payload string. Customers who want to reconstruct the canonical form from their own parsed object will produce mismatched hashes if their canonicalization differs by a single byte. The right pattern: hash `bundle.payload` (which IS the canonical string), parse it for application use after verification. Do not re-canonicalize.

**4. Caching JWKs forever.** The JWKs document rotates quarterly. Customers caching with TTL > 24 hours risk verifying against expired keys. Use a JWKs-fetching library with proper cache + revalidation (the examples above use `jose.createRemoteJWKSet`, `lestrrat-go/jwx`'s `CachedSet`, or `cachetools.TTLCache` set to ~1 hour).

**5. Using the bundle as a session token.** Bundles are single-action authorizations, not session tokens. They have ~60s expiry by design. If the customer wants the user to remain authenticated after a `signPayload` ceremony, the customer issues their own session token after successful verification. The bundle authorizes one action; the session is the customer's concern.

**6. Treating `medium` and `high` as equivalent for sensitive actions.** Customers gating mandate signing or large transactions should require `minConfidence: 'high'`. The SDK's default is `'high'`, but customers explicitly passing `'medium'` or `'low'` should understand they're accepting weaker hardware guarantees. Document explicitly in customer-side code reviews when `'high'` is downgraded.

### Reference implementation packages

To save customers from reimplementing verification, Vouchflow publishes thin verification helpers as official packages:

| Language | Package | Status |
|---|---|---|
| Node.js / TypeScript | `@vouchflow/verify` | Phase 1 |
| Go | `github.com/vouchflow/verify-go` | Phase 1 |
| Python | `vouchflow-verify` (PyPI) | Phase 2 |
| Ruby | `vouchflow-verify` (Rubygems) | Phase 2 |
| Java | `dev.vouchflow:verify` | Phase 3 |
| .NET | `Vouchflow.Verify` (NuGet) | Phase 3 |

Each package is a ~200-line wrapper around the language's standard JWS library, encoding the verification logic from this appendix as `verifyBundle()`. The packages have zero runtime dependencies beyond the JWS library and an HTTP client. They version independently of the SDKs but follow the JWS contract version (`v: 1`).

Customers without an official package can write the verification themselves following this appendix — the contract is small enough that hand-rolled verification is reasonable.

