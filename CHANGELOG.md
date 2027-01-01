# Changelog

## Unreleased

### Documentation
- The README and the crate documentation no longer claim alignment with
  1.0.0-draft.1. The crate claims no conformance level of SAGE
  0.9.0-draft.1.1 yet.
- All 116 vectors of the Verifier level pass: `crypto` 18, `jcs` 15, `rfc9421`
  39 and `did` 44. CI runs them through the Rust API, and `rfc9421` and `did`
  also through C and, in Node, through WebAssembly.
- The README no longer lists AES-256-GCM, `no_std` support and `@query-param`.
- `SECURITY.md` is the only security policy. It names GitHub's private
  vulnerability reporting as the way to report; `.github/SECURITY.md` is
  removed.

### Toolchain
- `rust-toolchain.toml` and the CI workflows use the stable toolchain instead
  of pinning 1.88.0. `rust-version` stays 1.88, but CI no longer builds with it.
- Code flagged by the newer Clippy now uses `is_multiple_of`, `checked_div`
  and `slice::from_ref`. Behavior is unchanged.
- The coverage jobs use cargo-llvm-cov 0.9.1, which finds test binaries in the
  build directory layout of current Cargo.
- Unit tests cover the checks `didsource010::project` keeps for itself: key
  material that is not base64url, EC keys that are not uncompressed points,
  unknown algorithms, records without keys, and documents over 256 KiB.

### Deprecated
- Legacy APIs with a SAGE 0.10.0 replacement carry `#[deprecated(since = "0.4.0")]`
  (docs/legacy-010-deprecation.md, class A) and keep their behavior:
  - `hpke::combine_secrets`, `make_ack_tag`, `verify_ack_tag`, `derive_traffic_keys`, `InfoBuilder`, `DefaultInfoBuilder` -> `combine_secrets_010`, `make_ack_tag_010`, `verify_ack_tag_010`, `build_domains_010`
  - `HpkeClient*`, `HpkeServer*`, `NonceStore` -> `hpke::completion010::CompletionEndpoint010`, `ReplayStore010`, `ReplayJournal010`
  - `session::SecureSession`, `Session`, `SessionConfig`, `derive_session_seed`, `compute_session_id` -> `session::RecordSession010` through `CompletionEndpoint010`
- Intended legacy users keep them under a scoped `#[allow(deprecated)]` with a
  reason: the legacy modules themselves, `SessionManager`, the C and WASM
  surfaces, the sage-spec 1.0.0-draft.1 vector runner, and the tests, benches
  and example of these APIs.

### Added
- `guard010::canonical_manifest` validates an artifact manifest under the
  same limits as `manifest_commitment` (up to 8194 JSON members) and returns
  the canonical bytes that the commitment hashes. Hosts no longer need the
  lenient `jcs::canonicalize` for manifests; `guard010::canonicalize` is not a
  replacement because its general member limit is lower.
- `did::CardVerifier` verifies an agent card against the registry record of its
  DID (sage-spec 0.9.0-draft.1.1, 07 §3) and gives a `did::VerifiedCard` with
  the keys and the endpoint of the record. Say whose card you asked for.
- `did::sign_card` makes the card of an agent from its registry record and
  signs it. It returns the JSON text to publish.
- C: `sage_http_check_request` and `sage_http_check_response` verify HTTP
  messages with the registry record of the signer, which the host passes as JSON
  (`SageRecord`) with the time of the read and the present time
  (`SageHttpCheck`). `sage_http_claimed_signer` says whose record to read,
  `sage_replay_guard_new` keeps the nonces, and the functions that end in
  `_with_known_key` take a key that no record has. `sage_card_check` verifies an
  agent card, `sage_record_evaluate` gives the keys of an agent,
  `sage_jcs_canonicalize_signed` the canonical bytes of received signed JSON and
  `sage_did_canonical` the canonical form of a DID. No argument has a default:
  one that is missing or out of range gives `InvalidInput`. Of a refusal,
  `sage_last_error` has the reason for the local log.
- WebAssembly: the same as `checkRequest`, `checkResponse`, `claimedSigner`,
  `checkRequestWithKnownKey`, `checkResponseWithKnownKey`, `verifyAgentCard`,
  `evaluateRecord` and `jcsCanonicalizeSigned`, with the classes
  `WasmReplayGuard`, `WasmHttpCheck`, `WasmRecord`, `WasmHttpRequest`,
  `WasmHttpResponse` and `WasmAgent`. An error of a refusal has the members
  `reason` and `detail` for the local log.
- `did::Did`, a parsed `did:sage` DID that prints and compares in canonical
  form, and `did::KeyRef`, a `keyid` of a DID and an optional `#key-<n>`.
- `did::evaluate` decides what the registry record of an agent can be used for
  (sage-spec 0.9.0-draft.1.1, 06 §3 and §3.1). It gives a `did::Agent` with the
  signing key and the KEM key, or a `Rejection`. The record (`did::Record`,
  `did::KeyEntry`) comes from a `did::RecordResolver`, which the host
  implements; the crate has no chain client. Both types can be read from JSON.
- `Rejection`, an error whose text is always `authentication failed`. Its
  `reason()` and `detail()` are for the local log.
- `rfc9421::{VerifierSettings, Expect, Verified}`, the settings of
  `HttpVerifier`, what the caller expects of one message, and the result.
- `HttpVerifier::{verify_request_with_known_key,
  verify_response_with_known_key}` for a key that the caller knows by other
  means, such as a P-256 key. They read no registry record.
- `Clock` and `SystemClock`: a verifier takes the time from a clock that the
  caller can give.
- `rfc9421::ReceivedSignature` reads the signature of a message without
  verifying it: the label, the covered components and the parameters.
- `rfc9421::external_uri` joins the configured external origin of a service and
  the path of a received request.
- `jcs::SignedObject` reads received signed JSON by the rules of sage-spec
  0.9.0-draft.1.1, 02 §2: at most 64 KiB, 16 levels and 256 members or
  elements, no numbers, and no member names that differ only in case. It gives
  the canonical bytes without the signature member and the members themselves
  from one parse. `jcs::canonicalize` keeps its behavior for other JSON.

### Changed (behavior)
- Signatures have one encoding per algorithm, in Rust, C and WebAssembly
  (sage-spec 0.9.0-draft.1.1, 01 §2). `Signature::from_bytes` and every
  verifying function accept these forms, and no value is normalised:
  - Ed25519: 64 bytes `R || S`, `R` canonical and `S` reduced;
  - secp256k1: 65 bytes `r || s || v` with low `s` and `v` 0 or 1. The key
    recovered with `v` must be the key that verifies;
  - P-256: 64 bytes `r || s` with low `s`.

  Convert other forms before you call this crate: DER to `r || s`, a high `s`
  to `n - s` (which flips `v`), `v` 27 or 28 to 0 or 1. A 64-byte secp256k1
  signature needs its `v`. The same holds for proofs of possession.
- `PublicKey::from_bytes`, `sage_public_key_import` and
  `WasmPublicKey.fromBytes` refuse Ed25519 keys that are of small order or not
  canonically encoded. secp256k1 keys may also be 64 bytes `X || Y`. SEC1
  encodings other than compressed and uncompressed are refused.
- A P-256 public key has one encoding in the same functions and in
  `P256KeyPair::from_public_key_bytes`: 65 bytes, uncompressed SEC1. Convert a
  33-byte compressed key before you import it.
- `did::parse_did`, `did::validate_did`, `sage_did_validate` and `parseDid`
  accept the grammar of sage-spec 0.9.0-draft.1.1, 06 §1: at most 256 bytes,
  and an identifier of non-empty segments of letters, digits, `-`, `.`, `_` and
  `~`, separated by `:`. Cut the fragment off a `keyid` before you pass it, or
  use `did::KeyRef`.
- `HttpVerifier` verifies as sage-spec 0.9.0-draft.1.1, 03 §5 says, and no
  check can be switched off:
  - `HttpVerifier::new` takes a `did::RecordResolver` and `VerifierSettings`
    instead of a public key. The key comes from the registry record of the DID
    in `keyid`; see `did::evaluate`.
  - `verify_request(&request, body, &expect)` and `verify_response(&response,
    body, &request, &expect)` return `Verified` or a `Rejection`. Answer every
    `Rejection` with 401 and `authentication failed`; log its `reason()`.
  - `max_age` is at most 300 seconds (the default) and `max_clock_skew` at most
    300 (default 60; it was 300). `expires` must be after `created`.
  - A nonce is reserved last and for the DID of the signer, so the fragment of
    `keyid` makes no difference. A request that is refused does not use it up.
  - The expected DID is compared in canonical form, so that `did:sage:eth:…`
    also names `did:sage:ethereum:…`.
- `ReplayGuard` has the method `reserve`, which returns a `ReplayError` instead
  of a flag; its documentation says what a store of a host must do.
  `MemoryReplayGuard::new` takes a clock. It keeps a nonce for 600 seconds
  after `created`, refuses when it is full (16,384 nonces of one signer and
  131,072 in all, or the values of `with_limits`), and refuses signatures that
  were created before it, plus the clock skew. Make one verifier when the
  process starts: it accepts requests `max_clock_skew` later.
- `Signature-Input`, `Signature` and `Content-Digest` are read by sage-spec
  0.9.0-draft.1.1, 03 §1 and §2: one label, unless the caller names one, each
  value in its one serialisation, one line for each of these fields and for
  `X-SAGE-DID`, and the size limits of the specification.
- The covered components and parameters of 03 §3 and §4 are always required. A
  request needs `keyid`, `created`, a `nonce` of 16 to 64 letters, digits, `-`
  and `_`, `@method`, `@target-uri`, `@authority` and, with a body,
  `content-digest`. A response covers `@status` and, with `;req`, `@method`,
  `@target-uri`, `@authority`, `signature` and the `content-digest` that the
  request carried.
- The URI of a request must be absolute, and its authority lower-case and
  without the default port. The `Host` field is no longer read. A server builds
  the URI from its configured origin with `rfc9421::external_uri`.
- `HttpSigner`, `sage_http_signer_*` and `WasmHttpSigner` sign only what such a
  verifier accepts and return an error for the rest. Set a `did:sage` DID with
  `with_key_id` before you sign; give `sign_response` the signed request. A
  message that has a signature is not signed again.
- The functions that sign or verify a response read the body of the request from
  `http::Request`, so its type is one that gives bytes, such as `Vec<u8>` or
  `&[u8]`. They refuse a request that has a body but no `Content-Digest`.
- `X-SAGE-DID` must name the DID of `keyid` in requests and in responses. They
  are compared in canonical form.
- An agent card has exactly the members of sage-spec 0.9.0-draft.1.1, 07 §1 and
  §2, and at most 32 keys and 32 services. The `controller` of every key is the
  DID of the card, both encodings of a key are the same bytes with the hex in
  lower case, and the `MessageService` comes first and is the endpoint of the
  record.
- `jcs::canonicalize`, `sage_jcs_canonicalize` and `jcsCanonicalize` read 128
  levels of nesting and refuse deeper JSON.
- WebAssembly: `WasmHttpSigner.signRequest` takes a `WasmHttpRequest` and
  `signResponse` a `WasmHttpRequest` and a `WasmHttpResponse`. Headers are a JSON
  array of `[name, value]` pairs, in the arguments and in the result, so that a
  repeated line is seen. An object with names as members is an error.
- C: `sage_http_signer_sign_response` reads the body of the request too.
- `sage_session_new` and `WasmSession` accept the roles 1, 0 and -1 and refuse
  every other value.
- The C functions refuse a NULL buffer with a length that is not 0, and a
  response status over 65535 or below 0.
- `X25519KeyPair::diffie_hellman` returns an error when the shared value is
  all zero, which happens for low-order peer public keys. It previously
  returned the zero value. SAGE 0.10.0 requires rejecting it; the 0.10.0
  handshake derivation already did, and the Go core's `crypto/ecdh` path
  already returns an error for such keys.

### Removed
- `SignatureComponent::{RequestTarget, Path, QueryParam}` and
  `SignatureParams::tag`. Cover `@target-uri` instead of the components; the
  profile has no `tag`.
- `SignatureParams::{parse, key_id_did}`,
  `rfc9421::{parse_signature_input_value, parse_signature_input,
  parse_signature_header, SignatureInputMember}` and the modules
  `rfc9421::dictionary` and `rfc9421::canonicalize`. Use
  `rfc9421::ReceivedSignature` to read a signature, `did::KeyRef` for a
  `keyid`, and `HttpSigner::signature_base` to see the signed text.
- `rfc9421::{VerifyOptions, DEFAULT_MAX_AGE}` with every option, and
  `HttpVerifier::{verify_request_with, public_key}`. Use `VerifierSettings` and
  `Expect`. `MemoryReplayGuard::{len, is_empty}` have no replacement.
- C: `SageVerifyOptions`, `sage_http_verifier_new`, `sage_http_verifier_free`,
  `sage_http_verifier_verify_request`, `sage_http_verifier_verify_request_with`
  and `sage_http_verifier_verify_response`. WebAssembly: `WasmHttpVerifier` and
  `WasmVerifyOptions`. They took a public key and no registry record. Use
  `sage_http_check_request`, `sage_http_check_response`, `checkRequest` and
  `checkResponse`.
- `did::{A2AAgentCard, A2AProof, A2APublicKey, A2AEndpoint, CardMetadata}` and
  the module `did::a2a`, and with them `sage_a2a_card_verify` in C. They checked
  a card without the registry. Use `did::CardVerifier`, `did::sign_card` and, in
  C, `sage_card_check`. `verifyAgentCard` in WebAssembly now takes the DID that
  was asked for, the record and the present time.
- The module `validation`, which nothing in the crate used. `did::Did::parse`
  and `HttpVerifier` apply the limits of the specification.

### Fixed
- Signing HTTP messages works in WebAssembly: the time comes
  from `Date.now()`. CI runs the package in Node.

### Dependency compatibility
- Upgrade direct dependencies to `rand` 0.10, `sha2` 0.11, `hmac` 0.13 and
  `hkdf` 0.13 together. HMAC initialization uses `KeyInit`; key derivation
  and authentication retain the existing wire formats and SHA-256 algorithms.
- Use the new system RNG interface for raw key material and handshake nonces,
  preserving error returns in fallible APIs. Curve key generation and X25519
  benchmarks use the compatible `rand_core` 0.6 OS RNG exposed by `k256`.
  Older digest/RNG versions remain transitive dependencies of the curve crates;
  their browser randomness backend remains enabled for WASM builds.
- Upgrade `chacha20poly1305` to 0.11 with explicit `zeroize` support to retain
  key erasure on drop. Record nonces use fixed-size array construction.
- Upgrade `http` to 1.5. Callers passing HTTP request, response or header types
  to the public Rust API must also use `http` 1.x; the Inspector adapter is
  updated alongside the core. Existing wire encodings remain unchanged.

### Changed (sage-spec alignment, crypto)
- secp256k1 signatures follow the Ethereum convention of sage-spec 01-crypto:
  Keccak-256 digest, RFC 6979, low-S, 65-byte `r || s || v` on the wire.
- secp256k1 and P-256 public keys are stored and exported as 65-byte
  uncompressed SEC1 points (33-byte compressed accepted on input); key ids
  are computed over that encoding. `PublicKey::to_compressed_bytes` and
  `PublicKey::ethereum_address` (lower-case hex) added.
- P-256 signatures are raw 64-byte `r || s`, low-S normalised.
- RFC 9421 `alg` for secp256k1 is `es256k`.
- `Signature::from_bytes(key_type, bytes)` is the single signature parser;
  `Signature` stores raw wire bytes for the ECDSA curves.
- secp256k1 JWK export implemented; `k256` 0.13.
- The `jcs` module implements RFC 8785; `tests/spec_vectors.rs` runs the
  sage-spec `jcs` and `crypto` suites (8/8 pass).

### Changed (sage-spec alignment, did:sage and A2A)
- `did` rewritten to `06-did-sage.md` and `07-a2a.md`: `parse_did` /
  `parse_chain` / `generate_did` implement `did:sage:<ethereum|solana>:<id>`
  with the `eth`/`sol` aliases and the rejection rules; `generate_key_pop` /
  `verify_key_pop` implement the `SAGE-PoP:` proof of possession (Ed25519 and
  secp256k1 over SHA-256 of the challenge); `A2AAgentCard` carries the wire
  shape of the agent card with `sign` and `verify_proof` over the JCS form
  without `proof` (base58 `proofValue`). `generate_did_from_pubkey` now maps
  secp256k1 keys to their Ethereum address and Ed25519 keys to Solana; the
  `did:sage:key:` / `did:sage:chain:` forms are gone.
- `tests/spec_vectors.rs` runs the sage-spec `did` suite (5/5); every suite
  of the specification now passes (26/26).

### Changed (sage-spec alignment, HPKE)
- `hpke` rewritten to `04-hpke.md`: real RFC 9180 base mode through the
  `hpke` crate (DHKEM X25519-HKDF-SHA256, HKDF-SHA256, ChaCha20-Poly1305,
  export only) instead of the hand-rolled X25519+HKDF; traffic keys and the
  ACK key use the HMAC counter expansion; the init payload carries `initDid`,
  `respDid`, `info`, `exportCtx`, `nonce`, `ts`, `enc`, `ephC` with the Go
  core's encodings; the responder answers with a `ServerSigEnvelope` signed
  over its JCS form (`sigB64`), hashes base64url; the ACK transcript binds
  `info, exportCtx, enc, ephC, ephS, initDID, respDID`; the responder checks
  the signer DID, its own DID, a ±2 min `ts` window, per-context nonce replay
  (10 min), the recomputed `info`/`exportCtx` and the suite, and answers every
  rejection with a generic error (`handle_init_detailed` gives the reason).
  New `KemKeyResolver` / `SigningKeyResolver` traits with `MemoryKeyResolver`
  and a DID-document adapter; `HpkeClient::{initialize, complete}`,
  `HpkeServer::{new, handle_init}` return the session seed, key id and
  session id (`sage/hpke+e2e v1`).
- `tests/spec_vectors.rs` runs the sage-spec `hpke` suite (6/6, including
  the exporter round trip of the Go core's encapsulation).

### Changed (sage-spec alignment, session)
- `session` rewritten to `05-session.md`: ChaCha20-Poly1305 records
  `be64(seq) || nonce[12] || ciphertext` with a random nonce and the sequence
  number authenticated as AAD, a 1024-slot replay window, key rotation every
  `rekey_interval` records (`sage-session-rekey-v1 || direction || be64(gen)`),
  the HKDF key schedule (`sage-session-keys-v1`, `sage-directional-keys-v1`,
  salt = session id), seed and id derivation (`derive_session_seed`,
  `compute_session_id`), directional and AAD entry points
  (`encrypt_outbound`, `decrypt_inbound`, `encrypt_with_aad`,
  `decrypt_with_aad`) and the HMAC path over the signing keys.
  `SecureSession::new(id, seed, config)` derives the shared keys;
  `SecureSession::with_role` adds the directional ones. The manager uses the
  HPKE exporter as the seed and derives the id from it. Default
  `max_messages` is 1000. `aes-gcm` replaced by `chacha20poly1305`.
- `tests/spec_vectors.rs` runs the sage-spec `session` suite (3/3): the Go
  core's records at seq 0 and 256 (rotated key) and the directional/AAD
  records decrypt here.

### Changed (sage-spec alignment, RFC 9421)
- `rfc9421` rewritten to the sage-spec profile: `Signature` members are RFC
  8941 byte sequences (`sig1=:base64:`), any label is accepted (first
  lexicographically by default), `Content-Digest` (`sha-256=:…:`) is added
  when a body is given and checked on verify, every request carries a `nonce`
  and verifiers keep a per-`keyid` replay guard, `created` is bounded by a
  freshness window, `keyid` carries the agent DID (`HttpSigner::with_key_id`,
  `VerifyOptions::expected_did`, `X-SAGE-DID` consistency), responses bind
  the request with `;req` components (`sign_response`, `verify_response`),
  `@query-param` is supported, and `alg` must match the key type.
  `VerifyOptions::strict_request` / `strict_response` mirror the Go core.
  `HttpSigner::sign_request` now takes the body; `sign_response` and
  `verify_response` take the request.
- `tests/spec_vectors.rs` runs the sage-spec `rfc9421` suite (4/4).

### Removed
- The `core` module with `Message`, `MessageBuilder`, `VerificationService`,
  `VerificationOptions` and `VerificationResult`, which SAGE 0.9.0-draft.1.1
  does not define. Sign and verify HTTP messages with `rfc9421::HttpSigner` and
  `rfc9421::HttpVerifier`. The C and WebAssembly interfaces did not export it.
- `crypto::secp256k1::signature_from_der`.
- RSA support (`rsa` module, `KeyType::Rsa2048/Rsa4096`, RSA formats and
  RFC 9421 identifiers): optional in sage-spec, not covered by vectors, and
  the only remaining `cargo audit` finding (RUSTSEC-2023-0071).
- `handshake` (four-phase protocol superseded by the HPKE profile), `transport`
  (reqwest-based manager; the gateway owns transport) and `blockchain`
  (alloy / solana clients; on-chain resolution lives in the Go core) modules,
  their examples, benches and integration tests, and the `blockchain` feature.
  This drops `reqwest`, `alloy*`, `solana-*` and the `h2` / `rustls-webpki` /
  `rustls-pemfile` advisories they pulled in.

### Changed
- Toolchain pinned to Rust 1.88.0 (`rust-toolchain.toml`, `rust-version`);
  CI runs one stable toolchain instead of stable/beta/nightly.
- `cargo fmt` and `clippy -D warnings` are clean on all targets and features.
- `uuid` enables the `js` feature so the `wasm32-unknown-unknown` build works.
- Doc examples for `X25519KeyPair::diffie_hellman` unwrap the result.
