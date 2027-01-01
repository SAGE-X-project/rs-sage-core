# Changelog

## Unreleased

The differences from 0.3.0. The crate implements what the Verifier level of SAGE
0.9.0-draft.1.1 asks for ("the specification" below), but claims no conformance
level yet. All 116 vectors of that level pass: `crypto` 18, `jcs` 15, `rfc9421`
39 and `did` 44. CI runs them through the Rust API, and `rfc9421` and `did` also
through C and, in Node, through WebAssembly.

### Changed: keys and signatures
- Signatures have one encoding per algorithm, in Rust, C and WebAssembly
  (01 §2). `Signature::from_bytes` reads it, and no value is normalised:
  - Ed25519: 64 bytes `R || S`, `R` canonical and `S` reduced;
  - secp256k1: 65 bytes `r || s || v` over the Keccak-256 digest of the
    message, with low `s` and `v` 0 or 1. The key recovered with `v` must be the
    key that verifies;
  - P-256: 64 bytes `r || s` over SHA-256 with low `s`.

  Convert other forms before you call this crate: DER to `r || s`, a high `s` to
  `n - s` (which flips `v`), `v` 27 or 28 to 0 or 1. A 64-byte secp256k1
  signature needs its `v`.
- `Signature::Secp256k1` and `Signature::P256` hold these bytes.
- `PublicKey::Secp256k1` and `PublicKey::P256` hold 65 bytes, uncompressed SEC1,
  and `to_bytes`, `P256KeyPair::public_key_bytes` and every export give them. The
  key ids of these keys are computed from the 65 bytes, so they differ from those
  of 0.3.0: compute stored ones again. `PublicKey::to_compressed_bytes` gives the
  33-byte form.
- `PublicKey::from_bytes`, `sage_public_key_import` and
  `WasmPublicKey.fromBytes` read
  - an Ed25519 key of 32 bytes, in its canonical encoding and not of small order;
  - a secp256k1 key of 33 bytes, 64 bytes `X || Y` or 65 bytes;
  - a P-256 key of 65 bytes. Convert a 33-byte key before you import it. The
    same holds for `P256KeyPair::from_public_key_bytes`.
- `X25519KeyPair::diffie_hellman` returns an error when the shared value is all
  zero.
- The `Debug` text of `PrivateKey` is the type of the key. That of `KeyPair` has
  also the public key and the key id.
- `KeyRotationEvent::timestamp` and the result of
  `KeyRotator::get_last_rotation_time` are `std::time::SystemTime`. No type of
  `chrono` is part of the API. Where you have a `chrono::DateTime<Utc>`, write
  `SystemTime::from(time)`, and for the other direction
  `DateTime::<Utc>::from(time)`.

### Changed: HTTP signatures (03)
- `HttpVerifier` makes every check of 03 §5, in that order, for every message:
  - `HttpVerifier::new` takes a `did::RecordResolver` and `VerifierSettings`
    instead of a public key. The key comes from the registry record of the DID
    in `keyid`; see `did::evaluate`. For a key that you know by other means use
    `verify_request_with_known_key` and `verify_response_with_known_key`.
  - `verify_request(&request, body, &expect)` and `verify_response(&response,
    body, &request, &responder, &expect)` return `Verified` or a `Rejection`.
    `responder` is the DID that the request was sent to. Answer every `Rejection`
    with 401 and `authentication failed`; log its `reason()` and `detail()`.
  - `max_age` is at most 300 seconds (the default) and `max_clock_skew` at most
    300 (default 60). `expires` must be after `created`.
  - A nonce is used once for each signer. `HttpVerifier::new` keeps up to 16,384
    nonces of one signer and 131,072 in all for 600 seconds after `created`,
    which allows about 27 and 218 requests per second; `MemoryReplayGuard::
    with_limits` takes other limits. Make one verifier when the process starts:
    it accepts requests `max_clock_skew` later.
- The covered components and the parameters are those of 03 §3 and §4. A request
  needs `keyid`, `created`, a `nonce` of 16 to 64 letters, digits, `-` and `_`,
  `@method`, `@target-uri`, `@authority` and, with a body, `content-digest`. A
  response covers `@status`, with a body its `content-digest`, and with `;req`
  `@method`, `@target-uri`, `@authority`, `signature` and the `content-digest`
  that the request carried.
- `keyid` is a `did:sage` DID with an optional `#key-<n>`, and `X-SAGE-DID` must
  name the same DID. They are compared in canonical form.
- `Signature` and `Content-Digest` are byte sequences of RFC 8941
  (`sig1=:<base64>:`). `Signature-Input`, `Signature` and `Content-Digest` are
  read by 03 §1 and §2: one label, unless the caller names one, each value in
  its one serialisation, one line for each of these fields and for `X-SAGE-DID`,
  and the size limits of the specification.
- The URI of a request must be absolute, and its authority lower-case and
  without the default port. A server builds it from its configured origin with
  `rfc9421::external_uri`; the `Host` field is not read.
- `HttpSigner` signs only what such a verifier accepts and returns an error for
  the rest. Set the DID with `with_key_id` before you sign.
  `sign_request(request, body)` takes the body, and `sign_response(response,
  &request, body)` the signed request and the body. A body over 16 MiB is an
  error.
- The request that a response answers keeps the rules for requests, in
  `sign_response` and in `verify_response`: it has `Signature` and
  `Signature-Input`, one line for each of them, `Content-Digest` and `X-SAGE-DID`,
  and its body is the one of its `Content-Digest`. It gives its body as bytes,
  such as `Vec<u8>` or `&[u8]`. Its signature is not verified there: a server
  calls `verify_request` first.
- The value of `alg` for secp256k1 is `es256k`.
- C: `sage_http_signer_sign_request` returns an error until
  `sage_http_signer_set_key_id` has set the DID.
- WebAssembly: `WasmHttpSigner.signRequest` and `signResponse` sign a
  `WasmHttpRequest` and a `WasmHttpResponse`, and `setKeyId` sets the DID. Headers
  are a JSON array of `[name, value]` pairs.
- C: a NULL buffer with a length that is not 0 is an error, and one with the
  length 0 is empty, also as the message of `sage_sign` and `sage_verify_with_*`.

### Changed: C and WebAssembly
- WebAssembly: an argument that is bytes is a `Uint8Array`, which a Node `Buffer`
  is as well. Every other value throws an error; write `new Uint8Array(buffer)`
  for an `ArrayBuffer`, and `Uint8Array.from(numbers)` for an array of numbers.
  The text of `signString`, `verifyString`, `sha256String` and `jcsCanonicalize`
  is a string without lone surrogates. `contentDigest`, `sha256`, `sha256String`,
  `bytesToHex`, `verify` and `verifyString` can throw.
- C: every function that returns an error sets the text of `sage_last_error`.
- C: `sage_keypair_import_format` and `sage_public_key_import_format` read
  `SageKeyFormat::Raw` and return `Unsupported` for the other formats, as
  `sage_keypair_from_pem` and `sage_public_key_from_pem` do. The `_import` functions read
  the same raw bytes.

### Removed
- The `core` module with `Message`, `MessageBuilder`, `VerificationService`,
  `VerificationOptions` and `VerificationResult`, which the specification does
  not define. Sign and verify HTTP messages with `rfc9421::HttpSigner` and
  `rfc9421::HttpVerifier`.
- `SignatureComponent::{RequestTarget, Path}` and `SignatureParams::tag`. Cover
  `@target-uri` instead of the components; the profile has no `tag`.
- The module `rfc9421::canonicalize`. `HttpSigner::signature_base` gives the
  signed text.
- C: `sage_http_verifier_new`, `sage_http_verifier_free` and
  `sage_http_verifier_verify_request`. Use `sage_http_check_request`, which takes
  the registry record of the signer.
- WebAssembly: `WasmHttpVerifier`, `WasmHttpUtils` and
  `WasmHttpSigner.signMessage`. Use `checkRequest`, `checkResponse` and, for a
  text that is not an HTTP message, `WasmKeyPair.signString` and
  `WasmPublicKey.verifyString`.
- `crypto::secp256k1::signature_from_der`. Convert DER with a crate of your own.
- RSA: the module `crypto::rsa`, `KeyType::{Rsa2048, Rsa4096}` and the RSA
  variants of the other types. The specification has no RSA.
- The module `validation`. `did::Did::parse` and `HttpVerifier` apply the limits
  of the specification.
- The modules `transport` and `blockchain` and the feature `blockchain`. The host
  sends the messages and reads the registry; it gives the record to the crate
  through a `did::RecordResolver`.

### Added
- `did::Did`, a parsed `did:sage` DID that prints and compares in canonical form
  (06 §1), and `did::KeyRef`, a `keyid` of a DID and an optional `#key-<n>`.
- `did::evaluate` decides what the registry record of an agent can be used for
  (06 §3 and §3.1). It gives a `did::Agent` with the signing key and the KEM key,
  or a `Rejection`. The record (`did::Record`, `did::KeyEntry`) comes from a
  `did::RecordResolver`, which the host implements. Both types can be read from
  JSON. A record is used for at most 300 seconds after it was read.
- `did::CardVerifier` verifies an agent card against the registry record of its
  DID (07 §3) and gives a `did::VerifiedCard` with the keys and the endpoint of
  the record. Say whose card you asked for.
- `did::sign_card` makes the card of an agent from its registry record and signs
  it. It returns the JSON text to publish.
- `did::{generate_key_pop, verify_key_pop}`, the proof of possession of a key
  (06 §4).
- `Rejection`, an error whose text is always `authentication failed`. Its
  `reason()` and `detail()` are for the local log; the error of a
  `RecordResolver` is part of the detail.
- `rfc9421::{VerifierSettings, Expect, Verified}`, the settings of
  `HttpVerifier`, what the caller expects of one message, and the result.
  `rfc9421::{ReplayGuard, MemoryReplayGuard}` keep the nonces; the documentation
  of `ReplayGuard` says what a store of a host must do.
- `rfc9421::ReceivedSignature` reads the signature of a message without verifying
  it, and `rfc9421::{content_digest, verify_content_digest}` write and check a
  `Content-Digest`.
- `Clock` and `SystemClock`: a verifier takes the time from a clock that the
  caller can give. In WebAssembly the time comes from `Date.now()`.
- `jcs::canonicalize` writes JSON in the canonical form of RFC 8785.
  `jcs::SignedObject` reads received signed JSON by 02 §2: at most 64 KiB, 16
  levels of nesting and 256 members or elements, no numbers, and no member names
  that differ only in case. The module reads at most 128 levels of nesting.
- `PublicKey::ethereum_address`, `Signature::from_bytes` and `KeyFormat::Der`,
  which gives a public key as SubjectPublicKeyInfo and an Ed25519 or P-256
  private key as PKCS#8. Ed25519 and P-256 keys have an export as JWK; that of a
  secp256k1 key returns `Error::Unsupported`.
- The header `include/sage_crypto.h` is part of the repository.
- C: `sage_http_check_request` and `sage_http_check_response` verify HTTP
  messages with the registry record of the signer, which the host passes as JSON
  (`SageRecord`) with the time of the read and the present time
  (`SageHttpCheck`). `sage_http_claimed_signer` says whose record to read,
  `sage_replay_guard_new` keeps the nonces, and the functions that end in
  `_with_known_key` take a key that no record has. `sage_card_check` verifies an
  agent card, `sage_record_evaluate` gives the keys of an agent,
  `sage_jcs_canonicalize_signed` the canonical bytes of received signed JSON and
  `sage_did_canonical` the canonical form of a DID. No argument has a default:
  one that is missing or out of range gives `InvalidInput`. What a peer sent
  gives `VerificationFailed`, and `sage_last_error` has the reason for the local
  log. The canonical form of a DID has at most 261 bytes.
- C: `sage_http_signer_sign_response`, `sage_http_signer_set_key_id`,
  `sage_jcs_canonicalize`, `sage_did_validate`, `sage_key_pop_generate`,
  `sage_key_pop_verify` and the `sage_session_*` functions.
- WebAssembly: `checkRequest`, `checkResponse`, `claimedSigner`,
  `checkRequestWithKnownKey`, `checkResponseWithKnownKey`, `verifyAgentCard`,
  `evaluateRecord` and `jcsCanonicalizeSigned`, with the classes
  `WasmReplayGuard`, `WasmHttpCheck`, `WasmRecord`, `WasmHttpRequest`,
  `WasmHttpResponse` and `WasmAgent`, for the same checks as in C. An error of a
  refusal has the members `reason` and `detail` for the local log.
  `verifyAgentCard` and `jcsCanonicalizeSigned` take the bytes of the JSON as
  received. Also `jcsCanonicalize`, `parseDid` and `WasmSession`. Call `free()` on
  every object that you no longer use.
- Modules for SAGE 0.10.0: `execution010`, `guard010`, `registry010`,
  `didsource010` and the items of `did`, `hpke` and `session` whose names end in
  `010`. Each module has a README or a document in `docs/` with its scope.
- The modules `hpke` and `session` with the handshake and the sessions of
  sage-spec 1.0.0-draft.1, all marked as deprecated from the start: use
  `hpke::completion010::CompletionEndpoint010` and `session::RecordSession010`.
  `docs/legacy-010-deprecation.md` has the list. Times and durations in these
  modules are those of `std::time`.

### Toolchain and dependencies
- The minimum version of Rust is 1.88. CI builds and tests the crate with it and
  with the stable toolchain.
- `http` is 1.x. Callers pass requests, responses and headers of `http` 1.x.
- `k256` and `p256`, whose types are in the results of `crypto::secp256k1` and
  `crypto::p256`, are 0.14, and `base64` and `pem`, whose errors are in `Error`,
  are 0.23 and 4.
- `chrono` is no longer a dependency. `jiff` takes its place inside the crate; no
  public type comes from it.
- `reqwest`, `alloy`, `solana-client`, `solana-sdk`, `rsa` and `aes-gcm` are
  no longer dependencies, and neither are `anyhow`, `async-trait`, `base58`,
  `wasm-bindgen-futures` and `web-sys`, which no code used.
- `SECURITY.md` names GitHub's private vulnerability reporting as the way to
  report.
