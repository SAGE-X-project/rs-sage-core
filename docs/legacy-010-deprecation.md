# Legacy APIs and the SAGE 0.10.0 deprecation plan

Status: phase P2. Class A items carry `#[deprecated]`. This document
classifies public APIs that predate the SAGE 0.10.0 protocol, names their
0.10.0 replacements, records known callers (surveyed at `f464a5a`) and orders
the work. The Go core keeps a matching plan in
`sage/docs/LEGACY_010_DEPRECATION.md`.

Legacy APIs remain available and keep their historical behavior. They are not
0.10.0 conformance subjects: Inspector observations of 0.10.0 cases must call
the 0.10.0 entry points. The crate is `0.x`, so a minor release may remove a
deprecated item; a changed C header signature is a minor bump.

## Why preparation comes before marking

- **CI denies warnings.** `cargo clippy --all-targets --all-features -- -D warnings`
  turns every in-crate use of a `#[deprecated]` item into a failure, including
  tests, benches, examples and the `ffi`/`wasm` features. There is no
  `#[allow(deprecated)]` in the crate today.
- **0.10.0 code used the public JCS entry point.** `hpke/completion010.rs`,
  `hpke/derivation010.rs` and `hpke/completion010/record010.rs` called
  `jcs::canonicalize`. P1 added the crate-private `jcs::canonical`, which
  these modules now call; `jcs::canonicalize` delegates to it. `guard010` and
  `registry010` build on `jcs::parse` and `jcs::to_string`, which stay.
- **FFI and WASM expose legacy APIs as stable surface:** `sage_jcs_canonicalize`,
  `sage_did_validate` (`parse_did`), key proof-of-possession, legacy session
  identifiers and a `SecureSession`-backed session. The first three belong to
  the 0.9.0 level.

## Classification

### A. Deprecate after preparation (a 0.10.0 replacement exists)

| Legacy | 0.10.0 replacement | Behavioral difference |
|---|---|---|
| `hpke::combine_secrets` | `hpke::combine_secrets_010` | v1 combiner versus transcript-bound 0.10.0 schedule |
| `hpke::make_ack_tag`, `verify_ack_tag` | `make_ack_tag_010`, `verify_ack_tag_010` | v1 labels |
| `hpke::derive_traffic_keys`, v1 label constants, `DefaultInfoBuilder`, `InfoBuilder` | `build_domains_010`; record keys inside `RecordSession010` | v1 labels |
| `HpkeClient*`, `HpkeServer*`, `NonceStore` | `hpke::completion010::CompletionEndpoint010` (`new`, `new_protected`), `ReplayStore010`, `ReplayJournal010` | Legacy handshake without the 0.10.0 authenticated completion, replay and current-key gates |
| `session::SecureSession`, `Session`, `SessionConfig`, `derive_session_seed`, `compute_session_id` | `session::RecordSession010` (via `CompletionEndpoint010`) | Historical wire format and derivation (README) |

### B. Keep (shared building blocks, not deprecated)

- `jcs::parse`, `jcs::to_string`, `jcs::Value`, `number_to_string`: used by
  `guard010` and `registry010`.
- `kem_seal`, `kem_open`, `hmac_expand`, `sha256_hash*`.

### Not legacy: functions of the 0.9.0 level

SAGE 0.9.0 and 0.10.0 are two supported lines. These functions implement
0.9.0-draft.1.1 and are not deprecated. Use the 0.10.0 function for 0.10.0
input.

| 0.9.0 | 0.10.0 | Difference |
|---|---|---|
| `did::Did`, `did::parse_did`, `did::validate_did`, `did::parse_chain` | `did::parse_did_010`, `did::parse_did_url_010` | 0.9.0 has the chains `ethereum`/`eth` and `solana`/`sol`; 0.10.0 has `web` and `eip155` |
| `did::CardVerifier`, `did::sign_card` | none in this crate | 0.9.0 agent cards, verified against the registry record |
| `jcs::canonicalize`, `jcs::SignedObject` | `guard010::canonicalize`, `guard010::canonical_manifest` | `canonicalize` is RFC 8785 for any JSON and normalizes `-0`; `SignedObject` applies the limits of 0.9.0 for received signed JSON |

### C. Legacy with no 0.10.0 replacement (decision needed before deprecating)

| API | Note |
|---|---|
| `rfc9421` signer, verifier and replay guard | 0.10.0 only provides session-bound HTTP (`completion010` HTTP methods) |
| `did` resolvers, `DIDResolver`, key resolvers | `registry010::Gate` needs a trusted Source; it is not a network resolver |
| `did` key proof-of-possession (`pop_challenge`, `generate_key_pop`, `verify_key_pop`) | `registry010::pop_challenge010` builds challenge bytes only |
| `SessionManager` | No one-to-one replacement |
| FFI/WASM legacy functions | Need a C/JS surface decision and a minor-version bump |

Class C items must not be marked until a replacement exists or the owners decide
to retire the feature.

## Phases

1. **P0 (this document).** Classify, list callers and replacements.
2. **P1. Decouple and migrate inside this crate, without behavior change.**
   - Done: 0.10.0 modules call the crate-private `jcs::canonical`; output is
     unchanged because `jcs::canonicalize` delegates to it.
   - Reviewed: no remaining in-crate caller should move. The legacy users
     are the tests and benches of the legacy APIs themselves
     (`tests/phase4_*`, `benches/hpke_benchmarks.rs`), the sage-spec
     `1.0.0-draft.1` vector runner (`tests/spec_vectors.rs`), the
     `SessionManager` example (class C), legacy HPKE types and FFI/WASM. P2
     gives each a scoped `#[allow(deprecated)]` with that reason.
   - Decided: keep the FFI/WASM surface with `#[allow(deprecated)]`; 0.10.0
     C or JS entry points are added separately when needed.
3. **P2. Mark class A.** Done: class A items carry
   `#[deprecated(since = "0.4.0", note = "…")]` naming the replacement, the
   CHANGELOG lists them under Deprecated, and intended legacy callers carry a
   scoped `#[allow(deprecated)]` with the reason. The functions of the 0.9.0
   level were marked at first and no longer are.
4. **P3. Consumers.** Update sage-inspector harness adapters to route 0.10.0
   cases to 0.10.0 entry points; legacy routes stay labeled legacy.
5. **Removal** in a later minor release after consumers move.

## Verification for each phase

- `cargo fmt --check`, `cargo clippy --all-targets --all-features -D warnings`,
  `cargo test --all-features`.
- 0.10.0 vectors and Inspector observations unchanged by P1.
