# rs-sage-core

Core cryptographic library for SAGE (Secure Agent Guarantee Engine) written in Rust.

> **Status.** This crate does not claim a conformance level of
> [SAGE 0.9.0-draft.1.1](https://github.com/SAGE-X-project/sage-spec/tree/main/v1)
> yet. Its tests pass all 116 vectors of the Verifier level (chapters 01, 02,
> 03, 06 and 07): `crypto` 18, `jcs` 15, `rfc9421` 39 and `did` 44. CI runs them
> through the Rust API, and `rfc9421` and `did` also through C and WebAssembly.
> The Peer level (HPKE, sessions and the transport envelope) comes later.
> The modules whose names end in `010` are separate work on SAGE 0.10.0.

## Features

- **Cryptographic Primitives**
  - Ed25519 EdDSA signatures (RFC 8032)
  - Secp256k1 ECDSA over Keccak-256 (Ethereum convention: RFC 6979, low-S, `r || s || v`)
  - P-256 ECDSA over SHA-256 (raw `r || s`, low-S)
  - Secure key generation using OS random
  - Key derivation and management

- **RFC 9421 HTTP Message Signatures** (sage-spec profile)
  - Request signing with `Content-Digest`, `nonce` and DID `keyid`; response signing bound to the request (`;req`)
  - Verification with the key that the registry record of the signer gives, a time window and a replay guard. The host reads the registry (`did::RecordResolver`)
  - Algorithm identifiers `ed25519`, `es256k`, `ecdsa-p256-sha256`

- **HPKE & Secure Communication (Phase 4)** 🆕
  - HPKE handshake per sage-spec 04: RFC 9180 base mode (X25519-HKDF-SHA256, ChaCha20-Poly1305, export), E2E X25519 combiner, signed JCS envelope with ACK tag
  - Sessions per sage-spec 05: ChaCha20-Poly1305 records with sequence header, replay window and key rotation; HKDF key schedule; directional keys
  - MAC-authenticated encryption

- **did:sage and A2A agent cards** (sage-spec 06, 07)
  - `did:sage:<ethereum|solana>:<identifier>` parsing with chain aliases
  - Key proof of possession (`SAGE-PoP:`)
  - Agent cards: signed from the registry record of an agent and verified against it
  - DID Document helpers and memory resolvers
  - Registry-backed resolution is provided by the Go core and gateway, not by this crate


- **Key Formats & Serialization**
  - Import of keys from raw bytes
  - Export as raw bytes, PEM (raw bytes in PEM armor), DER (SubjectPublicKeyInfo and PKCS#8) and, except for secp256k1, JWK. The crate does not read these formats
  - Secure key storage utilities

- **Multi-platform Support**
  - Native Rust library
  - C FFI bindings for Go/C integration
  - WebAssembly for browser/Node.js
  - Cross-platform build support (Linux, macOS, Windows)

- **Key and secret handling**
  - Key generation and nonces from the random number generator of the operating system
  - Session keys and handshake secrets are held in buffers that are zeroized on drop
  - Handshake tags and MACs are compared in constant time

## Usage

### Rust

```rust
use sage_crypto_core::crypto::{Signer, Verifier};
use sage_crypto_core::formats::{KeyExporter, KeyFormat};
use sage_crypto_core::{KeyPair, KeyType};

fn main() -> sage_crypto_core::Result<()> {
    // Generate a new key pair
    let keypair = KeyPair::generate(KeyType::Ed25519)?;

    // Sign a message
    let message = b"Hello, SAGE!";
    let signature = keypair.sign(message)?;

    // Verify the signature: an error when it does not verify
    keypair.verify(message, &signature)?;
    assert!(keypair.verify(b"Hello!", &signature).is_err());

    // Export the public key in different formats
    let jwk = keypair.public_key().export(KeyFormat::Jwk)?;
    let pem = keypair.public_key().to_pem()?;
    println!("{}\n{pem}", String::from_utf8_lossy(&jwk));
    Ok(())
}
```

HTTP message signatures (RFC 9421):

```rust
use http::{Request, StatusCode};
use sage_crypto_core::did::RecordResolver;
use sage_crypto_core::rfc9421::{external_uri, Expect, HttpSigner, HttpVerifier, VerifierSettings};
use sage_crypto_core::{KeyPair, Result};
use std::sync::Arc;

/// A client signs its request.
fn sign(keypair: KeyPair, request: Request<Vec<u8>>) -> Result<Request<Vec<u8>>> {
    let signer = HttpSigner::new(keypair).with_key_id("did:sage:ethereum:0xabc#key-1");
    let body = request.body().clone();
    signer.sign_request(request, Some(&body))
}

/// A server makes one verifier when the process starts and keeps it: it remembers
/// the nonces, and refuses requests that were created before it (plus the clock
/// skew). `registry` reads the record of an agent.
fn verifier(registry: Arc<dyn RecordResolver>) -> Result<HttpVerifier> {
    let settings = VerifierSettings {
        authorities: vec!["agent-b.example".into()],
        ..VerifierSettings::default()
    };
    HttpVerifier::new(registry, settings)
}

/// For every request, with the whole body as received.
fn verify(verifier: &HttpVerifier, mut request: Request<Vec<u8>>) -> Result<StatusCode> {
    *request.uri_mut() = external_uri("https://agent-b.example", request.uri())?;
    match verifier.verify_request(&request, request.body(), &Expect::default()) {
        Ok(verified) => {
            println!("signed by {}", verified.signer());
            Ok(StatusCode::OK)
        }
        // The body of the answer is "authentication failed" in every case.
        Err(refused) => {
            eprintln!("{}: {}", refused.reason(), refused.detail());
            Ok(StatusCode::UNAUTHORIZED)
        }
    }
}
```

A client calls `verify_response(&response, body, &request, &responder, &expect)`,
where `responder` is the DID that it sent the request to. A server verifies the
request before it signs the response with `sign_response(response, &request,
body)`. The replay store of
`HttpVerifier::new` holds 16,384 nonces of one signer and 131,072 in all for 600
seconds each, which allows about 27 and 218 requests per second; a busier service
uses `MemoryReplayGuard::with_limits`.

### FFI (C API for Go integration)

```c
#include "sage_crypto.h"

int main() {
    // Initialize library
    SageResult result = sage_init();
    
    // Generate Ed25519 key pair
    SageKeyPair* keypair = NULL;
    result = sage_keypair_generate(SAGE_KEY_TYPE_ED25519, &keypair);
    
    // Sign message
    const char* message = "Hello, SAGE!";
    SageSignature* signature = NULL;
    result = sage_sign(keypair, (uint8_t*)message, strlen(message), &signature);
    
    // Verify signature
    result = sage_verify_with_keypair(keypair, (uint8_t*)message, strlen(message), signature);
    
    // Clean up
    sage_signature_free(signature);
    sage_keypair_free(keypair);
    
    return 0;
}
```

### WASM (Browser/Node.js)

```javascript
import init, { WasmKeyPair, WasmKeyType, version } from './pkg/sage_crypto_core.js';

await init();

console.log('SAGE Crypto Core version:', version());

// Generate key pair
const keypair = new WasmKeyPair(WasmKeyType.Ed25519);

// Sign message
const message = new TextEncoder().encode("Hello, SAGE!");
const signature = keypair.sign(message);

// Verify signature
const isValid = keypair.verify(message, signature);

// Export keys
const publicKeyHex = keypair.exportPublicKeyHex();
const publicKeyBytes = keypair.exportPublicKey();
const privateKeyBytes = keypair.exportPrivateKey();

// Utility functions
import { sha256, generateRandomHex, bytesToHex, hexToBytes } from './pkg/sage_crypto_core.js';
const hash = sha256(message);
const randomId = generateRandomHex(16);
const hexString = bytesToHex(message);
const bytes = hexToBytes("48656c6c6f");

// Give the memory of the objects back
signature.free();
keypair.free();
```

Bytes are always a `Uint8Array` (a Node `Buffer` is one). An `ArrayBuffer`, a
`Blob` or an array of numbers throws an error: write `new Uint8Array(buffer)`.

Every object of the package holds memory of the WebAssembly module until you call
`free()`, also one that a function returns and the error that it throws. No
function frees its arguments. Call `free()` in a `finally` block for what you make
for one message, and keep what you use again, such as a signer or the replay
guard. Do not use an object after `free()`.

### Verifying messages and agent cards from C and WebAssembly

The library reads no registry. The host reads the registry record of an agent
and passes it as JSON, with the time of the read and the present time. Nothing
has a default: a value that is missing or out of range is an error.

| | C | WebAssembly |
|---|---|---|
| Who says it signed this? | `sage_http_claimed_signer` | `claimedSigner` |
| Verify a request | `sage_http_check_request` | `checkRequest` |
| Verify the response to a request | `sage_http_check_response` | `checkResponse` |
| Verify an agent card | `sage_card_check` | `verifyAgentCard` |
| The keys of an agent | `sage_record_evaluate` | `evaluateRecord` |

```javascript
import * as sage from './pkg/sage_crypto_core.js';

// Once, when the process starts: it remembers the nonces, and refuses requests
// that were created before it (plus the clock skew).
const now = () => Date.now() / 1000;
// The limits allow about 27 requests per second of one signer and 218 in all.
const guard = new sage.WasmReplayGuard(now(), 16384, 131072);

// For every request. `url` has the origin that the server is configured with.
// `headers` is an array of [name, value] with every line as received, and `body`
// a Uint8Array with the whole body, such as
// `new Uint8Array(await request.arrayBuffer())`.
function verify(method, url, headers, body, readRecord) {
  const lines = JSON.stringify(headers);
  const signer = sage.claimedSigner(lines); // not verified yet
  const { json, readAt } = readRecord(signer);
  const made = [];
  const keep = (object) => {
    made.push(object);
    return object;
  };
  try {
    sage.checkRequest(
      guard,
      keep(new sage.WasmHttpRequest(method, url, lines, body)),
      keep(new sage.WasmHttpCheck(signer, now(), 300, 60)),
      keep(new sage.WasmRecord(json, readAt, 60)),
    );
  } finally {
    made.forEach((object) => object.free());
  }
  return signer; // now it is
}

// Why a request was refused, for the local log only. The answer is 401 and
// `authentication failed` in every case.
function whyRefused(error) {
  const why = `${error.reason ?? error.message}: ${error.detail ?? ''}`;
  error.free?.(); // an error of the package
  return why;
}
```

`verifyAgentCard` and `jcsCanonicalizeSigned` take the received JSON as bytes too.
Pass those of the body, `new Uint8Array(await response.arrayBuffer())`, and not
`text()`, which drops a byte order mark and replaces what is not UTF-8.

`claimedSigner` is for requests. A client knows which agent answers and passes
that DID to `checkResponse`, not the one that the response names. `readAt` is in
whole seconds, rounded down; `now` has its fraction.

When a check throws, answer 401 and `authentication failed`, and write
`error.reason` and `error.detail` to the local log only. An error without a
`reason` is a fault of the host and not of the peer. In C, the same text is
in `sage_last_error`; `examples/ffi/basic.c` shows a whole check. The members of
the record are listed at `SageRecord` in `include/sage_crypto.h`.

## Building

### Native Library

```bash
cargo build --release
```

Native Rust hosts can import `sage_crypto_core::guard010::{RootCapture,
Client}`. Create `RootCapture::new(&original_items, request_id)` at the trusted
input boundary before model or plugin expansion, then call
`Client::open_captured(path, create, signed_intent, services, &capture)`. A
missing or changed original or a different request ID is rejected before the
journal is created. Retain the exact original bytes and capture in protected
storage for reopening; use `Client::open_hop` for an authorized child call.

The host still owns trusted service providers, signing-key custody, all effect
and output routes, and proof that capture occurred at the real input boundary.
The C ABI does not expose this protected Guard entry point. A native import or
optional MCP tool alone does not establish complete Agent-host mediation.

For protected issuance before Client creation, use the native
[`IntentIssuer` API](docs/guides/PROTECTED_INTENT_ISSUANCE.md). It binds full
approval and measurement before key use and preserves one-use issuance and
exact journal recovery for root and admitted downstream calls.

### C FFI Library

```bash
cargo build --release --features ffi
# Creates target/release/libsage_crypto_core.so (Linux)
#         target/release/libsage_crypto_core.dylib (macOS)
#         target/release/sage_crypto_core.dll (Windows)
```

### WASM

```bash
# Install wasm-pack if not already installed
cargo install wasm-pack

# Build WASM module
wasm-pack build --target web --out-dir pkg --features wasm
```

## Testing

```bash
# Run all tests
cargo test --features wasm

# Run tests for specific features
cargo test --features ffi  # FFI tests
cargo test --no-default-features  # Core tests only

# Run doctests
cargo test --doc

# Run benchmarks
cargo bench

# Run security tests
cargo test --test security_tests

# Run edge case tests
cargo test --test edge_cases

# Run HTTP signature verification tests
cargo test --test rfc9421_verification

# Run the vectors of the Verifier level, from a checkout of sage-spec
SAGE_SPEC_V1_VECTORS=../sage-spec/v1/vectors cargo test --test verifier_level_vectors
# ... through C
SAGE_SPEC_V1_VECTORS=../sage-spec/v1/vectors cargo test --features ffi --test ffi_checks
# ... through WebAssembly in Node, after wasm-pack build
SAGE_SPEC_V1_VECTORS=../sage-spec/v1/vectors node --test tests/wasm/*.test.mjs
```

## Integration with Go

The Go SAGE project can use this library through CGO:

```go
// #cgo LDFLAGS: -L${SRCDIR}/../rs-sage-core/target/release -lsage_crypto_core
// #include "../rs-sage-core/include/sage_crypto.h"
import "C"
import (
    "log"
    "unsafe"
)

func main() {
    // Initialize SAGE library
    result := C.sage_init()
    if result != C.SAGE_SUCCESS {
        log.Fatal("Failed to initialize SAGE library")
    }
    
    // Generate key pair
    var keypair *C.SageKeyPair
    result = C.sage_keypair_generate(C.SAGE_KEY_TYPE_ED25519, &keypair)
    if result != C.SAGE_SUCCESS {
        log.Fatal("Failed to generate keypair")
    }
    defer C.sage_keypair_free(keypair)
    
    // Sign message
    message := "Hello, SAGE!"
    messageBytes := []byte(message)
    var signature *C.SageSignature
    result = C.sage_sign(keypair, 
        (*C.uint8_t)(unsafe.Pointer(&messageBytes[0])), 
        C.size_t(len(messageBytes)), 
        &signature)
    if result != C.SAGE_SUCCESS {
        log.Fatal("Failed to sign message")
    }
    defer C.sage_signature_free(signature)
    
    // Verify signature
    result = C.sage_verify_with_keypair(keypair,
        (*C.uint8_t)(unsafe.Pointer(&messageBytes[0])),
        C.size_t(len(messageBytes)),
        signature)
    if result == C.SAGE_SUCCESS {
        log.Println("Signature verified successfully")
    }
}
```

## Examples

The repository includes several examples:

### Rust Examples (Phase 5.2) 🆕

Run with `cargo run --example <name>`:

- **basic_usage**: Fundamental cryptographic operations
  - Key generation (Ed25519, Secp256k1)
  - Message signing and verification
  - Key export in multiple formats

- **session_management**: Secure session lifecycle
  - Session creation from HPKE exporter secrets
  - Bidirectional encrypted communication (initiator ↔ responder)
  - MAC-authenticated encryption
  - Session pool management

### Platform Integration Examples

- **FFI Example**: `examples/ffi/basic.c` - Complete C integration example
- **WASM Example**: `examples/wasm/index.html` - Browser-based cryptographic operations
- **Advanced WASM**: `examples/wasm/advanced.html` - HTTP signing and advanced features

## Performance

This Rust implementation provides significant performance improvements over the Go implementation:

- Ed25519 signing: ~3x faster
- Secp256k1 signing: ~2.5x faster
- RFC 9421 canonicalization: ~4x faster

### Benchmarks (Phase 5.4)

Detailed performance benchmarks:

| Operation | Performance | Notes |
|-----------|-------------|-------|
| Ed25519 Sign | ~23.7 µs | With OS RNG |
| Ed25519 Verify | ~49.7 µs | Constant-time |
| Secp256k1 Sign | ~31.4 µs | ECDSA |
| HPKE Handshake | ~119 µs | Full handshake |
| Session Create | ~6.9 µs | From exporter secret |

Run benchmarks: `cargo bench`

## Security

### Security Policy

The [Security Policy](SECURITY.md) says how to report a vulnerability in
private and which versions get fixes.

### Scope (2026-09)

The `handshake` (four-phase), `transport` (reqwest) and `blockchain`
(alloy / solana) modules were removed in the alignment to
[sage-spec](https://github.com/SAGE-X-project/sage-spec): the handshake is
superseded by the HPKE profile, transport belongs to the gateway, and
on-chain resolution is done by the Go core. Removing them also dropped the
`reqwest`/`h2`/`rustls` advisory chain. RSA support was removed in the
crypto alignment step (it is optional in sage-spec and carried the only
remaining advisory, RUSTSEC-2023-0071).

### Checks

```bash
# Check for dependency vulnerabilities
cargo audit

# Run security tests
cargo test --test security_tests
```

## License

Licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

## Contributing

Contributions are welcome. Open an issue or a pull request.

## SAGE 0.10.0 record session

`RecordSession010` is a separate low-level record API using the authenticated
32-byte handshake seed and transcript hash, with a fixed local role. It derives
the public session ID, directional generation keys and complete record AAD using
the 0.10.0 profile. It owns send sequences and receive replay state. Existing
session APIs keep their historical wire format and derivation.

Create it once per fresh authenticated handshake. Never recreate a session from
an old seed to reset counters or resume after restart. Retain the returned wire
bytes for transport retries; calling the seal method again allocates a new
sequence. Out-of-order unseen records are accepted but applications must enforce
business-operation ordering themselves. Close retires the session and clears the
retained seed. Managed language/compiler copies and cipher temporary storage are
not claimed to provide hardware-enforced erasure.

The fixed limits are 1000 records per direction, one hour absolute lifetime,
ten minutes idle lifetime, 4033 bytes of caller AAD, and 8 MiB of wire bytes.
Invalid records do not refresh idle time or consume replay state. A bitmap of
1024 entries covers every permitted sequence because the message cap is 1000;
no permitted sequence can fall below a sliding window. In Go, a mutex serializes
send, receive and close. Rust requires exclusive mutable access and deliberately
does not implement Clone or state serialization.

This API does **not** validate authenticated envelope tuples, registry status,
selected DID/key material, HPKE confirmation, provisional-session policy or
Execution Guard authorization. The caller must establish those conditions before
creating/using it and close it when those conditions cease to hold. A successful
record operation is not full session/protocol conformance. FFI, SDK and Inspector
adapter integration remain follow-up work.

Unit tests use all 55 independent key/record cases copied unchanged from
sage-inspector at revision 9285a1b8ad9f6ddc622d80d3dc06038bcb7785c2,
`vectors/0.10.0/session-records.json` (SHA-256: cf0dcefeab7e82161445d6f6d05e4c70855e50336fcb6b01edbbdb2d999d05bd).
The fixtures include public synthetic key material only. They test both
communication directions, generation boundaries, transcript binding, nonce and
AAD validation, and record-size limits. Additional state tests cover replay,
out-of-order acceptance, closure, expiration and exhaustion without live attack
or host-bypass programs. Inspector's archived core observations remain historical
and are not updated by these tests.
