# Security Policy

## Reporting a vulnerability

Please do not open a public issue for security problems.

Use GitHub's private vulnerability reporting for this repository:
https://github.com/SAGE-X-project/rs-sage-core/security/advisories/new

Include the module or function, the way you call it (Rust, C or WebAssembly),
the version or commit, a reproduction without any real key, and the impact you
see. You will receive an acknowledgement within 5 business days. We aim to
publish a fix and an advisory within 90 days of the report; if a fix takes
longer we will tell you why and agree a disclosure date with you.

## Supported versions

Only the latest release is supported. Fixes go to `main` and come with the next
release.

The [README](README.md) says which conformance level of the SAGE specification
the crate claims.

## Scope

- The Rust library in `src/`, with its C and WebAssembly interfaces
- The header `include/sage_crypto.h`
- The CI workflows and release artifacts of this repository

Dependencies have their own policies. Please tell us as well when a problem in
one of them affects this crate.

## Credit

Credit is given to reporters unless they ask otherwise.
