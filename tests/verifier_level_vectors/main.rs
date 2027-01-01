//! Runs the published vectors of the Verifier level of SAGE 0.9.0-draft.1.1
//! (sage-spec `v1/spec/00-overview.md` §4: the suites `crypto`, `jcs`,
//! `rfc9421` and `did`, accept and reject) against the public draft.1 API.
//!
//! ```text
//! SAGE_SPEC_V1_VECTORS=<sage-spec>/v1/vectors \
//!     cargo test --test verifier_level_vectors -- --ignored --nocapture
//! ```
//!
//! Without the variable the files are read from `.sage-spec/v1/vectors`, else
//! from `../sage-spec/v1/vectors`.
//!
//! Every vector gets one of three outcomes, and each is printed with its
//! reason:
//!
//! - `pass`: an accept vector is reproduced or verified, or a reject vector is
//!   refused by the function under test;
//! - `FAIL`: an accept vector is not reproduced or is refused, or a reject
//!   vector is accepted;
//! - `not run`: no public function takes the input of the vector.
//!
//! An input that this file cannot turn into arguments is `not run`, never a
//! refusal, and a panic is a failure. A suite fails unless every vector passes.
// The draft.1 vectors are defined by the legacy APIs.
#![allow(deprecated)]

mod did;
mod http_signatures;
mod input;
mod primitives;

use http_signatures::{rfc9421, Policy};
use input::Unusable;
use serde::Deserialize;
use serde_json::Value;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;

const SPEC_VERSION: &str = "0.9.0-draft.1.1";

#[derive(Deserialize)]
struct File {
    suite: String,
    spec_version: String,
    vectors: Vec<Vector>,
}

#[derive(Deserialize)]
struct Vector {
    name: String,
    mode: String,
    input: Value,
    output: Value,
}

impl Vector {
    fn is_reject(&self) -> bool {
        self.mode == "reject"
    }
}

enum Outcome {
    Pass(String),
    Fail(String),
    NotRun(String),
}

/// What the function under test did with a reject vector or a received input.
type Verdict = Result<(), String>;

// ----- files -----

fn vectors_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("SAGE_SPEC_V1_VECTORS") {
        return PathBuf::from(dir);
    }
    [".sage-spec/v1/vectors", "../sage-spec/v1/vectors"]
        .iter()
        .map(PathBuf::from)
        .find(|p| p.join("jcs.json").exists())
        .expect("vectors not found: set SAGE_SPEC_V1_VECTORS to sage-spec/v1/vectors")
}

fn load(suite: &str) -> File {
    let path = vectors_dir().join(format!("{suite}.json"));
    let data = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let file: File = serde_json::from_slice(&data).unwrap();
    assert_eq!(file.suite, suite);
    assert_eq!(file.spec_version, SPEC_VERSION, "{}", path.display());
    file
}

// ----- counting -----

#[derive(Default)]
struct Count {
    pass: usize,
    fail: usize,
    not_run: usize,
}

impl Count {
    fn add(&mut self, outcome: &Outcome) {
        match outcome {
            Outcome::Pass(_) => self.pass += 1,
            Outcome::Fail(_) => self.fail += 1,
            Outcome::NotRun(_) => self.not_run += 1,
        }
    }
}

/// Runs every vector of `suite`, prints the outcomes and the counts, and fails
/// unless every vector passed.
fn run_suite(suite: &str, title: &str, run: impl Fn(&Vector) -> Result<Outcome, Unusable>) {
    let file = load(suite);
    let (mut accept, mut reject) = (Count::default(), Count::default());
    for v in &file.vectors {
        let outcome = match catch_unwind(AssertUnwindSafe(|| run(v))) {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(Unusable(reason))) => Outcome::NotRun(reason),
            Err(_) => Outcome::Fail("panic".into()),
        };
        if v.is_reject() {
            reject.add(&outcome);
        } else {
            accept.add(&outcome);
        }
        let (word, detail) = match &outcome {
            Outcome::Pass(d) => ("pass", d),
            Outcome::Fail(d) => ("FAIL", d),
            Outcome::NotRun(d) => ("not run", d),
        };
        println!(
            "{title:<18} {word:<8}{:<14} {:<34} {detail}",
            v.mode, v.name
        );
    }
    for (kind, c) in [("accept", &accept), ("reject", &reject)] {
        println!(
            "{title:<18} total   {kind}: {} pass, {} fail, {} not run",
            c.pass, c.fail, c.not_run
        );
    }
    let passed = accept.pass + reject.pass;
    assert_eq!(passed, file.vectors.len(), "{title}: see the lines above");
}

/// The outcome of a reject vector: a refusal passes.
fn refused(verdict: Verdict) -> Outcome {
    match verdict {
        Ok(()) => Outcome::Fail("accepted".into()),
        Err(reason) => Outcome::Pass(format!("refused: {reason}")),
    }
}

/// The outcome of an accept vector from the list of differences.
fn reproduced(differences: Vec<String>) -> Outcome {
    if differences.is_empty() {
        Outcome::Pass(String::new())
    } else {
        Outcome::Fail(differences.join("; "))
    }
}

fn differ(out: &mut Vec<String>, what: &str, got: &str, want: &str) {
    if got != want {
        out.push(format!("{what}: got {got:?}, want {want:?}"));
    }
}

fn note<T, E: std::fmt::Display>(out: &mut Vec<String>, what: &str, result: Result<T, E>) {
    if let Err(e) = result {
        out.push(format!("{what}: {e}"));
    }
}

// ----- tests -----

#[test]
#[ignore = "needs the sage-spec v1 vectors; run with --ignored"]
fn crypto_vectors() {
    run_suite("crypto", "crypto", primitives::crypto);
}

#[test]
#[ignore = "needs the sage-spec v1 vectors; run with --ignored"]
fn jcs_vectors() {
    run_suite("jcs", "jcs", primitives::jcs);
}

#[test]
#[ignore = "needs the sage-spec v1 vectors; run with --ignored"]
fn rfc9421_vectors() {
    run_suite("rfc9421", "rfc9421", |v| rfc9421(Policy::Strict, v));
}

#[test]
#[ignore = "needs the sage-spec v1 vectors; run with --ignored"]
fn rfc9421_vectors_with_default_options() {
    run_suite("rfc9421", "rfc9421/default", |v| {
        rfc9421(Policy::Default, v)
    });
}

#[test]
#[ignore = "needs the sage-spec v1 vectors; run with --ignored"]
fn did_vectors() {
    run_suite("did", "did", did::did);
}
