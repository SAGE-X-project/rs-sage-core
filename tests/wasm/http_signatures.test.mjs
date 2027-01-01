// Runs the WebAssembly package in Node, where the clock is the one of
// JavaScript. Build the package first:
//
//   wasm-pack build --target web --out-dir pkg --features wasm
//   node --test tests/wasm/http_signatures.test.mjs

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import {
  initSync,
  jcsCanonicalize,
  WasmHttpSigner,
  WasmHttpVerifier,
  WasmKeyPair,
  WasmKeyType,
  WasmVerifyOptions,
} from '../../pkg/sage_crypto_core.js';

initSync({
  module: readFileSync(new URL('../../pkg/sage_crypto_core_bg.wasm', import.meta.url)),
});

const DID = 'did:sage:ethereum:0x1111111111111111111111111111111111111111';
const OTHER = 'did:sage:ethereum:0x2222222222222222222222222222222222222222';
const URL_B = 'https://agent-b.example/mcp';
const BODY = new TextEncoder().encode('{"amount":1}');
const EMPTY = new Uint8Array();
const NO_HEADERS = '{}';

const merge = (...headers) => JSON.stringify(Object.assign({}, ...headers));

/** A signed request, its signed response, and functions that verify them. */
function exchange() {
  const keyPair = new WasmKeyPair(WasmKeyType.Ed25519);
  const signer = new WasmHttpSigner(keyPair);
  signer.setKeyId(`${DID}#key-1`);
  const request = JSON.parse(signer.signRequest('POST', URL_B, NO_HEADERS, BODY));
  const response = JSON.parse(
    signer.signResponse('POST', URL_B, merge(request), 200, NO_HEADERS, BODY),
  );
  const verifier = new WasmHttpVerifier(keyPair.getPublicKey());
  const options = (replayCheck) => {
    const strict = new WasmVerifyOptions();
    strict.strict = true;
    strict.disableReplayCheck = !replayCheck;
    return strict;
  };
  return {
    request(extra = {}, body = BODY, replayCheck = false) {
      const headers = merge(request, extra);
      verifier.verifyRequest('POST', URL_B, headers, body, options(replayCheck));
    },
    response(extra = {}, body = BODY) {
      const headers = merge(response, extra);
      verifier.verifyResponse(
        'POST', URL_B, merge(request), 200, headers, body, options(false),
      );
    },
  };
}

/** Runs `check` with `Date.now()` moved by `seconds`. */
function later(seconds, check) {
  const now = Date.now;
  Date.now = () => now() + seconds * 1000;
  try {
    check();
  } finally {
    Date.now = now;
  }
}

/** `check` must throw the error type of the package, not a trap. */
function refuses(check, message) {
  assert.throws(check, (error) => message.test(error.message));
}

test('a signed message is accepted while it is fresh', () => {
  const { request, response } = exchange();
  for (const verify of [request, response]) {
    verify();
    later(290, verify);
    later(310, () => refuses(verify, /expired/));
    later(-310, () => refuses(verify, /future/));
  }
});

test('a nonce is accepted once', () => {
  const { request } = exchange();
  request({}, BODY, true);
  refuses(() => request({}, BODY, true), /nonce already used/);
});

test('a body must match its covered digest', () => {
  const { request, response } = exchange();
  for (const verify of [request, response]) {
    refuses(() => verify({}, new TextEncoder().encode('{}')), /content-digest mismatch/);
    refuses(() => verify({}, EMPTY), /content-digest mismatch/);
  }
});

test('X-SAGE-DID must name the signer', () => {
  const { request, response } = exchange();
  for (const verify of [request, response]) {
    verify({ 'x-sage-did': DID });
    refuses(() => verify({ 'x-sage-did': OTHER }), /X-SAGE-DID does not match/);
    refuses(() => verify({ 'x-sage-did': `${DID}é` }), /x-sage-did is not visible ASCII/);
  }
});

test('JSON nesting is limited to 128', () => {
  const nested = (depth) => '['.repeat(depth) + ']'.repeat(depth);
  assert.equal(jcsCanonicalize(nested(128)), nested(128));
  for (const depth of [129, 100_000]) {
    refuses(() => jcsCanonicalize(nested(depth)), /nesting is too deep/);
  }
});
