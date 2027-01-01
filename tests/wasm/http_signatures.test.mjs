// Runs the WebAssembly package in Node, where the clock is the one of
// JavaScript. Build the package first:
//
//   wasm-pack build --target web --out-dir pkg --features wasm
//   node --test tests/wasm/http_signatures.test.mjs

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import {
  contentDigest,
  initSync,
  jcsCanonicalize,
  WasmHttpSigner,
  WasmKeyPair,
  WasmKeyType,
  WasmSignature,
} from '../../pkg/sage_crypto_core.js';

initSync({
  module: readFileSync(new URL('../../pkg/sage_crypto_core_bg.wasm', import.meta.url)),
});

const DID = 'did:sage:ethereum:0x1111111111111111111111111111111111111111';
const OTHER = 'did:sage:ethereum:0x2222222222222222222222222222222222222222';
const URL_B = 'https://agent-b.example/mcp';
const BODY = new TextEncoder().encode('{"amount":1}');
const EMPTY = new Uint8Array();

function makeSigner(keyPair, keyId = `${DID}#key-1`) {
  const signer = new WasmHttpSigner(keyPair);
  signer.setKeyId(keyId);
  return signer;
}

/** `check` must throw the error type of the package, not a trap. */
function refuses(check, message) {
  assert.throws(check, (error) => message.test(error.message));
}

/** Whether `headers` sign the lines of `values` in their order. */
function verifies(keyPair, headers, values) {
  const input = headers['signature-input'].slice('sig1='.length);
  const lines = values.map(([name, value]) => `${name}: ${value}`);
  const base = [...lines, `"@signature-params": ${input}`].join('\n');
  const bytes = Buffer.from(headers.signature.slice('sig1=:'.length, -1), 'base64');
  return keyPair.verifyString(base, WasmSignature.fromBytes(keyPair.keyType, bytes));
}

test('a request and its response are signed at the time of JavaScript', () => {
  for (const type of [WasmKeyType.Ed25519, WasmKeyType.Secp256k1]) {
    const keyPair = new WasmKeyPair(type);
    const signer = makeSigner(keyPair);
    const before = Math.floor(Date.now() / 1000);
    const request = JSON.parse(signer.signRequest('POST', URL_B, '{}', BODY));
    const after = Math.floor(Date.now() / 1000);
    const created = Number(/;created=(\d+);/.exec(request['signature-input'])[1]);
    assert.ok(before <= created && created <= after);
    assert.equal(request['content-digest'], contentDigest(BODY));
    const target = [
      ['"@method"', 'POST'],
      ['"@target-uri"', URL_B],
      ['"@authority"', 'agent-b.example'],
      ['"content-digest"', request['content-digest']],
    ];
    assert.ok(verifies(keyPair, request, target));

    const response = JSON.parse(
      signer.signResponse('POST', URL_B, JSON.stringify(request), 200, '{}', EMPTY),
    );
    const ofRequest = target.map(([name, value]) => [`${name};req`, value]);
    const signature = ['"signature";req', request.signature];
    assert.ok(
      verifies(keyPair, response, [['"@status"', '200'], ...ofRequest, signature]),
    );
    assert.equal(response['content-digest'], undefined);
  }
});

test('only a message that a verifier accepts is signed', () => {
  const keyPair = new WasmKeyPair(WasmKeyType.Ed25519);
  const signer = makeSigner(keyPair);
  const sign = (headers, url = URL_B) =>
    signer.signRequest('POST', url, JSON.stringify(headers), BODY);
  sign({ 'x-sage-did': DID });
  refuses(() => sign({ 'x-sage-did': OTHER }), /X-SAGE-DID/);
  refuses(() => sign({ 'x-sage-did': `${DID}é` }), /visible ASCII/);
  refuses(() => sign({ 'content-digest': contentDigest(EMPTY) }), /Content-Digest/);
  refuses(() => sign({ signature: 'sig1=:AAAA:' }), /already has a signature/);
  refuses(() => sign({}, '/mcp'), /target URI/);
  refuses(
    () => signer.signResponse('POST', URL_B, '{}', 200, '{}', BODY),
    /no signature/,
  );
  refuses(
    () => makeSigner(keyPair, 'key-1').signRequest('POST', URL_B, '{}', BODY),
    /keyid/,
  );
});

test('JSON nesting is limited to 128', () => {
  const nested = (depth) => '['.repeat(depth) + ']'.repeat(depth);
  assert.equal(jcsCanonicalize(nested(128)), nested(128));
  for (const depth of [129, 100_000]) {
    refuses(() => jcsCanonicalize(nested(depth)), /nesting is too deep/);
  }
});
