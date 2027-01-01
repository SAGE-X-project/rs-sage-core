// Runs the WebAssembly package in Node, where the clock is the one of
// JavaScript. Build the package first:
//
//   wasm-pack build --target web --out-dir pkg --features wasm
//   node --test tests/wasm/http_signatures.test.mjs

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import {
  checkRequest,
  checkResponse,
  claimedSigner,
  contentDigest,
  evaluateRecord,
  generateKeyPop,
  initSync,
  jcsCanonicalize,
  verifyAgentCard,
  WasmHttpCheck,
  WasmHttpRequest,
  WasmHttpResponse,
  WasmHttpSigner,
  WasmKeyPair,
  WasmKeyType,
  WasmRecord,
  WasmReplayGuard,
  WasmSession,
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

const now = () => Math.floor(Date.now() / 1000);

const request = (lines, body = BODY, url = URL_B) =>
  new WasmHttpRequest('POST', url, JSON.stringify(lines), body);

const response = (lines, body = EMPTY) =>
  new WasmHttpResponse(200, JSON.stringify(lines), body);

/** The record of an active agent with one key. */
function recordOf(keyPair, did = DID) {
  const key = {
    type: keyPair.keyType === WasmKeyType.Ed25519 ? 1 : 0,
    key_data: keyPair.exportPublicKeyHex(),
    signature: Buffer.from(generateKeyPop(did, keyPair)).toString('hex'),
    verified: false,
    created_at: 0,
  };
  return {
    did,
    name: '',
    description: '',
    endpoint: '',
    capabilities: '',
    owner: '',
    is_active: true,
    public_kem_key: '',
    created_at: 0,
    updated_at: 0,
    keys: [key],
  };
}

/** `check` must throw the error type of the package, not a trap. */
function refuses(check, message) {
  assert.throws(check, (error) => message.test(error.message) && error.reason === undefined);
}

/** The reason is for the log; the message does not give it. */
function rejects(check, reason) {
  assert.throws(check, (error) => {
    assert.equal(error.message, 'authentication failed');
    assert.ok(error.detail.length > 0);
    return error.reason === reason;
  });
}

/** What a host has when it checks a message at `time`. */
function host(keyPair, time = now()) {
  return {
    guard: new WasmReplayGuard(time - 3600, 16, 64),
    check: new WasmHttpCheck(DID, time, 300, 60),
    record: new WasmRecord(JSON.stringify(recordOf(keyPair)), time, 60),
  };
}

test('a request and its response are signed at the time of JavaScript and verified', () => {
  for (const type of [WasmKeyType.Ed25519, WasmKeyType.Secp256k1]) {
    const keyPair = new WasmKeyPair(type);
    const signer = makeSigner(keyPair);
    const before = now();
    const plain = [
      ['content-type', 'application/json'],
      ['x-a', '1'],
      ['x-a', '2'],
    ];
    const added = JSON.parse(signer.signRequest(request(plain)));
    const names = added.map(([name]) => name);
    assert.deepEqual(names, ['content-digest', 'signature-input', 'signature']);
    assert.equal(added[0][1], contentDigest(BODY));
    const created = Number(/;created=(\d+);/.exec(added[1][1])[1]);
    assert.ok(before <= created && created <= now());

    const lines = [...plain, ...added];
    const signed = request(lines);
    assert.equal(claimedSigner(JSON.stringify(lines)), DID);
    const { guard, check, record } = host(keyPair);
    checkRequest(guard, signed, check, record);
    rejects(() => checkRequest(guard, signed, check, record), 'replay');
    rejects(() => checkRequest(guard, request(lines, EMPTY), check, record), 'digest');

    const answer = JSON.parse(signer.signResponse(signed, response([])));
    assert.deepEqual(
      answer.map(([name]) => name),
      ['signature-input', 'signature'],
    );
    checkResponse(signed, response(answer), check, record);
    const other = request([...plain, ...JSON.parse(signer.signRequest(request(plain)))]);
    rejects(() => checkResponse(other, response(answer), check, record), 'signature');
  }
});

test('a request with a body and no digest has no response', () => {
  const keyPair = new WasmKeyPair(WasmKeyType.Ed25519);
  const signer = makeSigner(keyPair);
  const lines = JSON.parse(signer.signRequest(request([], EMPTY)));
  const answer = response(JSON.parse(signer.signResponse(request(lines, EMPTY), response([]))));
  const { check, record } = host(keyPair);
  checkResponse(request(lines, EMPTY), answer, check, record);
  rejects(() => checkResponse(request(lines), answer, check, record), 'coverage');
  refuses(() => signer.signResponse(request(lines), response([])), /no Content-Digest/);
});

test('only a message that a verifier accepts is signed', () => {
  const keyPair = new WasmKeyPair(WasmKeyType.Ed25519);
  const signer = makeSigner(keyPair);
  const sign = (lines, url = URL_B) => signer.signRequest(request(lines, BODY, url));
  sign([['x-sage-did', DID]]);
  refuses(() => sign([['x-sage-did', OTHER]]), /X-SAGE-DID/);
  refuses(() => sign([['x-sage-did', `${DID}é`]]), /visible ASCII/);
  refuses(() => sign([['content-digest', contentDigest(EMPTY)]]), /Content-Digest/);
  refuses(() => sign([['signature', 'sig1=:AAAA:']]), /already has a signature/);
  refuses(() => sign([['a b', '1']]), /header field/);
  refuses(() => sign([], '/mcp'), /target URI/);
  refuses(() => sign([], `${URL_B}#part`), /fragment/);
  refuses(() => signer.signResponse(request([]), response([])), /no signature/);
  refuses(() => makeSigner(keyPair, 'key-1').signRequest(request([])), /keyid/);
});

test('a value that is missing or out of range is an error, not a default', () => {
  const keyPair = new WasmKeyPair(WasmKeyType.Ed25519);
  const record = recordOf(keyPair);
  const text = JSON.stringify(record);
  const given = (json) => new WasmRecord(JSON.stringify(json), 1000, 60);

  for (const args of [
    [],
    [1000],
    [1000, 16],
    [0, 16, 64],
    [-1, 16, 64],
    [NaN, 16, 64],
    [Infinity, 16, 64],
    [1000, 0, 64],
    [1000, 16, 0],
    [1000, 65, 64],
  ]) {
    refuses(() => new WasmReplayGuard(...args), /./);
  }
  new WasmReplayGuard(1000.5, 16, 64).free(); // a time has a fraction
  for (const args of [
    ['key-1', 1000, 300, 60],
    [DID],
    [DID, 1000],
    [DID, 1000, 300],
    [DID, 0, 300, 60],
    [DID, 1000, 300, -1],
  ]) {
    refuses(() => new WasmHttpCheck(...args), /./);
  }
  for (const args of [
    ['{}', 1000, 60],
    ['', 1000, 60],
    [text],
    [text, 1000],
    [text, 0, 60],
    [text, 1000, 0],
    [text, 1000, 301],
  ]) {
    refuses(() => new WasmRecord(...args), /./);
  }
  refuses(() => given({ ...record, role: 'admin' }), /unknown field/);
  refuses(() => given({ ...record, is_active: undefined }), /missing field `is_active`/);
  for (const status of [undefined, 200.5, -200]) {
    refuses(() => new WasmHttpResponse(status, '[]', EMPTY), /status/);
  }
  for (const headers of ['', '{}', '{"a":"1"}', '[["a"]]']) {
    refuses(() => new WasmHttpRequest('POST', URL_B, headers, EMPTY), /array of pairs/);
    refuses(() => claimedSigner(headers), /array of pairs/);
  }
  refuses(() => evaluateRecord(DID, given(record)), /now/);
  refuses(() => verifyAgentCard('{}', DID, given(record)), /now/);
  rejects(() => verifyAgentCard('{}', DID, given(record), 1000), 'malformed');
  rejects(() => evaluateRecord(OTHER, given(record), 1000), 'resolution');
  rejects(() => evaluateRecord(DID, given(record), 1060.001), 'resolution_stale');
  assert.equal(evaluateRecord(DID, given(record), 1060).did, DID);

  // The limits are read when the check is used.
  const signed = request(JSON.parse(makeSigner(keyPair).signRequest(request([]))));
  const { guard, record: usable } = host(keyPair);
  for (const [maxAge, maxSkew] of [
    [0, 60],
    [301, 60],
    [300, 301],
  ]) {
    const check = new WasmHttpCheck(DID, now(), maxAge, maxSkew);
    refuses(() => checkRequest(guard, signed, check, usable), /seconds/);
  }
});

test('a session has a role that is known', () => {
  const seed = new Uint8Array(32).fill(7);
  for (const role of [1, 0, -1]) {
    new WasmSession('s', seed, role, 0n);
  }
  for (const role of [2, -2, 0.5, undefined]) {
    refuses(() => new WasmSession('s', seed, role, 0n), /role/);
  }
});

test('JSON nesting is limited to 128', () => {
  const nested = (depth) => '['.repeat(depth) + ']'.repeat(depth);
  assert.equal(jcsCanonicalize(nested(128)), nested(128));
  for (const depth of [129, 100_000]) {
    refuses(() => jcsCanonicalize(nested(depth)), /nesting is too deep/);
  }
});
