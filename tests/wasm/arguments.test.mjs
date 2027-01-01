// What the functions of the WebAssembly package take for bytes and for text.
// Build the package first, as in http_signatures.test.mjs.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
import { test } from 'node:test';
import {
  bytesToHex,
  contentDigest,
  jcsCanonicalize,
  jcsCanonicalizeSigned,
  sessionIdFromSeed,
  sha256,
  sha256String,
  verifyAgentCard,
  verifyKeyPop,
  WasmHttpRequest,
  WasmHttpResponse,
  WasmKeyPair,
  WasmKeyType,
  WasmPublicKey,
  WasmRecord,
  WasmSession,
  WasmSignature,
} from '../../pkg/sage_crypto_core.js';
import { instance, recordOf, refuses, rejects, utf8 } from './helpers.mjs';

const DID = 'did:sage:ethereum:0xabc';
const keyPair = WasmKeyPair.fromPrivateKeyHex(WasmKeyType.Ed25519, '07'.repeat(32));
const publicKey = keyPair.getPublicKey();
const signature = keyPair.sign(utf8('text'));
const record = new WasmRecord(JSON.stringify(recordOf(DID, keyPair)), 1000, 60);
const session = new WasmSession('s', new Uint8Array(32).fill(7), -1, 0n);
const sealed = session.encrypt(utf8('text'), new Uint8Array());
const KIND = WasmKeyType.Ed25519;

/** Every argument that is bytes, in calls where all the others are right. */
const TAKES_BYTES = {
  'the body of a request': (bytes) => new WasmHttpRequest('GET', 'https://a.example/', '[]', bytes),
  'the body of a response': (bytes) => new WasmHttpResponse(200, '[]', bytes),
  contentDigest,
  sha256,
  bytesToHex,
  fromPrivateKey: (bytes) => WasmKeyPair.fromPrivateKey(KIND, bytes),
  'sign of a key pair': (bytes) => keyPair.sign(bytes),
  'verify of a key pair': (bytes) => keyPair.verify(bytes, signature),
  'verify of a public key': (bytes) => publicKey.verify(bytes, signature),
  'a public key': (bytes) => WasmPublicKey.fromBytes(KIND, bytes),
  'a signature': (bytes) => WasmSignature.fromBytes(KIND, bytes),
  'the key of a proof': (bytes) => verifyKeyPop(DID, KIND, bytes, new Uint8Array(64)),
  'a proof': (bytes) => verifyKeyPop(DID, KIND, publicKey.toBytes(), bytes),
  'the seed of an id': (bytes) => sessionIdFromSeed(bytes, 'label'),
  'the seed of a session': (bytes) => new WasmSession('s', bytes, -1, 0n),
  plaintext: (bytes) => session.encrypt(bytes, new Uint8Array()),
  'the aad of a plaintext': (bytes) => session.encrypt(utf8('text'), bytes),
  'a record': (bytes) => session.decrypt(bytes, new Uint8Array()),
  'the aad of a record': (bytes) => session.decrypt(sealed, bytes),
  'an agent card': (bytes) => verifyAgentCard(bytes, DID, record, 1000),
  'signed JSON': (bytes) => jcsCanonicalizeSigned(bytes, 'proof'),
};

test('the table above has every argument that is bytes', () => {
  const types = readFileSync(new URL('../../pkg/sage_crypto_core.d.ts', import.meta.url), 'utf8');
  const found = [...types.matchAll(/[(,] ?(\w+): Uint8Array/g)];
  assert.equal(found.length, Object.keys(TAKES_BYTES).length, String(found.map(([, name]) => name)));
});

test('only a Uint8Array is bytes', () => {
  const buffer = new Uint8Array([1, 2, 3, 4]).buffer;
  for (const [name, call] of Object.entries(TAKES_BYTES)) {
    for (const value of [
      buffer,
      new DataView(buffer),
      new Blob([buffer]),
      new Uint8ClampedArray(buffer),
      new Uint16Array(buffer),
      [1, 2, 3, 4],
      { length: 4 },
      {},
      5,
      'text',
      null,
      undefined,
    ]) {
      assert.throws(
        () => call(value),
        (error) => /is not a Uint8Array/.test(error.message) && error.reason === undefined,
        `${name}: ${Object.prototype.toString.call(value)}`,
      );
    }
  }
});

test('a part of a buffer is the bytes of that part', () => {
  const hex = '01020304';
  const all = new Uint8Array([0, 1, 2, 3, 4, 5]);
  const elsewhere = runInNewContext('new Uint8Array([1, 2, 3, 4])');
  assert.ok(!(elsewhere instanceof Uint8Array));
  for (const bytes of [
    all.subarray(1, 5),
    all.slice(1, 5),
    Buffer.from(hex, 'hex'),
    elsewhere,
  ]) {
    assert.equal(bytesToHex(bytes), hex);
  }
  assert.equal(bytesToHex(new Uint8Array()), '');
});

test('bytes over a limit are not copied into the module', () => {
  const large = new Uint8Array(64 * 1024 * 1024);
  const before = instance.memory.buffer.byteLength;
  new WasmHttpRequest('POST', 'https://a.example/', '[]', large);
  new WasmHttpResponse(200, '[]', large);
  rejects(() => verifyAgentCard(large, DID, record, 1000), 'too_large');
  rejects(() => jcsCanonicalizeSigned(large, 'proof'), 'too_large');
  assert.equal(instance.memory.buffer.byteLength, before);
});

test('a text is a string of Unicode characters', () => {
  const calls = {
    signString: (text) => keyPair.signString(text),
    'verifyString of a key pair': (text) => keyPair.verifyString(text, signature),
    'verifyString of a public key': (text) => publicKey.verifyString(text, signature),
    sha256String,
    jcsCanonicalize,
  };
  for (const [name, call] of Object.entries(calls)) {
    for (const value of [{}, 5, null, undefined, utf8('""'), '"\ud800"', '"\udc00\ud800"']) {
      assert.throws(
        () => call(value),
        (error) => /is not a string of Unicode/.test(error.message) && error.reason === undefined,
        `${name}: ${value}`,
      );
    }
  }
  assert.ok(keyPair.verifyString('text', signature));
  for (const text of ['"\u{1f600}"', '"\ufffd"']) {
    assert.equal(jcsCanonicalize(text), text);
  }
  refuses(() => jcsCanonicalize('"\\ud800"'), /./);
});
