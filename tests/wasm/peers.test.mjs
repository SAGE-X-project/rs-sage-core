// Whatever a peer can send is refused with a reason; an error without one is a
// fault of the host. Build the package first, as in http_signatures.test.mjs.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  checkRequest,
  checkRequestWithKnownKey,
  checkResponse,
  checkResponseWithKnownKey,
  claimedSigner,
  evaluateRecord,
  jcsCanonicalize,
  jcsCanonicalizeSigned,
  parseDid,
  verifyAgentCard,
  verifyKeyPop,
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
import { now, recordOf, refuses, rejects, utf8 } from './helpers.mjs';

const DID = 'did:sage:ethereum:0xabc';
const URL_B = 'https://agent-b.example/mcp';
const EMPTY = new Uint8Array();
const MAX_BODY = 16 * 1024 * 1024;
const keyPair = WasmKeyPair.fromPrivateKeyHex(WasmKeyType.Ed25519, '07'.repeat(32));

const request = (lines, body = EMPTY, method = 'POST', url = URL_B) =>
  new WasmHttpRequest(method, url, JSON.stringify(lines), body);
const response = (lines, body = EMPTY, status = 200) =>
  new WasmHttpResponse(status, JSON.stringify(lines), body);

/** A request of `did` and the response to it, as header lines. */
function exchange(did, body = EMPTY) {
  const signer = new WasmHttpSigner(keyPair);
  signer.setKeyId(did);
  const asked = JSON.parse(signer.signRequest(request([], body)));
  const answer = JSON.parse(signer.signResponse(request(asked, body), response([])));
  return { asked, answer };
}

/** The four checks of a message, with what the host has for `did`. */
function checksOf(did) {
  const time = now();
  const guard = new WasmReplayGuard(time - 3600, 64, 64);
  const check = new WasmHttpCheck(did, time, 300, 60);
  const record = new WasmRecord(JSON.stringify(recordOf(did, keyPair)), time, 60);
  const key = keyPair.getPublicKey();
  return {
    requests: [
      (asked) => checkRequest(guard, asked, check, record),
      (asked) => checkRequestWithKnownKey(guard, asked, check, key),
    ],
    responses: [
      (asked, answer) => checkResponse(asked, answer, check, record),
      (asked, answer) => checkResponseWithKnownKey(asked, answer, check, key),
    ],
  };
}

test('what a peer sends in a message is refused with a reason', () => {
  const { asked, answer } = exchange(DID);
  const { requests, responses } = checksOf(DID);
  const long = 'a'.repeat(70_000);
  for (const lines of [
    [],
    [['a b', '1']],
    [['x-a', '1\r\nx-b: 2']],
    [['x-a', '\ud800']],
    [['x-a', long]],
    [['signature', '\u00e9'], asked[0]],
    [asked[0], asked[0], asked[1]],
    [...asked, ['x-sage-did', 'did:sage:ethereum:0xabd']],
    [['signature-input', asked[0][1].replace(DID, `did:sage:${long.slice(0, 300)}`)], asked[1]],
    [['signature-input', asked[0][1].replace(DID, 'key-1')], asked[1]],
  ]) {
    for (const check of requests) {
      assert.throws(() => check(request(lines)), (error) => error.reason !== undefined);
    }
    for (const check of responses) {
      assert.throws(() => check(request(asked), response(lines)), (error) => error.reason !== undefined);
    }
  }
  for (const lines of [[], [['a b', '1']], [['x-a', '\ud800']], [asked[0]]]) {
    rejects(() => claimedSigner(JSON.stringify(lines)), 'malformed');
  }
  for (const check of requests) {
    rejects(() => check(request(asked, EMPTY, 'PO ST')), 'malformed');
    rejects(() => check(request(asked, EMPTY, 'POST', `${URL_B}#part`)), 'malformed');
    rejects(() => check(request(asked, EMPTY, 'POST', 'https://agent-b.example/\u00e9 ')), 'malformed');
  }
  for (const check of responses) {
    rejects(() => check(request(asked), response(answer, EMPTY, 1000)), 'malformed');
  }
});

test('a body over 16 MiB is refused when the message is checked', () => {
  const { asked, answer } = exchange(DID);
  const { requests, responses } = checksOf(DID);
  const large = new Uint8Array(MAX_BODY + 1);
  for (const check of requests) {
    rejects(() => check(request(asked, large)), 'too_large');
  }
  for (const check of responses) {
    rejects(() => check(request(asked), response(answer, large)), 'too_large');
  }
  const signer = new WasmHttpSigner(keyPair);
  signer.setKeyId(DID);
  refuses(() => signer.signRequest(request([], large)), /16 MiB/);
  refuses(() => signer.signResponse(request(asked), response([], large)), /16 MiB/);
});

test('a DID with an alias has at most 256 bytes, and its canonical form may have more', () => {
  const sized = (chain, size) => `did:sage:${chain}:`.padEnd(size, 'a');
  for (const [chain, size, canonical] of [
    ['ethereum', 256, 256],
    ['eth', 251, 256],
    ['eth', 252, 257],
    ['ETH', 256, 261],
    ['sol', 256, 259],
  ]) {
    const did = sized(chain, size);
    const { asked, answer } = exchange(did);
    const signer = claimedSigner(JSON.stringify(asked));
    assert.equal(signer.length, canonical);
    // The host has the DID from the message, and the record as it is stored.
    const time = now();
    const check = new WasmHttpCheck(signer, time, 300, 60);
    const record = new WasmRecord(JSON.stringify(recordOf(did, keyPair)), time, 60);
    const guard = new WasmReplayGuard(time - 3600, 64, 64);
    checkRequest(guard, request(asked), check, record);
    checkResponse(request(asked), response(answer), check, record);
    assert.equal(evaluateRecord(signer, record, time).did, signer);
    rejects(() => verifyAgentCard(utf8('{}'), signer, record, time), 'malformed');
  }
  const { asked } = exchange(DID);
  for (const did of [sized('eth', 257), sized('ethereum', 257), sized('ethereum', 261)]) {
    const input = ['signature-input', asked[0][1].replace(DID, did)];
    rejects(() => claimedSigner(JSON.stringify([input, asked[1]])), 'identifier');
    rejects(() => parseDid(did), 'identifier');
  }
  refuses(() => new WasmHttpCheck(sized('ethereum', 262), 1000, 300, 60), /256 bytes/);
});

test('a record of an agent is refused with a reason', () => {
  const time = now();
  const good = recordOf(DID, keyPair);
  const evaluate = (json) => evaluateRecord(DID, new WasmRecord(json, time, 60), time);
  assert.equal(evaluate(JSON.stringify(good)).did, DID);
  for (const [member, value, reason] of [
    ['did', 'did:sage:ethereum:0xabd', 'resolution'],
    ['did', '', 'resolution'],
    ['name', 'a'.repeat(257), 'resolution'],
    ['endpoint', 'a'.repeat(2049), 'resolution'],
    ['is_active', false, 'inactive'],
    ['keys', [], 'key_not_eligible'],
    ['keys', [{ ...good.keys[0], key_data: 'ff' }], 'resolution'],
    ['keys', [{ ...good.keys[0], signature: '' }], 'key_not_eligible'],
    // `JSON.stringify` writes half of a surrogate pair as an escape.
    ['name', '\ud800', 'resolution'],
    ['endpoint', '\udc00', 'resolution'],
  ]) {
    rejects(() => evaluate(JSON.stringify({ ...good, [member]: value })), reason);
  }
});

test('received signed JSON is read from its bytes', () => {
  const time = now();
  const record = new WasmRecord(JSON.stringify(recordOf(DID, keyPair)), time, 60);
  const text = '{"a":"\ufffd","proof":"x"}';
  const bytes = Buffer.from(text);
  const at = bytes.indexOf(0xef);
  const replaced = (...by) =>
    Buffer.concat([bytes.subarray(0, at), Buffer.from(by), bytes.subarray(at + 3)]);
  assert.equal(jcsCanonicalizeSigned(bytes, 'proof'), '{"a":"\ufffd"}');
  for (const [name, json] of [
    ['a byte that is no UTF-8', replaced(0xff)],
    ['half of a surrogate pair', replaced(0xed, 0xa0, 0x80)],
    ['the escape of one', utf8('{"a":"\\ud800","proof":"x"}')],
    ['a byte order mark', Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), bytes])],
    ['UTF-16', Buffer.from(text, 'utf16le')],
    ['no JSON', EMPTY],
    ['a number', utf8('{"a":1,"proof":"x"}')],
    ['a list', utf8('[]')],
  ]) {
    for (const read of [
      () => jcsCanonicalizeSigned(json, 'proof'),
      () => verifyAgentCard(json, DID, record, time),
    ]) {
      assert.throws(read, (error) => error.reason !== undefined, name);
    }
  }
  const large = utf8(`{"a":"${'a'.repeat(65_536)}","proof":"x"}`);
  rejects(() => jcsCanonicalizeSigned(large, 'proof'), 'too_large');
  rejects(() => verifyAgentCard(large, DID, record, time), 'too_large');
  rejects(() => jcsCanonicalizeSigned(utf8('{"a":"1"}'), 'proof'), 'malformed');
  rejects(() => jcsCanonicalizeSigned(utf8('{"a":"1","Proof":"x"}'), 'proof'), 'malformed');
  // The text that the host writes itself stays a string.
  assert.equal(jcsCanonicalize('{"b":1,"a":2}'), '{"a":2,"b":1}');
});

test('a DID, a proof and a record of a session are refused with a reason', () => {
  for (const did of ['', 'key-1', 'did:web:x', 'did:sage:eth:a#key-1', 'did:sage:eth:\ufffd']) {
    rejects(() => parseDid(did), 'identifier');
  }
  const [{ signature, key_data: key }] = recordOf(DID, keyPair).keys;
  const [proof, bytes] = [signature, key].map((hex) => new Uint8Array(Buffer.from(hex, 'hex')));
  const kind = WasmKeyType.Ed25519;
  verifyKeyPop(DID, kind, bytes, proof);
  for (const [did, key, given] of [
    ['did:sage:ethereum:0xabd', bytes, proof],
    [DID, bytes, EMPTY],
    [DID, bytes, new Uint8Array(64)],
    [DID, EMPTY, proof],
    [DID, new Uint8Array(32), proof],
  ]) {
    rejects(() => verifyKeyPop(did, kind, key, given), 'key_not_eligible');
  }

  const seed = new Uint8Array(32).fill(7);
  const [sender, receiver] = [1, 0].map((role) => new WasmSession('s', seed, role, 0n));
  const sealed = sender.encrypt(utf8('text'), EMPTY);
  const changed = sealed.slice();
  changed[changed.length - 1] ^= 1;
  rejects(() => receiver.decrypt(EMPTY, EMPTY), 'malformed');
  rejects(() => receiver.decrypt(sealed.subarray(0, 35), EMPTY), 'malformed');
  rejects(() => receiver.decrypt(changed, EMPTY), 'signature');
  receiver.decrypt(sealed, EMPTY);
  rejects(() => receiver.decrypt(sealed, EMPTY), 'replay');
});
