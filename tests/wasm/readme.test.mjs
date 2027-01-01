// Runs the JavaScript of README.md with the package. Build the package first,
// as in http_signatures.test.mjs.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import * as sage from '../../pkg/sage_crypto_core.js';
import { instance, now, recordOf, rejects } from './helpers.mjs';

const DID = 'did:sage:ethereum:0xabc';
const URL_B = 'https://agent-b.example/mcp';
const readme = readFileSync(new URL('../../README.md', import.meta.url), 'utf8');

/** The code of the block that has `text`, without the line that imports. */
function block(text) {
  const blocks = [...readme.matchAll(/```javascript\n(.*?)```/gs)].map(([, code]) => code);
  const [code, ...others] = blocks.filter((code) => code.includes(text));
  assert.ok(code !== undefined && others.length === 0, text);
  return code.replaceAll(/^import .*\n/gm, '');
}

test('the first example runs', () => {
  const names = Object.keys(sage).filter((name) => name !== 'default' && name !== 'initSync');
  const values = names.map((name) => sage[name]);
  const lines = [];
  const code = block('generateRandomHex').replace('await init();', '');
  const run = new Function('console', ...names, `${code}\nreturn { isValid, bytes, hexString };`);
  const { isValid, bytes, hexString } = run({ log: (...line) => lines.push(line) }, ...values);
  assert.equal(isValid, true);
  assert.equal(new TextDecoder().decode(bytes), 'Hello');
  assert.match(hexString, /^48656c6c6f/);
  assert.equal(lines.length, 1);
});

test('the function that verifies a request frees what it makes', () => {
  // The guard of the example starts now and refuses what is older.
  const code = block('function verify(').replace('now(), 16384', 'now() - 3600, 16384');
  const verify = new Function('sage', `${code}\nreturn verify;`)(sage);
  const keyPair = new sage.WasmKeyPair(sage.WasmKeyType.Ed25519);
  const signer = new sage.WasmHttpSigner(keyPair);
  signer.setKeyId(DID);
  const body = new Uint8Array(1024 * 1024);
  const readRecord = (did) => {
    assert.equal(did, DID);
    return { json: JSON.stringify(recordOf(DID, keyPair)), readAt: now() };
  };
  const unsigned = new sage.WasmHttpRequest('POST', URL_B, '[]', body);
  const lines = JSON.parse(signer.signRequest(unsigned));
  unsigned.free();

  assert.equal(verify('POST', URL_B, lines, body, readRecord), DID);
  const before = instance.memory.buffer.byteLength;
  for (let i = 0; i < 100; i += 1) {
    rejects(() => verify('POST', URL_B, lines, body, readRecord), 'replay');
  }
  assert.ok(instance.memory.buffer.byteLength - before <= 4 * body.length);
});
