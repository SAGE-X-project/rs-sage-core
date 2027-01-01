// What the tests of the WebAssembly package share. Importing this file starts the
// package.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { generateKeyPop, initSync, WasmKeyType } from '../../pkg/sage_crypto_core.js';

/** The memory of the package is `instance.memory`. */
export const instance = initSync({
  module: readFileSync(new URL('../../pkg/sage_crypto_core_bg.wasm', import.meta.url)),
});

export const utf8 = (text) => new TextEncoder().encode(text);

/** Whole Unix seconds. */
export const now = () => Math.floor(Date.now() / 1000);

/** The record of an active agent with one key. */
export function recordOf(did, keyPair) {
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
export function refuses(check, message) {
  assert.throws(check, (error) => message.test(error.message) && error.reason === undefined);
}

/** The reason is for the log; the message does not give it. */
export function rejects(check, reason) {
  assert.throws(check, (error) => {
    assert.equal(error.message, 'authentication failed');
    assert.ok(error.detail.length > 0);
    return error.reason === reason;
  });
}
