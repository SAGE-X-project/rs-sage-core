// Runs the published vectors of the suites rfc9421 and did of SAGE
// 0.9.0-draft.1.1 once through the WebAssembly package in Node. Build the
// package first, as in http_signatures.test.mjs:
//
//   SAGE_SPEC_V1_VECTORS=<sage-spec>/v1/vectors \
//     node --test tests/wasm/vectors.test.mjs
//
// Without the variable the files are read from .sage-spec/v1/vectors.

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import {
  checkRequest,
  checkRequestWithKnownKey,
  checkResponse,
  checkResponseWithKnownKey,
  claimedSigner,
  contentDigest,
  evaluateRecord,
  generateDid,
  generateKeyPop,
  initSync,
  jcsCanonicalizeSigned,
  parseDid,
  verifyAgentCard,
  verifyKeyPop,
  WasmHttpCheck,
  WasmHttpRequest,
  WasmHttpResponse,
  WasmKeyPair,
  WasmKeyType,
  WasmRecord,
  WasmReplayGuard,
} from '../../pkg/sage_crypto_core.js';

initSync({
  module: readFileSync(new URL('../../pkg/sage_crypto_core_bg.wasm', import.meta.url)),
});

const DIRECTORY = process.env.SAGE_SPEC_V1_VECTORS ?? '.sage-spec/v1/vectors';
/** 2026-09-05T12:00:00Z, when the published cards are verified. */
const CARD_TIME = 1788609600;

const utf8 = (text) => new TextEncoder().encode(text);
const hex = (bytes) => Buffer.from(bytes).toString('hex');
const unhex = (text) => new Uint8Array(Buffer.from(text, 'hex'));

/** The key of a label: its seed is the SHA-256 of the label. */
function keyOf(label) {
  const types = {
    ed25519: WasmKeyType.Ed25519,
    secp256k1: WasmKeyType.Secp256k1,
    p256: WasmKeyType.P256,
  };
  const type = types[label.split('/')[2]];
  return WasmKeyPair.fromPrivateKeyHex(type, createHash('sha256').update(label).digest('hex'));
}

/** `record` with the members that the vectors leave out. */
function complete(record) {
  return {
    name: '',
    description: '',
    endpoint: '',
    capabilities: '',
    owner: '',
    public_kem_key: '',
    created_at: 0,
    updated_at: 0,
    ...record,
    keys: record.keys.map((key) => ({ ...key, created_at: 0 })),
  };
}

/** The record of an agent with one signing key. */
function recordOf(did, key) {
  const entry = {
    type: key.keyType === WasmKeyType.Ed25519 ? 1 : 0,
    key_data: key.exportPublicKeyHex(),
    signature: hex(generateKeyPop(did, key)),
    verified: false,
  };
  return complete({ did, is_active: true, keys: [entry] });
}

const given = (record, now) => new WasmRecord(JSON.stringify(record), now, 60);

/** The reason of a refusal, or undefined. Another error is a fault here. */
function refusal(check) {
  try {
    check();
    return undefined;
  } catch (error) {
    assert.equal(error.message, 'authentication failed');
    return error.reason;
  }
}

function run(suite, count, check) {
  test(`the suite ${suite}`, async (t) => {
    const file = JSON.parse(readFileSync(join(DIRECTORY, `${suite}.json`), 'utf8'));
    assert.equal(file.spec_version, '0.9.0-draft.1.1');
    assert.equal(file.vectors.length, count);
    for (const vector of file.vectors) {
      await t.test(vector.name, () => check(vector));
    }
  });
}

// ----- rfc9421 -----

const asReceived = (message) => ({ ...message, lines: message.fields });

/** The message that the generator signed, with the signature of the output. */
function published(message, input, signature) {
  const lines = [
    ...Object.entries(message.headers),
    ['content-digest', contentDigest(utf8(message.body))],
    ['signature-input', input],
    ['signature', signature],
  ];
  return { ...message, lines };
}

const requestOf = (message) =>
  new WasmHttpRequest(
    message.method,
    message.url,
    JSON.stringify(message.lines),
    utf8(message.body),
  );

/** Check a request as its receiver, or the response to `asked` as its sender. */
function receive(guard, message, asked, now) {
  const key = keyOf(message.key_label);
  const signer = claimedSigner(JSON.stringify(message.lines));
  const check = new WasmHttpCheck(signer, now, 300, 60);
  // No record has a P-256 key.
  const known = key.keyType === WasmKeyType.P256;
  const source = known ? key.getPublicKey() : given(recordOf(signer, key), now);
  if (asked === undefined) {
    const verify = known ? checkRequestWithKnownKey : checkRequest;
    verify(guard, requestOf(message), check, source);
  } else {
    const response = new WasmHttpResponse(
      message.status,
      JSON.stringify(message.lines),
      utf8(message.body),
    );
    const verify = known ? checkResponseWithKnownKey : checkResponse;
    verify(requestOf(asked), response, check, source);
  }
}

run('rfc9421', 39, ({ input, output }) => {
  const now = input.verify_at ?? input.created;
  const guard = new WasmReplayGuard(now - 3600, 16, 64);
  if (input.fields === undefined) {
    const asked =
      input.request &&
      published(input.request, output.request_signature_input, output.request_signature);
    receive(guard, published(input, output.signature_input, output.signature), asked, now);
    return;
  }
  const received = (message) =>
    receive(guard, asReceived(message), message.request && asReceived(message.request), now);
  (input.prior ?? []).forEach(received);
  const refused = (input.rejected_first ?? []).map((first) => refusal(() => received(first)));
  assert.deepEqual(refused, output.rejected_first ?? []);
  assert.equal(
    refusal(() => received(input)),
    output.code,
  );
});

// ----- did -----

function canonical(did) {
  const { chain, identifier } = JSON.parse(parseDid(did));
  return generateDid(chain, identifier);
}

const ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

/** Base58 of bytes that do not start with 0. */
function base58(bytes) {
  let text = '';
  for (let rest = BigInt(`0x${hex(bytes)}`); rest > 0n; rest /= 58n) {
    text = ALPHABET[Number(rest % 58n)] + text;
  }
  return text;
}

/**
 * The published cards, with a record that lists their keys. The package does
 * not make cards, so the signature is made over the canonical card.
 */
function publishedCard(input, output) {
  const key = keyOf(input.seed_label ?? input.scalar_label);
  const card = JSON.parse(output.card_json);
  const record = { ...recordOf(input.did, key), endpoint: input.endpoint };
  const kem = {
    type: 2,
    key_data: card.publicKey[1].publicKeyHex,
    signature: '',
    verified: false,
    created_at: 0,
  };
  record.keys.push(kem);
  const agent = verifyAgentCard(utf8(output.card_json), input.did, given(record, CARD_TIME), CARD_TIME);
  assert.equal(agent.did, input.did);
  assert.equal(agent.signingKey.toHex(), key.exportPublicKeyHex());
  assert.equal(hex(agent.kemKey), kem.key_data);
  if (output.signing_input !== undefined) {
    assert.equal(jcsCanonicalizeSigned(utf8(output.card_json), 'proof'), output.signing_input);
    const signature = key.signString(output.signing_input).toBytes();
    assert.equal(base58(signature), card.proof.proofValue);
  }
}

const DID_CHECKS = {
  parse(_, output) {
    for (const { did, chain, identifier } of output.parsed) {
      assert.deepEqual(JSON.parse(parseDid(did)), { chain, identifier });
    }
    for (const did of output.rejected) {
      assert.throws(() => parseDid(did));
    }
  },
  'chain-aliases'(_, output) {
    for (const [name, chain] of Object.entries(output.chains)) {
      assert.equal(generateDid(name, '0xabc'), `did:sage:${chain}:0xabc`);
    }
    assert.equal(generateDid('ethereum', '0xabc'), output.generated);
  },
  'canonical-compare'(input, output) {
    assert.equal(canonical(input.a), output.canonical_a);
    assert.equal(canonical(input.b), output.canonical_b);
  },
  'pop-ed25519': proofOfPossession,
  'pop-secp256k1': proofOfPossession,
  'a2a-card-proof-ed25519': publishedCard,
  'a2a-card-proof-secp256k1': publishedCard,
};

function proofOfPossession(input, output) {
  const key = keyOf(input.seed_label ?? input.scalar_label);
  assert.equal(key.exportPublicKeyHex(), output.key_data);
  assert.equal(hex(generateKeyPop(input.did, key)), output.proof);
  verifyKeyPop(input.did, key.keyType, unhex(output.key_data), unhex(output.proof));
}

run('did', 44, ({ name, input, output }) => {
  if (Object.hasOwn(DID_CHECKS, name)) {
    DID_CHECKS[name](input, output);
  } else if (input.card_json !== undefined) {
    const record = given(complete(input.record), input.verify_at);
    assert.equal(
      refusal(() => verifyAgentCard(utf8(input.card_json), input.record.did, record, input.verify_at)),
      output.code,
    );
    assert.ok(output.reject);
  } else if (input.record !== undefined) {
    const evaluate = () => evaluateRecord(input.record.did, given(complete(input.record), 1), 1);
    assert.equal(refusal(evaluate), output.code);
    if (!output.reject) {
      const key = evaluate().signingKey;
      assert.equal(key.toHex(), output.signing_key);
      const type = output.signing_key_type === 0 ? WasmKeyType.Secp256k1 : WasmKeyType.Ed25519;
      assert.equal(key.keyType, type);
    }
  } else {
    assert.ok(output.reject);
    assert.throws(() => parseDid(input.did));
  }
});
