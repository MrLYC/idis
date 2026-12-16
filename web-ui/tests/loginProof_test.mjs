import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { computeLoginProof, hmacSha256, pbkdf2Sha256, toHex } from '../src/lib/loginProof.ts';

// TODO(lead): fill with the backend-reported proof for the cross-check inputs below.
const BACKEND_EXPECTED_PROOF = 'b83e935a663b76f7d8ed1711f9a0b02484a59858b714ca3e59541ccfdd56e32a';

const enc = new TextEncoder();
const pb = async (n) => toHex(await pbkdf2Sha256(enc.encode('password'), enc.encode('salt'), n));

describe('loginProof', () => {
  it('pbkdf2 1 iteration', async () => {
    assert.equal(await pb(1), '120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b');
  });
  it('pbkdf2 2 iterations', async () => {
    assert.equal(await pb(2), 'ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43');
  });
  it('pbkdf2 4096 iterations', async () => {
    assert.equal(await pb(4096), 'c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a');
  });
  it('hmac RFC 4231 case 1', () => {
    const key = new Uint8Array(20).fill(0x0b);
    assert.equal(toHex(hmacSha256(key, enc.encode('Hi There'))), 'b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7');
  });
  it('computeLoginProof matches node:crypto', async () => {
    const { pbkdf2Sync, createHmac } = await import('node:crypto');
    const salt = '000102030405060708090a0b0c0d0e0f';
    const nonce = '00112233445566778899aabbccddeeff';
    const key = pbkdf2Sync('test-passcode', Buffer.from(salt, 'hex'), 20000, 32, 'sha256');
    const want = createHmac('sha256', key).update(nonce).digest('hex');
    assert.equal(await computeLoginProof('test-passcode', salt, nonce, 20000), want);
  });
  it('computeLoginProof matches backend constant', async () => {
    const got = await computeLoginProof('test-passcode', '000102030405060708090a0b0c0d0e0f', '00112233445566778899aabbccddeeff', 20000);
    assert.equal(got, BACKEND_EXPECTED_PROOF);
  });
});
