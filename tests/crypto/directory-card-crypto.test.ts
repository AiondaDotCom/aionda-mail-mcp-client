/**
 * Company directory card – contract v1 crypto (KAT-1, KAT-2, round trip).
 *
 * The fixture is byte-identical to the contract's KAT file (SHA-256 846fa013…);
 * the most important expected values are repeated here literally from the
 * contract so that a changed fixture cannot move the target unnoticed.
 */
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { describe, expect, it } from 'vitest';
import {
    decryptDirectoryCard, directoryCardAad, directoryCardPlaintext, directoryReaderFingerprint, encryptDirectoryCard,
    openDirectoryCardKey, sealDirectoryCard, strictBase64, wrapDirectoryCardKey,
} from '../../src/crypto/directory-card-crypto';
import { webcrypto } from 'node:crypto';
import { makeReader } from '../helpers/directory';

const KAT_PATH = join(__dirname, '..', 'fixtures', 'directory-card-v1-kat.json');
const katBytes = readFileSync(KAT_PATH);
const kat = JSON.parse(katBytes.toString('utf-8')) as {
    card: Record<string, string | number>;
    capsule: Record<string, string>;
};
const hex = (v: string): Uint8Array => Uint8Array.from(Buffer.from(v, 'hex'));
const toHex = (b: Uint8Array): string => Buffer.from(b).toString('hex');
const sha256 = (b: Uint8Array): string => createHash('sha256').update(b).digest('hex');

describe('fixture', () => {
    it('is byte-identical to the contract KAT file', () => {
        expect(sha256(katBytes)).toBe('846fa013b6f3feef7d4749308afa7403e8618db48055348d47b5429d92e9379a');
    });
});

describe('KAT-1 card (AES-256-GCM with AAD)', () => {
    const c = kat.card;
    const aad = directoryCardAad(String(c.company_uuid), String(c.member_uuid), Number(c.card_version));

    it('AAD is exactly the contract text', () => {
        expect(new TextDecoder().decode(aad))
            .toBe('aionda-directory-card-v1|11111111-2222-4333-8444-555555555555|66666666-7777-4888-9999-aaaaaaaaaaaa|1');
    });

    it('encrypts the contract plaintext to the contract ciphertext', async () => {
        const plain = JSON.parse(String(c.plaintext_utf8)) as Record<string, unknown>;
        const ct = await encryptDirectoryCard(plain, hex(String(c.card_key_hex)), strictBase64(c.nonce_b64, 'nonce'), aad);
        expect(ct).toBe(c.ciphertext_b64);
        expect(sha256(strictBase64(ct, 'ct'))).toBe('c0baec2123245a4e401ffa016a539d69c4a67d9bfe29b80e95a5d4b2f3ad2e88');
    });

    it('decrypts the contract ciphertext', async () => {
        const card = await decryptDirectoryCard(String(c.ciphertext_b64), String(c.nonce_b64), hex(String(c.card_key_hex)), aad);
        expect(card).toEqual(JSON.parse(String(c.plaintext_utf8)));
        expect(card.nickname).toBe('Jü');
    });

    it('counter-check: other version, member or company in the AAD does not open', async () => {
        for (const wrong of [
            directoryCardAad(String(c.company_uuid), String(c.member_uuid), 2),
            directoryCardAad(String(c.company_uuid), String(c.company_uuid), 1),
            directoryCardAad(String(c.member_uuid), String(c.member_uuid), 1),
        ]) {
            await expect(decryptDirectoryCard(String(c.ciphertext_b64), String(c.nonce_b64), hex(String(c.card_key_hex)), wrong))
                .rejects.toThrow('cannot be decrypted');
        }
    });

    it('no fallback without AAD: a card sealed without AAD stays unreadable, and an empty AAD is refused', async () => {
        const key = hex(String(c.card_key_hex));
        const nonce = strictBase64(c.nonce_b64, 'nonce');
        const k = await webcrypto.subtle.importKey('raw', key, 'AES-GCM', false, ['encrypt']);
        const noAad = Buffer.from(await webcrypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, k, new TextEncoder().encode('{"notes":"x"}'))).toString('base64');
        await expect(decryptDirectoryCard(noAad, String(c.nonce_b64), key, aad)).rejects.toThrow('cannot be decrypted');
        await expect(decryptDirectoryCard(String(c.ciphertext_b64), String(c.nonce_b64), key, new Uint8Array(0))).rejects.toThrow('AAD is required');
        await expect(encryptDirectoryCard({}, key, nonce, new Uint8Array(0))).rejects.toThrow('AAD is required');
    });

    it('AAD needs server-form UUIDs and a positive version', () => {
        expect(() => directoryCardAad(String(c.company_uuid), String(c.member_uuid).toUpperCase(), 1)).toThrow();
        expect(() => directoryCardAad(String(c.company_uuid), String(c.member_uuid), 0)).toThrow();
        expect(() => directoryCardAad(String(c.company_uuid), String(c.member_uuid), 1.5)).toThrow();
        // Version-1 UUIDs exist on the server (enterprise_employee.uuid) and are valid.
        expect(() => directoryCardAad(String(c.company_uuid), 'f9441f7b-9662-11f1-aacf-3e42f2164875', 1)).not.toThrow();
    });
});

describe('KAT-2 capsule (decapsulation)', () => {
    const k = kat.capsule;
    const mlkem = ml_kem1024.keygen(hex(k.reader_mlkem_seed_hex));
    const kapsel = {
        encrypted_card_key: 'sUYcAEYf+uCoRaKC6S/6YDZKWba9H+RISa+MwynUjrjWF/Q0Vb/ypcXafFTZFPzZ',
        key_nonce: 'sLGys7S1tre4ubq7',
        x25519_ephemeral: '3CzKMejkO72R3/fkdcyjNH60eBB9W9dlq6SuSjDDXUQ=',
        mlkem_ciphertext: k.mlkem_ciphertext_b64,
    };

    it('reader key fingerprint', () => {
        expect(sha256(mlkem.publicKey)).toBe('3e278eabcc50cff58efcc61ed9030e54d3ae54af28c2a3f39310fa5f789c6be7');
        expect(sha256(strictBase64(k.mlkem_ciphertext_b64, 'ct'))).toBe('839fe359d3f5ab801cab9f98d45f2e1724cab737302830c3f20d2db94badd098');
        expect(directoryReaderFingerprint('eaYx7t4b+cmPEgMs3q3Q56B5OY/HhriMyEbsia+FpRo=', Buffer.from(mlkem.publicKey).toString('base64')))
            .toBe('RNcRC6SbQtUuvpBpKFIs/hYb3kdmlf5UvEZu6yQ4vl4=');
    });

    it('opens the contract capsule to K and, together with KAT-1, to the plaintext', async () => {
        const key = await openDirectoryCardKey(kapsel, { x25519PrivateKey: hex(k.reader_x25519_private_hex), mlKemPrivateKey: mlkem.secretKey });
        expect(toHex(key)).toBe('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f');
        const card = await decryptDirectoryCard(String(kat.card.ciphertext_b64), String(kat.card.nonce_b64), key,
            directoryCardAad(String(kat.card.company_uuid), String(kat.card.member_uuid), 1));
        expect(card.jobTitle).toBe('Leiterin Einkauf');
    });

    it('a foreign key does not open the capsule', async () => {
        const other = await makeReader('aaaaaaaa-0000-4000-8000-000000000001');
        await expect(openDirectoryCardKey(kapsel, other.keys)).rejects.toThrow('cannot be opened');
    });

    it('no fallback without ML-KEM: missing private key, short or missing ML-KEM ciphertext', async () => {
        const x = hex(k.reader_x25519_private_hex);
        await expect(openDirectoryCardKey(kapsel, { x25519PrivateKey: x, mlKemPrivateKey: new Uint8Array(0) })).rejects.toThrow('ML-KEM');
        await expect(openDirectoryCardKey({ ...kapsel, mlkem_ciphertext: '' }, { x25519PrivateKey: x, mlKemPrivateKey: mlkem.secretKey })).rejects.toThrow('mlkem_ciphertext');
        await expect(openDirectoryCardKey({ ...kapsel, mlkem_ciphertext: Buffer.alloc(32).toString('base64') }, { x25519PrivateKey: x, mlKemPrivateKey: mlkem.secretKey }))
            .rejects.toThrow('1568');
    });

    it('wire form is strict Base64 with padding', async () => {
        const keys = { x25519PrivateKey: hex(k.reader_x25519_private_hex), mlKemPrivateKey: mlkem.secretKey };
        await expect(openDirectoryCardKey({ ...kapsel, key_nonce: 'sLGys7S1tre4ubq7'.replace(/\+/g, '-') + '_' }, keys)).rejects.toThrow('Base64');
        await expect(openDirectoryCardKey({ ...kapsel, x25519_ephemeral: kapsel.x25519_ephemeral.replace(/=$/, '') }, keys)).rejects.toThrow('Base64');
    });
});

describe('round trip', () => {
    const company = '0b2b9d0e-3c55-4a4e-9a51-6f3a1b0c2d11';
    const member = '5f1e2d3c-4b5a-4968-8776-655443322110';

    it('every reader opens the card; server keys fall away, unknown keys stay', async () => {
        const a = await makeReader('aaaaaaaa-0000-4000-8000-000000000001');
        const b = await makeReader('bbbbbbbb-0000-4000-8000-000000000002', 'ai');
        const sealed = await sealDirectoryCard(
            { firstName: 'Server', company: 'X', phones: [{ number: '+49 1', type: 'work' }], future: { v: 2 }, can_edit_card: true },
            company, member, 3, [a.reader, b.reader]);
        expect(sealed.capsules.map(c => c.reader_uuid)).toEqual([a.reader.reader_uuid, b.reader.reader_uuid]);
        expect(strictBase64(sealed.nonce, 'n')).toHaveLength(12);
        for (const [i, who] of [a, b].entries()) {
            const capsule = sealed.capsules[i];
            expect(strictBase64(capsule.encrypted_card_key, 'k')).toHaveLength(48);
            expect(strictBase64(capsule.x25519_ephemeral, 'x')).toHaveLength(32);
            expect(strictBase64(capsule.mlkem_ciphertext, 'm')).toHaveLength(1568);
            expect(capsule.key_fp).toBe(who.reader.key_fp);
            const key = await openDirectoryCardKey(capsule, who.keys);
            expect(await decryptDirectoryCard(sealed.ciphertext, sealed.nonce, key, directoryCardAad(company, member, 3)))
                .toEqual({ phones: [{ number: '+49 1', type: 'work' }], future: { v: 2 } });
            await expect(decryptDirectoryCard(sealed.ciphertext, sealed.nonce, key, directoryCardAad(company, member, 2))).rejects.toThrow();
        }
    });

    it('every save draws a new key', async () => {
        const a = await makeReader('aaaaaaaa-0000-4000-8000-000000000001');
        const one = await openDirectoryCardKey((await sealDirectoryCard({}, company, member, 1, [a.reader])).capsules[0], a.keys);
        const two = await openDirectoryCardKey((await sealDirectoryCard({}, company, member, 2, [a.reader])).capsules[0], a.keys);
        expect(toHex(one)).not.toBe(toHex(two));
    });

    it('a reader whose keys do not match its key_fp gets no capsule', async () => {
        const a = await makeReader('aaaaaaaa-0000-4000-8000-000000000001');
        const b = await makeReader('bbbbbbbb-0000-4000-8000-000000000002');
        const swapped = { ...a.reader, x25519_public_key: b.reader.x25519_public_key, mlkem_public_key: b.reader.mlkem_public_key };
        await expect(wrapDirectoryCardKey(new Uint8Array(32), swapped)).rejects.toThrow('fingerprint');
        await expect(sealDirectoryCard({}, company, member, 1, [b.reader, swapped])).rejects.toThrow('fingerprint');
    });

    it('no capsule without ML-KEM public key', async () => {
        const a = await makeReader('aaaaaaaa-0000-4000-8000-000000000001');
        await expect(wrapDirectoryCardKey(new Uint8Array(32), { ...a.reader, mlkem_public_key: '' })).rejects.toThrow();
    });

    it('duplicate readers and oversized cards are refused before anything is sent', async () => {
        const a = await makeReader('aaaaaaaa-0000-4000-8000-000000000001');
        await expect(sealDirectoryCard({}, company, member, 1, [a.reader, a.reader])).rejects.toThrow('Duplicate');
        await expect(sealDirectoryCard({ notes: 'x'.repeat(1_048_577) }, company, member, 1, [a.reader])).rejects.toThrow('1 MiB');
    });

    it('plaintext without server keys', () => {
        expect(directoryCardPlaintext({ uuid: 'u', lastName: 'L', card: {}, can_set_address: true, notes: 'n' })).toEqual({ notes: 'n' });
    });
});
