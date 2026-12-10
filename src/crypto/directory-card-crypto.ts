/**
 * Company directory card – cryptography of contract v1.
 *
 * Card:     AES-256-GCM(K, N, JSON, AAD), output ct || tag(16)
 *           AAD = utf8("aionda-directory-card-v1|" + company_uuid + "|" + member_uuid + "|" + card_version)
 * Capsule:  hybrid KEM (X25519 + ML-KEM-1024), ss = HKDF-SHA256(x_shared || mlkem_shared,
 *           info "trashmail-hybrid-kem-v1"), encrypted_card_key = AES-256-GCM(ss, key_nonce, K) without AAD
 * key_fp:   Base64(SHA-256(x25519_pk || mlkem_pk)) – the same fingerprint as folder shares
 *
 * There is no fallback: a card is never opened without its AAD, a capsule is
 * never opened or written without ML-KEM. Every failure throws.
 */
import { webcrypto } from 'node:crypto';
import { hybridDecapsulate, hybridEncapsulate } from './hybrid-kem.js';
import { schluesselFingerabdruck } from '../folders/ordner-krypto.js';

export const DIRECTORY_CARD_AAD_PREFIX = 'aionda-directory-card-v1|';

/** Raw ciphertext limit of the server (contract §3), larger cards are refused with 253. */
export const DIRECTORY_CARD_MAX_CIPHERTEXT = 1_048_576;

const KEY_LENGTH = 32;
const NONCE_LENGTH = 12;
const WRAPPED_KEY_LENGTH = 48;
const X25519_LENGTH = 32;
const MLKEM_PUBLIC_LENGTH = 1568;
const MLKEM_CIPHERTEXT_LENGTH = 1568;
const MLKEM_SECRET_LENGTH = 3168;
const TAG_LENGTH = 16;

/** UUIDs exactly as the server sends them: lower-case hex with hyphens (any version). */
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

/** Server-owned keys: never part of the plaintext (contract §3). */
export const DIRECTORY_CARD_SERVER_KEYS = [
    'firstName', 'lastName', 'company', 'uuid', 'createdAt', 'updatedAt', 'source', 'kind', 'company_uuid', 'card',
] as const;

export class DirectoryCardCryptoError extends Error {
    constructor(message: string) {
        super(message);
        this.name = 'DirectoryCardCryptoError';
    }
}

export interface DirectoryCardKapsel {
    encrypted_card_key: string;
    key_nonce: string;
    x25519_ephemeral: string;
    mlkem_ciphertext: string;
}

export interface DirectoryCardCapsule extends DirectoryCardKapsel {
    reader_uuid: string;
    key_fp: string;
}

export interface DirectoryCardReader {
    reader_uuid: string;
    kind: string;
    key_fp: string;
    x25519_public_key: string;
    mlkem_public_key: string;
    capsule: string;
}

export interface DirectoryCardPrivateKeys {
    x25519PrivateKey: Uint8Array;
    mlKemPrivateKey: Uint8Array;
}

export interface SealedDirectoryCard {
    ciphertext: string;
    nonce: string;
    capsules: DirectoryCardCapsule[];
}

/** Strict standard Base64 with padding (RFC 4648 §4); anything else throws. */
export function strictBase64(value: unknown, field: string, length?: number): Uint8Array {
    if (typeof value !== 'string' || value === '' || !BASE64.test(value)) {
        throw new DirectoryCardCryptoError(`${field} is not standard Base64`);
    }
    const bytes = Uint8Array.from(Buffer.from(value, 'base64'));
    if (length !== undefined && bytes.length !== length) {
        throw new DirectoryCardCryptoError(`${field} must be ${length} bytes, got ${bytes.length}`);
    }
    return bytes;
}

function toBase64(bytes: Uint8Array): string {
    return Buffer.from(bytes).toString('base64');
}

export function directoryCardAad(companyUuid: string, memberUuid: string, cardVersion: number): Uint8Array {
    if (!UUID.test(companyUuid) || !UUID.test(memberUuid)) {
        throw new DirectoryCardCryptoError('company_uuid and member_uuid must be lower-case UUIDs');
    }
    if (!Number.isSafeInteger(cardVersion) || cardVersion < 1) {
        throw new DirectoryCardCryptoError('Invalid card version');
    }
    return new TextEncoder().encode(`${DIRECTORY_CARD_AAD_PREFIX}${companyUuid}|${memberUuid}|${cardVersion}`);
}

/** Plaintext per contract §3: server keys and local `can_*` flags are removed, everything else stays. */
export function directoryCardPlaintext(json: Record<string, unknown>): Record<string, unknown> {
    // Null prototype + defineProperty: a foreign key `__proto__` stays an own,
    // unknown key (kept on save) instead of replacing the prototype.
    const result = Object.create(null) as Record<string, unknown>;
    for (const [key, value] of Object.entries(json)) {
        if ((DIRECTORY_CARD_SERVER_KEYS as readonly string[]).includes(key) || key.startsWith('can_')) continue;
        Object.defineProperty(result, key, { value, enumerable: true, writable: true, configurable: true });
    }
    return result;
}

type AesKey = Awaited<ReturnType<typeof webcrypto.subtle.importKey>>;

async function aesKey(raw: Uint8Array, usage: ('encrypt' | 'decrypt')[]): Promise<AesKey> {
    if (raw.length !== KEY_LENGTH) throw new DirectoryCardCryptoError('Card key must be 32 bytes');
    return webcrypto.subtle.importKey('raw', raw, 'AES-GCM', false, usage);
}

export async function encryptDirectoryCard(
    json: Record<string, unknown>, key: Uint8Array, nonce: Uint8Array, aad: Uint8Array,
): Promise<string> {
    if (nonce.length !== NONCE_LENGTH) throw new DirectoryCardCryptoError('Nonce must be 12 bytes');
    if (aad.length === 0) throw new DirectoryCardCryptoError('AAD is required');
    const plain = new TextEncoder().encode(JSON.stringify(directoryCardPlaintext(json)));
    const sealed = await webcrypto.subtle.encrypt(
        { name: 'AES-GCM', iv: nonce, additionalData: aad }, await aesKey(key, ['encrypt']), plain,
    );
    return toBase64(new Uint8Array(sealed));
}

/** Throws when the tag fails (wrong AAD, swapped card, wrong key) – there is no second attempt. */
export async function decryptDirectoryCard(
    ciphertext: string, nonce: string, key: Uint8Array, aad: Uint8Array,
): Promise<Record<string, unknown>> {
    if (aad.length === 0) throw new DirectoryCardCryptoError('AAD is required');
    const iv = strictBase64(nonce, 'nonce', NONCE_LENGTH);
    const sealed = strictBase64(ciphertext, 'ciphertext');
    if (sealed.length < TAG_LENGTH || sealed.length > DIRECTORY_CARD_MAX_CIPHERTEXT) {
        throw new DirectoryCardCryptoError('ciphertext has an invalid length');
    }
    let plain: ArrayBuffer;
    try {
        plain = await webcrypto.subtle.decrypt(
            { name: 'AES-GCM', iv, additionalData: aad }, await aesKey(key, ['decrypt']), sealed,
        );
    } catch {
        throw new DirectoryCardCryptoError('Directory card cannot be decrypted');
    }
    let value: unknown;
    try {
        value = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(plain));
    } catch {
        throw new DirectoryCardCryptoError('Directory card is not UTF-8 JSON');
    }
    if (typeof value !== 'object' || value === null || Array.isArray(value)) {
        throw new DirectoryCardCryptoError('Directory card is not an object');
    }
    return directoryCardPlaintext(value as Record<string, unknown>);
}

/** Open the caller's own capsule → card key K (32 bytes). ML-KEM is mandatory. */
export async function openDirectoryCardKey(kapsel: DirectoryCardKapsel, keys: DirectoryCardPrivateKeys): Promise<Uint8Array> {
    if (!keys.mlKemPrivateKey || keys.mlKemPrivateKey.length !== MLKEM_SECRET_LENGTH) {
        throw new DirectoryCardCryptoError('ML-KEM private key required');
    }
    if (!keys.x25519PrivateKey || keys.x25519PrivateKey.length !== X25519_LENGTH) {
        throw new DirectoryCardCryptoError('X25519 private key required');
    }
    const ephemeral = strictBase64(kapsel.x25519_ephemeral, 'x25519_ephemeral', X25519_LENGTH);
    const kem = strictBase64(kapsel.mlkem_ciphertext, 'mlkem_ciphertext', MLKEM_CIPHERTEXT_LENGTH);
    const keyNonce = strictBase64(kapsel.key_nonce, 'key_nonce', NONCE_LENGTH);
    const wrapped = strictBase64(kapsel.encrypted_card_key, 'encrypted_card_key', WRAPPED_KEY_LENGTH);
    const ss = await hybridDecapsulate(ephemeral, kem, keys.x25519PrivateKey, keys.mlKemPrivateKey);
    let raw: ArrayBuffer;
    try {
        raw = await webcrypto.subtle.decrypt({ name: 'AES-GCM', iv: keyNonce }, await aesKey(ss, ['decrypt']), wrapped);
    } catch {
        throw new DirectoryCardCryptoError('Card capsule cannot be opened');
    } finally {
        ss.fill(0);
    }
    const key = new Uint8Array(raw);
    if (key.length !== KEY_LENGTH) throw new DirectoryCardCryptoError('Card key must be 32 bytes');
    return key;
}

/** Fingerprint of a reader's public keys; both keys in full length are required. */
export function directoryReaderFingerprint(x25519PublicKey: string, mlkemPublicKey: string): string {
    return schluesselFingerabdruck(
        strictBase64(x25519PublicKey, 'x25519_public_key', X25519_LENGTH),
        strictBase64(mlkemPublicKey, 'mlkem_public_key', MLKEM_PUBLIC_LENGTH),
    );
}

/** Capsule for one reader; the delivered keys must match the delivered key_fp. */
export async function wrapDirectoryCardKey(key: Uint8Array, reader: DirectoryCardReader): Promise<DirectoryCardCapsule> {
    if (key.length !== KEY_LENGTH) throw new DirectoryCardCryptoError('Card key must be 32 bytes');
    if (typeof reader.reader_uuid !== 'string' || !UUID.test(reader.reader_uuid)) {
        throw new DirectoryCardCryptoError('reader_uuid must be a lower-case UUID');
    }
    const fp = directoryReaderFingerprint(reader.x25519_public_key, reader.mlkem_public_key);
    if (fp !== reader.key_fp) throw new DirectoryCardCryptoError('Reader keys do not match their fingerprint');
    const kem = await hybridEncapsulate(
        strictBase64(reader.x25519_public_key, 'x25519_public_key', X25519_LENGTH),
        strictBase64(reader.mlkem_public_key, 'mlkem_public_key', MLKEM_PUBLIC_LENGTH),
    );
    if (kem.mlKemCiphertext.length !== MLKEM_CIPHERTEXT_LENGTH) throw new DirectoryCardCryptoError('ML-KEM ciphertext missing');
    const keyNonce = webcrypto.getRandomValues(new Uint8Array(NONCE_LENGTH));
    try {
        const wrapped = await webcrypto.subtle.encrypt(
            { name: 'AES-GCM', iv: keyNonce }, await aesKey(kem.sharedSecret, ['encrypt']), key,
        );
        return {
            reader_uuid: reader.reader_uuid,
            key_fp: reader.key_fp,
            encrypted_card_key: toBase64(new Uint8Array(wrapped)),
            key_nonce: toBase64(keyNonce),
            x25519_ephemeral: toBase64(kem.x25519Ciphertext),
            mlkem_ciphertext: toBase64(kem.mlKemCiphertext),
        };
    } finally {
        kem.sharedSecret.fill(0);
    }
}

/** Fresh key, fresh nonce, capsules for ALL given readers (the server demands exactly this set). */
export async function sealDirectoryCard(
    json: Record<string, unknown>, companyUuid: string, memberUuid: string, nextVersion: number,
    readers: DirectoryCardReader[],
): Promise<SealedDirectoryCard> {
    const seen = new Set<string>();
    for (const reader of readers) {
        if (seen.has(reader.reader_uuid)) throw new DirectoryCardCryptoError('Duplicate reader_uuid');
        seen.add(reader.reader_uuid);
    }
    const key = webcrypto.getRandomValues(new Uint8Array(KEY_LENGTH));
    const nonce = webcrypto.getRandomValues(new Uint8Array(NONCE_LENGTH));
    try {
        const ciphertext = await encryptDirectoryCard(json, key, nonce, directoryCardAad(companyUuid, memberUuid, nextVersion));
        if (Buffer.byteLength(ciphertext, 'base64') > DIRECTORY_CARD_MAX_CIPHERTEXT) {
            throw new DirectoryCardCryptoError('Directory card is larger than 1 MiB');
        }
        const capsules: DirectoryCardCapsule[] = [];
        for (const reader of readers) capsules.push(await wrapDirectoryCardKey(key, reader));
        return { ciphertext, nonce: toBase64(nonce), capsules };
    } finally {
        key.fill(0);
    }
}
