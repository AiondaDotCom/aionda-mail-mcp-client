/**
 * E-Mail-Signaturen: Format 1 und Format 2 lesen (Ticket #463b4adc).
 *
 * Format 1 (nur noch lesen): name, content_html und content_text unter dem
 * ROHEN Master-Key mit EINEM gemeinsamen IV – eine Nonce-Wiederverwendung.
 * Format 2: je Feld ein eigener Schlüssel
 *     K_feld = HKDF-SHA256(ikm = Master-Key, salt = iv, info = "aionda-signatur-v2:" + feld)
 * und AES-256-GCM(K_feld, iv). Ablage jeweils Base64(ct ‖ tag).
 *
 * Gewählt wird NUR nach dem Feld `format` der Serverantwort, nie per
 * Probe-Entschlüsselung: fehlt es, ist es 1 (Server vor #463b4adc); 1 und 2
 * sind gültig; alles andere ist ein Fehler.
 *
 * Der Proxy schreibt keine Signaturen; ein Format-1-Schreiber existiert hier
 * deshalb nicht und darf nicht entstehen.
 *
 * Vertrag und Vektoren: src-Repo `docs/SIGNATUR_FORMAT2.md`,
 * `tests/fixtures/signatur-format2.json` (Kopie in tests/fixtures/).
 */
import { webcrypto } from 'node:crypto';
import { fromBase64 } from './encoding.js';

export type Signaturformat = 1 | 2;
export type Signaturfeld = 'name' | 'html' | 'text';

const INFO_PRAEFIX = 'aionda-signatur-v2:';

export class SignaturFormatFehler extends Error {
    constructor(public readonly kennung: 'UNBEKANNTES_FORMAT' | 'IV_LAENGE' | 'SCHLUESSEL_LAENGE', meldung: string) {
        super(meldung);
        this.name = 'SignaturFormatFehler';
    }
}

/** Formatfeld der Serverantwort lesen: fehlend = 1, nur die ganzen Zahlen 1 und 2. */
export function signaturFormatLesen(wert: unknown): Signaturformat {
    if (wert === undefined || wert === null) {
        return 1;
    }
    if (wert === 1 || wert === 2) {
        return wert;
    }
    throw new SignaturFormatFehler('UNBEKANNTES_FORMAT', `Unsupported signature format: ${JSON.stringify(wert)}`);
}

function bytes(u: Uint8Array): Uint8Array<ArrayBuffer> {
    const kopie = new Uint8Array(u.length);
    kopie.set(u);
    return kopie;
}

/** Feldschlüssel als Rohbytes (Format 2). Exportiert für die Bekannte-Antwort-Vektoren. */
export async function signaturFeldschluessel(masterKey: Uint8Array, iv: Uint8Array, feld: Signaturfeld): Promise<Uint8Array> {
    if (masterKey.length !== 32) {
        throw new SignaturFormatFehler('SCHLUESSEL_LAENGE', `Master key has ${masterKey.length} bytes, expected 32`);
    }
    if (iv.length !== 12) {
        throw new SignaturFormatFehler('IV_LAENGE', `Signature IV has ${iv.length} bytes, expected 12`);
    }
    const basis = await webcrypto.subtle.importKey('raw', bytes(masterKey), 'HKDF', false, ['deriveBits']);
    const bits = await webcrypto.subtle.deriveBits(
        { name: 'HKDF', hash: 'SHA-256', salt: bytes(iv), info: new TextEncoder().encode(INFO_PRAEFIX + feld) },
        basis,
        256
    );
    return new Uint8Array(bits);
}

/**
 * Ein Feld einer Signaturzeile entschlüsseln.
 * @param chiffratB64 Base64(ct ‖ tag)
 * @param ivB64       Base64 des 12-Byte-IV der Zeile
 */
export async function signaturFeldEntschluesseln(
    format: Signaturformat,
    feld: Signaturfeld,
    chiffratB64: string,
    ivB64: string,
    masterKey: Uint8Array
): Promise<string> {
    const iv = fromBase64(ivB64);
    if (iv.length !== 12) {
        throw new SignaturFormatFehler('IV_LAENGE', `Signature IV has ${iv.length} bytes, expected 12`);
    }
    if (masterKey.length !== 32) {
        throw new SignaturFormatFehler('SCHLUESSEL_LAENGE', `Master key has ${masterKey.length} bytes, expected 32`);
    }
    const roh = format === 2 ? await signaturFeldschluessel(masterKey, iv, feld) : bytes(masterKey);
    try {
        const schluessel = await webcrypto.subtle.importKey('raw', bytes(roh), 'AES-GCM', false, ['decrypt']);
        const klar = await webcrypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes(iv) }, schluessel, bytes(fromBase64(chiffratB64)));
        return new TextDecoder('utf-8', { fatal: true }).decode(klar);
    } finally {
        if (format === 2) {
            roh.fill(0);
        }
    }
}
