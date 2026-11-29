import { webcrypto as crypto } from 'node:crypto';
/**
 * Ordner v2 – Krypto-Kern nach `docs/api/ordner-v2.md` Abschnitt 3. // #772157c2
 *
 * Verbindlich ist das Rezept dort und die Datei
 * `docs/api/testvektoren/ordner-v1.json`; jede Funktion hier ist gegen sie
 * geprüft (`__tests__/ordner-krypto.spec.ts`).
 *
 * Asymmetrisch gibt es nur den Hybrid-KEM X25519 + ML-KEM-1024 aus
 * `auth/hybrid-kem.ts`. Fehlt ML-KEM, wirft jede Funktion `MLKEM_FEHLT` –
 * es gibt kein Ausweichen auf X25519 allein (kein Downgrade).
 */

import { hkdf } from '@noble/hashes/hkdf.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha256.js';

import { hybridDecapsulate, hybridEncapsulate, type HybridEncapsulateResult as HybridEncapsulation } from '../crypto/hybrid-kem.js';
import { alsArrayBufferBytes } from './bytes.js';
import { fromBase64, toBase64 } from '../crypto/encoding.js';

import { NORMALISIERUNG_SELBSTTEST } from './normalisierung-faelle.js';

// ============================================================================
// Fehler
// ============================================================================

export type OrdnerKryptoCode =
    | 'NAME_LEER'
    | 'MLKEM_FEHLT'
    | 'SCHLUESSEL_LAENGE'
    | 'ENTSCHLUESSELN'
    | 'UMSCHLAG_FORM';

export class OrdnerKryptoFehler extends Error {
    readonly code: OrdnerKryptoCode;
    constructor(code: OrdnerKryptoCode, nachricht?: string, ursache?: unknown) {
        super(nachricht ?? code);
        this.name = 'OrdnerKryptoFehler';
        this.code = code;
        if (ursache !== undefined) { (this as { cause?: unknown }).cause = ursache; }
    }
}

// ============================================================================
// Bytes
// ============================================================================

const kodierer = new TextEncoder();

export function utf8(text: string): Uint8Array {
    return kodierer.encode(text);
}

export function verbinde(...teile: Uint8Array[]): Uint8Array {
    const laenge = teile.reduce((summe, t) => summe + t.length, 0);
    const aus = new Uint8Array(laenge);
    let pos = 0;
    for (const t of teile) {
        aus.set(t, pos);
        pos += t.length;
    }
    return aus;
}

export function u32be(wert: number): Uint8Array {
    if (!Number.isInteger(wert) || wert < 0 || wert > 0xffffffff) {
        throw new RangeError(`u32be: ${wert}`);
    }
    return new Uint8Array([(wert >>> 24) & 0xff, (wert >>> 16) & 0xff, (wert >>> 8) & 0xff, wert & 0xff]);
}

const NULL_BYTE = new Uint8Array([0]);

/** `uuid(u)`: UTF-8 der kanonischen UUID (36 Zeichen, klein). */
export function uuidBytes(uuid: string): Uint8Array {
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(uuid)) {
        throw new RangeError(`keine kanonische UUID: ${uuid}`);
    }
    return utf8(uuid);
}

export function hexZuBytes(hex: string): Uint8Array {
    if (hex.length % 2 !== 0) {
        throw new RangeError('hex');
    }
    const aus = new Uint8Array(hex.length / 2);
    for (let i = 0; i < aus.length; i++) {
        aus[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    }
    return aus;
}

export function bytesZuHex(bytes: Uint8Array): string {
    return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
}

function laengePruefen(bytes: Uint8Array, laenge: number, was: string): void {
    if (bytes.length !== laenge) {
        throw new OrdnerKryptoFehler('SCHLUESSEL_LAENGE', `${was}: ${bytes.length} statt ${laenge} Byte`);
    }
}

// ============================================================================
// 3.3 Normalisierung
// ============================================================================

/** Feste Liste `WS` (ordner-v2.md 3.3). ZWSP (U+200B) und BOM (U+FEFF) gehören NICHT dazu. */
const WS = new Set<number>([
    0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x20, 0x85, 0xa0, 0x1680,
    0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006, 0x2007, 0x2008, 0x2009, 0x200a,
    0x2028, 0x2029, 0x202f, 0x205f, 0x3000
]);

/** `trim(s)`: führende und folgende Zeichen aus `WS` entfernen, innen bleibt alles. */
export function trimWs(text: string): string {
    const zeichen = Array.from(text);
    let anfang = 0;
    let ende = zeichen.length;
    while (anfang < ende && WS.has(zeichen[anfang].codePointAt(0) ?? -1)) { anfang++; }
    while (ende > anfang && WS.has(zeichen[ende - 1].codePointAt(0) ?? -1)) { ende--; }
    return zeichen.slice(anfang, ende).join('');
}

/** `anzeige(name) = trim(NFC(name))` – steht in `name_ct`. */
export function anzeigeName(name: string): string {
    return trimWs(name.normalize('NFC'));
}

/** Leer im Sinne von 3.6: `trim(text) == ""`. ZWSP allein ist nicht leer. */
export function istLeer(text: string): boolean {
    return trimWs(text) === '';
}

/**
 * `normalize(name)` aus 3.3. Wirft `NAME_LEER`, wenn nichts übrig bleibt.
 * `toLowerCase`/`toUpperCase` ohne Locale (volle Unicode-Abbildung).
 */
export function normalisiereName(name: string): Uint8Array {
    let s = trimWs(name.normalize('NFKC'));
    if (s === '') {
        throw new OrdnerKryptoFehler('NAME_LEER');
    }
    s = s.toLowerCase().toUpperCase().toLowerCase();
    s = s.replace(/\u03C2/g, '\u03C3'); // ς → σ
    s = trimWs(s.normalize('NFKC'));
    return utf8(s);
}

export interface SelbsttestErgebnis {
    ok: boolean;
    faelle: number;
    abweichend: number;
}

const dekodierer = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

/**
 * Selbsttest beim Start: alle Fälle aus `normalisierung` gegen diese
 * Laufzeit. Scheitert einer, sind Anlegen, Umbenennen und Einrichten
 * abgeschaltet (3.3), statt einen abweichenden Index zu senden.
 */
export function normalisierungSelbsttest(
    faelle: ReadonlyArray<readonly [string, string | null]> = NORMALISIERUNG_SELBSTTEST,
    normalisiere: (name: string) => Uint8Array = normalisiereName
): SelbsttestErgebnis {
    let abweichend = 0;
    for (const [eingabeHex, erwartetHex] of faelle) {
        let istHex: string | null;
        try {
            istHex = bytesZuHex(normalisiere(dekodierer.decode(hexZuBytes(eingabeHex))));
        } catch (fehler) {
            istHex = fehler instanceof OrdnerKryptoFehler && fehler.code === 'NAME_LEER' ? null : '<fehler>';
        }
        if (istHex !== erwartetHex) {
            abweichend++;
        }
    }
    return { ok: faelle.length > 0 && abweichend === 0, faelle: faelle.length, abweichend };
}

let selbsttestGespeichert: SelbsttestErgebnis | null = null;

/** Einmal je Seite gerechnet; Anlegen/Umbenennen/Einrichten fragen hier. */
export function normalisierungVerfuegbar(): SelbsttestErgebnis {
    if (selbsttestGespeichert === null) {
        selbsttestGespeichert = normalisierungSelbsttest();
        if (!selbsttestGespeichert.ok) {
            console.warn('[OrdnerV2] Normalisierungs-Selbsttest gescheitert:', selbsttestGespeichert);
        }
    }
    return selbsttestGespeichert;
}

/** Nur für Tests. */
export function setzeSelbsttestFuerTests(wert: SelbsttestErgebnis | null): void {
    selbsttestGespeichert = wert;
}

// ============================================================================
// 3.2 Schlüssel
// ============================================================================

function hkdf32(ikm: Uint8Array, salt: string, info: Uint8Array): Uint8Array {
    return hkdf(sha256, ikm, utf8(salt), info, 32);
}

export function kDef(kKreis: Uint8Array, kreisUuid: string, version: number): Uint8Array {
    laengePruefen(kKreis, 32, 'K_kreis');
    return hkdf32(kKreis, 'aionda-kreis-v1', verbinde(utf8('definition'), NULL_BYTE, uuidBytes(kreisUuid), u32be(version)));
}

export function kIdx(kKreis: Uint8Array, kreisUuid: string, version: number): Uint8Array {
    laengePruefen(kKreis, 32, 'K_kreis');
    return hkdf32(kKreis, 'aionda-kreis-v1', verbinde(utf8('ordnerindex'), NULL_BYTE, uuidBytes(kreisUuid), u32be(version)));
}

export function kWrapEigentuemer(masterKey: Uint8Array, kreisUuid: string): Uint8Array {
    laengePruefen(masterKey, 32, 'masterKey');
    return hkdf32(masterKey, 'aionda-kreis-eigentuemer-v1', uuidBytes(kreisUuid));
}

export function kWrapMitglied(ss: Uint8Array, kreisUuid: string, version: number, konto: string): Uint8Array {
    laengePruefen(ss, 32, 'ss');
    return hkdf32(ss, 'aionda-kreis-mitglied-v1', verbinde(uuidBytes(kreisUuid), u32be(version), utf8(konto)));
}

/** Neuer Kreisschlüssel aus dem CSPRNG. */
export function neuerKreisSchluessel(): Uint8Array {
    return crypto.getRandomValues(new Uint8Array(32));
}

// ============================================================================
// AEAD (AES-256-GCM, Ergebnis n ‖ ct ‖ tag)
// ============================================================================

const NONCE = 12;
const TAG = 16;

async function aesSchluessel(schluessel: Uint8Array, zweck: 'encrypt' | 'decrypt'): Promise<Awaited<ReturnType<typeof crypto.subtle.importKey>>> {
    laengePruefen(schluessel, 32, 'AEAD-Schlüssel');
    return crypto.subtle.importKey('raw', alsArrayBufferBytes(schluessel), { name: 'AES-GCM' }, false, [zweck]);
}

/**
 * Versiegeln mit zufälliger Nonce. `festeNonce` gibt es nur für die
 * Testvektoren (dort stehen die einzigen festen Nonces); Produktivcode
 * übergibt sie nie.
 */
export async function versiegeln(
    schluessel: Uint8Array,
    klartext: Uint8Array,
    aad: Uint8Array,
    festeNonce?: Uint8Array
): Promise<Uint8Array> {
    const nonce = festeNonce ?? crypto.getRandomValues(new Uint8Array(NONCE));
    laengePruefen(nonce, NONCE, 'Nonce');
    const ct = await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: alsArrayBufferBytes(nonce), additionalData: alsArrayBufferBytes(aad), tagLength: 128 },
        await aesSchluessel(schluessel, 'encrypt'),
        alsArrayBufferBytes(klartext)
    );
    return verbinde(nonce, new Uint8Array(ct));
}

export async function oeffnen(schluessel: Uint8Array, blob: Uint8Array, aad: Uint8Array): Promise<Uint8Array> {
    if (blob.length < NONCE + TAG) {
        throw new OrdnerKryptoFehler('ENTSCHLUESSELN', 'Blob zu kurz');
    }
    try {
        const klar = await crypto.subtle.decrypt(
            { name: 'AES-GCM', iv: alsArrayBufferBytes(blob.slice(0, NONCE)), additionalData: alsArrayBufferBytes(aad), tagLength: 128 },
            await aesSchluessel(schluessel, 'decrypt'),
            alsArrayBufferBytes(blob.slice(NONCE))
        );
        return new Uint8Array(klar);
    } catch (fehler) {
        if (fehler instanceof OrdnerKryptoFehler) { throw fehler; }
        throw new OrdnerKryptoFehler('ENTSCHLUESSELN', undefined, fehler);
    }
}

// ============================================================================
// 3.4 Blind-Index
// ============================================================================

export function blindIndexNachricht(elternUuid: string | null, name: string): Uint8Array {
    const eltern = elternUuid === null ? utf8('root') : uuidBytes(elternUuid);
    return verbinde(utf8('aionda-ordnerindex-v1'), NULL_BYTE, eltern, NULL_BYTE, normalisiereName(name));
}

export function blindIndex(kIndex: Uint8Array, elternUuid: string | null, name: string): Uint8Array {
    if (!normalisierungVerfuegbar().ok) { throw new Error('Folder name normalization requires Unicode 16; use Node.js 24 or newer'); }
    laengePruefen(kIndex, 32, 'K_idx');
    return hmac(sha256, kIndex, blindIndexNachricht(elternUuid, name));
}

// ============================================================================
// 3.5 Kreisumschläge
// ============================================================================

const UMSCHLAG_LAENGE = 60;
const X25519_LAENGE = 32;
const MLKEM_PK_LAENGE = 1568;
const MLKEM_CT_LAENGE = 1568;

export function aadUmschlagEigentuemer(kreisUuid: string, version: number): Uint8Array {
    return verbinde(utf8('aionda-kreisumschlag-v1'), NULL_BYTE, uuidBytes(kreisUuid), u32be(version), utf8('eigentuemer'));
}

export function aadUmschlagMitglied(kreisUuid: string, version: number, konto: string): Uint8Array {
    return verbinde(
        utf8('aionda-kreisumschlag-v1'), NULL_BYTE, uuidBytes(kreisUuid), u32be(version),
        utf8('mitglied'), NULL_BYTE, utf8(konto)
    );
}

export async function umschlagEigentuemerVerpacken(
    masterKey: Uint8Array, kKreis: Uint8Array, kreisUuid: string, version: number, festeNonce?: Uint8Array
): Promise<Uint8Array> {
    laengePruefen(kKreis, 32, 'K_kreis');
    return versiegeln(kWrapEigentuemer(masterKey, kreisUuid), kKreis, aadUmschlagEigentuemer(kreisUuid, version), festeNonce);
}

export async function umschlagEigentuemerOeffnen(
    masterKey: Uint8Array, umschlag: Uint8Array, kreisUuid: string, version: number
): Promise<Uint8Array> {
    laengePruefen(umschlag, UMSCHLAG_LAENGE, 'Umschlag');
    const k = await oeffnen(kWrapEigentuemer(masterKey, kreisUuid), umschlag, aadUmschlagEigentuemer(kreisUuid, version));
    laengePruefen(k, 32, 'K_kreis');
    return k;
}

/** `SHA-256(pk_x ‖ pk_m)` als Base64 – derselbe Text wie `schluessel_fp`. */
export function schluesselFingerabdruck(pkX: Uint8Array, pkM: Uint8Array): string {
    mlkemPruefen(pkM, MLKEM_PK_LAENGE, 'ML-KEM-Schlüssel');
    laengePruefen(pkX, X25519_LAENGE, 'X25519-Schlüssel');
    return toBase64(sha256(verbinde(pkX, pkM)));
}

function mlkemPruefen(wert: Uint8Array | null | undefined, laenge: number, was: string): asserts wert is Uint8Array {
    if (!wert || wert.length === 0) {
        throw new OrdnerKryptoFehler('MLKEM_FEHLT', `${was} fehlt – ohne ML-KEM wird nichts verpackt (kein Downgrade)`);
    }
    if (wert.length !== laenge) {
        throw new OrdnerKryptoFehler('MLKEM_FEHLT', `${was}: ${wert.length} statt ${laenge} Byte`);
    }
}

export interface MitgliedsUmschlag {
    umschlag: string;
    x25519_ephemeral: string;
    mlkem_ciphertext: string;
    empfaenger_schluessel_fp: string;
}

export type KemFunktion = (pkX: Uint8Array, pkM: Uint8Array) => Promise<HybridEncapsulation>;

/**
 * Mitglieds-Umschlag (3.5, Verpacken auf dem Gerät des Eigentümers).
 * `kem` und `festeNonce` sind nur für die Testvektoren austauschbar.
 */
export async function umschlagMitgliedVerpacken(
    kKreis: Uint8Array,
    kreisUuid: string,
    version: number,
    konto: string,
    pkX: Uint8Array,
    pkM: Uint8Array | null | undefined,
    optionen: { kem?: KemFunktion; festeNonce?: Uint8Array } = {}
): Promise<MitgliedsUmschlag> {
    laengePruefen(kKreis, 32, 'K_kreis');
    mlkemPruefen(pkM, MLKEM_PK_LAENGE, 'ML-KEM-Schlüssel des Mitglieds');
    laengePruefen(pkX, X25519_LAENGE, 'X25519-Schlüssel des Mitglieds');
    const kap = await (optionen.kem ?? hybridEncapsulate)(pkX, pkM);
    mlkemPruefen(kap.mlKemCiphertext, MLKEM_CT_LAENGE, 'ML-KEM-Geheimtext');
    const umschlag = await versiegeln(
        kWrapMitglied(kap.sharedSecret, kreisUuid, version, konto),
        kKreis,
        aadUmschlagMitglied(kreisUuid, version, konto),
        optionen.festeNonce
    );
    return {
        umschlag: toBase64(umschlag),
        x25519_ephemeral: toBase64(kap.x25519Ciphertext),
        mlkem_ciphertext: toBase64(kap.mlKemCiphertext),
        empfaenger_schluessel_fp: schluesselFingerabdruck(pkX, pkM)
    };
}

/** Mitglieds-Umschlag öffnen (Gerät des Mitglieds). */
export async function umschlagMitgliedOeffnen(
    umschlag: Uint8Array,
    x25519Ephemeral: Uint8Array | null | undefined,
    mlkemCiphertext: Uint8Array | null | undefined,
    skX: Uint8Array,
    skM: Uint8Array | null | undefined,
    kreisUuid: string,
    version: number,
    konto: string
): Promise<Uint8Array> {
    laengePruefen(umschlag, UMSCHLAG_LAENGE, 'Umschlag');
    mlkemPruefen(mlkemCiphertext, MLKEM_CT_LAENGE, 'ML-KEM-Geheimtext');
    if (!skM || skM.length === 0) {
        throw new OrdnerKryptoFehler('MLKEM_FEHLT', 'ML-KEM-Privatschlüssel fehlt');
    }
    if (!x25519Ephemeral || x25519Ephemeral.length !== X25519_LAENGE) {
        throw new OrdnerKryptoFehler('UMSCHLAG_FORM', 'X25519-Teil fehlt');
    }
    const ss = await hybridDecapsulate(x25519Ephemeral, mlkemCiphertext, skX, skM);
    const k = await oeffnen(kWrapMitglied(ss, kreisUuid, version, konto), umschlag, aadUmschlagMitglied(kreisUuid, version, konto));
    laengePruefen(k, 32, 'K_kreis');
    return k;
}

// ============================================================================
// 3.6 Definition
// ============================================================================

export type DefinitionsTeil = 'name' | 'felder';

export function aadDefinition(
    teil: DefinitionsTeil, folderUuid: string, kreisUuid: string, version: number, defVersion: number
): Uint8Array {
    return verbinde(
        utf8('aionda-ordnerdef-v1'), NULL_BYTE, utf8(teil), NULL_BYTE,
        uuidBytes(folderUuid), uuidBytes(kreisUuid), u32be(version), u32be(defVersion)
    );
}

export const FELDNAMEN = ['beschreibung', 'hier', 'nicht_hier', 'rolle'] as const;
export type Feldname = typeof FELDNAMEN[number];

export interface OrdnerFelder {
    beschreibung: string;
    hier: string;
    nicht_hier: string;
    rolle: string;
    bewusst_leer: Feldname[];
}

export function leereFelder(): OrdnerFelder {
    return { beschreibung: '', hier: '', nicht_hier: '', rolle: '', bewusst_leer: [] };
}

/** JSON der Felder lesen: fehlende Schlüssel = "", unbekannte überlesen. */
export function felderAusJson(json: string): OrdnerFelder {
    const roh: unknown = JSON.parse(json);
    if (roh === null || typeof roh !== 'object' || Array.isArray(roh)) {
        throw new OrdnerKryptoFehler('ENTSCHLUESSELN', 'Felder sind kein Objekt');
    }
    const obj = roh as Record<string, unknown>;
    const felder = leereFelder();
    for (const name of FELDNAMEN) {
        const wert = obj[name];
        felder[name] = typeof wert === 'string' ? wert : '';
    }
    const bewusst = Array.isArray(obj.bewusst_leer) ? obj.bewusst_leer : [];
    felder.bewusst_leer = FELDNAMEN.filter(n => bewusst.includes(n));
    return felder;
}

export function felderZuJson(felder: OrdnerFelder): string {
    return JSON.stringify({
        f: 1,
        beschreibung: felder.beschreibung,
        hier: felder.hier,
        nicht_hier: felder.nicht_hier,
        rolle: felder.rolle,
        bewusst_leer: FELDNAMEN.filter(n => felder.bewusst_leer.includes(n))
    });
}

export async function nameVerschluesseln(
    kDefinition: Uint8Array, name: string, folderUuid: string, kreisUuid: string, version: number, defVersion: number,
    festeNonce?: Uint8Array
): Promise<string> {
    const blob = await versiegeln(kDefinition, utf8(anzeigeName(name)), aadDefinition('name', folderUuid, kreisUuid, version, defVersion), festeNonce);
    return toBase64(blob);
}

export async function nameEntschluesseln(
    kDefinition: Uint8Array, nameCt: string, folderUuid: string, kreisUuid: string, version: number, defVersion: number
): Promise<string> {
    const klar = await oeffnen(kDefinition, fromBase64(nameCt), aadDefinition('name', folderUuid, kreisUuid, version, defVersion));
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(klar);
}

/**
 * Felder-Blob (3.6). `null` = alle Felder leer und keines bewusst leer –
 * dann wird kein Blob gesendet (`felder_ct = null`). // #e6e1e35f
 */
export async function felderVerschluesseln(
    kDefinition: Uint8Array, felder: OrdnerFelder, folderUuid: string, kreisUuid: string, version: number, defVersion: number,
    festeNonce?: Uint8Array
): Promise<string | null> {
    if (felderSindLeer(felder)) { return null; }
    const blob = await versiegeln(kDefinition, utf8(felderZuJson(felder)), aadDefinition('felder', folderUuid, kreisUuid, version, defVersion), festeNonce);
    return toBase64(blob);
}

/** Alle vier Felder leer (3.6) und keines bewusst leer. */
export function felderSindLeer(felder: OrdnerFelder): boolean {
    return felder.bewusst_leer.length === 0 && FELDNAMEN.every(n => istLeer(felder[n]));
}

/** Zwei Feldstände inhaltlich gleich (Texte exakt, bewusst leer als Menge). */
export function felderGleich(a: OrdnerFelder, b: OrdnerFelder): boolean {
    return FELDNAMEN.every(n => a[n] === b[n] && a.bewusst_leer.includes(n) === b.bewusst_leer.includes(n));
}

export async function felderEntschluesseln(
    kDefinition: Uint8Array, felderCt: string | null, folderUuid: string, kreisUuid: string, version: number, defVersion: number | null
): Promise<OrdnerFelder> {
    if (felderCt === null) {
        return leereFelder();
    }
    if (defVersion === null) {
        throw new OrdnerKryptoFehler('ENTSCHLUESSELN', 'felder_def_version fehlt');
    }
    const klar = await oeffnen(kDefinition, fromBase64(felderCt), aadDefinition('felder', folderUuid, kreisUuid, version, defVersion));
    return felderAusJson(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(klar));
}
