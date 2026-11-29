/**
 * Ordner v2 – Krypto-Kern gegen ALLE Testvektoren aus
 * `docs/api/testvektoren/ordner-v1.json` (ordner-v2.md 3.7). // #772157c2
 *
 * Vertragsvektoren aus dem Serverrepo, Stand 29.11.2026; als Fixture mitgeliefert. Jede Kategorie sichert vorab zu, dass sie Fälle
 * hat – ein leerer Abschnitt wäre sonst grün aus dem falschen Grund.
 */
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

import { createPrivateKey, createPublicKey, diffieHellman, webcrypto as crypto } from 'node:crypto';
const privateKey=(raw:Uint8Array)=>createPrivateKey({key:Buffer.concat([Buffer.from('302e020100300506032b656e04220420','hex'),Buffer.from(raw)]),format:'der',type:'pkcs8'});
const x25519={getPublicKey:(raw:Uint8Array)=>new Uint8Array(createPublicKey(privateKey(raw)).export({format:'der',type:'spki'}).subarray(-32)),getSharedSecret:(sk:Uint8Array,pk:Uint8Array)=>new Uint8Array(diffieHellman({privateKey:privateKey(sk),publicKey:createPublicKey({key:Buffer.concat([Buffer.from('302a300506032b656e032100','hex'),Buffer.from(pk)]),format:'der',type:'spki'})}))};
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha256.js';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { describe, expect, it } from 'vitest';

import { fromBase64, toBase64 } from '../src/crypto/encoding';
import { NORMALISIERUNG_SELBSTTEST, UNICODE_MINDESTENS } from '../src/folders/normalisierung-faelle';
import {
    OrdnerKryptoFehler,
    aadDefinition,
    aadUmschlagEigentuemer,
    aadUmschlagMitglied,
    blindIndex,
    blindIndexNachricht,
    bytesZuHex,
    felderAusJson,
    felderEntschluesseln,
    hexZuBytes,
    istLeer,
    kDef,
    kIdx,
    kWrapEigentuemer,
    kWrapMitglied,
    anzeigeName,
    nameEntschluesseln,
    normalisiereName,
    normalisierungSelbsttest,
    oeffnen,
    schluesselFingerabdruck,
    umschlagEigentuemerOeffnen,
    umschlagEigentuemerVerpacken,
    umschlagMitgliedOeffnen,
    umschlagMitgliedVerpacken,
    versiegeln
} from '../src/folders/ordner-krypto';

type Fall = Record<string, unknown>;
interface Vektoren {
    unicode_mindestens: string;
    normalisierung: Fall[];
    paare: Fall[];
    leer: Fall[];
    hkdf: Fall[];
    blind_index: Fall[];
    umschlaege: Fall[];
    kem: Fall[];
    definitionen: Fall[];
    negativ: Fall[];
}

const V = JSON.parse(readFileSync(resolve(__dirname, 'fixtures/ordner-v1.json'), 'utf-8')) as Vektoren;
const s = (f: Fall, k: string): string => f[k] as string;
const n = (f: Fall, k: string): number => f[k] as number;
const text = (hex: string): string => new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(hexZuBytes(hex));
const hex = bytesZuHex;

describe('Testvektoren: Vollständigkeit', () => {
    it('jede Kategorie hat Fälle (Nenner)', () => {
        expect(V.normalisierung.length).toBe(74);
        expect(V.paare.length).toBe(27);
        expect(V.leer.length).toBe(10);
        expect(V.hkdf.length).toBe(6);
        expect(V.blind_index.length).toBe(6);
        expect(V.umschlaege.length).toBe(1);
        expect(V.kem.length).toBe(1);
        expect(V.definitionen.length).toBe(4);
        expect(V.negativ.length).toBe(6);
    });

    it('eingebettete Selbsttest-Fälle gleichen der Datei', () => {
        expect(UNICODE_MINDESTENS).toBe(V.unicode_mindestens);
        expect(NORMALISIERUNG_SELBSTTEST).toEqual(V.normalisierung.map(f => [s(f, 'eingabe_hex'), f.normalisiert_hex as string | null]));
    });
});

describe('3.3 Normalisierung', () => {
    it.each(V.normalisierung.map(f => [s(f, 'beschreibung'), f] as const))('%s', (_b, f) => {
        const eingabe = text(s(f, 'eingabe_hex'));
        expect(s(f, 'eingabe_hex')).toBe(hex(new TextEncoder().encode(eingabe)));
        const anzeige = hex(new TextEncoder().encode(anzeigeName(eingabe)));
        // Die Datei schreibt eine leere Anzeige als null.
        expect(anzeige === '' ? null : anzeige).toBe(f.anzeige_hex);
        if (f.fehler === 'NAME_LEER') {
            expect(f.normalisiert_hex).toBeNull();
            expect(() => normalisiereName(eingabe)).toThrow(OrdnerKryptoFehler);
            try { normalisiereName(eingabe); } catch (e) { expect((e as OrdnerKryptoFehler).code).toBe('NAME_LEER'); }
        } else {
            expect(f.fehler).toBeNull();
            expect(hex(normalisiereName(eingabe))).toBe(s(f, 'normalisiert_hex'));
        }
    });

    it.each(V.paare.map((f, i) => [i, f] as const))('Paar %i', (_i, f) => {
        const a = hex(normalisiereName(text(s(f, 'a_hex'))));
        const b = hex(normalisiereName(text(s(f, 'b_hex'))));
        expect(a === b).toBe(f.gleich);
    });

    it.each(V.leer.map(f => [s(f, 'beschreibung'), f] as const))('leer: %s', (_b, f) => {
        expect(istLeer(text(s(f, 'text_hex')))).toBe(f.leer);
    });

    it('Selbsttest dieser Laufzeit besteht alle Fälle', () => {
        expect(normalisierungSelbsttest()).toEqual({ ok: true, faelle: 74, abweichend: 0 });
    });

    it('Selbsttest fällt, wenn die Normalisierung abweicht (z. B. ohne erstes lower)', () => {
        const ohneErstesLower = (name: string): Uint8Array => {
            let t = name.normalize('NFKC').trim();
            if (t === '') { throw new OrdnerKryptoFehler('NAME_LEER'); }
            t = t.toUpperCase().toLowerCase();
            return new TextEncoder().encode(t.normalize('NFKC').trim());
        };
        const r = normalisierungSelbsttest(undefined, ohneErstesLower);
        expect(r.ok).toBe(false);
        expect(r.abweichend).toBeGreaterThan(0);
    });

    it('Selbsttest ohne Fälle ist kein Erfolg', () => {
        expect(normalisierungSelbsttest([]).ok).toBe(false);
    });
});

describe('3.2 HKDF', () => {
    it.each(V.hkdf.map(f => [s(f, 'art'), f] as const))('%s', (art, f) => {
        const ikm = hexZuBytes(s(f, 'ikm_hex'));
        const kreis = s(f, 'kreis_uuid');
        let okm: Uint8Array;
        switch (art) {
            case 'K_def': okm = kDef(ikm, kreis, n(f, 'schluessel_version')); break;
            case 'K_idx': okm = kIdx(ikm, kreis, n(f, 'schluessel_version')); break;
            case 'K_wrap_eig': okm = kWrapEigentuemer(ikm, kreis); break;
            case 'K_wrap_mit': okm = kWrapMitglied(ikm, kreis, n(f, 'schluessel_version'), s(f, 'konto_kennung')); break;
            default: throw new Error(`unbekannte Art ${art}`);
        }
        expect(hex(okm)).toBe(s(f, 'okm_hex'));
    });
});

describe('3.4 Blind-Index', () => {
    it.each(V.blind_index.map(f => [s(f, 'beschreibung'), f] as const))('%s', (_b, f) => {
        const name = text(s(f, 'name_hex'));
        const elternUuid = f.eltern_uuid as string | null;
        expect(hex(normalisiereName(name))).toBe(s(f, 'normalisiert_hex'));
        expect(hex(blindIndexNachricht(elternUuid, name))).toBe(s(f, 'nachricht_hex'));
        const kIndex = hexZuBytes(s(f, 'k_idx_hex'));
        expect(hex(blindIndex(kIndex, elternUuid, name))).toBe(s(f, 'index_hex'));
    });
});

describe('3.5 Eigentümer-Umschlag', () => {
    it.each(V.umschlaege.map(f => [s(f, 'kreis_uuid'), f] as const))('%s', async (_k, f) => {
        const master = hexZuBytes(s(f, 'master_key_hex'));
        const kreis = s(f, 'kreis_uuid');
        const v = n(f, 'schluessel_version');
        expect(hex(kWrapEigentuemer(master, kreis))).toBe(s(f, 'k_wrap_hex'));
        expect(hex(aadUmschlagEigentuemer(kreis, v))).toBe(s(f, 'aad_hex'));
        const umschlag = await umschlagEigentuemerVerpacken(master, hexZuBytes(s(f, 'k_kreis_hex')), kreis, v, hexZuBytes(s(f, 'nonce_hex')));
        expect(hex(umschlag)).toBe(s(f, 'umschlag_hex'));
        expect(umschlag.length).toBe(60);
        const kKreis = await umschlagEigentuemerOeffnen(master, hexZuBytes(s(f, 'umschlag_hex')), kreis, v);
        expect(hex(kKreis)).toBe(s(f, 'k_kreis_hex'));
    });

    it('zufällige Nonce: zwei Umschläge verschieden, beide öffnen', async () => {
        const f = V.umschlaege[0];
        const master = hexZuBytes(s(f, 'master_key_hex'));
        const k = hexZuBytes(s(f, 'k_kreis_hex'));
        const a = await umschlagEigentuemerVerpacken(master, k, s(f, 'kreis_uuid'), 1);
        const b = await umschlagEigentuemerVerpacken(master, k, s(f, 'kreis_uuid'), 1);
        expect(hex(a)).not.toBe(hex(b));
        expect(hex(await umschlagEigentuemerOeffnen(master, b, s(f, 'kreis_uuid'), 1))).toBe(hex(k));
    });
});

describe('3.5 Mitglieds-Umschlag (Hybrid-KEM)', () => {
    const f = V.kem[0];
    const e = f.empfaenger as Fall;
    const kreis = s(f, 'kreis_uuid');
    const v = n(f, 'schluessel_version');
    const konto = s(f, 'konto_kennung');
    const mlkem = ml_kem1024.keygen(hexZuBytes(s(e, 'mlkem_seed_hex')));

    it('Empfängerschlüssel aus dem Seed und Fingerabdruck (Base64)', () => {
        expect(hex(mlkem.publicKey)).toBe(s(e, 'mlkem_pk_hex'));
        expect(hex(x25519.getPublicKey(hexZuBytes(s(e, 'x25519_sk_hex'))))).toBe(s(e, 'x25519_pk_hex'));
        const fp = schluesselFingerabdruck(hexZuBytes(s(e, 'x25519_pk_hex')), mlkem.publicKey);
        expect(hex(fromBase64(fp))).toBe(s(e, 'schluessel_fp_hex'));
        expect(fp).toBe(toBase64(hexZuBytes(s(e, 'schluessel_fp_hex'))));
    });

    it('Öffnen (wie das Gerät des Mitglieds) ergibt K_kreis', async () => {
        expect(hex(kWrapMitglied(hexZuBytes(s(f, 'ss_hex')), kreis, v, konto))).toBe(s(f, 'k_wrap_hex'));
        expect(hex(aadUmschlagMitglied(kreis, v, konto))).toBe(s(f, 'aad_hex'));
        const k = await umschlagMitgliedOeffnen(
            hexZuBytes(s(f, 'umschlag_hex')),
            hexZuBytes(s(f, 'x25519_ephemeral_hex')),
            hexZuBytes(s(f, 'mlkem_ciphertext_hex')),
            hexZuBytes(s(e, 'x25519_sk_hex')),
            mlkem.secretKey,
            kreis, v, konto
        );
        expect(hex(k)).toBe(s(f, 'k_kreis_hex'));
    });

    it('Verpacken mit fester Zufallszahl ergibt genau den Vektor', async () => {
        const kem = async (pkX: Uint8Array, pkM: Uint8Array) => {
            const ephSk = hexZuBytes(s(f, 'ephemer_x25519_sk_hex'));
            const X = x25519.getSharedSecret(ephSk, pkX);
            expect(hex(X)).toBe(s(f, 'x25519_shared_hex'));
            const { cipherText, sharedSecret } = ml_kem1024.encapsulate(pkM, hexZuBytes(s(f, 'mlkem_m_hex')));
            expect(hex(sharedSecret)).toBe(s(f, 'mlkem_shared_hex'));
            const kombi = new Uint8Array(64);
            kombi.set(X, 0);
            kombi.set(sharedSecret, 32);
            const ss = hkdf(sha256, kombi, undefined, new TextEncoder().encode('trashmail-hybrid-kem-v1'), 32);
            expect(hex(ss)).toBe(s(f, 'ss_hex'));
            return { x25519Ciphertext: x25519.getPublicKey(ephSk), mlKemCiphertext: cipherText, sharedSecret: ss };
        };
        const u = await umschlagMitgliedVerpacken(
            hexZuBytes(s(f, 'k_kreis_hex')), kreis, v, konto,
            hexZuBytes(s(e, 'x25519_pk_hex')), mlkem.publicKey,
            { kem, festeNonce: hexZuBytes(s(f, 'nonce_hex')) }
        );
        expect(hex(fromBase64(u.umschlag))).toBe(s(f, 'umschlag_hex'));
        expect(hex(fromBase64(u.x25519_ephemeral))).toBe(s(f, 'x25519_ephemeral_hex'));
        expect(hex(fromBase64(u.mlkem_ciphertext))).toBe(s(f, 'mlkem_ciphertext_hex'));
        expect(hex(fromBase64(u.empfaenger_schluessel_fp))).toBe(s(e, 'schluessel_fp_hex'));
    });

    it('Rundlauf mit echtem Hybrid-KEM (zufällig)', async () => {
        const k = crypto.getRandomValues(new Uint8Array(32));
        const u = await umschlagMitgliedVerpacken(k, kreis, v, konto, hexZuBytes(s(e, 'x25519_pk_hex')), mlkem.publicKey);
        expect(fromBase64(u.umschlag).length).toBe(60);
        expect(fromBase64(u.mlkem_ciphertext).length).toBe(1568);
        const zurueck = await umschlagMitgliedOeffnen(
            fromBase64(u.umschlag), fromBase64(u.x25519_ephemeral), fromBase64(u.mlkem_ciphertext),
            hexZuBytes(s(e, 'x25519_sk_hex')), mlkem.secretKey, kreis, v, konto
        );
        expect(hex(zurueck)).toBe(hex(k));
    });

    it('kein Downgrade: ohne ML-KEM-Schlüssel wird nicht verpackt (MLKEM_FEHLT)', async () => {
        const k = new Uint8Array(32);
        for (const pkM of [null, undefined, new Uint8Array(0), new Uint8Array(32)]) {
            await expect(umschlagMitgliedVerpacken(k, kreis, v, konto, hexZuBytes(s(e, 'x25519_pk_hex')), pkM))
                .rejects.toMatchObject({ code: 'MLKEM_FEHLT' });
        }
    });

    it('kein Downgrade: ohne ML-KEM-Geheimtext oder -Privatschlüssel wird nicht geöffnet', async () => {
        const args = [hexZuBytes(s(f, 'umschlag_hex')), hexZuBytes(s(f, 'x25519_ephemeral_hex'))] as const;
        await expect(umschlagMitgliedOeffnen(args[0], args[1], null, hexZuBytes(s(e, 'x25519_sk_hex')), mlkem.secretKey, kreis, v, konto))
            .rejects.toMatchObject({ code: 'MLKEM_FEHLT' });
        await expect(umschlagMitgliedOeffnen(args[0], args[1], hexZuBytes(s(f, 'mlkem_ciphertext_hex')), hexZuBytes(s(e, 'x25519_sk_hex')), null, kreis, v, konto))
            .rejects.toMatchObject({ code: 'MLKEM_FEHLT' });
    });

    it('falsches Konto öffnet nicht', async () => {
        await expect(umschlagMitgliedOeffnen(
            hexZuBytes(s(f, 'umschlag_hex')), hexZuBytes(s(f, 'x25519_ephemeral_hex')), hexZuBytes(s(f, 'mlkem_ciphertext_hex')),
            hexZuBytes(s(e, 'x25519_sk_hex')), mlkem.secretKey, kreis, v, 'aionda.peter'
        )).rejects.toMatchObject({ code: 'ENTSCHLUESSELN' });
    });
});

describe('3.6 Definitionen', () => {
    it.each(V.definitionen.map(f => [`${s(f, 'teil')} ${s(f, 'folder_uuid')}`, f] as const))('%s', async (_b, f) => {
        const teil = s(f, 'teil') as 'name' | 'felder';
        const folder = s(f, 'folder_uuid');
        const kreis = s(f, 'kreis_uuid');
        const v = n(f, 'schluessel_version');
        const dv = n(f, 'def_version');
        const quelle = V.hkdf.find(h => h.art === 'K_def' && h.kreis_uuid === kreis && h.schluessel_version === v);
        expect(quelle, 'K_def-Quelle in hkdf').toBeDefined();
        expect(hex(kDef(hexZuBytes(s(quelle as Fall, 'ikm_hex')), kreis, v))).toBe(s(f, 'k_def_hex'));
        expect(hex(aadDefinition(teil, folder, kreis, v, dv))).toBe(s(f, 'aad_hex'));
        const kd = hexZuBytes(s(f, 'k_def_hex'));
        const blob = await versiegeln(kd, hexZuBytes(s(f, 'klartext_hex')), aadDefinition(teil, folder, kreis, v, dv), hexZuBytes(s(f, 'nonce_hex')));
        expect(hex(blob)).toBe(s(f, 'blob_hex'));
        const b64 = toBase64(hexZuBytes(s(f, 'blob_hex')));
        if (teil === 'name') {
            expect(await nameEntschluesseln(kd, b64, folder, kreis, v, dv)).toBe(text(s(f, 'klartext_hex')));
        } else {
            const felder = await felderEntschluesseln(kd, b64, folder, kreis, v, dv);
            expect(felder).toEqual(felderAusJson(text(s(f, 'klartext_hex'))));
        }
    });

    it('felder_ct = null heißt alle Felder leer, keines bewusst leer', async () => {
        expect(await felderEntschluesseln(new Uint8Array(32), null, 'x', 'y', 1, null))
            .toEqual({ beschreibung: '', hier: '', nicht_hier: '', rolle: '', bewusst_leer: [] });
    });

    it('fehlende Schlüssel gelten als "", unbekannte werden überlesen', () => {
        expect(felderAusJson('{"f":1,"hier":"Rechnungen","neu":"x","bewusst_leer":["rolle","quatsch"]}'))
            .toEqual({ beschreibung: '', hier: 'Rechnungen', nicht_hier: '', rolle: '', bewusst_leer: ['rolle'] });
    });
});

describe('Negativfälle müssen scheitern', () => {
    it.each(V.negativ.map(f => [s(f, 'beschreibung'), f] as const))('%s', async (_b, f) => {
        await expect(oeffnen(hexZuBytes(s(f, 'schluessel_hex')), hexZuBytes(s(f, 'blob_hex')), hexZuBytes(s(f, 'aad_hex'))))
            .rejects.toMatchObject({ code: 'ENTSCHLUESSELN' });
    });
});
