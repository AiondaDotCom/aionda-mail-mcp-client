import { describe, expect, it } from 'vitest';

import { toBase64 } from '../../src/crypto/encoding.js';
import { entschluessleOrdnerbaum } from '../../src/folders/ordner-baum.js';
import { neuerKreisSchluessel, umschlagEigentuemerVerpacken } from '../../src/folders/ordner-krypto.js';
import { inhaltAusBaum } from '../../src/folders/ordner-paket.js';
import { oeffneWiederherstellbar } from '../../src/folders/ordner-wiederherstellbar.js';
import type { WiederherstellbarOrdner } from '../../src/folders/ordner-wiederherstellen.js';

import { antwort, felder, K_PRIVAT, MASTER, PRIVATKREIS, quelle, U } from './ordner-fixtures';

async function nachRotation() {
    const texte = felder({ beschreibung: 'Vor Rotation gespeichert', hier: 'Nachweise', nicht_hier: 'Personalakten' });
    const roh = await antwort([{ uuid: U.geloescht, name: 'Älterer Ordner', zustand: 'geloescht', felder: texte }]);
    const kreis = roh.kreise[0];
    kreis.historische_umschlaege = [kreis.umschlag!];
    const neu = neuerKreisSchluessel();
    kreis.schluessel_version = 2;
    kreis.umschlag = { ...kreis.umschlag!, schluessel_version: 2, umschlag: toBase64(await umschlagEigentuemerVerpacken(MASTER, neu, PRIVATKREIS, 2)) };
    return { roh, texte, neu };
}

describe('Historische Eigentümerumschläge nach Rotation', () => {
    it('frischer Leser öffnet alte Felder, Schreiben behält den aktuellen Schlüssel', async () => {
        const { roh, texte, neu } = await nachRotation();
        const b = await entschluessleOrdnerbaum(roh, quelle());
        expect(b.ordner[0].definition?.felder).toEqual(texte);
        expect(inhaltAusBaum(b, U.geloescht)?.felder).toEqual(texte);
        expect(b.kreisSchluessel.get(PRIVATKREIS)).toEqual({ version: 2, k: neu });
        expect(b.historischeKreisSchluessel?.get(`${PRIVATKREIS}:1`)).toEqual({ version: 1, k: K_PRIVAT });
        const o: WiederherstellbarOrdner = {
            uuid: U.geloescht, parentUuid: null, legacyName: roh.ordner[0].legacy_encrypted_name,
            definition: roh.ordner[0].definition!, defVersion: 1, structVersion: 1,
            wurzel: true, bytes: 0, emails: 0, vernichtungAb: '2026-12-13', freigabenRuhend: []
        };
        expect((await oeffneWiederherstellbar(o, b, quelle().legacyName)).inhalt?.felder).toEqual(texte);
    });

    it('fehlender oder ungültiger alter Umschlag lässt gespeicherte Felder gesperrt', async () => {
        const { roh } = await nachRotation();
        for (const kaputt of [[], [{ ...roh.kreise[0].historische_umschlaege![0], umschlag: toBase64(new Uint8Array(64)) }]]) {
            roh.kreise[0].historische_umschlaege = kaputt;
            const b = await entschluessleOrdnerbaum(roh, quelle());
            expect(b.ordner[0].definition?.felder).toBeNull();
            expect(inhaltAusBaum(b, U.geloescht)).toBeNull();
            expect(b.kreisSchluessel.get(PRIVATKREIS)?.version).toBe(2);
        }
    });
});
