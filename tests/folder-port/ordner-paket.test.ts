/**
 * Paket aus der Pflicht des Servers (ordner-v2.md 7.10, 7.11) mit ECHTER
 * Kryptografie: jeder gebaute Eintrag wird wie von seinem Leser geöffnet.
 * Und: es entsteht nie ein Eintrag, der nicht in `fehlt` steht (Leck). // #29724d75
 */
import { describe, expect, it } from 'vitest';

import { fromBase64, toBase64 } from '../../src/crypto/encoding.js';
import { entschluessleOrdnerbaum, type Ordnerbaum } from '../../src/folders/ordner-baum.js';
import {
    blindIndex, felderEntschluesseln, kDef, kIdx, nameEntschluesseln, umschlagEigentuemerOeffnen, umschlagMitgliedOeffnen
} from '../../src/folders/ordner-krypto.js';
import { PaketAbgebrochen, PaketFehler, bauePaketAusPflicht, inhaltAusBaum, type PaketQuellenS3 } from '../../src/folders/ordner-paket.js';
import type { PflichtEintrag } from '../../src/folders/ordner-schreiben.js';

import {
    FREIGABEKREIS, K_PRIVAT, MASTER, PETER, PETER_MLKEM, PETER_X_PK, PETER_X_SK, PRIVATKREIS, U, antwort, felder, quelle
} from './ordner-fixtures';

async function baum(): Promise<Ordnerbaum> {
    return entschluessleOrdnerbaum(await antwort([
        { uuid: U.personal, name: 'Personal Ä', felder: felder({ beschreibung: 'Akten', bewusst_leer: ['nicht_hier'] }) },
        { uuid: U.bewerbungen, name: 'Bewerbungen', parent: U.personal, zustand: 'geloescht' },
        { uuid: U.rechnungen, name: 'Rechnungen' }
    ]), quelle());
}

function quellen(b: Ordnerbaum, extra: Partial<PaketQuellenS3> = {}): PaketQuellenS3 {
    return {
        baum: b,
        masterKey: async () => MASTER,
        inhalt: (f) => inhaltAusBaum(b, f),
        elternNachher: (f) => (f === U.personal ? U.rechnungen : b.ordner.find(o => o.uuid === f)?.roh.parent_uuid ?? null),
        empfaengerSchluessel: async () => ({ x25519_public_key: toBase64(PETER_X_PK), mlkem_public_key: toBase64(PETER_MLKEM.publicKey) }),
        ...extra
    };
}

/** Kreiswechsel in einen NEUEN Kreis (Version 2): Eigentümer + Peter, Definition des Ordners, Index des Kindes. */
const PFLICHT: PflichtEintrag[] = [
    { art: 'umschlag', kreis_uuid: FREIGABEKREIS, schluessel_version: 2, empfaenger: 'aionda.max3', rolle: 'eigentuemer' },
    { art: 'umschlag', kreis_uuid: FREIGABEKREIS, schluessel_version: 2, empfaenger: PETER.name, rolle: 'mitglied' },
    { art: 'definition', folder_uuid: U.personal, kreis_uuid: FREIGABEKREIS, schluessel_version: 2 },
    { art: 'index', folder_uuid: U.personal, eltern_kreis_uuid: PRIVATKREIS, schluessel_version: 1 },
    { art: 'definition', folder_uuid: U.bewerbungen, kreis_uuid: FREIGABEKREIS, schluessel_version: 2 },
    { art: 'index', folder_uuid: U.bewerbungen, eltern_kreis_uuid: FREIGABEKREIS, schluessel_version: 2 }
];

describe('bauePaketAusPflicht', () => {
    it('baut genau die Pflicht – Umschläge, Definitionen, Indizes, je einmal, nichts darüber hinaus', async () => {
        const p = await bauePaketAusPflicht(PFLICHT, quellen(await baum()));
        expect(p.umschlaege).toHaveLength(2);
        expect(p.definitionen).toHaveLength(2);
        expect(p.indizes).toHaveLength(2);
        expect(Object.keys(p).sort()).toEqual(['definitionen', 'indizes', 'umschlaege']);
    });

    it('jeder Eintrag öffnet sich beim Leser: Eigentümer per Master-Key, Peter per eigenem Schlüssel, derselbe neue Kreisschlüssel', async () => {
        const b = await baum();
        const p = await bauePaketAusPflicht(PFLICHT, quellen(b));
        const [eig, mit] = p.umschlaege as Array<Record<string, string>>;
        const kEig = await umschlagEigentuemerOeffnen(MASTER, fromBase64(eig.umschlag), FREIGABEKREIS, 2);
        const kMit = await umschlagMitgliedOeffnen(fromBase64(mit.umschlag), fromBase64(mit.x25519_ephemeral), fromBase64(mit.mlkem_ciphertext),
            PETER_X_SK, PETER_MLKEM.secretKey, FREIGABEKREIS, 2, PETER.name);
        expect(toBase64(kMit)).toBe(toBase64(kEig));
        expect(mit.empfaenger_schluessel_fp).toBeTruthy();

        const [dPersonal, dBew] = p.definitionen as Array<Record<string, unknown>>;
        const kd = kDef(kEig, FREIGABEKREIS, 2);
        // def_version = gespeicherte + 1
        expect(dPersonal.def_version).toBe(2);
        expect(await nameEntschluesseln(kd, String(dPersonal.name_ct), U.personal, FREIGABEKREIS, 2, 2)).toBe('Personal Ä');
        expect(await felderEntschluesseln(kd, String(dPersonal.felder_ct), U.personal, FREIGABEKREIS, 2, 2))
            .toEqual(felder({ beschreibung: 'Akten', bewusst_leer: ['nicht_hier'] }));
        // ohne gespeicherte Felder: felder_ct null
        expect(dBew.felder_ct).toBeNull();
        expect(await nameEntschluesseln(kd, String(dBew.name_ct), U.bewerbungen, FREIGABEKREIS, 2, 2)).toBe('Bewerbungen');

        const [iPersonal, iBew] = p.indizes as Array<Record<string, unknown>>;
        // Index des verschobenen Ordners im ZIEL (Elternordner nachher) mit dem Privatkreis
        expect(iPersonal.name_index).toBe(toBase64(blindIndex(kIdx(K_PRIVAT, PRIVATKREIS, 1), U.rechnungen, 'Personal Ä')));
        // Index des Kindes mit dem NEUEN Kreis seines Elternordners
        expect(iBew.name_index).toBe(toBase64(blindIndex(kIdx(kEig, FREIGABEKREIS, 2), U.personal, 'Bewerbungen')));
    });

    it('eine Pflicht, die diese Stelle nicht baut (neuer Kreis), wirft statt still zu fehlen', async () => {
        await expect(bauePaketAusPflicht([{ art: 'kreis', kreis_uuid: FREIGABEKREIS }], quellen(await baum())))
            .rejects.toMatchObject({ grund: 'unbekannte_pflicht' });
    });

    it('Name nicht lesbar: PaketFehler, nichts gebaut', async () => {
        const b = await baum();
        await expect(bauePaketAusPflicht(PFLICHT, quellen(b, { inhalt: () => null }))).rejects.toBeInstanceOf(PaketFehler);
    });

    it('Abbrechen vor dem Senden: PaketAbgebrochen, Fortschritt gemeldet', async () => {
        const ctl = new AbortController();
        const gemeldet: number[] = [];
        const q = quellen(await baum(), { signal: ctl.signal, fortschritt: (f) => { gemeldet.push(f); if (f === 2) { ctl.abort(); } } });
        await expect(bauePaketAusPflicht(PFLICHT, q)).rejects.toBeInstanceOf(PaketAbgebrochen);
        expect(gemeldet).toEqual([1, 2]);
    });

    it('ohne Master-Key wird nichts gebaut', async () => {
        await expect(bauePaketAusPflicht(PFLICHT, quellen(await baum(), { masterKey: async () => null }))).rejects.toMatchObject({ grund: 'master_key_fehlt' });
    });

    it('Felder gespeichert aber nicht lesbar: kein Inhalt (sonst ginge eine unvollständige Definition hinaus)', async () => {
        const b = await baum();
        const o = b.ordner.find(x => x.uuid === U.personal)!;
        o.definition = { ...o.definition!, felder: null };
        expect(inhaltAusBaum(b, U.personal)).toBeNull();
        expect(inhaltAusBaum(b, U.rechnungen)).toMatchObject({ name: 'Rechnungen', felder: null, defVersion: 1 });
    });
});
