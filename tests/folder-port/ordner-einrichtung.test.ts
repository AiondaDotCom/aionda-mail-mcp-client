/**
 * Ordner v2 – Einrichtung im Hintergrund gegen gemockte `/e`-Antworten im
 * Format von ordner-v2.md 12.1/12.2. Das gebaute Paket wird mit echter
 * Kryptografie zurückgeöffnet: Umschläge, Definitionen und Indizes müssen
 * zu den Aufgaben passen. // #772157c2
 */
import { afterEach, describe, expect, it, vi } from 'vitest';

import { fromBase64, toBase64 } from '../../src/crypto/encoding.js';
import { entschluessleOrdnerbaum } from '../../src/folders/ordner-baum.js';
import {
    EinrichtungsFehler,
    bauePaket,
    richteEin,
    type EinrichtungsAbhaengigkeiten,
    type OffeneArbeit
} from '../../src/folders/ordner-einrichtung.js';
import {
    blindIndex,
    felderEntschluesseln,
    kDef,
    kIdx,
    nameEntschluesseln,
    schluesselFingerabdruck,
    setzeSelbsttestFuerTests,
    umschlagEigentuemerOeffnen,
    umschlagMitgliedOeffnen
} from '../../src/folders/ordner-krypto.js';

import { MASTER, MAX, PETER, PETER_MLKEM, PETER_X_PK, PETER_X_SK, U, antwort, felder, quelle } from './ordner-fixtures';

const PERSONAL = U.personal;
const BEWERBUNGEN = U.bewerbungen;
const FP_PETER = schluesselFingerabdruck(PETER_X_PK, PETER_MLKEM.publicKey);

/** Wie 12.1: Personal (an Peter freigegeben, Bestand) mit Unterordner Bewerbungen. */
function arbeitVorher(): OffeneArbeit {
    return {
        aufgaben: [
            { aufgabe: 'privatkreis_fehlt', schluessel_version: 1 },
            { aufgabe: 'kreis_fehlt', wurzel_folder_uuid: PERSONAL, schluessel_version: 1 },
            { aufgabe: 'definition_fehlt', folder_uuid: PERSONAL, kreis_uuid: null, ist_privatkreis: false, wurzel_folder_uuid: PERSONAL, schluessel_version: 1, def_version: 1 },
            { aufgabe: 'definition_fehlt', folder_uuid: BEWERBUNGEN, kreis_uuid: null, ist_privatkreis: true, wurzel_folder_uuid: null, schluessel_version: 1, def_version: 1 },
            { aufgabe: 'index_fehlt', folder_uuid: PERSONAL, eltern_kreis_uuid: null, eltern_ist_privatkreis: true, eltern_wurzel_folder_uuid: null, schluessel_version: 1, parent_uuid: null },
            { aufgabe: 'index_fehlt', folder_uuid: BEWERBUNGEN, eltern_kreis_uuid: null, eltern_ist_privatkreis: false, eltern_wurzel_folder_uuid: PERSONAL, schluessel_version: 1, parent_uuid: PERSONAL },
            { aufgabe: 'vererbung_bestaetigen', folder_uuid: PERSONAL, kreis_uuid: null,
              vorschau: [{ folder_uuid: BEWERBUNGEN, empfaenger: PETER.name, anzeigename: PETER.anzeigename, stufe: 'readonly' }],
              vorschau_stand: '9b1f0c'.padEnd(64, '0') },
            { aufgabe: 'legacy_name', folder_uuid: PERSONAL, ab_paket: 'P7' }
        ],
        kreise: [
            { kreis_uuid: null, ist_privatkreis: true, wurzel_folder_uuid: null, eingerichtet: false, schluessel_version: 1, vererbung_bestaetigt: false,
              mitglieder: [{ name: MAX.name, anzeigename: MAX.anzeigename, rolle: 'eigentuemer', schluessel_fp: null }] },
            { kreis_uuid: null, ist_privatkreis: false, wurzel_folder_uuid: PERSONAL, eingerichtet: false, schluessel_version: 1, vererbung_bestaetigt: false,
              mitglieder: [{ name: MAX.name, anzeigename: MAX.anzeigename, rolle: 'eigentuemer', schluessel_fp: null },
                           { name: PETER.name, anzeigename: PETER.anzeigename, rolle: 'mitglied', schluessel_fp: FP_PETER }] }
        ],
        anzahl: 7,
        anzahl_spaeter: 1
    };
}

/** Nach Zustimmung: Bewerbungen liegt im Kreis von Personal. */
function arbeitNachZustimmung(): OffeneArbeit {
    const a = arbeitVorher();
    a.aufgaben = a.aufgaben.filter(x => x.aufgabe !== 'vererbung_bestaetigen');
    const d = a.aufgaben.find(x => x.aufgabe === 'definition_fehlt' && x.folder_uuid === BEWERBUNGEN)!;
    d.ist_privatkreis = false;
    d.wurzel_folder_uuid = PERSONAL;
    return a;
}

let zaehler = 0;
const uuids = ['6b0f5f0e-6a43-4c1e-9b3e-0d1f2a3b4c5d', 'a3c8e2d4-1f5b-4a6c-8d7e-9f0a1b2c3d4e', '5d0c7a0e-2b1f-4c3e-9a8d-7e6f5a4b3c2d', '5d0c7a0e-2b1f-4c3e-9a8d-7e6f5a4b3c2e'];

async function abhaengigkeiten(anfrage: EinrichtungsAbhaengigkeiten['anfrage'], zustimmen = false, namen?: Map<string, string>): Promise<EinrichtungsAbhaengigkeiten> {
    zaehler = 0;
    const baum = await entschluessleOrdnerbaum(await antwort([], []), quelle());
    return {
        baum,
        quelle: quelle(),
        namen: namen ?? new Map([[PERSONAL, 'Personal'], [BEWERBUNGEN, 'Bewerbungen']]),
        empfaengerSchluessel: async (name) => {
            expect(name).toBe(PETER.name);
            return { x25519_public_key: toBase64(PETER_X_PK), mlkem_public_key: toBase64(PETER_MLKEM.publicKey) };
        },
        anfrage,
        bestaetigeVererbung: vi.fn(async () => zustimmen),
        neueUuid: () => uuids[zaehler++]
    };
}

afterEach(() => setzeSelbsttestFuerTests(null));

describe('Paket bauen (6.3) – mit echter Kryptografie zurückgeöffnet', () => {
    it('Kreise, Umschläge, Definitionen und Indizes passen zu den Aufgaben', async () => {
        const deps = await abhaengigkeiten(vi.fn());
        const { paket, namensdoppel } = await bauePaket(arbeitVorher(), deps);
        expect(namensdoppel).toEqual([]);
        const [privat, frei] = uuids;
        expect(paket.kreise).toEqual([{ kreis_uuid: privat, wurzel_folder_uuid: null }, { kreis_uuid: frei, wurzel_folder_uuid: PERSONAL }]);
        expect(paket.umschlaege?.map(u => [u.kreis_uuid, u.empfaenger, u.art])).toEqual([
            [privat, MAX.name, 'eigentuemer'], [frei, MAX.name, 'eigentuemer'], [frei, PETER.name, 'mitglied']
        ]);
        const kPrivat = await umschlagEigentuemerOeffnen(MASTER, fromBase64(paket.umschlaege![0].umschlag), privat, 1);
        const kFrei = await umschlagEigentuemerOeffnen(MASTER, fromBase64(paket.umschlaege![1].umschlag), frei, 1);
        const m = paket.umschlaege![2];
        expect(m.empfaenger_schluessel_fp).toBe(FP_PETER);
        expect(fromBase64(m.mlkem_ciphertext!).length).toBe(1568);
        const kPeter = await umschlagMitgliedOeffnen(fromBase64(m.umschlag), fromBase64(m.x25519_ephemeral!), fromBase64(m.mlkem_ciphertext!),
            PETER_X_SK, PETER_MLKEM.secretKey, frei, 1, PETER.name);
        expect(toBase64(kPeter)).toBe(toBase64(kFrei));

        // Definitionen: Personal im Freigabekreis, Bewerbungen (ohne Bestätigung) im Privatkreis
        const defP = paket.definitionen!.find(d => d.folder_uuid === PERSONAL)!;
        const defB = paket.definitionen!.find(d => d.folder_uuid === BEWERBUNGEN)!;
        expect([defP.kreis_uuid, defB.kreis_uuid, defP.felder_ct, defP.def_version]).toEqual([frei, privat, null, 1]);
        expect(await nameEntschluesseln(kDef(kFrei, frei, 1), defP.name_ct, PERSONAL, frei, 1, 1)).toBe('Personal');
        expect(await nameEntschluesseln(kDef(kPrivat, privat, 1), defB.name_ct, BEWERBUNGEN, privat, 1, 1)).toBe('Bewerbungen');

        // Indizes: Personal im Privatkreis (oberste Ebene), Bewerbungen im Kreis von Personal
        const idxP = paket.indizes!.find(i => i.folder_uuid === PERSONAL)!;
        const idxB = paket.indizes!.find(i => i.folder_uuid === BEWERBUNGEN)!;
        expect(idxP.eltern_kreis_uuid).toBe(privat);
        expect(idxP.name_index).toBe(toBase64(blindIndex(kIdx(kPrivat, privat, 1), null, 'Personal')));
        expect(idxB.eltern_kreis_uuid).toBe(frei);
        expect(idxB.name_index).toBe(toBase64(blindIndex(kIdx(kFrei, frei, 1), PERSONAL, 'Bewerbungen')));
    });

    it('spätere Vererbungsbestätigung erhält gespeicherte Felder und verweigert unlesbare Felder', async () => {
        const deps = await abhaengigkeiten(vi.fn());
        const texte = felder({ beschreibung: 'Bereits gespeichert', hier: 'Nachweise' });
        deps.baum = await entschluessleOrdnerbaum(await antwort([{ uuid: PERSONAL, name: 'Personal', felder: texte }]), quelle());
        const { paket } = await bauePaket(arbeitNachZustimmung(), deps);
        const d = paket.definitionen!.find(d => d.folder_uuid === PERSONAL)!;
        const u = paket.umschlaege!.find(u => u.kreis_uuid === d.kreis_uuid && u.art === 'eigentuemer')!;
        const k = await umschlagEigentuemerOeffnen(MASTER, fromBase64(u.umschlag), d.kreis_uuid, 1);
        expect(await felderEntschluesseln(kDef(k, d.kreis_uuid, 1), d.felder_ct!, PERSONAL, d.kreis_uuid, 1, d.def_version)).toEqual(texte);
        deps.baum.ordner[0].definition = null;
        await expect(bauePaket(arbeitNachZustimmung(), deps)).rejects.toMatchObject({ grund: 'felder_fehlen' });
    });

    it('Namensdoppel im Bestand wird lokal erkannt und trotzdem gesendet', async () => {
        const arbeit = arbeitVorher();
        arbeit.aufgaben.push({ aufgabe: 'index_fehlt', folder_uuid: U.vertraege, eltern_kreis_uuid: null, eltern_ist_privatkreis: true, eltern_wurzel_folder_uuid: null, schluessel_version: 1, parent_uuid: null });
        const deps = await abhaengigkeiten(vi.fn(), false, new Map([[PERSONAL, 'Personal'], [BEWERBUNGEN, 'Bewerbungen'], [U.vertraege, ' PERSONAL ']]));
        const { paket, namensdoppel } = await bauePaket(arbeit, deps);
        expect(namensdoppel).toEqual([U.vertraege]);
        expect(paket.indizes!.length).toBe(3);
    });

    it('abweichender Fingerabdruck: nicht verpacken', async () => {
        const arbeit = arbeitVorher();
        arbeit.kreise[1].mitglieder[1].schluessel_fp = toBase64(new Uint8Array(32));
        await expect(bauePaket(arbeit, await abhaengigkeiten(vi.fn()))).rejects.toBeInstanceOf(EinrichtungsFehler);
    });

    it('kein Downgrade: Mitglied ohne ML-KEM-Schlüssel wird nicht verpackt', async () => {
        const deps = await abhaengigkeiten(vi.fn());
        deps.empfaengerSchluessel = async () => ({ x25519_public_key: toBase64(PETER_X_PK), mlkem_public_key: '' });
        await expect(bauePaket(arbeitVorher(), deps)).rejects.toMatchObject({ code: 'MLKEM_FEHLT' });
    });

    it('gescheiterter Normalisierungs-Selbsttest: kein Paket', async () => {
        setzeSelbsttestFuerTests({ ok: false, faelle: 74, abweichend: 4 });
        await expect(bauePaket(arbeitVorher(), await abhaengigkeiten(vi.fn()))).rejects.toMatchObject({ grund: 'normalisierung' });
    });
});

describe('Ablauf richteEin (Sendekennung, Bestätigung, Fehler)', () => {
    const ok = { success: true, error_code: 0, kreise_angelegt: [], umschlaege: 3, definitionen: 2, indizes: 2, namensdoppel: [], vererbung_bestaetigt: [], geerbte_freigaben: 0, sendekennung_bekannt: false };

    it('ohne Zustimmung: kein zweites Lesen, keine Bestätigung im Paket', async () => {
        const anfrage = vi.fn(async (cmd: string, _p?: Record<string, unknown>) => (cmd === 'vault_kreis_offene_arbeit' ? { success: true, ...arbeitVorher() } : ok));
        const deps = await abhaengigkeiten(anfrage, false);
        const e = await richteEin(deps);
        expect(e.status).toBe('eingerichtet');
        expect(deps.bestaetigeVererbung).toHaveBeenCalledTimes(1);
        expect(anfrage.mock.calls.map(c => c[0])).toEqual(['vault_kreis_offene_arbeit', 'vault_kreis_einrichten']);
        const params = anfrage.mock.calls[1][1] as Record<string, unknown>;
        expect(params.vererbung_bestaetigen).toBeUndefined();
        expect(params.sendekennung).toBe(uuids[2]);
    });

    it('mit Zustimmung: erneut lesen mit vererbung_bestaetigen, Vorschau-Stand aus dem ersten Lesen senden', async () => {
        const anfrage = vi.fn(async (cmd: string, p: Record<string, unknown>) => {
            if (cmd === 'vault_kreis_offene_arbeit') { return { success: true, ...(p.vererbung_bestaetigen ? arbeitNachZustimmung() : arbeitVorher()) }; }
            return { ...ok, vererbung_bestaetigt: [PERSONAL], geerbte_freigaben: 1 };
        });
        const deps = await abhaengigkeiten(anfrage, true);
        const e = await richteEin(deps);
        expect(e.status).toBe('eingerichtet');
        expect(e.vererbungBestaetigt).toEqual([PERSONAL]);
        expect(anfrage.mock.calls[1]).toEqual(['vault_kreis_offene_arbeit', { vererbung_bestaetigen: [PERSONAL] }]);
        const params = anfrage.mock.calls[2][1] as { vererbung_bestaetigen: unknown; paket: { definitionen: Array<{ folder_uuid: string; kreis_uuid: string }> } };
        expect(params.vererbung_bestaetigen).toEqual([{ folder_uuid: PERSONAL, vorschau_stand: '9b1f0c'.padEnd(64, '0') }]);
        // Bewerbungen liegt nach der Bestätigung im Kreis von Personal
        const kreisB = params.paket.definitionen.find(d => d.folder_uuid === BEWERBUNGEN)!.kreis_uuid;
        const kreisP = params.paket.definitionen.find(d => d.folder_uuid === PERSONAL)!.kreis_uuid;
        expect(kreisB).toBe(kreisP);
    });

    it('Namensdoppel aus der Serverantwort landet im Ergebnis', async () => {
        const anfrage = vi.fn(async (cmd: string, _p?: Record<string, unknown>) => (cmd === 'vault_kreis_offene_arbeit' ? { success: true, ...arbeitVorher() } : { ...ok, namensdoppel: [BEWERBUNGEN] }));
        const e = await richteEin(await abhaengigkeiten(anfrage));
        expect(e.namensdoppel).toEqual([BEWERBUNGEN]);
        expect(e.serverNamensdoppel).toEqual([BEWERBUNGEN]);
    });

    it('lokal erkannte Doppel stehen nicht in serverNamensdoppel (Abnahme N2)', async () => {
        const arbeit = arbeitVorher();
        arbeit.aufgaben.push({ aufgabe: 'index_fehlt', folder_uuid: U.vertraege, eltern_kreis_uuid: null, eltern_ist_privatkreis: true, eltern_wurzel_folder_uuid: null, schluessel_version: 1, parent_uuid: null });
        // Lokal fällt der SPÄTER geprüfte Ordner (Verträge) auf, der Server markiert den später ANGELEGTEN (Personal).
        const anfrage = vi.fn(async (cmd: string, _p?: Record<string, unknown>) => (cmd === 'vault_kreis_offene_arbeit' ? { success: true, ...arbeit } : { ...ok, namensdoppel: [PERSONAL] }));
        const e = await richteEin(await abhaengigkeiten(anfrage, false, new Map([[PERSONAL, 'Personal'], [BEWERBUNGEN, 'Bewerbungen'], [U.vertraege, 'personal']])));
        expect(e.namensdoppel.sort()).toEqual([PERSONAL, U.vertraege].sort());
        expect(e.serverNamensdoppel).toEqual([PERSONAL]);
    });

    it('ungewisser Ausgang: zweiter Versuch mit DERSELBEN Kennung und denselben Daten, dann „ungewiss“', async () => {
        const anfrage = vi.fn(async (cmd: string, _p?: Record<string, unknown>) => {
            if (cmd === 'vault_kreis_offene_arbeit') { return { success: true, ...arbeitVorher() }; }
            return { success: false, error_code: 11, msg: 'internal' };
        });
        const e = await richteEin(await abhaengigkeiten(anfrage));
        expect(e.status).toBe('ungewiss');
        const sendungen = anfrage.mock.calls.filter(c => c[0] === 'vault_kreis_einrichten').map(c => JSON.stringify(c[1]));
        expect(sendungen.length).toBe(2);
        expect(sendungen[0]).toBe(sendungen[1]);
    });

    it('feste Ablehnung (222): „abgelehnt“, kein zweiter Versuch', async () => {
        const anfrage = vi.fn(async (cmd: string, _p?: Record<string, unknown>) => (cmd === 'vault_kreis_offene_arbeit'
            ? { success: true, ...arbeitVorher() }
            : { success: false, error_code: 222, msg: 'key package incomplete', fehlt: [], ueberzaehlig: [] }));
        const e = await richteEin(await abhaengigkeiten(anfrage));
        expect(e.status).toBe('abgelehnt');
        expect(anfrage.mock.calls.filter(c => c[0] === 'vault_kreis_einrichten').length).toBe(1);
    });

    it('offene Arbeit nicht lesbar: „fehler“, nichts gesendet', async () => {
        const anfrage = vi.fn(async () => ({ success: false, error_code: 153 }));
        const e = await richteEin(await abhaengigkeiten(anfrage));
        expect(e.status).toBe('fehler');
        expect(anfrage).toHaveBeenCalledTimes(1);
    });

    it('nichts zu tun: kein Senden', async () => {
        const anfrage = vi.fn(async () => ({ success: true, aufgaben: [{ aufgabe: 'kapsel_fehlt', ab_paket: 'P7' }], kreise: [], anzahl: 0, anzahl_spaeter: 1 }));
        const e = await richteEin(await abhaengigkeiten(anfrage));
        expect(e.status).toBe('nichts');
        expect(anfrage).toHaveBeenCalledTimes(1);
    });
});
