/**
 * Ordner v2 – Liste aus `vault_folder_tree` und Bereichsvorgaben. // #772157c2
 *
 * Regression „nichts verschwindet“: Jeder Ordner der alten Liste muss mit
 * denselben Werten in der v2-Liste stehen – auch ohne Definition, mit
 * unlesbarer Definition, mit Namensdoppel oder ohne Kreis.
 */
import { describe, expect, it } from 'vitest';

import { bereichsvorgaben, bereichsvorgabenFuer, entschluessleOrdnerbaum, hatBereichsvorgaben, istEingerichtet, ordnerbaumZuListe } from '../../src/folders/ordner-baum.js';

import {
    FREIGABEKREIS, K_FREIGABE, K_PRIVAT, MAX, OHNE_LESEN, PETER, PRIVATKREIS, U,
    altname, antwort, eigentuemerKreis, felder, mitgliedsKreis, quelle, type OrdnerSpec
} from './ordner-fixtures';

/** Was die alte Liste (`vault_list_folders`) für dieselben Ordner liefert. */
interface AltOrdner { uuid: string; name: string; parent_uuid: string | null; color: string; sort_order: number; email_count: number; unread_count: number }

function alteListe(specs: OrdnerSpec[]): AltOrdner[] {
    return specs
        .filter(s => (s.eigentuemer ?? true) && (s.zustand ?? 'aktiv') === 'aktiv')
        .map(s => ({ uuid: s.uuid, name: s.name, parent_uuid: s.parent ?? null, color: s.color ?? '#6366f1', sort_order: s.sort ?? 0, email_count: s.emails ?? 0, unread_count: s.unread ?? 0 }));
}

const BESTAND: OrdnerSpec[] = [
    { uuid: U.personal, name: 'Personal', kreis: FREIGABEKREIS, sort: 2, emails: 12, unread: 2, felder: felder({ beschreibung: 'Personalakten', bewusst_leer: ['nicht_hier'] }) },
    { uuid: U.bewerbungen, name: 'Bewerbungen', parent: U.personal, elternKreis: FREIGABEKREIS, sort: 1, color: '#ef4444' },
    { uuid: U.rechnungen, name: 'Rechnungen', ohneDefinition: true, kreis: null, elternKreis: null, einrichtung: 'offen', sort: 3 },
    { uuid: U.vertraege, name: 'Verträge', einrichtung: 'namensdoppel', sort: 4 },
    { uuid: U.alt, name: 'Altbestand', kreis: '99999999-9999-4999-8999-999999999999', elternKreis: null, ohneDefinition: true, sort: 5 },
    { uuid: U.geloescht, name: 'Weg', zustand: 'geloescht', sort: 6 }
];

async function bestandsBaum() {
    const kreise = [await eigentuemerKreis(PRIVATKREIS, K_PRIVAT, true, null),
        await eigentuemerKreis(FREIGABEKREIS, K_FREIGABE, false, U.personal)];
    return entschluessleOrdnerbaum(await antwort(BESTAND, kreise), quelle());
}

describe('Ordnerliste v2: nichts verschwindet aus der bisherigen Liste', () => {
    it('jeder Ordner der alten Liste steht mit denselben Werten in der v2-Liste', async () => {
        const baum = await bestandsBaum();
        const neu = ordnerbaumZuListe(baum, 'Name wird eingerichtet');
        const alt = alteListe(BESTAND);
        expect(alt.length).toBe(5);
        for (const a of alt) {
            const n = neu.find(x => x.uuid === a.uuid);
            expect(n, `fehlt: ${a.name}`).toBeDefined();
            expect({ name: n!.name, parent: n!.parentUuid, color: n!.color, sort: n!.sortOrder, emails: n!.emailCount, unread: n!.unreadCount })
                .toEqual({ name: a.name, parent: a.parent_uuid, color: a.color, sort: a.sort_order, emails: a.email_count, unread: a.unread_count });
        }
        // und nicht mehr: gelöschte bleiben in Stufe 1 ausgeblendet
        expect(neu.map(x => x.uuid).sort()).toEqual(alt.map(x => x.uuid).sort());
        expect(neu.map(x => x.sortOrder)).toEqual([...neu.map(x => x.sortOrder)].sort((x, y) => x - y));
    });

    it('Systemordner-Doppel fallen wie in der alten Liste weg', async () => {
        const baum = await entschluessleOrdnerbaum(await antwort([{ uuid: U.geheim, name: 'INBOX' }, { uuid: U.alt, name: 'Inboxen' }]), quelle());
        expect(ordnerbaumZuListe(baum, '?').map(x => x.name)).toEqual(['Inboxen']);
    });

    it('Altname gilt beim Eigentümer, solange er nicht veraltet ist (Umbenennen über die alte Schnittstelle)', async () => {
        const baum = await entschluessleOrdnerbaum(await antwort([
            { uuid: U.personal, name: 'Personal', legacy: altname('Personal neu') },
            { uuid: U.vertraege, name: 'Verträge', legacy: altname('Vertraege alt'), legacyVeraltet: true }
        ]), quelle());
        const namen = Object.fromEntries(baum.ordner.map(o => [o.uuid, [o.name, o.nameQuelle]]));
        expect(namen[U.personal]).toEqual(['Personal neu', 'legacy']);
        expect(namen[U.vertraege]).toEqual(['Verträge', 'definition']);
    });

    it('ohne lesbaren Namen steht der Ordner trotzdem in der Liste ([Encrypted] wie in der alten Liste, beb0a104) und der Baum gilt als unvollständig', async () => {
        const baum = await entschluessleOrdnerbaum(await antwort([{ uuid: U.rechnungen, name: 'X', ohneDefinition: true, legacy: 'kaputt' }]), quelle());
        expect(ordnerbaumZuListe(baum, 'Name wird eingerichtet').map(x => x.name)).toEqual(['[Encrypted]']);
        expect(baum.unvollstaendig).toBe(true);
    });
});

describe('Ordnerbaum entschlüsseln', () => {
    it('eingerichtet heißt: Privatkreis mit eigenem Umschlag', async () => {
        expect(istEingerichtet(await antwort([]))).toBe(true);
        expect(istEingerichtet(await antwort([], []))).toBe(false);
        const ohne = await antwort([]);
        ohne.kreise[0].umschlag = null;
        expect(istEingerichtet(ohne)).toBe(false);
    });

    it('Definition: Felder, bewusst leer, Version, Bearbeiter; Name geprüft', async () => {
        const baum = await bestandsBaum();
        const p = baum.ordner.find(o => o.uuid === U.personal)!;
        expect(p.definition?.felder).toEqual({ beschreibung: 'Personalakten', hier: '', nicht_hier: '', rolle: '', bewusst_leer: ['nicht_hier'] });
        expect(p.definition?.version).toBe(1);
        expect(p.definition?.bearbeiter).toEqual(MAX);
        expect(p.nameGeprueft).toBe(true);
        const ohneDef = baum.ordner.find(o => o.uuid === U.rechnungen)!;
        expect(ohneDef.definition).toBeNull();
        const unbekannterKreis = baum.ordner.find(o => o.uuid === U.alt)!;
        expect(unbekannterKreis.definition).toBeNull();
    });

    it('abweichender Blind-Index ergibt „Name nicht geprüft“', async () => {
        const baum = await entschluessleOrdnerbaum(await antwort([{ uuid: U.personal, name: 'Personal', falscherIndex: true }]), quelle());
        expect(baum.ordner[0].nameGeprueft).toBe(false);
    });

    describe('Namensprüfung gegen den Namen, aus dem der Index gebildet wurde (Abnahme B2)', () => {
        it('Altname ≠ Definitionsname, Index aus dem Altnamen: geprüft, keine Warnung', async () => {
            const baum = await entschluessleOrdnerbaum(await antwort([
                { uuid: U.vertraege, name: 'Doppelprobe', legacy: altname('Doppelprobe Zwei'), indexName: 'Doppelprobe Zwei' }
            ]), quelle());
            expect([baum.ordner[0].name, baum.ordner[0].nameGeprueft, baum.ordner[0].nameWirdEingerichtet]).toEqual(['Doppelprobe Zwei', true, false]);
        });

        it('umbenannt über die alte Schnittstelle, Index noch vom alten Namen: „wird eingerichtet“, keine Warnung', async () => {
            const baum = await entschluessleOrdnerbaum(await antwort([
                { uuid: U.vertraege, name: 'Doppelprobe', legacy: altname('Doppelprobe Zwei') }
            ]), quelle());
            expect([baum.ordner[0].nameGeprueft, baum.ordner[0].nameWirdEingerichtet]).toEqual([null, true]);
        });

        it('Index noch nicht gebildet (P7 setzt ihn nach dem Umbenennen zurück): keine Warnung', async () => {
            const a = await antwort([{ uuid: U.vertraege, name: 'Doppelprobe', legacy: altname('Doppelprobe Zwei') }]);
            a.ordner[0].name_index = null;
            a.ordner[0].name_index_kreis_version = null;
            const baum = await entschluessleOrdnerbaum(a, quelle());
            expect([baum.ordner[0].nameGeprueft, baum.ordner[0].nameWirdEingerichtet]).toEqual([null, false]);
        });

        it('Altname und Definition gleich (nach Normalisierung), Index passt zu keinem: Warnung', async () => {
            const baum = await entschluessleOrdnerbaum(await antwort([
                { uuid: U.vertraege, name: 'Straße', legacy: altname('STRASSE'), indexName: 'Garten' }
            ]), quelle());
            expect([baum.ordner[0].nameGeprueft, baum.ordner[0].nameWirdEingerichtet]).toEqual([false, false]);
        });

        it('Altname veraltet (Definition maßgeblich), Index passt nicht: Warnung', async () => {
            const baum = await entschluessleOrdnerbaum(await antwort([
                { uuid: U.vertraege, name: 'Verträge', legacy: altname('Alt'), legacyVeraltet: true, indexName: 'Alt' }
            ]), quelle());
            expect([baum.ordner[0].name, baum.ordner[0].nameGeprueft]).toEqual(['Verträge', false]);
        });
    });

    it('Empfänger öffnet seinen Mitglieds-Umschlag (Hybrid-KEM) und liest die Definition', async () => {
        const a = await antwort(
            [{ uuid: U.personal, name: 'Personal', kreis: FREIGABEKREIS, elternKreis: null, eigentuemer: false, felder: felder({ hier: 'Akten' }) }],
            [await mitgliedsKreis(FREIGABEKREIS, K_FREIGABE, U.personal)]
        );
        const baum = await entschluessleOrdnerbaum(a, quelle({ master: null, privat: true }));
        expect(baum.ordner[0].name).toBe('Personal');
        expect(baum.ordner[0].definition?.felder?.hier).toBe('Akten');
        // Empfänger: fremde Ordner nicht in „Meine Ordner“
        expect(ordnerbaumZuListe(baum, '?')).toEqual([]);
    });

    it('Mitglieds-Umschlag ohne ML-KEM-Teil wird nicht geöffnet (kein Downgrade)', async () => {
        const k = await mitgliedsKreis(FREIGABEKREIS, K_FREIGABE, U.personal);
        k.umschlag!.mlkem_ciphertext = null;
        const baum = await entschluessleOrdnerbaum(
            await antwort([{ uuid: U.personal, name: 'Personal', kreis: FREIGABEKREIS, elternKreis: null, eigentuemer: false }], [k]),
            quelle({ master: null, privat: true })
        );
        expect(baum.kreisSchluessel.size).toBe(0);
        expect(baum.ordner[0].definition?.felder).toBeNull();
    });
});

describe('Bereichsvorgaben (Entscheidung 52, ordner-v2.md 4.3)', () => {
    const specs: OrdnerSpec[] = [
        { uuid: U.personal, name: 'Aionda GmbH', felder: felder({ beschreibung: 'Geschäftspost', rolle: 'Geschäftsführung' }) },
        { uuid: U.bewerbungen, name: 'Beratung', parent: U.personal, felder: felder({ beschreibung: 'Vermittlung\nzweite Zeile', bewusst_leer: ['nicht_hier'] }) },
        { uuid: U.rechnungen, name: 'Buchhaltung', parent: U.personal, felder: felder({ beschreibung: 'Rechnungen' }) },
        { uuid: U.vertraege, name: 'Verträge', parent: U.personal },
        { uuid: U.geheim, name: 'Geheim', parent: U.personal, rechte: OHNE_LESEN },
        { uuid: U.geloescht, name: 'Weg', parent: U.personal, zustand: 'geloescht' },
        { uuid: U.fremd, name: 'Fremd', parent: U.personal, eigentuemer: false, owner: PETER }
    ];

    it('Zahl und Liste zählen nur Lesbares (ohne Verborgenes, Gelöschtes, Fremdes, den Ordner selbst)', async () => {
        const baum = await entschluessleOrdnerbaum(await antwort(specs), quelle());
        const v = bereichsvorgabenFuer(baum, U.vertraege);
        expect(v.uebergeordnet?.name).toBe('Aionda GmbH');
        expect(v.geschwister.map(g => g.name)).toEqual(['Beratung', 'Buchhaltung']);
        expect(v.anzahl).toBe(2);
        expect(v.geschwister.some(g => g.uuid === U.geheim)).toBe(false);
    });

    it('oberste Ebene: nur eigene Ordner sind Geschwister, kein übergeordneter Ordner', async () => {
        const baum = await entschluessleOrdnerbaum(await antwort([
            { uuid: U.personal, name: 'A' }, { uuid: U.rechnungen, name: 'B' },
            { uuid: U.fremd, name: 'Freigabewurzel', eigentuemer: false, owner: PETER }
        ]), quelle());
        const v = bereichsvorgaben(baum, null, U.personal);
        expect(v.uebergeordnet).toBeNull();
        expect(v.geschwister.map(g => g.name)).toEqual(['B']);
    });

    it('Freigabewurzel eines Empfängers (Elternordner nicht in der Antwort): keine Vorgaben, Zeile entfällt', async () => {
        const baum = await entschluessleOrdnerbaum(await antwort([
            { uuid: U.fremd, name: 'Freigabewurzel', eigentuemer: false, owner: PETER }
        ]), quelle());
        const v = bereichsvorgabenFuer(baum, U.fremd);
        expect(v).toEqual({ uebergeordnet: null, geschwister: [], anzahl: 0 });
        expect(hatBereichsvorgaben(v)).toBe(false);
    });

    it('übergeordneter Ordner ohne Leserecht wird nicht gezeigt', async () => {
        const baum = await entschluessleOrdnerbaum(await antwort([
            { uuid: U.personal, name: 'Oben', rechte: OHNE_LESEN },
            { uuid: U.bewerbungen, name: 'Kind', parent: U.personal }
        ]), quelle());
        const v = bereichsvorgabenFuer(baum, U.bewerbungen);
        expect(v.uebergeordnet).toBeNull();
        expect(hatBereichsvorgaben(v)).toBe(false);
    });
});
