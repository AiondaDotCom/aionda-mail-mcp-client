/**
 * Anlegen und Bearbeiten (ordner-v2.md 7.1, 7.2) mit echter Kryptografie:
 * die gebaute Nutzlast wird zurückgeöffnet wie von einem Leser. Dazu die
 * harte Vorgabe 28.11.2026: der Eigentümer schickt beim Anlegen und
 * Umbenennen IMMER einen lesbaren Altnamen. // #e6e1e35f
 */
import { describe, expect, it } from 'vitest';

import { fromBase64, toBase64 } from '../../src/crypto/encoding.js';
import { entschluessleOrdnerbaum, type Ordnerbaum } from '../../src/folders/ordner-baum.js';
import { blindIndex, felderEntschluesseln, kDef, kIdx, nameEntschluesseln } from '../../src/folders/ordner-krypto.js';
import { RundlaufFehler } from '../../src/folders/ordner-rundlauf.js';
import { OrdnerBauFehler, baueAnlage, baueBearbeitung, darfAnlegen, nameGueltig, type SchreibAbhaengigkeiten } from '../../src/folders/ordner-schreiben.js';

import {
    FREIGABEKREIS, K_FREIGABE, K_PRIVAT, NUR_LESEN, PRIVATKREIS, PETER, U,
    altname, antwort, eigentuemerKreis, felder, mitgliedsKreis, quelle
} from './ordner-fixtures';

const NEU = '9a9a9a9a-1111-4222-8333-444455556666';

function deps(ueberschreiben: Partial<SchreibAbhaengigkeiten> = {}): SchreibAbhaengigkeiten {
    return { altVerschluesseln: async (n) => altname(n), altLesen: quelle().legacyName, neueUuid: () => NEU, ...ueberschreiben };
}

async function eigenerBaum(): Promise<Ordnerbaum> {
    return entschluessleOrdnerbaum(await antwort([
        { uuid: U.personal, name: 'Personal', felder: felder({ beschreibung: 'Akten' }) },
        { uuid: U.bewerbungen, name: 'Bewerbungen', parent: U.personal }
    ]), quelle());
}

describe('Anlegen (7.1)', () => {
    it('oberste Ebene: Privatkreis, AAD-Version 1, Index im Privatkreis, lesbarer Altname', async () => {
        const baum = await eigenerBaum();
        const f = felder({ beschreibung: 'Eigene Stellen', bewusst_leer: ['nicht_hier'] });
        const s = await baueAnlage(baum, { name: '  Personalakte ', elternUuid: null, felder: f, sendekennung: 'k1' }, deps());
        const p = s.params as Record<string, any>;
        expect(s.befehl).toBe('vault_folder_create_v2');
        expect([p.folder_uuid, p.parent_uuid, p.sendekennung, p.definition.kreis_uuid, p.name_index.kreis_uuid]).toEqual([NEU, null, 'k1', PRIVATKREIS, PRIVATKREIS]);
        const kd = kDef(K_PRIVAT, PRIVATKREIS, 1);
        expect(await nameEntschluesseln(kd, p.definition.name_ct, NEU, PRIVATKREIS, 1, 1)).toBe('Personalakte');
        expect(await felderEntschluesseln(kd, p.definition.felder_ct, NEU, PRIVATKREIS, 1, 1)).toEqual(f);
        expect(p.name_index.wert).toBe(toBase64(blindIndex(kIdx(K_PRIVAT, PRIVATKREIS, 1), null, 'personalakte')));
        expect(await quelle().legacyName(p.legacy_encrypted_name)).toBe('Personalakte');
    });

    it('leere Felder: kein felder_ct', async () => {
        const s = await baueAnlage(await eigenerBaum(), { name: 'Leer', elternUuid: U.personal, felder: felder({}), sendekennung: 'k' }, deps());
        expect((s.params.definition as Record<string, unknown>).felder_ct).toBeUndefined();
        expect((s.params.name_index as Record<string, unknown>).parent_uuid).toBe(U.personal);
    });

    it('Altname nicht lesbar über den alten Leseweg: Rundlauf wirft, nichts gebaut', async () => {
        const kaputt = deps({ altVerschluesseln: async () => toBase64(new TextEncoder().encode('kaputt')) });
        await expect(baueAnlage(await eigenerBaum(), { name: 'X', elternUuid: null, felder: felder({}), sendekennung: 'k' }, kaputt))
            .rejects.toBeInstanceOf(RundlaufFehler);
    });

    it('Altname leer: Rundlauf wirft', async () => {
        await expect(baueAnlage(await eigenerBaum(), { name: 'X', elternUuid: null, felder: felder({}), sendekennung: 'k' }, deps({ altVerschluesseln: async () => '' })))
            .rejects.toMatchObject({ teil: 'altname' });
    });

    it('Name leer oder nur Leerzeichen: kein Bau', async () => {
        expect(nameGueltig(' \n ')).toBe(false);
        expect(nameGueltig('​')).toBe(true);
        await expect(baueAnlage(await eigenerBaum(), { name: '  ', elternUuid: null, felder: felder({}), sendekennung: 'k' }, deps()))
            .rejects.toMatchObject({ grund: 'name_fehlt' });
    });

    it('Empfänger mit Vollzugriff: Kreis der Freigabe, OHNE Altname; nur lesen: kein Anlegerecht', async () => {
        const a = await antwort([
            { uuid: U.fremd, name: 'Projekte', kreis: FREIGABEKREIS, elternKreis: null, eigentuemer: false, owner: PETER,
              rechte: { ...NUR_LESEN, unterordner_anlegen: true, umbenennen: true, felder_aendern: true } },
            { uuid: U.geheim, name: 'Vorstand', kreis: FREIGABEKREIS, elternKreis: null, eigentuemer: false, owner: PETER, rechte: NUR_LESEN }
        ], [await eigentuemerKreis(PRIVATKREIS, K_PRIVAT, true, null), await mitgliedsKreis(FREIGABEKREIS, K_FREIGABE, U.fremd)]);
        const baum = await entschluessleOrdnerbaum(a, quelle({ privat: true }));
        const s = await baueAnlage(baum, { name: 'Kunden 2026', elternUuid: U.fremd, felder: felder({}), sendekennung: 'k' }, deps());
        expect((s.params.definition as Record<string, unknown>).kreis_uuid).toBe(FREIGABEKREIS);
        expect(s.params.legacy_encrypted_name).toBeUndefined();
        expect(darfAnlegen(baum, U.geheim)).toBe(false);
        await expect(baueAnlage(baum, { name: 'Neu', elternUuid: U.geheim, felder: felder({}), sendekennung: 'k' }, deps()))
            .rejects.toMatchObject({ grund: 'recht_fehlt' });
    });
});

describe('Bearbeiten (7.2)', () => {
    it('nur Felder: kein name_ct, kein Altname, AAD = erwartete + 1', async () => {
        const baum = await eigenerBaum();
        const o = baum.ordner.find(x => x.uuid === U.personal)!;
        const neu = felder({ beschreibung: 'Akten und Verträge' });
        const s = await baueBearbeitung(baum, o, { name: 'Personal', felder: neu, basisName: 'Personal', basisFelder: o.definition!.felder!, basisDefVersion: 1, sendekennung: 'k' }, deps());
        const p = s.params as Record<string, any>;
        expect(p.name_ct).toBeUndefined();
        expect(p.legacy_encrypted_name).toBeUndefined();
        expect(p.erwartete_def_version).toBe(1);
        expect(await felderEntschluesseln(kDef(K_PRIVAT, PRIVATKREIS, 1), p.felder_ct, U.personal, PRIVATKREIS, 1, 2)).toEqual(neu);
    });

    it('Umbenennen durch den Eigentümer: Altname IMMER dabei und lesbar, Index mit dem Elternkreis', async () => {
        const baum = await eigenerBaum();
        const o = baum.ordner.find(x => x.uuid === U.bewerbungen)!;
        const s = await baueBearbeitung(baum, o, { name: 'Bewerbungen 2026', felder: felder({}), basisName: 'Bewerbungen', basisFelder: felder({}), basisDefVersion: 1, sendekennung: 'k' }, deps());
        const p = s.params as Record<string, any>;
        expect(await quelle().legacyName(p.legacy_encrypted_name)).toBe('Bewerbungen 2026');
        expect(await nameEntschluesseln(kDef(K_PRIVAT, PRIVATKREIS, 1), p.name_ct, U.bewerbungen, PRIVATKREIS, 1, 2)).toBe('Bewerbungen 2026');
        expect(p.name_index.parent_uuid).toBe(U.personal);
        expect(p.felder_ct).toBeUndefined();
    });

    it('Felder geleert: Blob mit leeren Texten statt null', async () => {
        const baum = await eigenerBaum();
        const o = baum.ordner.find(x => x.uuid === U.personal)!;
        const s = await baueBearbeitung(baum, o, { name: 'Personal', felder: felder({}), basisName: 'Personal', basisFelder: o.definition!.felder!, basisDefVersion: 1, sendekennung: 'k' }, deps());
        expect(typeof s.params.felder_ct).toBe('string');
        expect(fromBase64(s.params.felder_ct as string).length).toBeGreaterThan(28);
    });

    it('nichts geändert: kein Senden', async () => {
        const baum = await eigenerBaum();
        const o = baum.ordner.find(x => x.uuid === U.personal)!;
        await expect(baueBearbeitung(baum, o, { name: 'Personal ', felder: o.definition!.felder!, basisName: 'Personal', basisFelder: o.definition!.felder!, basisDefVersion: 1, sendekennung: 'k' }, deps()))
            .rejects.toBeInstanceOf(OrdnerBauFehler);
    });
});

