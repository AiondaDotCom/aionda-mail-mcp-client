/**
 * 2a3e82b7: Rundlauf vor dem Senden. // #e6e1e35f
 *
 * Die Verschlüsselung wird hier gezielt verbogen (falsche Definitionsversion
 * in der AAD, falscher Text) – genau die Fehler, die ein Leser erst bemerkt,
 * wenn der Altname schon als veraltet gilt. Der Rundlauf muss sie VOR dem
 * Senden finden, und es darf nichts hinausgehen.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';

import type * as KryptoModul from '../../src/folders/ordner-krypto.js';

let verbiegen: 'nein' | 'version' | 'text' = 'nein';

vi.mock('../../src/folders/ordner-krypto.js', async (original) => {
    const echt = await original<typeof KryptoModul>();
    return {
        ...echt,
        nameVerschluesseln: async (k: Uint8Array, name: string, f: string, kr: string, v: number, dv: number) => {
            if (verbiegen === 'version') { return echt.nameVerschluesseln(k, name, f, kr, v, dv + 1); }
            if (verbiegen === 'text') { return echt.nameVerschluesseln(k, `${name} `.replace(/ $/, '​'), f, kr, v, dv); }
            return echt.nameVerschluesseln(k, name, f, kr, v, dv);
        }
    };
});

const { bauePaket, richteEin } = await import('../../src/folders/ordner-einrichtung.js');
const { entschluessleOrdnerbaum } = await import('../../src/folders/ordner-baum.js');
const { RundlaufFehler, altnameRundlauf, felderRundlauf, nameRundlauf } = await import('../../src/folders/ordner-rundlauf.js');
const krypto = await import('../../src/folders/ordner-krypto.js');
const { MAX, U, antwort, felder, quelle, K_PRIVAT, PRIVATKREIS } = await import('./ordner-fixtures');

function arbeit(): Parameters<typeof bauePaket>[0] {
    return {
        aufgaben: [
            { aufgabe: 'privatkreis_fehlt', schluessel_version: 1 },
            { aufgabe: 'definition_fehlt', folder_uuid: U.personal, kreis_uuid: null, ist_privatkreis: true, wurzel_folder_uuid: null, schluessel_version: 1, def_version: 1 }
        ],
        kreise: [{ kreis_uuid: null, ist_privatkreis: true, wurzel_folder_uuid: null, eingerichtet: false, schluessel_version: 1, vererbung_bestaetigt: false,
            mitglieder: [{ name: MAX.name, anzeigename: MAX.anzeigename, rolle: 'eigentuemer', schluessel_fp: null }] }],
        anzahl: 2,
        anzahl_spaeter: 0
    };
}

async function deps(anfrage = vi.fn()) {
    const baum = await entschluessleOrdnerbaum(await antwort([], []), quelle());
    return {
        baum, quelle: quelle(), namen: new Map([[U.personal, 'Personal']]),
        empfaengerSchluessel: vi.fn(), anfrage, bestaetigeVererbung: vi.fn(async () => false),
        neueUuid: () => PRIVATKREIS
    };
}

beforeEach(() => { verbiegen = 'nein'; });

describe('Rundlauf in der Einrichtung (bauePaket)', () => {
    it('richtig verschlüsselt: Paket entsteht', async () => {
        verbiegen = 'nein';
        const { paket } = await bauePaket(arbeit(), await deps());
        expect(paket.definitionen).toHaveLength(1);
    });

    it('falsche Definitionsversion in der AAD: Rundlauf wirft, kein Paket', async () => {
        verbiegen = 'version';
        await expect(bauePaket(arbeit(), await deps())).rejects.toBeInstanceOf(RundlaufFehler);
    });

    it('anderer Text im Blob: Rundlauf wirft', async () => {
        verbiegen = 'text';
        await expect(bauePaket(arbeit(), await deps())).rejects.toMatchObject({ teil: 'name', folderUuid: U.personal });
    });

    it('richteEin sendet bei gescheitertem Rundlauf nichts', async () => {
        verbiegen = 'version';
        const anfrage = vi.fn(async (cmd: string) => (cmd === 'vault_kreis_offene_arbeit'
            ? { success: true, ...arbeit() } : { success: true }));
        await expect(richteEin(await deps(anfrage as never))).rejects.toBeInstanceOf(RundlaufFehler);
        expect(anfrage.mock.calls.map(c => c[0])).toEqual(['vault_kreis_offene_arbeit']);
        verbiegen = 'nein';
    });
});

describe('Rundlauf-Bausteine', () => {
    const kd = krypto.kDef(K_PRIVAT, PRIVATKREIS, 1);

    it('Name: gleicher Text besteht, anderer fällt', async () => {
        const ct = await krypto.nameVerschluesseln(kd, ' Personal ', U.personal, PRIVATKREIS, 1, 3);
        await nameRundlauf(kd, ct, 'Personal', U.personal, PRIVATKREIS, 1, 3);
        await expect(nameRundlauf(kd, ct, 'Persona1', U.personal, PRIVATKREIS, 1, 3)).rejects.toBeInstanceOf(RundlaufFehler);
        await expect(nameRundlauf(kd, ct, 'Personal', U.personal, PRIVATKREIS, 1, 2)).rejects.toBeInstanceOf(RundlaufFehler);
    });

    it('Felder: bewusst leer zählt mit, null nur für ganz leer', async () => {
        const f = felder({ beschreibung: 'Akten', bewusst_leer: ['nicht_hier'] });
        const ct = await krypto.felderVerschluesseln(kd, f, U.personal, PRIVATKREIS, 1, 2);
        expect(ct).not.toBeNull();
        await felderRundlauf(kd, ct, f, U.personal, PRIVATKREIS, 1, 2);
        await expect(felderRundlauf(kd, ct, felder({ beschreibung: 'Akten' }), U.personal, PRIVATKREIS, 1, 2)).rejects.toBeInstanceOf(RundlaufFehler);
        expect(await krypto.felderVerschluesseln(kd, felder({}), U.personal, PRIVATKREIS, 1, 2)).toBeNull();
        await felderRundlauf(kd, null, felder({}), U.personal, PRIVATKREIS, 1, 2);
    });

    it('Altname: über den alten Leseweg, leer oder unlesbar fällt', async () => {
        const lesen = async (enc: string): Promise<string> => {
            if (enc === 'kaputt') { throw new Error('bad decrypt'); }
            return enc === 'leer' ? '' : enc.slice(4);
        };
        await altnameRundlauf('alt:Personal', 'Personal', U.personal, lesen);
        await expect(altnameRundlauf('alt:Personax', 'Personal', U.personal, lesen)).rejects.toMatchObject({ teil: 'altname' });
        await expect(altnameRundlauf('kaputt', 'Personal', U.personal, lesen)).rejects.toMatchObject({ teil: 'altname' });
        await expect(altnameRundlauf('leer', '', U.personal, lesen)).rejects.toMatchObject({ teil: 'altname' });
        await expect(altnameRundlauf('', 'Personal', U.personal, lesen)).rejects.toMatchObject({ teil: 'altname' });
    });
});
