/**
 * Prüfstand für Ordner v2: baut `vault_folder_tree`-Antworten im Format von
 * ordner-v2.md 4.2 mit ECHTER Kryptografie (keine Attrappe für Umschläge,
 * Definitionen oder Indizes). // #772157c2
 */
import { createPrivateKey, createPublicKey } from 'node:crypto';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';

import { toBase64 } from '../../src/crypto/encoding.js';
import type { KreisV2Roh, OrdnerV2Roh, OrdnerbaumAntwort, RechteV2, Schluesselquelle } from '../../src/folders/ordner-baum.js';
import {
    blindIndex,
    felderZuJson,
    hexZuBytes,
    kDef,
    kIdx,
    leereFelder,
    nameVerschluesseln,
    umschlagEigentuemerVerpacken,
    umschlagMitgliedVerpacken,
    utf8,
    versiegeln,
    aadDefinition,
    type OrdnerFelder
} from '../../src/folders/ordner-krypto.js';

export const MASTER = hexZuBytes('5dbfc03ed81181b36dff2597fe6df7c092e5c6c4a6a3d96e452f4b6787e8ad7d');
export const PRIVATKREIS = '6b0f5f0e-6a43-4c1e-9b3e-0d1f2a3b4c5d';
export const FREIGABEKREIS = 'a3c8e2d4-1f5b-4a6c-8d7e-9f0a1b2c3d4e';
export const K_PRIVAT = hexZuBytes('d2c467efbf04ee6006ace1cf6ff4d8e59f0b6db434ff5afa6169b864e58d407e');
export const K_FREIGABE = hexZuBytes('2a5b52bfc00c3c7e83600f3f586fd9171f500939a1b2c3d4e5f60718293a4b5c'.slice(0, 64));

/** Empfänger „aionda.peter“: fester Schlüssel (Seed wie in den Testvektoren). */
export const PETER_X_SK = hexZuBytes('8ab85cabe6615552ffd6e935bf7cec0bd2cda785786391aeba9d1abb40cb85d6');
export const PETER_X_PK = new Uint8Array(createPublicKey(createPrivateKey({key:Buffer.concat([Buffer.from('302e020100300506032b656e04220420','hex'),Buffer.from(PETER_X_SK)]),format:'der',type:'pkcs8'})).export({format:'der',type:'spki'})).slice(-32);
export const PETER_MLKEM = ml_kem1024.keygen(hexZuBytes('9345f70107b0d34ec3dffc48b2516017698d3a4096d715fad3ba3cc3bbb831e06de0999905f710203cf1b8fe9ead79500040dfe36afa8bfc5da1f0dca014186d'));

export const MAX = { name: 'aionda.max3', anzeigename: 'Max Drei' };
export const PETER = { name: 'aionda.peter', anzeigename: 'Peter Muster' };

/** Altname-Format des Prüfstands: Base64 von „alt:<Name>“ (statt Master-Key-AES). */
export function altname(name: string): string {
    return toBase64(utf8(`alt:${name}`));
}

export function quelle(opts: { master?: Uint8Array | null; privat?: boolean } = {}): Schluesselquelle {
    return {
        masterKey: async () => (opts.master === undefined ? MASTER : opts.master),
        privateSchluessel: async () => (opts.privat ? { x25519PrivateKey: PETER_X_SK, mlKemPrivateKey: PETER_MLKEM.secretKey } : null),
        legacyName: async (enc: string) => {
            const t = new TextDecoder().decode(Uint8Array.from(atob(enc), c => c.charCodeAt(0)));
            if (!t.startsWith('alt:')) { throw new Error('kein Altname'); }
            return t.slice(4);
        }
    };
}

export const ALLE_RECHTE: RechteV2 = {
    definition_lesen: true, felder_aendern: true, umbenennen: true,
    unterordner_anlegen: true, verschieben_loeschen: true, freigaben_verwalten: true
};
export const NUR_LESEN: RechteV2 = {
    definition_lesen: true, felder_aendern: false, umbenennen: false,
    unterordner_anlegen: false, verschieben_loeschen: false, freigaben_verwalten: false
};
export const OHNE_LESEN: RechteV2 = { ...NUR_LESEN, definition_lesen: false };

export interface OrdnerSpec {
    uuid: string;
    name: string;
    parent?: string | null;
    kreis?: string | null;
    elternKreis?: string | null;
    felder?: OrdnerFelder | null;
    ohneDefinition?: boolean;
    zustand?: 'aktiv' | 'geloescht';
    einrichtung?: 'offen' | 'fertig' | 'namensdoppel';
    eigentuemer?: boolean;
    rechte?: RechteV2;
    legacy?: string | null;
    legacyVeraltet?: boolean;
    color?: string;
    sort?: number;
    emails?: number;
    unread?: number;
    owner?: { name: string; anzeigename: string };
    defVersion?: number;
    falscherIndex?: boolean;
    /** Name, aus dem der gespeicherte Index gebildet wurde (Vorgabe: `name`) */
    indexName?: string;
}

const SCHLUESSEL: Record<string, Uint8Array> = { [PRIVATKREIS]: K_PRIVAT, [FREIGABEKREIS]: K_FREIGABE };

export async function ordnerRoh(s: OrdnerSpec): Promise<OrdnerV2Roh> {
    const kreis = s.kreis === undefined ? PRIVATKREIS : s.kreis;
    const elternKreis = s.elternKreis === undefined ? PRIVATKREIS : s.elternKreis;
    const parent = s.parent ?? null;
    const dv = s.defVersion ?? 1;
    let definition: OrdnerV2Roh['definition'] = null;
    if (!s.ohneDefinition && kreis !== null) {
        const kd = kDef(SCHLUESSEL[kreis], kreis, 1);
        const felderCt = s.felder
            ? toBase64(await versiegeln(kd, utf8(felderZuJson(s.felder)), aadDefinition('felder', s.uuid, kreis, 1, dv)))
            : null;
        definition = {
            name_ct: await nameVerschluesseln(kd, s.name, s.uuid, kreis, 1, dv),
            name_def_version: dv,
            felder_ct: felderCt,
            felder_def_version: felderCt ? dv : null,
            kreis_schluessel_version: 1,
            kreis_uuid: kreis,
            bearbeiter: MAX,
            geaendert_at: '2026-11-27T15:02:11.123456Z'
        };
    }
    const eigen = s.eigentuemer ?? true;
    let index: string | null = null;
    if (elternKreis !== null && kreis !== null && s.einrichtung !== 'namensdoppel') {
        const idx = blindIndex(kIdx(SCHLUESSEL[elternKreis], elternKreis, 1), parent, s.falscherIndex ? `${s.name}x` : (s.indexName ?? s.name));
        index = toBase64(idx);
    }
    return {
        uuid: s.uuid,
        eigentuemer: s.owner ?? MAX,
        ich_bin_eigentuemer: eigen,
        parent_uuid: parent,
        kreis_uuid: kreis,
        kreis_eingerichtet: kreis !== null,
        eltern_kreis_uuid: elternKreis,
        color: s.color ?? '#6366f1',
        sort_order: s.sort ?? 0,
        zustand: s.zustand ?? 'aktiv',
        einrichtung: s.einrichtung ?? 'fertig',
        def_version: definition ? dv : 0,
        struct_version: 1,
        definition,
        name_index: index,
        name_index_kreis_version: index ? 1 : null,
        legacy_encrypted_name: eigen ? (s.legacy === undefined ? altname(s.name) : s.legacy) : null,
        legacy_name_veraltet: s.legacyVeraltet ?? false,
        stufe: eigen ? 'eigentuemer' : 'readonly',
        rechte: s.rechte ?? (eigen ? ALLE_RECHTE : NUR_LESEN),
        ist_freigabewurzel_fuer_mich: !eigen && parent === null,
        schluessel_ausstehend: false,
        freigabe: null,
        email_count: s.emails ?? 0,
        unread_count: s.unread ?? 0,
        geloescht: (s.zustand ?? 'aktiv') === 'geloescht' ? { loeschwurzel: true } : null
    };
}

export async function eigentuemerKreis(uuid: string, k: Uint8Array, privat: boolean, wurzel: string | null): Promise<KreisV2Roh> {
    return {
        kreis_uuid: uuid,
        ist_privatkreis: privat,
        wurzel_folder_uuid: wurzel,
        eigentuemer: MAX,
        schluessel_version: 1,
        freigabe_version: 1,
        vererbung_bestaetigt: false,
        rotation_faellig: false,
        umschlag: {
            art: 'eigentuemer', empfaenger: MAX.name, schluessel_version: 1,
            umschlag: toBase64(await umschlagEigentuemerVerpacken(MASTER, k, uuid, 1)),
            x25519_ephemeral: null, mlkem_ciphertext: null
        }
    };
}

export async function mitgliedsKreis(uuid: string, k: Uint8Array, wurzel: string): Promise<KreisV2Roh> {
    const u = await umschlagMitgliedVerpacken(k, uuid, 1, PETER.name, PETER_X_PK, PETER_MLKEM.publicKey);
    return {
        kreis_uuid: uuid, ist_privatkreis: false, wurzel_folder_uuid: wurzel, eigentuemer: MAX,
        schluessel_version: 1, freigabe_version: 1, vererbung_bestaetigt: false, rotation_faellig: null,
        umschlag: { art: 'mitglied', empfaenger: PETER.name, schluessel_version: 1, umschlag: u.umschlag, x25519_ephemeral: u.x25519_ephemeral, mlkem_ciphertext: u.mlkem_ciphertext }
    };
}

export async function antwort(ordner: OrdnerSpec[], kreise?: KreisV2Roh[], offen = 0): Promise<OrdnerbaumAntwort> {
    return {
        kreise: kreise ?? [await eigentuemerKreis(PRIVATKREIS, K_PRIVAT, true, null)],
        ordner: await Promise.all(ordner.map(ordnerRoh)),
        offene_arbeit_anzahl: offen
    };
}

export function felder(teil: Partial<OrdnerFelder>): OrdnerFelder {
    return { ...leereFelder(), ...teil };
}

export const U = {
    personal: '0f1e2d3c-4b5a-4968-8776-655443322110',
    bewerbungen: '11112222-3333-4444-8555-666677778888',
    rechnungen: '22223333-4444-4555-8666-777788889999',
    vertraege: '33334444-5555-4666-8777-88889999aaaa',
    geheim: '44445555-6666-4777-8888-9999aaaabbbb',
    geloescht: '55556666-7777-4888-8999-aaaabbbbcccc',
    fremd: '66667777-8888-4999-8aaa-bbbbccccdddd',
    alt: '77778888-9999-4aaa-8bbb-ccccddddeeee'
};
