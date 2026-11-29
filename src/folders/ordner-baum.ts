import { webcrypto as crypto } from 'node:crypto';
/**
 * Ordner v2 – `vault_folder_tree` lesen und entschlüsseln (ordner-v2.md 4). // #772157c2
 *
 * Reines Modell ohne DOM: Antwort → entschlüsselter Baum → Liste für die
 * bestehende Ordnerleiste und Bereichsvorgaben (4.3). Die Schlüsselquellen
 * kommen von außen (`Schluesselquelle`), damit Tests sie ersetzen können und
 * kein Kreisimport zu `vault-folders.ts` entsteht.
 */

import { hybridDecapsulate } from '../crypto/hybrid-kem.js';
import { alsArrayBufferBytes } from './bytes.js';
import { fromBase64, toBase64 } from '../crypto/encoding.js';

import {
    blindIndex,
    felderEntschluesseln,
    kDef,
    kIdx,
    nameEntschluesseln,
    normalisiereName,
    umschlagEigentuemerOeffnen,
    umschlagMitgliedOeffnen,
    type OrdnerFelder
} from './ordner-krypto.js';

// ============================================================================
// Antwort (Felder laut ordner-v2.md 4.2; unbekannte werden überlesen)
// ============================================================================

export interface PersonV2 { name: string; anzeigename: string }

export interface UmschlagV2 {
    art: 'eigentuemer' | 'mitglied';
    empfaenger: string;
    schluessel_version: number;
    umschlag: string;
    x25519_ephemeral: string | null;
    mlkem_ciphertext: string | null;
}

export interface KreisV2Roh {
    kreis_uuid: string;
    ist_privatkreis: boolean;
    wurzel_folder_uuid: string | null;
    eigentuemer: PersonV2;
    schluessel_version: number;
    freigabe_version: number;
    vererbung_bestaetigt: boolean;
    rotation_faellig: boolean | null;
    umschlag: UmschlagV2 | null;
    historische_umschlaege?: UmschlagV2[];
}

export interface DefinitionV2Roh {
    name_ct: string;
    name_def_version: number;
    felder_ct: string | null;
    felder_def_version: number | null;
    kreis_schluessel_version: number;
    kreis_uuid: string;
    bearbeiter: PersonV2 | null;
    geaendert_at: string | null;
}

export interface RechteV2 {
    definition_lesen: boolean;
    felder_aendern: boolean;
    umbenennen: boolean;
    unterordner_anlegen: boolean;
    verschieben_loeschen: boolean;
    freigaben_verwalten: boolean;
}

export type StufeV2 = 'eigentuemer' | 'readonly' | 'schreiben' | 'bearbeiten' | 'vollzugriff';

export interface FreigabeV2Roh {
    freigabe_uuid: string;
    art: 'direkt' | 'geerbt';
    kapsel: { encrypted_folder_key: string; x25519_ephemeral: string; mlkem_ciphertext: string; key_nonce: string } | null;
    encrypted_display_name: string | null;
    display_name_nonce: string | null;
}

export interface OrdnerV2Roh {
    uuid: string;
    eigentuemer: PersonV2;
    ich_bin_eigentuemer: boolean;
    parent_uuid: string | null;
    kreis_uuid: string | null;
    kreis_eingerichtet: boolean;
    eltern_kreis_uuid: string | null;
    color: string;
    sort_order: number;
    zustand: 'aktiv' | 'geloescht';
    einrichtung: 'offen' | 'fertig' | 'namensdoppel';
    def_version: number;
    struct_version: number;
    definition: DefinitionV2Roh | null;
    name_index: string | null;
    name_index_kreis_version: number | null;
    legacy_encrypted_name: string | null;
    legacy_name_veraltet: boolean;
    stufe: StufeV2;
    rechte: RechteV2;
    ist_freigabewurzel_fuer_mich: boolean;
    schluessel_ausstehend: boolean;
    freigabe: FreigabeV2Roh | null;
    email_count: number;
    unread_count: number;
    geloescht: Record<string, unknown> | null;
}

export interface OrdnerbaumAntwort {
    kreise: KreisV2Roh[];
    ordner: OrdnerV2Roh[];
    offene_arbeit_anzahl: number;
}

// ============================================================================
// Entschlüsseltes Modell
// ============================================================================

export type NamensQuelle = 'definition' | 'legacy' | 'freigabe' | 'ausstehend';

export interface DefinitionV2 {
    /** `null` = Definition vorhanden, aber nicht entschlüsselbar */
    felder: OrdnerFelder | null;
    version: number;
    bearbeiter: PersonV2 | null;
    geaendertAt: string | null;
}

export interface OrdnerV2 {
    uuid: string;
    roh: OrdnerV2Roh;
    /** Anzeigename; bei `nameQuelle = 'ausstehend'` leer */
    name: string;
    nameQuelle: NamensQuelle;
    /** `null` = keine Definition (def_version 0) */
    definition: DefinitionV2 | null;
    /** Blind-Index nachgerechnet: true/false, `null` = nicht prüfbar */
    nameGeprueft: boolean | null;
    /**
     * Der Altname weicht vom indizierten Namen ab (Umbenennen über die alte
     * Schnittstelle), der Index ist noch nicht neu gebildet: „wird
     * eingerichtet“, keine Warnung. #772157c2 B2
     */
    nameWirdEingerichtet: boolean;
    /** Name aus der Definition (`null` = keine oder nicht lesbar); kann vom Anzeigenamen abweichen. #e6e1e35f */
    definitionsName: string | null;
    /** beb0a104: eigener Altname vorhanden, aber nicht zu öffnen (und keine lesbare Definition) */
    altnameUnlesbar: boolean;
}

export interface Kreisschluessel { version: number; k: Uint8Array }

export interface Ordnerbaum {
    /** Konto eingerichtet: Privatkreis mit eigenem Umschlag vorhanden */
    eingerichtet: boolean;
    ordner: OrdnerV2[];
    /** Kreis-UUID → geöffneter Kreisschlüssel (aktuelle Version) */
    kreisSchluessel: Map<string, Kreisschluessel>;
    historischeKreisSchluessel?: Map<string, Kreisschluessel>;
    offeneArbeit: number;
    antwort: OrdnerbaumAntwort;
    /** Mindestens ein Name war nicht entschlüsselbar (nicht zwischenspeichern) */
    unvollstaendig: boolean;
}

export interface Schluesselquelle {
    masterKey(): Promise<Uint8Array | null>;
    privateSchluessel(): Promise<{ x25519PrivateKey: Uint8Array; mlKemPrivateKey: Uint8Array } | null>;
    /** Altname (Master-Key, Format wie `vault_list_folders`) entschlüsseln */
    legacyName(encrypted: string): Promise<string>;
}

// ============================================================================
// Kreise öffnen
// ============================================================================

async function oeffneKreis(kreis: KreisV2Roh, quelle: Schluesselquelle): Promise<Uint8Array | null> {
    const u = kreis.umschlag;
    if (!u || u.schluessel_version !== kreis.schluessel_version) {
        return null;
    }
    if (u.art === 'eigentuemer') {
        const master = await quelle.masterKey();
        if (!master) { return null; }
        return umschlagEigentuemerOeffnen(master, fromBase64(u.umschlag), kreis.kreis_uuid, u.schluessel_version);
    }
    const sk = await quelle.privateSchluessel();
    if (!sk) { return null; }
    // Kein Ausweichen: fehlt ML-KEM, wirft umschlagMitgliedOeffnen MLKEM_FEHLT.
    return umschlagMitgliedOeffnen(
        fromBase64(u.umschlag),
        u.x25519_ephemeral ? fromBase64(u.x25519_ephemeral) : null,
        u.mlkem_ciphertext ? fromBase64(u.mlkem_ciphertext) : null,
        sk.x25519PrivateKey, sk.mlKemPrivateKey,
        kreis.kreis_uuid, u.schluessel_version, u.empfaenger
    );
}

export async function oeffneKreise(antwort: OrdnerbaumAntwort, quelle: Schluesselquelle): Promise<Map<string, Kreisschluessel>> {
    const aus = new Map<string, Kreisschluessel>();
    for (const kreis of antwort.kreise) {
        try {
            const k = await oeffneKreis(kreis, quelle);
            if (k) { aus.set(kreis.kreis_uuid, { version: kreis.schluessel_version, k }); }
        } catch (fehler) {
            console.warn('[OrdnerV2] Kreisumschlag nicht zu öffnen:', kreis.kreis_uuid, fehler);
        }
    }
    return aus;
}

// ============================================================================
// Ordner entschlüsseln
// ============================================================================

async function freigabeName(o: OrdnerV2Roh, quelle: Schluesselquelle): Promise<string | null> {
    const f = o.freigabe;
    if (!f?.kapsel || !f.encrypted_display_name || !f.display_name_nonce) { return null; }
    const sk = await quelle.privateSchluessel();
    if (!sk) { return null; }
    const ss = await hybridDecapsulate(
        fromBase64(f.kapsel.x25519_ephemeral), fromBase64(f.kapsel.mlkem_ciphertext), sk.x25519PrivateKey, sk.mlKemPrivateKey
    );
    const key = await crypto.subtle.importKey('raw', alsArrayBufferBytes(ss), { name: 'AES-GCM' }, false, ['decrypt']);
    const klar = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromBase64(f.display_name_nonce) }, key, fromBase64(f.encrypted_display_name));
    return new TextDecoder().decode(klar);
}

interface Zwischenstand { name: string | null; quelle: NamensQuelle; definition: DefinitionV2 | null; unlesbar: boolean; defName?: string | null }

async function definitionLesen(o: OrdnerV2Roh, kreise: Map<string, Kreisschluessel>): Promise<{ name: string | null; def: DefinitionV2 | null }> {
    const d = o.definition;
    if (!d) { return { name: null, def: null }; }
    const basis = { version: o.def_version, bearbeiter: d.bearbeiter, geaendertAt: d.geaendert_at };
    const ks = kreise.get(`${d.kreis_uuid}:${d.kreis_schluessel_version}`) ?? kreise.get(d.kreis_uuid);
    if (!ks || ks.version !== d.kreis_schluessel_version) {
        return { name: null, def: { felder: null, ...basis } };
    }
    const kd = kDef(ks.k, d.kreis_uuid, d.kreis_schluessel_version);
    try {
        const name = await nameEntschluesseln(kd, d.name_ct, o.uuid, d.kreis_uuid, d.kreis_schluessel_version, d.name_def_version);
        const felder = await felderEntschluesseln(kd, d.felder_ct, o.uuid, d.kreis_uuid, d.kreis_schluessel_version, d.felder_def_version);
        return { name, def: { felder, ...basis } };
    } catch (fehler) {
        console.warn('[OrdnerV2] Definition nicht zu öffnen:', o.uuid, fehler);
        return { name: null, def: { felder: null, ...basis } };
    }
}

/**
 * Name nach 4.2. Abweichung (Stufe 1): Beim Eigentümer gilt der Altname,
 * solange er nicht als veraltet markiert ist – der Web-Client benennt in
 * dieser Stufe noch mit `vault_update_folder` um, und das schreibt nur den
 * Altnamen. Sonst zeigte die Liste nach dem Umbenennen den alten Namen.
 */
async function nameUndDefinition(o: OrdnerV2Roh, kreise: Map<string, Kreisschluessel>, quelle: Schluesselquelle): Promise<Zwischenstand> {
    const { name: defName, def } = await definitionLesen(o, kreise);
    return { ...await nameWaehlen(o, defName, def, quelle), defName };
}

async function nameWaehlen(o: OrdnerV2Roh, defName: string | null, def: DefinitionV2 | null, quelle: Schluesselquelle): Promise<Zwischenstand> {
    if (o.ich_bin_eigentuemer && o.legacy_encrypted_name && !o.legacy_name_veraltet) {
        try {
            return { name: await quelle.legacyName(o.legacy_encrypted_name), quelle: 'legacy', definition: def, unlesbar: false };
        } catch (fehler) {
            console.warn('[OrdnerV2] Altname nicht zu öffnen:', o.uuid, fehler);
            if (defName !== null) { return { name: defName, quelle: 'definition', definition: def, unlesbar: false }; }
            return { name: null, quelle: 'legacy', definition: def, unlesbar: true };
        }
    }
    if (defName !== null) { return { name: defName, quelle: 'definition', definition: def, unlesbar: false }; }
    if (o.ich_bin_eigentuemer && o.legacy_encrypted_name) {
        try {
            return { name: await quelle.legacyName(o.legacy_encrypted_name), quelle: 'legacy', definition: def, unlesbar: false };
        } catch {
            return { name: null, quelle: 'legacy', definition: def, unlesbar: true };
        }
    }
    if (!o.ich_bin_eigentuemer) {
        try {
            const n = await freigabeName(o, quelle);
            if (n !== null) { return { name: n, quelle: 'freigabe', definition: def, unlesbar: false }; }
        } catch (fehler) {
            console.warn('[OrdnerV2] Freigabename nicht zu öffnen:', o.uuid, fehler);
        }
    }
    return { name: null, quelle: 'ausstehend', definition: def, unlesbar: false };
}

/** 3.4 Integritätsprüfung: Index des Elternkreises nachrechnen. */
export function indexPruefen(o: OrdnerV2Roh, name: string | null, kreise: Map<string, Kreisschluessel>): boolean | null {
    if (!name || !o.name_index || !o.eltern_kreis_uuid || o.name_index_kreis_version === null) { return null; }
    const ks = kreise.get(o.eltern_kreis_uuid);
    if (!ks || ks.version !== o.name_index_kreis_version) { return null; }
    try {
        const idx = blindIndex(kIdx(ks.k, o.eltern_kreis_uuid, ks.version), o.parent_uuid, name);
        return toBase64(idx) === o.name_index;
    } catch {
        return false;
    }
}

function gleicherIndexName(a: string, b: string): boolean {
    try {
        return bytesGleich(normalisiereName(a), normalisiereName(b));
    } catch {
        return false;
    }
}

function bytesGleich(a: Uint8Array, b: Uint8Array): boolean {
    return a.length === b.length && a.every((x, i) => x === b[i]);
}

/**
 * Gegen welchen Namen der Index geprüft wird (Befund B2 der Abnahme vom
 * 27.11.2026): Beim Eigentümer mit gültigem Altnamen bildet die Einrichtung
 * den Index aus dem ALTNAMEN, also wird auch gegen ihn geprüft. Passt er
 * nicht und weicht der Altname vom Definitionsnamen ab, wurde über die alte
 * Schnittstelle umbenannt und der Index ist noch nicht neu gebildet – das ist
 * kein Integritätsfehler, sondern „wird eingerichtet“. Eine Warnung gibt es
 * nur, wenn der Index zu keinem der beiden möglichen Namen passt, obwohl sie
 * gleich sind, oder wenn die Definition der maßgebliche Name ist.
 */
export function nameStand(
    o: OrdnerV2Roh, name: string | null, quelle: NamensQuelle, defName: string | null, kreise: Map<string, Kreisschluessel>
): { nameGeprueft: boolean | null; nameWirdEingerichtet: boolean } {
    if (quelle === 'legacy' && name !== null) {
        const passt = indexPruefen(o, name, kreise);
        if (passt !== false) { return { nameGeprueft: passt, nameWirdEingerichtet: false }; }
        if (defName !== null && !gleicherIndexName(name, defName)) {
            return { nameGeprueft: null, nameWirdEingerichtet: true };
        }
        return { nameGeprueft: false, nameWirdEingerichtet: false };
    }
    return { nameGeprueft: indexPruefen(o, defName ?? name, kreise), nameWirdEingerichtet: false };
}

export function istEingerichtet(antwort: OrdnerbaumAntwort): boolean {
    return antwort.kreise.some(k => k.ist_privatkreis && k.umschlag !== null && k.umschlag.art === 'eigentuemer');
}

export async function entschluessleOrdnerbaum(antwort: OrdnerbaumAntwort, quelle: Schluesselquelle): Promise<Ordnerbaum> {
    const kreise = await oeffneKreise(antwort, quelle);
    const historisch = new Map<string, Kreisschluessel>();
    for (const kreis of antwort.kreise) {
        for (const u of kreis.historische_umschlaege ?? []) {
            if (u.art !== 'eigentuemer' || u.schluessel_version >= kreis.schluessel_version) { continue; }
            try {
                const k = await oeffneKreis({ ...kreis, schluessel_version: u.schluessel_version, umschlag: u }, quelle);
                if (k) { historisch.set(`${kreis.kreis_uuid}:${u.schluessel_version}`, { k, version: u.schluessel_version }); }
            } catch { /* Unlesbare alte Definition bleibt gesperrt. Kein Schreiben mit Ersatzwerten. */ }
        }
    }
    const leseSchluessel = new Map([...kreise, ...historisch]);
    let unvollstaendig = false;
    const ordner: OrdnerV2[] = [];
    for (const o of antwort.ordner) {
        const z = await nameUndDefinition(o, leseSchluessel, quelle);
        if (z.unlesbar) { unvollstaendig = true; }
        ordner.push({
            uuid: o.uuid,
            roh: o,
            name: z.name ?? '',
            nameQuelle: z.name === null && z.quelle !== 'ausstehend' ? 'ausstehend' : z.quelle,
            definition: z.definition,
            definitionsName: z.defName ?? null,
            altnameUnlesbar: z.unlesbar,
            ...nameStand(o, z.name, z.quelle, z.defName ?? null, kreise)
        });
    }
    return {
        eingerichtet: istEingerichtet(antwort),
        ordner,
        kreisSchluessel: kreise,
        historischeKreisSchluessel: historisch,
        offeneArbeit: antwort.offene_arbeit_anzahl ?? 0,
        antwort,
        unvollstaendig
    };
}

// ============================================================================
// Abbildung auf die bestehende Liste (VaultFolder)
// ============================================================================

export interface ListenOrdner {
    uuid: string;
    name: string;
    parentUuid: string | null;
    color: string;
    sortOrder: number;
    emailCount: number;
    unreadCount: number;
    createdAt: string;
    updatedAt: string;
}

/** Wie in `vault-folders.ts`: Altordner, die Systemordner doppeln, fallen weg. */
export const SYSTEM_ORDNER_NAMEN = new Set(['inbox', 'sent', 'drafts', 'trash', 'spam', 'flagged']);

/**
 * Eigene, aktive Ordner in der Form der alten Liste. Gelöschte bleiben in
 * Stufe 1 ausgeblendet („Gelöschte Elemente“ kommt in Stufe 3); fremde
 * Freigaben zeigt weiterhin der Abschnitt „Mit mir geteilt“.
 */
export function ordnerbaumZuListe(baum: Ordnerbaum, platzhalter: string): ListenOrdner[] {
    const liste = baum.ordner
        .filter(o => o.roh.ich_bin_eigentuemer && o.roh.zustand === 'aktiv')
        .map((o): ListenOrdner => ({
            uuid: o.uuid,
            // beb0a104: unlesbarer Altname wie in der alten Liste als „[Encrypted]“, nie als leerer Name.
            name: o.altnameUnlesbar ? '[Encrypted]' : o.nameQuelle === 'ausstehend' ? platzhalter : o.name,
            parentUuid: o.roh.parent_uuid,
            color: o.roh.color,
            sortOrder: o.roh.sort_order,
            emailCount: o.roh.email_count,
            unreadCount: o.roh.unread_count,
            createdAt: '',
            updatedAt: o.definition?.geaendertAt ?? ''
        }))
        .filter(f => !SYSTEM_ORDNER_NAMEN.has(f.name.toLowerCase()));
    liste.sort((a, b) => a.sortOrder - b.sortOrder);
    return liste;
}

/** Ordner mit Namensdoppel (Server-Markierung `einrichtung = 'namensdoppel'`). */
export function namensdoppelUuids(baum: Ordnerbaum): Set<string> {
    return new Set(baum.ordner.filter(o => o.roh.einrichtung === 'namensdoppel').map(o => o.uuid));
}

// ============================================================================
// 4.3 Bereichsvorgaben (Entscheidung 52)
// ============================================================================

export interface Bereichsvorgaben {
    uebergeordnet: OrdnerV2 | null;
    geschwister: OrdnerV2[];
    /** Zahl an der Zeile: nur lesbare andere Ordner */
    anzahl: number;
}

/**
 * Wie `OrdnerListe::bereichsvorgaben()` (PHP-Referenz): Liste und Zahl nur
 * aus der Antwort, nur `zustand = 'aktiv'` und `rechte.definition_lesen`.
 */
export function bereichsvorgaben(baum: Ordnerbaum, elternUuid: string | null, ohneUuid: string | null = null): Bereichsvorgaben {
    const leer: Bereichsvorgaben = { uebergeordnet: null, geschwister: [], anzahl: 0 };
    let eltern: OrdnerV2 | null = null;
    if (elternUuid !== null) {
        eltern = baum.ordner.find(o => o.uuid === elternUuid) ?? null;
        if (eltern === null || eltern.roh.zustand !== 'aktiv') {
            return leer;
        }
    }
    const geschwister = baum.ordner.filter(o => {
        if (o.uuid === ohneUuid || o.roh.zustand !== 'aktiv' || !o.roh.rechte?.definition_lesen) { return false; }
        if (eltern === null) { return o.roh.parent_uuid === null && o.roh.ich_bin_eigentuemer; }
        return o.roh.parent_uuid === elternUuid && o.roh.eigentuemer.name === eltern.roh.eigentuemer.name;
    });
    return {
        uebergeordnet: eltern !== null && eltern.roh.rechte?.definition_lesen ? eltern : null,
        geschwister,
        anzahl: geschwister.length
    };
}

/** Bereichsvorgaben eines Ordners selbst (Elternordner und andere Ordner darin). */
export function bereichsvorgabenFuer(baum: Ordnerbaum, folderUuid: string): Bereichsvorgaben {
    const o = baum.ordner.find(x => x.uuid === folderUuid);
    if (!o) { return { uebergeordnet: null, geschwister: [], anzahl: 0 }; }
    // Empfänger: steht der Elternordner nicht in der Antwort (Freigabewurzel), entfällt alles.
    if (o.roh.parent_uuid === null && !o.roh.ich_bin_eigentuemer) { return { uebergeordnet: null, geschwister: [], anzahl: 0 }; }
    return bereichsvorgaben(baum, o.roh.parent_uuid, o.uuid);
}

export function hatBereichsvorgaben(v: Bereichsvorgaben): boolean {
    return v.uebergeordnet !== null || v.anzahl > 0;
}
