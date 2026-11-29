/**
 * Ordner v2 – Anlegen und Bearbeiten (ordner-v2.md 7.1, 7.2; Abläufe
 * 16536f37 v16 „Erstellen“, b4575067 v7 „Bearbeiten“). // #e6e1e35f
 *
 * Baut die Nutzlast mit echter Kryptografie und dem Rundlauf (2a3e82b7):
 * Definition, Felder und Altname werden vor dem Senden mit dem Schlüssel
 * des Lesers wieder geöffnet. Der Altname geht über den alten Leseweg
 * (`decryptFolderName`) – alte Clients sehen den Ordner mit richtigem Namen.
 *
 * Harte Vorgabe 28.11.2026: Kein Weg schreibt einen leeren, NULL- oder
 * unlesbaren Altnamen. Der Eigentümer schickt beim Anlegen und Umbenennen
 * immer einen lesbaren Altnamen; scheitert dessen Rundlauf, geht nichts hinaus.
 *
 * Ohne DOM und ohne `encryptedRequest`: Senden und Altnamen kommen über
 * `SchreibAbhaengigkeiten`.
 */

import { toBase64 } from '../crypto/encoding.js';

import type { OrdnerV2, Ordnerbaum } from './ordner-baum.js';
import {
    aadDefinition,
    anzeigeName,
    blindIndex,
    felderGleich,
    felderVerschluesseln,
    felderZuJson,
    istLeer,
    kDef,
    kIdx,
    nameVerschluesseln,
    normalisiereName,
    utf8,
    versiegeln,
    type OrdnerFelder
} from './ordner-krypto.js';
import { altnameRundlauf, felderRundlauf, nameRundlauf } from './ordner-rundlauf.js';

export interface SchreibAbhaengigkeiten {
    /** Altname mit dem Master-Key (Format `vault_list_folders`) */
    altVerschluesseln(name: string): Promise<string>;
    /** der ALTE Leseweg (`decryptFolderName`) */
    altLesen(enc: string): Promise<string>;
    neueUuid(): string;
}

export type BauFehler =
    | 'name_fehlt' | 'name_ungueltig' | 'eltern_fehlt' | 'eltern_geloescht' | 'recht_fehlt' | 'freigabewurzel'
    | 'schluessel_fehlt' | 'nicht_eingerichtet' | 'nichts_geaendert';

export class OrdnerBauFehler extends Error {
    readonly grund: BauFehler;
    constructor(grund: BauFehler) {
        super(grund);
        this.name = 'OrdnerBauFehler';
        this.grund = grund;
    }
}

export interface GebauteSendung {
    befehl: 'vault_folder_create_v2' | 'vault_folder_edit';
    /** fertige Nutzlast mit allen Base64-Texten; beim Wiederholen unverändert (Abschnitt 2) */
    params: Record<string, unknown>;
    folderUuid: string;
    elternUuid: string | null;
    name: string;
}

function privatKreis(baum: Ordnerbaum): { uuid: string; version: number; k: Uint8Array } | null {
    const k = baum.antwort.kreise.find(x => x.ist_privatkreis);
    if (!k) { return null; }
    const offen = baum.kreisSchluessel.get(k.kreis_uuid);
    return offen ? { uuid: k.kreis_uuid, version: offen.version, k: offen.k } : null;
}

function kreisVon(baum: Ordnerbaum, kreisUuid: string | null): { uuid: string; version: number; k: Uint8Array } | null {
    if (!kreisUuid) { return null; }
    const offen = baum.kreisSchluessel.get(kreisUuid);
    return offen ? { uuid: kreisUuid, version: offen.version, k: offen.k } : null;
}

/** Name gültig im Sinne von 3.3/3.6 (nicht leer nach Normalisierung, höchstens 255 Zeichen). */
export function nameGueltig(name: string): boolean {
    if (istLeer(name)) { return false; }
    try { normalisiereName(name); } catch { return false; }
    return Array.from(anzeigeName(name)).length <= 255;
}

export function elternOrdner(baum: Ordnerbaum, elternUuid: string | null): OrdnerV2 | null {
    return elternUuid === null ? null : (baum.ordner.find(o => o.uuid === elternUuid) ?? null);
}

/** Recht zum Anlegen im Elternordner (Entscheidungen 3, 12; Server erzwingt es erneut). */
export function darfAnlegen(baum: Ordnerbaum, elternUuid: string | null): boolean {
    if (elternUuid === null) { return true; }
    const e = elternOrdner(baum, elternUuid);
    return e !== null && e.roh.zustand === 'aktiv' && (e.roh.ich_bin_eigentuemer || e.roh.rechte?.unterordner_anlegen === true);
}

/** `vault_folder_create_v2` (7.1). */
export async function baueAnlage(
    baum: Ordnerbaum, eingabe: { name: string; elternUuid: string | null; felder: OrdnerFelder; color?: string; sendekennung: string },
    deps: SchreibAbhaengigkeiten
): Promise<GebauteSendung> {
    const name = anzeigeName(eingabe.name);
    if (!nameGueltig(name)) { throw new OrdnerBauFehler('name_fehlt'); }
    if (!baum.eingerichtet) { throw new OrdnerBauFehler('nicht_eingerichtet'); }
    const eltern = elternOrdner(baum, eingabe.elternUuid);
    if (eingabe.elternUuid !== null && !eltern) { throw new OrdnerBauFehler('eltern_fehlt'); }
    if (eltern && eltern.roh.zustand !== 'aktiv') { throw new OrdnerBauFehler('eltern_geloescht'); }
    if (!darfAnlegen(baum, eingabe.elternUuid)) { throw new OrdnerBauFehler('recht_fehlt'); }

    // Kreis des neuen Ordners = Kreis des Elternordners; oberste Ebene = Privatkreis.
    // Der Index wird mit demselben Kreis gebildet (3.4: Kreis des Elternordners).
    const kreis = eltern ? kreisVon(baum, eltern.roh.kreis_uuid) : privatKreis(baum);
    if (!kreis) { throw new OrdnerBauFehler(eltern && !eltern.roh.kreis_uuid ? 'nicht_eingerichtet' : 'schluessel_fehlt'); }
    const eigentuemer = eltern === null || eltern.roh.ich_bin_eigentuemer;

    const folderUuid = deps.neueUuid();
    const kd = kDef(kreis.k, kreis.uuid, kreis.version);
    const nameCt = await nameVerschluesseln(kd, name, folderUuid, kreis.uuid, kreis.version, 1);
    await nameRundlauf(kd, nameCt, name, folderUuid, kreis.uuid, kreis.version, 1);
    const felderCt = await felderVerschluesseln(kd, eingabe.felder, folderUuid, kreis.uuid, kreis.version, 1);
    await felderRundlauf(kd, felderCt, eingabe.felder, folderUuid, kreis.uuid, kreis.version, 1);
    const index = toBase64(blindIndex(kIdx(kreis.k, kreis.uuid, kreis.version), eingabe.elternUuid, name));

    const params: Record<string, unknown> = {
        sendekennung: eingabe.sendekennung,
        folder_uuid: folderUuid,
        parent_uuid: eingabe.elternUuid,
        color: eingabe.color ?? '#6366f1',
        definition: { name_ct: nameCt, ...(felderCt !== null ? { felder_ct: felderCt } : {}), kreis_uuid: kreis.uuid, kreis_schluessel_version: kreis.version },
        name_index: { wert: index, parent_uuid: eingabe.elternUuid, kreis_uuid: kreis.uuid, kreis_schluessel_version: kreis.version }
    };
    if (eigentuemer) {
        // Pflicht für den Eigentümer, und immer lesbar über den alten Leseweg.
        const alt = await deps.altVerschluesseln(name);
        await altnameRundlauf(alt, name, folderUuid, deps.altLesen);
        params.legacy_encrypted_name = alt;
    }
    return { befehl: 'vault_folder_create_v2', params, folderUuid, elternUuid: eingabe.elternUuid, name };
}

/** Recht zum Bearbeiten (Entscheidungen 3, 11). */
export function bearbeitungsRechte(o: OrdnerV2): { felder: boolean; umbenennen: boolean; freigabewurzel: boolean } {
    if (o.roh.ich_bin_eigentuemer) { return { felder: true, umbenennen: true, freigabewurzel: false }; }
    const wurzel = o.roh.ist_freigabewurzel_fuer_mich;
    return { felder: o.roh.rechte?.felder_aendern === true, umbenennen: o.roh.rechte?.umbenennen === true && !wurzel, freigabewurzel: wurzel };
}

/** `vault_folder_edit` (7.2): nur, was sich ändert. */
export async function baueBearbeitung(
    baum: Ordnerbaum, o: OrdnerV2, eingabe: { name: string; felder: OrdnerFelder; basisName: string; basisFelder: OrdnerFelder; basisDefVersion: number; sendekennung: string },
    deps: SchreibAbhaengigkeiten
): Promise<GebauteSendung> {
    const name = anzeigeName(eingabe.name);
    if (!nameGueltig(name)) { throw new OrdnerBauFehler('name_fehlt'); }
    if (o.roh.zustand !== 'aktiv') { throw new OrdnerBauFehler('eltern_geloescht'); }
    const neuerName = name !== anzeigeName(eingabe.basisName);
    const neueFelder = !felderGleich(eingabe.felder, eingabe.basisFelder);
    if (!neuerName && !neueFelder) { throw new OrdnerBauFehler('nichts_geaendert'); }
    const rechte = bearbeitungsRechte(o);
    if (neuerName && rechte.freigabewurzel) { throw new OrdnerBauFehler('freigabewurzel'); }
    if ((neuerName && !rechte.umbenennen) || (neueFelder && !rechte.felder)) { throw new OrdnerBauFehler('recht_fehlt'); }
    const kreis = kreisVon(baum, o.roh.kreis_uuid);
    if (!kreis || !o.definition) { throw new OrdnerBauFehler(o.definition ? 'schluessel_fehlt' : 'nicht_eingerichtet'); }

    const dv = eingabe.basisDefVersion + 1;
    const kd = kDef(kreis.k, kreis.uuid, kreis.version);
    const params: Record<string, unknown> = {
        sendekennung: eingabe.sendekennung,
        folder_uuid: o.uuid,
        erwartete_def_version: eingabe.basisDefVersion,
        kreis_uuid: kreis.uuid,
        kreis_schluessel_version: kreis.version
    };
    if (neuerName) {
        const nameCt = await nameVerschluesseln(kd, name, o.uuid, kreis.uuid, kreis.version, dv);
        await nameRundlauf(kd, nameCt, name, o.uuid, kreis.uuid, kreis.version, dv);
        params.name_ct = nameCt;
        const ek = kreisVon(baum, o.roh.eltern_kreis_uuid) ?? (o.roh.parent_uuid === null ? privatKreis(baum) : null);
        if (!ek) { throw new OrdnerBauFehler('schluessel_fehlt'); }
        params.name_index = {
            wert: toBase64(blindIndex(kIdx(ek.k, ek.uuid, ek.version), o.roh.parent_uuid, name)),
            parent_uuid: o.roh.parent_uuid, kreis_uuid: ek.uuid, kreis_schluessel_version: ek.version
        };
        if (o.roh.ich_bin_eigentuemer) {
            // Beim Umbenennen immer mitschicken, immer lesbar (Vorgabe 28.11.2026).
            const alt = await deps.altVerschluesseln(name);
            await altnameRundlauf(alt, name, o.uuid, deps.altLesen);
            params.legacy_encrypted_name = alt;
        }
    }
    if (neueFelder) {
        // Felder leeren = Blob mit leeren Texten (7.2), nie `null` beim Bearbeiten.
        const felderCt = await felderVerschluesseln(kd, eingabe.felder, o.uuid, kreis.uuid, kreis.version, dv)
            ?? await felderLeerBlob(kd, eingabe.felder, o.uuid, kreis.uuid, kreis.version, dv);
        await felderRundlauf(kd, felderCt, eingabe.felder, o.uuid, kreis.uuid, kreis.version, dv);
        params.felder_ct = felderCt;
    }
    return { befehl: 'vault_folder_edit', params, folderUuid: o.uuid, elternUuid: o.roh.parent_uuid, name };
}

async function felderLeerBlob(kd: Uint8Array, felder: OrdnerFelder, f: string, k: string, v: number, dv: number): Promise<string> {
    return toBase64(await versiegeln(kd, utf8(felderZuJson(felder)), aadDefinition('felder', f, k, v, dv)));
}

/** Ein Eintrag aus `fehlt`/`ueberzaehlig` (ordner-v2.md 6.2 Schritt 6). */
export interface PflichtEintrag {
    art: 'umschlag' | 'definition' | 'index' | 'kreis' | 'kapsel' | string;
    kreis_uuid?: string | null;
    ist_privatkreis?: boolean;
    wurzel_folder_uuid?: string | null;
    schluessel_version?: number;
    empfaenger?: string;
    rolle?: 'eigentuemer' | 'mitglied';
    folder_uuid?: string;
    eltern_kreis_uuid?: string | null;
    eltern_ist_privatkreis?: boolean;
    eltern_wurzel_folder_uuid?: string | null;
    grund?: string;
}
