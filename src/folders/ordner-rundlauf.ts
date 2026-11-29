/**
 * Ordner v2 – Rundlauf vor dem Senden (Ticket 2a3e82b7). // #e6e1e35f
 *
 * Jede Definition, jeder Altname und jeder Eigentümer-Umschlag, den der
 * Client baut, wird VOR dem Senden mit genau dem Schlüssel und der AAD
 * wieder geöffnet, mit denen ihn jeder Leser öffnen wird, und Byte für Byte
 * mit dem eingegebenen Klartext verglichen. Scheitert das, geht nichts
 * hinaus (Vorgabe des Auftraggebers 28.11.2026: „die alten Namen müssen
 * unbedingt lesbar sein“). Für den Altnamen ist der Leser der alte Leseweg
 * `decryptFolderName` – damit sehen alte Clients den richtigen Namen.
 */

import {
    anzeigeName,
    felderEntschluesseln,
    felderGleich,
    nameEntschluesseln,
    umschlagEigentuemerOeffnen,
    type OrdnerFelder
} from './ordner-krypto.js';

export type RundlaufTeil = 'name' | 'felder' | 'altname' | 'umschlag';

export class RundlaufFehler extends Error {
    readonly teil: RundlaufTeil;
    readonly folderUuid: string | null;
    constructor(teil: RundlaufTeil, folderUuid: string | null, ursache?: unknown) {
        super(`Rundlauf gescheitert: ${teil}${folderUuid ? ` (${folderUuid})` : ''}`);
        this.name = 'RundlaufFehler';
        this.teil = teil;
        this.folderUuid = folderUuid;
        if (ursache !== undefined) { (this as { cause?: unknown }).cause = ursache; }
    }
}

function gleich(a: Uint8Array, b: Uint8Array): boolean {
    return a.length === b.length && a.every((x, i) => x === b[i]);
}

const kodierer = new TextEncoder();

/** Name-Blob wieder öffnen und mit `anzeige(name)` vergleichen (3.6). */
export async function nameRundlauf(
    kDefinition: Uint8Array, nameCt: string, name: string, folderUuid: string, kreisUuid: string, version: number, defVersion: number
): Promise<void> {
    let offen: string;
    try {
        offen = await nameEntschluesseln(kDefinition, nameCt, folderUuid, kreisUuid, version, defVersion);
    } catch (fehler) {
        throw new RundlaufFehler('name', folderUuid, fehler);
    }
    if (!gleich(kodierer.encode(offen), kodierer.encode(anzeigeName(name)))) {
        throw new RundlaufFehler('name', folderUuid);
    }
}

/** Felder-Blob wieder öffnen; `null` heißt „alle leer, keines bewusst leer“. */
export async function felderRundlauf(
    kDefinition: Uint8Array, felderCt: string | null, felder: OrdnerFelder, folderUuid: string, kreisUuid: string, version: number, defVersion: number
): Promise<void> {
    let offen: OrdnerFelder;
    try {
        offen = await felderEntschluesseln(kDefinition, felderCt, folderUuid, kreisUuid, version, felderCt === null ? null : defVersion);
    } catch (fehler) {
        throw new RundlaufFehler('felder', folderUuid, fehler);
    }
    if (!felderGleich(offen, felder)) {
        throw new RundlaufFehler('felder', folderUuid);
    }
}

/**
 * Altname über den ALTEN Leseweg öffnen. Ein leerer oder unlesbarer Altname
 * geht nie hinaus; verglichen wird mit genau dem Text, der verschlüsselt wurde.
 */
export async function altnameRundlauf(
    altname: string, name: string, folderUuid: string | null, altLesen: (enc: string) => Promise<string>
): Promise<void> {
    if (altname === '') { throw new RundlaufFehler('altname', folderUuid); }
    let offen: string;
    try {
        offen = await altLesen(altname);
    } catch (fehler) {
        throw new RundlaufFehler('altname', folderUuid, fehler);
    }
    if (offen === '' || !gleich(kodierer.encode(offen), kodierer.encode(name))) {
        throw new RundlaufFehler('altname', folderUuid);
    }
}

/** Eigentümer-Umschlag wieder öffnen und mit dem Kreisschlüssel vergleichen. */
export async function umschlagRundlauf(
    master: Uint8Array, umschlag: Uint8Array, kKreis: Uint8Array, kreisUuid: string, version: number
): Promise<void> {
    let offen: Uint8Array;
    try {
        offen = await umschlagEigentuemerOeffnen(master, umschlag, kreisUuid, version);
    } catch (fehler) {
        throw new RundlaufFehler('umschlag', null, fehler);
    }
    if (!gleich(offen, kKreis)) { throw new RundlaufFehler('umschlag', null); }
}
