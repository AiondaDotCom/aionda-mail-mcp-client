/**
 * Ordner v2 – Schlüsselpaket aus der Pflicht des Servers (`fehlt`) bauen,
 * für Wiederherstellen (7.11) und Verschieben (7.10). // #29724d75
 *
 * Der Server nennt mit `FOLDER_KEYS_INCOMPLETE.fehlt` genau, was das Paket
 * enthalten muss (`KreisPaketPruefer`, dieselbe Rechnung wie beim Speichern).
 * Die App baut nur das – ein Nachbau der Pflicht im Client liefe auseinander
 * (Abschnitt 9, „Freigabe 5.11“). Was überzählig wäre, ist ein Leck; deshalb
 * entsteht hier nie ein Eintrag, der nicht in `fehlt` steht.
 *
 * Jeder Geheimtext wird vor dem Senden zurückgelesen (2a3e82b7): Name und
 * Felder mit dem Schlüssel des Lesers, der Eigentümer-Umschlag mit dem
 * Master-Key. Mitglieds-Umschläge öffnet nur das Mitglied; dort wird der
 * Fingerabdruck seiner Schlüssel mitgeschickt und vom Server geprüft.
 *
 * Fortschritt und „Abbrechen“ (Entscheidung 48): `fortschritt` meldet jeden
 * fertigen Eintrag, `signal` bricht vor dem nächsten ab – dann wirft der Bau
 * `PaketAbgebrochen`, und es wird nichts gesendet.
 */

import { fromBase64, toBase64 } from '../crypto/encoding.js';

import type { Ordnerbaum } from './ordner-baum.js';
import {
    aadDefinition,
    blindIndex,
    felderVerschluesseln,
    felderZuJson,
    kDef,
    kIdx,
    nameVerschluesseln,
    neuerKreisSchluessel,
    umschlagEigentuemerVerpacken,
    umschlagMitgliedVerpacken,
    utf8,
    versiegeln,
    type OrdnerFelder
} from './ordner-krypto.js';
import { felderRundlauf, nameRundlauf, umschlagRundlauf } from './ordner-rundlauf.js';
import type { PflichtEintrag } from './ordner-schreiben.js';

export interface PaketInhalt {
    /** Anzeigename (wie in der Definition, `anzeige(name)`) */
    name: string;
    /** gespeicherte Felder; `null` = es gibt keine (`felder_ct = null`) */
    felder: OrdnerFelder | null;
    /** gespeicherte Definitionsversion; die neue ist +1 */
    defVersion: number;
}

export interface PaketQuellenS3 {
    baum: Ordnerbaum;
    masterKey(): Promise<Uint8Array | null>;
    /** Klartext je Ordner; `null` = nicht lesbar (dann wird nichts gebaut) */
    inhalt(folderUuid: string): PaketInhalt | null;
    /** Elternordner NACH der Wirkung (für den Blind-Index) */
    elternNachher(folderUuid: string): string | null;
    empfaengerSchluessel(name: string): Promise<{ x25519_public_key: string; mlkem_public_key: string }>;
    fortschritt?(fertig: number, gesamt: number): void;
    signal?: AbortSignal;
}

export interface PaketS3 {
    umschlaege?: Array<Record<string, unknown>>;
    definitionen?: Array<Record<string, unknown>>;
    indizes?: Array<Record<string, unknown>>;
}

export type PaketFehlerGrund = 'master_key_fehlt' | 'name_fehlt' | 'felder_fehlen' | 'schluessel_fehlt' | 'unbekannte_pflicht';

export class PaketFehler extends Error {
    readonly grund: PaketFehlerGrund;
    readonly folderUuid: string | null;
    constructor(grund: PaketFehlerGrund, folderUuid: string | null = null) {
        super(`Paket: ${grund}${folderUuid ? ` (${folderUuid})` : ''}`);
        this.name = 'PaketFehler';
        this.grund = grund;
        this.folderUuid = folderUuid;
    }
}

export class PaketAbgebrochen extends Error {
    constructor() {
        super('Vorbereitung abgebrochen, nichts gesendet');
        this.name = 'PaketAbgebrochen';
    }
}

type KreisSchluesselTabelle = Map<string, Uint8Array>;

function schluesselName(kreisUuid: string, version: number): string {
    return `${kreisUuid}|${version}`;
}

/**
 * Schlüssel je (Kreis, Version): vorhandene aus dem Baum, für eine Version,
 * die es noch nicht gibt (Rotation, wieder aktiver Kreis), ein neuer aus dem
 * CSPRNG. Neue Versionen entstehen NUR aus Umschlag-Pflichten – eine
 * Definition unter einer unbekannten Version ohne Umschlag ist unbaubar.
 */
function kreisSchluessel(baum: Ordnerbaum, fehlt: PflichtEintrag[]): KreisSchluesselTabelle {
    const tabelle: KreisSchluesselTabelle = new Map();
    for (const [uuid, offen] of baum.kreisSchluessel) {
        tabelle.set(schluesselName(uuid, offen.version), offen.k);
    }
    for (const e of fehlt) {
        if (e.art !== 'umschlag' || !e.kreis_uuid || e.schluessel_version === undefined) { continue; }
        const name = schluesselName(e.kreis_uuid, e.schluessel_version);
        if (!tabelle.has(name)) { tabelle.set(name, neuerKreisSchluessel()); }
    }
    return tabelle;
}

function schluesselFuer(tabelle: KreisSchluesselTabelle, kreisUuid: string | null | undefined, version: number | undefined, folder: string | null): Uint8Array {
    const k = kreisUuid && version !== undefined ? tabelle.get(schluesselName(kreisUuid, version)) : undefined;
    if (!k) { throw new PaketFehler('schluessel_fehlt', folder); }
    return k;
}

function pruefeAbbruch(q: PaketQuellenS3): void {
    if (q.signal?.aborted) { throw new PaketAbgebrochen(); }
}

/** Eigentümer-Umschlag; vor dem Senden mit dem Master-Key zurückgelesen. */
async function eigentuemerUmschlag(master: Uint8Array, k: Uint8Array, e: PflichtEintrag): Promise<Record<string, unknown>> {
    const kreis = e.kreis_uuid as string;
    const v = e.schluessel_version as number;
    const u = await umschlagEigentuemerVerpacken(master, k, kreis, v);
    await umschlagRundlauf(master, u, k, kreis, v);
    return { kreis_uuid: kreis, schluessel_version: v, empfaenger: e.empfaenger, art: 'eigentuemer', umschlag: toBase64(u) };
}

/** Mitglieds-Umschlag mit dem Fingerabdruck der aktuellen Schlüssel (3.5). */
async function mitgliedsUmschlag(q: PaketQuellenS3, k: Uint8Array, e: PflichtEintrag): Promise<Record<string, unknown>> {
    const name = e.empfaenger as string;
    const s = await q.empfaengerSchluessel(name);
    const pkM = s.mlkem_public_key ? fromBase64(s.mlkem_public_key) : null;
    // Ohne ML-KEM wirft umschlagMitgliedVerpacken (kein Downgrade).
    const u = await umschlagMitgliedVerpacken(k, e.kreis_uuid as string, e.schluessel_version as number, name, fromBase64(s.x25519_public_key ?? ''), pkM);
    return { kreis_uuid: e.kreis_uuid, schluessel_version: e.schluessel_version, empfaenger: name, art: 'mitglied', ...u };
}

/**
 * Felder-Blob der neuen Version. Eine Definition mit gespeicherten Feldern
 * braucht `felder_ct` (6.1, `felder_fehlen`): auch wenn alle Texte leer sind,
 * geht dann ein Blob mit leeren Texten hinaus, nie `null`.
 */
export async function felderBlob(kd: Uint8Array, felder: OrdnerFelder, folder: string, kreis: string, v: number, dv: number): Promise<string> {
    const ct = await felderVerschluesseln(kd, felder, folder, kreis, v, dv)
        ?? toBase64(await versiegeln(kd, utf8(felderZuJson(felder)), aadDefinition('felder', folder, kreis, v, dv)));
    await felderRundlauf(kd, ct, felder, folder, kreis, v, dv);
    return ct;
}

async function definition(tabelle: KreisSchluesselTabelle, q: PaketQuellenS3, e: PflichtEintrag): Promise<Record<string, unknown>> {
    const folder = e.folder_uuid as string;
    const inhalt = q.inhalt(folder);
    if (!inhalt) { throw new PaketFehler('name_fehlt', folder); }
    const kreis = e.kreis_uuid as string;
    const v = e.schluessel_version as number;
    const dv = inhalt.defVersion + 1;
    const kd = kDef(schluesselFuer(tabelle, kreis, v, folder), kreis, v);
    const nameCt = await nameVerschluesseln(kd, inhalt.name, folder, kreis, v, dv);
    await nameRundlauf(kd, nameCt, inhalt.name, folder, kreis, v, dv);
    const felderCt = inhalt.felder ? await felderBlob(kd, inhalt.felder, folder, kreis, v, dv) : null;
    return { folder_uuid: folder, kreis_uuid: kreis, kreis_schluessel_version: v, def_version: dv, name_ct: nameCt, felder_ct: felderCt };
}

function index(tabelle: KreisSchluesselTabelle, q: PaketQuellenS3, e: PflichtEintrag): Record<string, unknown> {
    const folder = e.folder_uuid as string;
    const inhalt = q.inhalt(folder);
    if (!inhalt) { throw new PaketFehler('name_fehlt', folder); }
    const kreis = e.eltern_kreis_uuid as string;
    const v = e.schluessel_version as number;
    const k = schluesselFuer(tabelle, kreis, v, folder);
    const wert = blindIndex(kIdx(k, kreis, v), q.elternNachher(folder), inhalt.name);
    return { folder_uuid: folder, eltern_kreis_uuid: kreis, kreis_schluessel_version: v, name_index: toBase64(wert) };
}

/** Paket genau nach `fehlt` (6.1-Form ohne `kreise`). */
export async function bauePaketAusPflicht(fehlt: PflichtEintrag[], q: PaketQuellenS3): Promise<PaketS3> {
    pruefeAbbruch(q);
    const master = await q.masterKey();
    if (!master) { throw new PaketFehler('master_key_fehlt'); }
    const tabelle = kreisSchluessel(q.baum, fehlt);
    const paket: Required<PaketS3> = { umschlaege: [], definitionen: [], indizes: [] };
    let fertig = 0;
    for (const e of fehlt) {
        pruefeAbbruch(q);
        if (e.art === 'umschlag') {
            const k = schluesselFuer(tabelle, e.kreis_uuid, e.schluessel_version, null);
            paket.umschlaege.push(e.rolle === 'eigentuemer' ? await eigentuemerUmschlag(master, k, e) : await mitgliedsUmschlag(q, k, e));
        } else if (e.art === 'definition') {
            paket.definitionen.push(await definition(tabelle, q, e));
        } else if (e.art === 'index') {
            paket.indizes.push(index(tabelle, q, e));
        } else {
            // `kreis` (neue Kreise) und alles Unbekannte baut diese Stelle nicht.
            throw new PaketFehler('unbekannte_pflicht', e.folder_uuid ?? null);
        }
        fertig++;
        q.fortschritt?.(fertig, fehlt.length);
    }
    pruefeAbbruch(q);
    const aus: PaketS3 = {};
    if (paket.umschlaege.length > 0) { aus.umschlaege = paket.umschlaege; }
    if (paket.definitionen.length > 0) { aus.definitionen = paket.definitionen; }
    if (paket.indizes.length > 0) { aus.indizes = paket.indizes; }
    return aus;
}

/** Inhalt eines Ordners aus dem geladenen Baum (aktive und gelöschte Ordner des Eigentümers). */
export function inhaltAusBaum(baum: Ordnerbaum, folderUuid: string): PaketInhalt | null {
    const o = baum.ordner.find(x => x.uuid === folderUuid);
    if (!o || o.altnameUnlesbar || o.nameQuelle === 'ausstehend' || o.name === '') { return null; }
    const gespeicherteFelder = o.roh.definition?.felder_ct ?? null;
    if (gespeicherteFelder !== null && !o.definition?.felder) {
        // Felder gespeichert, aber nicht lesbar: ohne sie wäre die neue Definition unvollständig.
        return null;
    }
    // Der Name der neuen Definition ist der Name, den der Nutzer sieht (beim
    // Eigentümer der lesbare Altname, sonst die Definition) – dieselbe Wahl wie die Liste.
    return { name: o.name, felder: gespeicherteFelder !== null ? o.definition!.felder : null, defVersion: o.roh.def_version };
}
