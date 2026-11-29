/**
 * Ordner v2 – Wiederherstellen aus „Gelöschte Elemente“ und „Vom Server
 * wiederherstellen“ (ordner-v2.md 7.11, 7.13; Ablauf 972bb6c7 v7). // #29724d75
 *
 * Reines Modell: Ziel bestimmen, Namensprüfung im Ziel, Nutzlast. Das
 * Schlüsselpaket kommt aus `ordner-paket.ts` (Pflicht des Servers).
 *
 * Harte Vorgabe 28.11.2026 („die alten Namen müssen unbedingt lesbar sein“):
 * Ohne Umbenennen schickt das Wiederherstellen KEINEN Altnamen – der
 * gespeicherte bleibt unverändert (7.11 `neuer_name`). Mit Umbenennen geht
 * der neue Altname nur nach dem Rundlauf über den alten Leseweg hinaus.
 */

import type { DefinitionV2Roh, OrdnerV2, Ordnerbaum } from './ordner-baum.js';
import { altnameRundlauf } from './ordner-rundlauf.js';
import { nameGueltig, nameVergebenLokal, type SchreibAbhaengigkeiten } from './ordner-schreiben.js';

export type ZielModus = 'urspruenglich' | 'oberste_ebene' | 'gewaehlt';

export interface WiederherstellZiel {
    modus: ZielModus;
    /** Elternordner nachher (`null` = oberste Ebene) */
    parentUuid: string | null;
}

/** Ursprünglicher Elternordner (Entscheidung 23). */
export function ursprungsEltern(o: OrdnerV2): string | null {
    const g = o.roh.geloescht as { urspr_parent_uuid?: string | null } | null;
    return g && 'urspr_parent_uuid' in g ? (g.urspr_parent_uuid ?? null) : o.roh.parent_uuid;
}

/**
 * Ziel nach Entscheidung 23/42: der ursprüngliche Elternordner, wenn er noch
 * aktiv ist; sonst die oberste Ebene mit Hinweis (`hinweis = true`).
 */
export function ursprungsZiel(baum: Ordnerbaum, o: OrdnerV2): { ziel: WiederherstellZiel; hinweis: boolean } {
    const p = ursprungsEltern(o);
    if (p === null) { return { ziel: { modus: 'urspruenglich', parentUuid: null }, hinweis: false }; }
    const eltern = baum.ordner.find(x => x.uuid === p);
    if (eltern && eltern.roh.zustand === 'aktiv' && eltern.roh.ich_bin_eigentuemer) {
        return { ziel: { modus: 'urspruenglich', parentUuid: p }, hinweis: false };
    }
    return { ziel: { modus: 'oberste_ebene', parentUuid: null }, hinweis: true };
}

/** Gewähltes Ziel gültig? (vorhanden, aktiv, eigen, nicht im Postausgang gesperrt) */
export function zielGueltig(baum: Ordnerbaum, parentUuid: string | null, gesperrt: Set<string>): boolean {
    if (parentUuid === null) { return true; }
    const z = baum.ordner.find(x => x.uuid === parentUuid);
    return z !== undefined && z.roh.zustand === 'aktiv' && z.roh.ich_bin_eigentuemer && !gesperrt.has(parentUuid);
}

/** Name im Ziel schon vergeben (lokal, inkl. Postausgang)? */
export function nameImZielVergeben(baum: Ordnerbaum, ziel: string | null, name: string, folderUuid: string, imPostausgang: string[]): boolean {
    return nameVergebenLokal(baum, ziel, name, folderUuid, imPostausgang) !== null;
}

/**
 * Freigabeversionen der Kreise eines Eigentümers (Vorgabe: das eigene Konto).
 * Nur SEINE Kreise: Der Server vergleicht jeden genannten Kreis mit dem Bestand
 * dieses Eigentümers; ein fremder Kreis (Freigabe an mich) zählte dort als
 * „abweichend“ (live gemessen 29.11.2026: 209 `freigabe_version`).
 */
export function freigabeVersionen(baum: Ordnerbaum, eigentuemer?: string): Record<string, number> {
    const wer = eigentuemer ?? baum.antwort.kreise.find(k => k.ist_privatkreis)?.eigentuemer.name;
    const aus: Record<string, number> = {};
    for (const k of baum.antwort.kreise) {
        if (k.eigentuemer.name === wer) { aus[k.kreis_uuid] = k.freigabe_version; }
    }
    return aus;
}

export type Auswahl = Array<{ art: 'ordner'; uuid: string; erwartete_struct_version: number } | { art: 'email'; uuid: string }>;

export interface WiederherstellEingabe {
    sendekennung: string;
    quelle: 'geloescht' | 'wiederherstellbar';
    auswahl: Auswahl;
    ziel?: WiederherstellZiel;
    freigaben?: 'wiederbeleben' | 'verwerfen';
    freigabeVersionen?: Record<string, number>;
    /** neuer Altname, nur bei genau einem Ordner und nur nach dem Rundlauf */
    neuerAltname?: string;
    paket?: Record<string, unknown>;
}

export function baueWiederherstellung(e: WiederherstellEingabe): Record<string, unknown> {
    if (e.auswahl.length === 0 || e.auswahl.length > 500) { throw new Error('Auswahl 1-500'); }
    const mitOrdner = e.auswahl.some(a => a.art === 'ordner');
    const p: Record<string, unknown> = { sendekennung: e.sendekennung, quelle: e.quelle, auswahl: e.auswahl };
    if (mitOrdner) {
        if (!e.ziel || !e.freigaben) { throw new Error('Ziel und Freigaben sind Pflicht, sobald ein Ordner gewählt ist'); }
        p.ziel = e.ziel.modus === 'gewaehlt' ? { modus: 'gewaehlt', parent_uuid: e.ziel.parentUuid } : { modus: e.ziel.modus };
        p.freigaben = e.freigaben;
        p.erwartete_freigabe_versionen = e.freigabeVersionen ?? {};
        p.paket = e.paket ?? {};
    }
    if (e.neuerAltname !== undefined) {
        if (e.auswahl.filter(a => a.art === 'ordner').length !== 1) { throw new Error('neuer_name nur bei genau einem Ordner'); }
        if (e.neuerAltname === '') { throw new Error('leerer Altname'); }
        p.neuer_name = { legacy_encrypted_name: e.neuerAltname };
    }
    return p;
}

/**
 * Neuer Altname für „bei gleichem Namen umbenennen“ (dupChoice): erst
 * bilden, dann über den ALTEN Leseweg zurücklesen; scheitert das, wirft der
 * Rundlauf und es geht nichts hinaus.
 */
export async function neuerAltname(name: string, folderUuid: string, deps: Pick<SchreibAbhaengigkeiten, 'altVerschluesseln' | 'altLesen'>): Promise<string> {
    if (!nameGueltig(name)) { throw new Error('Name ungültig'); }
    const alt = await deps.altVerschluesseln(name);
    await altnameRundlauf(alt, name, folderUuid, deps.altLesen);
    return alt;
}

/** Alle gelöschten Nachfahren (samt Ordner selbst) – sie kommen mit zurück. */
export function teilbaum(baum: Ordnerbaum, folderUuid: string): string[] {
    const aus = [folderUuid];
    for (let i = 0; i < aus.length; i++) {
        for (const o of baum.ordner) {
            if (o.roh.parent_uuid === aus[i] && !aus.includes(o.uuid)) { aus.push(o.uuid); }
        }
    }
    return aus;
}

// ============================================================================
// „Wiederherstellbare Elemente“ (7.13)
// ============================================================================

export interface WiederherstellbarOrdner {
    uuid: string;
    parentUuid: string | null;
    wurzel: boolean;
    structVersion: number;
    defVersion: number;
    legacyName: string | null;
    definition: Pick<DefinitionV2Roh, 'name_ct' | 'name_def_version' | 'felder_ct' | 'felder_def_version' | 'kreis_uuid' | 'kreis_schluessel_version'> | null;
    vernichtungAb: string;
    emails: number;
    bytes: number;
    freigabenRuhend: Array<{ name: string; anzeigename: string; in_firma: boolean }>;
}

export interface WiederherstellbarMail {
    uuid: string;
    folderUuid: string | null;
    roh: Record<string, unknown>;
    vernichtungAb: string;
    purgedAt: string;
}

export function leseWiederherstellbar(a: Record<string, unknown>): { ordner: WiederherstellbarOrdner[]; mails: WiederherstellbarMail[]; cursor: string | null } {
    const ordner = (Array.isArray(a.ordner) ? a.ordner : []) as Array<Record<string, unknown>>;
    const mails = (Array.isArray(a.mails) ? a.mails : []) as Array<Record<string, unknown>>;
    return {
        ordner: ordner.map(o => ({
            uuid: String(o.uuid),
            parentUuid: (o.parent_uuid as string | null) ?? null,
            wurzel: o.wurzel === true,
            structVersion: Number(o.struct_version ?? 0),
            defVersion: Number(o.def_version ?? 0),
            legacyName: (o.legacy_encrypted_name as string | null) ?? null,
            definition: (o.definition as WiederherstellbarOrdner['definition']) ?? null,
            vernichtungAb: String(o.vernichtung_ab ?? ''),
            emails: Number(o.emails ?? 0),
            bytes: Number(o.bytes ?? 0),
            freigabenRuhend: Array.isArray(o.freigaben_ruhend) ? (o.freigaben_ruhend as WiederherstellbarOrdner['freigabenRuhend']) : []
        })),
        mails: mails.map(m => ({
            uuid: String(m.uuid),
            folderUuid: (m.folder_uuid as string | null) ?? null,
            roh: m,
            vernichtungAb: String(m.vernichtung_ab ?? ''),
            purgedAt: String(m.purged_at ?? '')
        })),
        cursor: typeof a.cursor === 'string' && a.cursor !== '' ? a.cursor : null
    };
}

/**
 * Wer bekommt durch das Wiederherstellen wieder Zugriff? Aus der Pflicht des
 * Servers: jeder Mitglieds-Umschlag eines wieder aktiven Kreises.
 */
export function zugriffNachher(fehlt: Array<{ art: string; rolle?: string; empfaenger?: string }>): string[] {
    return [...new Set(fehlt.filter(e => e.art === 'umschlag' && e.rolle === 'mitglied' && e.empfaenger).map(e => e.empfaenger as string))];
}
