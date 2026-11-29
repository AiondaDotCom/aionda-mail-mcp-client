/**
 * Ordner v2 – Verschieben mit Kreiswechsel (ordner-v2.md 7.10; Ablauf
 * f649f8e1 v6; Entscheidungen 13, 19, 25, 30, 31, 42). // #29724d75
 *
 * Reines Modell: Hindernisse vor dem Senden, Kreiswechsel erkennen, wer
 * Zugriff gewinnt oder verliert, die Nutzlast mit dem Blind-Index im Ziel.
 * Das Paket (Definitionen unter dem neuen Kreis, Indizes, Umschläge einer
 * neuen Schlüsselversion) kommt aus `ordner-paket.ts`.
 *
 * Verschieben fasst den Altnamen nicht an (7.10: `encrypted_name` bleibt
 * unberührt); alte Clients lesen den Namen danach wie vorher.
 */

import { toBase64 } from '../crypto/encoding.js';

import type { OrdnerV2, Ordnerbaum } from './ordner-baum.js';
import { blindIndex, kIdx } from './ordner-krypto.js';
import { freigabeVersionen, teilbaum } from './ordner-wiederherstellen.js';

export type VerschiebeHindernis =
    | 'unbekannt' | 'geloescht' | 'ziel_fehlt' | 'ziel_geloescht' | 'selbst' | 'teilbaum' | 'unveraendert'
    | 'gesperrt' | 'anderer_eigentuemer' | 'freigabewurzel' | 'recht_fehlt' | 'nicht_eingerichtet';

function ordner(baum: Ordnerbaum, uuid: string | null): OrdnerV2 | undefined {
    return uuid === null ? undefined : baum.ordner.find(o => o.uuid === uuid);
}

/** Kreis, in dem ein Ordner unter `zielParent` läge. `null` = Privatkreis. */
function privatKreisUuid(baum: Ordnerbaum): string | null {
    return baum.antwort.kreise.find(k => k.ist_privatkreis)?.kreis_uuid ?? null;
}

export function zielKreis(baum: Ordnerbaum, zielParent: string | null): string | null {
    if (zielParent === null) { return privatKreisUuid(baum); }
    return ordner(baum, zielParent)?.roh.kreis_uuid ?? null;
}

/**
 * Ob sich der Kreis ändert, sagt erst der Server (Pflicht im Paket, 7.10):
 * Unter einer Bestandsfreigabe ohne bestätigte Vererbung bleibt ein Ordner im
 * Privatkreis (Entscheidung 54), obwohl der Zielordner im Freigabekreis liegt.
 * Live gemessen 29.11.2026: eine Vorab-Rechnung aus `kreis_uuid` meldete
 * fälschlich „Peter erhält Zugriff“. Deshalb gibt es hier KEINE Vorab-Rechnung;
 * `neuerKreisAusPflicht` liest den Kreis aus der Antwort des Servers.
 */
export function neuerKreisAusPflicht(fehlt: Array<{ art: string; folder_uuid?: string; kreis_uuid?: string | null }>, folderUuid: string): string | null {
    return fehlt.find(e => e.art === 'definition' && e.folder_uuid === folderUuid)?.kreis_uuid ?? null;
}

export function verschiebeHindernis(baum: Ordnerbaum, folderUuid: string, zielParent: string | null, gesperrt: Set<string>): VerschiebeHindernis | null {
    const o = ordner(baum, folderUuid);
    if (!o) { return 'unbekannt'; }
    if (o.roh.zustand !== 'aktiv') { return 'geloescht'; }
    if (gesperrt.has(folderUuid) || (zielParent !== null && gesperrt.has(zielParent))) { return 'gesperrt'; }
    if (zielParent === folderUuid) { return 'selbst'; }
    if (zielParent !== null && teilbaum(baum, folderUuid).includes(zielParent)) { return 'teilbaum'; }
    if (zielParent === o.roh.parent_uuid) { return 'unveraendert'; }
    const z = ordner(baum, zielParent);
    if (zielParent !== null && !z) { return 'ziel_fehlt'; }
    if (z && z.roh.zustand !== 'aktiv') { return 'ziel_geloescht'; }
    if (z && z.roh.eigentuemer.name !== o.roh.eigentuemer.name) { return 'anderer_eigentuemer'; }
    if (!o.roh.ich_bin_eigentuemer) {
        if (o.roh.ist_freigabewurzel_fuer_mich) { return 'freigabewurzel'; }
        // Kreis- oder Stufenwechsel (dann nur der Eigentümer) prüft der Server (7.10 Schritt 7).
        if (zielParent === null || !o.roh.rechte?.verschieben_loeschen || !z?.roh.rechte?.unterordner_anlegen) {
            return 'recht_fehlt';
        }
    }
    if (zielKreis(baum, zielParent) === null || o.roh.kreis_uuid === null) { return 'nicht_eingerichtet'; }
    return null;
}

/** Nutzlast für `vault_folder_move` (ohne Paket). */
export function baueVerschiebung(baum: Ordnerbaum, o: OrdnerV2, zielParent: string | null, sendekennung: string): Record<string, unknown> {
    const kreis = zielKreis(baum, zielParent);
    const offen = kreis ? baum.kreisSchluessel.get(kreis) : undefined;
    if (!kreis || !offen) { throw new Error('Schlüssel des Zielkreises fehlt'); }
    if (!o.name || o.altnameUnlesbar || o.nameQuelle === 'ausstehend') { throw new Error('Name nicht lesbar'); }
    const wert = toBase64(blindIndex(kIdx(offen.k, kreis, offen.version), zielParent, o.name));
    return {
        sendekennung,
        folder_uuid: o.uuid,
        alt_parent_uuid: o.roh.parent_uuid,
        ziel_parent_uuid: zielParent,
        erwartete_struct_version: o.roh.struct_version,
        erwartete_def_version: o.roh.def_version,
        erwartete_freigabe_versionen: freigabeVersionen(baum, o.roh.eigentuemer.name),
        name_index: { wert, parent_uuid: zielParent, kreis_uuid: kreis, kreis_schluessel_version: offen.version }
    };
}

/** Wer gewinnt oder verliert Zugriff (Mitglieder vorher/nachher, ohne den Eigentümer)? */
export function zugriffsWechsel(
    vorher: Array<{ name: string; anzeigename: string; rolle: string }>,
    nachher: Array<{ name: string; anzeigename: string; rolle: string }>
): { gewinnen: Array<{ name: string; anzeigename: string }>; verlieren: Array<{ name: string; anzeigename: string }> } {
    const nur = (l: typeof vorher): Map<string, { name: string; anzeigename: string }> =>
        new Map(l.filter(m => m.rolle !== 'eigentuemer').map(m => [m.name, { name: m.name, anzeigename: m.anzeigename }]));
    const a = nur(vorher);
    const b = nur(nachher);
    return {
        gewinnen: [...b.values()].filter(m => !a.has(m.name)),
        verlieren: [...a.values()].filter(m => !b.has(m.name))
    };
}
