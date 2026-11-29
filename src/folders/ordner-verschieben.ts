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
import { freigabeVersionen } from './ordner-wiederherstellen.js';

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
