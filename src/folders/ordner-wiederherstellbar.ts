/** Wiederherstellbare Ordner vollständig lesen, bevor neue Geheimtexte entstehen. #29724d75 */
import type { Ordnerbaum } from './ordner-baum.js';
import { felderEntschluesseln, kDef, nameEntschluesseln } from './ordner-krypto.js';
import { PaketFehler, type PaketInhalt } from './ordner-paket.js';
import { leseWiederherstellbar, type WiederherstellbarOrdner } from './ordner-wiederherstellen.js';

export interface WiederherstellbarOffen extends WiederherstellbarOrdner {
    name: string;
    inhalt: PaketInhalt | null;
}

/** Ein fehlender/kaputter Feldblob wird niemals als leere Definition zurückgeschrieben. */
export async function oeffneWiederherstellbar(o: WiederherstellbarOrdner, baum: Ordnerbaum, altLesen: (ct: string) => Promise<string>): Promise<WiederherstellbarOffen> {
    let name: string | null = null;
    if (o.legacyName) {
        try { name = await altLesen(o.legacyName); } catch { /* Definition als zweiter Leseweg */ }
    }
    if (name === '[Encrypted]' || name === '') { name = null; }
    const d = o.definition;
    try {
        const k = d ? (baum.historischeKreisSchluessel?.get(`${d.kreis_uuid}:${d.kreis_schluessel_version}`) ?? baum.kreisSchluessel.get(d.kreis_uuid)) : undefined;
        if (d && (!k || k.version !== d.kreis_schluessel_version || !('felder_ct' in d))) { throw new PaketFehler('schluessel_fehlt', o.uuid); }
        const kd = d && k ? kDef(k.k, d.kreis_uuid, d.kreis_schluessel_version) : null;
        if (name === null && d && kd) {
            name = await nameEntschluesseln(kd, d.name_ct, o.uuid, d.kreis_uuid, d.kreis_schluessel_version, d.name_def_version);
        }
        if (!name || name === '[Encrypted]') { throw new PaketFehler('name_fehlt', o.uuid); }
        const felder = d && kd && d.felder_ct !== null
            ? await felderEntschluesseln(kd, d.felder_ct, o.uuid, d.kreis_uuid, d.kreis_schluessel_version, d.felder_def_version) : null;
        return { ...o, name, inhalt: { name, felder, defVersion: o.defVersion } };
    } catch {
        return { ...o, name: name ?? '[Encrypted]', inhalt: null };
    }
}

/** Seitenfehler sind keine leere oder vollständige Liste. */
export async function ladeWiederherstellbare(lesen: (params: Record<string, unknown>) => Promise<Record<string, unknown> | null>): Promise<ReturnType<typeof leseWiederherstellbar>> {
    const aus: ReturnType<typeof leseWiederherstellbar> = { ordner: [], mails: [], cursor: null };
    const gesehen = new Set<string>();
    do {
        const roh = await lesen({ limit: 200, ...(aus.cursor ? { cursor: aus.cursor } : {}) });
        if (roh?.success !== true) { throw new Error('recoverable_list_failed'); }
        const seite = leseWiederherstellbar(roh);
        aus.ordner.push(...seite.ordner);
        aus.mails.push(...seite.mails);
        aus.cursor = seite.cursor;
        if (aus.cursor && gesehen.has(aus.cursor)) { throw new Error('recoverable_cursor_repeated'); }
        if (aus.cursor) { gesehen.add(aus.cursor); }
    } while (aus.cursor);
    return aus;
}

/** Nur für die gemeinsame Wiederherstellungsplanung; keine aktive Listenanzeige. */
export function baumMitWiederherstellbaren(baum: Ordnerbaum, ordner: WiederherstellbarOffen[]): Ordnerbaum {
    const eigentuemer = baum.antwort.kreise.find(k => k.ist_privatkreis)?.eigentuemer;
    if (!eigentuemer) { throw new PaketFehler('schluessel_fehlt'); }
    return { ...baum, ordner: [...baum.ordner, ...ordner.map(o => ({
        uuid: o.uuid, name: o.name, nameQuelle: 'legacy' as const, nameGeprueft: null,
        nameWirdEingerichtet: false, definitionsName: o.inhalt?.name ?? null, altnameUnlesbar: o.inhalt === null,
        definition: o.definition ? { felder: o.inhalt?.felder ?? null, version: o.defVersion, bearbeiter: null, geaendertAt: null } : null,
        roh: {
            uuid: o.uuid, eigentuemer, ich_bin_eigentuemer: true, parent_uuid: o.parentUuid,
            kreis_uuid: o.definition?.kreis_uuid ?? null, kreis_eingerichtet: true, eltern_kreis_uuid: null,
            color: '', sort_order: 0, zustand: 'geloescht' as const, einrichtung: 'fertig' as const,
            def_version: o.defVersion, struct_version: o.structVersion,
            definition: o.definition ? { ...o.definition, bearbeiter: null, geaendert_at: null } : null,
            name_index: null, name_index_kreis_version: null, legacy_encrypted_name: o.legacyName,
            legacy_name_veraltet: false, stufe: 'eigentuemer' as const,
            rechte: { definition_lesen: true, felder_aendern: true, umbenennen: true, unterordner_anlegen: true, verschieben_loeschen: true, freigaben_verwalten: true },
            ist_freigabewurzel_fuer_mich: false, schluessel_ausstehend: false, freigabe: null,
            email_count: o.emails, unread_count: 0, geloescht: { urspr_parent_uuid: o.parentUuid }
        }
    }))] };
}
