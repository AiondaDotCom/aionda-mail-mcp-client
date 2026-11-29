/**
 * Ordner v2 – Einrichtung der Bestandsordner im Hintergrund
 * (ordner-v2.md 5, 6; Entscheidungen 1, 20, 29, 53, 54). // #772157c2
 *
 * Ablauf (6.3): offene Arbeit lesen → bei Bestandsfreigaben einmal fragen
 * (Vorschau „wer sieht was neu“) → mit Zustimmung neu lesen → Paket bauen →
 * mit neuer Sendekennung senden. Ohne Zustimmung wird OHNE Bestätigung
 * eingerichtet, es erbt niemand still.
 *
 * Alles hier ist ohne DOM; die Oberfläche hängt über `EinrichtungsAbhaengigkeiten`.
 */

const ERROR_CODE_INTERNAL_ERROR = 11;
import { fromBase64, toBase64 } from '../crypto/encoding.js';

import type { Ordnerbaum, Schluesselquelle, StufeV2 } from './ordner-baum.js';
import {
    blindIndex,
    kDef,
    kIdx,
    nameVerschluesseln,
    neuerKreisSchluessel,
    normalisierungVerfuegbar,
    schluesselFingerabdruck,
    umschlagEigentuemerVerpacken,
    umschlagMitgliedVerpacken
} from './ordner-krypto.js';
import { felderBlob } from './ordner-paket.js';
import { nameRundlauf, umschlagRundlauf } from './ordner-rundlauf.js';

// ============================================================================
// Antwort von vault_kreis_offene_arbeit (5)
// ============================================================================

export interface ArbeitsMitglied {
    name: string;
    anzeigename: string;
    rolle: 'eigentuemer' | 'mitglied';
    schluessel_fp: string | null;
}

export interface ArbeitsKreis {
    kreis_uuid: string | null;
    ist_privatkreis: boolean;
    wurzel_folder_uuid: string | null;
    eingerichtet: boolean;
    schluessel_version: number;
    vererbung_bestaetigt: boolean;
    mitglieder: ArbeitsMitglied[];
}

export interface VorschauEintrag { folder_uuid: string; empfaenger: string; anzeigename: string; stufe: StufeV2 }

export interface Aufgabe {
    aufgabe: string;
    ab_paket?: string;
    folder_uuid?: string;
    parent_uuid?: string | null;
    kreis_uuid?: string | null;
    ist_privatkreis?: boolean;
    wurzel_folder_uuid?: string | null;
    schluessel_version?: number;
    def_version?: number;
    empfaenger?: string;
    rolle?: 'eigentuemer' | 'mitglied';
    eltern_kreis_uuid?: string | null;
    eltern_ist_privatkreis?: boolean;
    eltern_wurzel_folder_uuid?: string | null;
    vorschau?: VorschauEintrag[];
    vorschau_stand?: string;
}

export interface OffeneArbeit {
    aufgaben: Aufgabe[];
    kreise: ArbeitsKreis[];
    anzahl: number;
    anzahl_spaeter: number;
}

// ============================================================================
// Paket (6.1)
// ============================================================================

export interface PaketUmschlag {
    kreis_uuid: string;
    schluessel_version: number;
    empfaenger: string;
    art: 'eigentuemer' | 'mitglied';
    umschlag: string;
    x25519_ephemeral?: string;
    mlkem_ciphertext?: string;
    empfaenger_schluessel_fp?: string;
}

export interface Paket {
    kreise?: Array<{ kreis_uuid: string; wurzel_folder_uuid: string | null }>;
    umschlaege?: PaketUmschlag[];
    definitionen?: Array<{ folder_uuid: string; kreis_uuid: string; kreis_schluessel_version: number; def_version: number; name_ct: string; felder_ct: string | null }>;
    indizes?: Array<{ folder_uuid: string; eltern_kreis_uuid: string; kreis_schluessel_version: number; name_index: string }>;
}

export type EinrichtungsFehlerGrund =
    | 'felder_fehlen'
    | 'normalisierung'
    | 'kreisschluessel_fehlt'
    | 'name_fehlt'
    | 'fingerabdruck'
    | 'master_key_fehlt'
    | 'schluessel_fehlen';

export class EinrichtungsFehler extends Error {
    readonly grund: EinrichtungsFehlerGrund;
    constructor(grund: EinrichtungsFehlerGrund, nachricht?: string) {
        super(nachricht ?? grund);
        this.name = 'EinrichtungsFehler';
        this.grund = grund;
    }
}

export interface PaketQuellen {
    rotieren?: ReadonlySet<string>;
    baum: Ordnerbaum;
    quelle: Schluesselquelle;
    /** Klartextnamen der eigenen Ordner (Altnamen), UUID → Name */
    namen: Map<string, string>;
    empfaengerSchluessel(name: string): Promise<{ x25519_public_key: string; mlkem_public_key: string }>;
    neueUuid(): string;
}

export interface GebautesPaket {
    paket: Paket;
    /** lokal erkannte Namensdoppel (Entscheidung 1: vorher prüfen, trotzdem senden) */
    namensdoppel: string[];
}

const SETUP_AUFGABEN = new Set(['privatkreis_fehlt', 'kreis_fehlt', 'umschlag_fehlt', 'umschlag_veraltet', 'definition_fehlt', 'index_fehlt']);

export function setupAufgaben(arbeit: OffeneArbeit): Aufgabe[] {
    return arbeit.aufgaben.filter(a => !a.ab_paket && SETUP_AUFGABEN.has(a.aufgabe));
}

export function vererbungsAufgaben(arbeit: OffeneArbeit): Aufgabe[] {
    return arbeit.aufgaben.filter(a => !a.ab_paket && a.aufgabe === 'vererbung_bestaetigen');
}

function kreisName(istPrivat: boolean | undefined, wurzel: string | null | undefined): string {
    return istPrivat ? 'privat' : `w:${wurzel ?? ''}`;
}

interface KreisImBau { uuid: string; version: number; k: Uint8Array; neu: boolean; arbeit: ArbeitsKreis }

async function mitgliedsUmschlag(
    kreis: KreisImBau, m: ArbeitsMitglied, q: PaketQuellen, master: Uint8Array
): Promise<PaketUmschlag> {
    if (m.rolle === 'eigentuemer') {
        const u = await umschlagEigentuemerVerpacken(master, kreis.k, kreis.uuid, kreis.version);
        // 2a3e82b7: erst öffnen, dann senden.
        await umschlagRundlauf(master, u, kreis.k, kreis.uuid, kreis.version);
        return { kreis_uuid: kreis.uuid, schluessel_version: kreis.version, empfaenger: m.name, art: 'eigentuemer', umschlag: toBase64(u) };
    }
    const schluessel = await q.empfaengerSchluessel(m.name);
    const pkX = fromBase64(schluessel.x25519_public_key ?? '');
    const pkM = schluessel.mlkem_public_key ? fromBase64(schluessel.mlkem_public_key) : null;
    // Fingerabdruck vor dem Verpacken: weicht er ab, nicht verpacken (5).
    // schluesselFingerabdruck wirft MLKEM_FEHLT, wenn ML-KEM fehlt.
    if (m.schluessel_fp === null || schluesselFingerabdruck(pkX, pkM ?? new Uint8Array(0)) !== m.schluessel_fp) {
        throw new EinrichtungsFehler('fingerabdruck', `Schlüssel von ${m.name} passen nicht zum Fingerabdruck`);
    }
    const u = await umschlagMitgliedVerpacken(kreis.k, kreis.uuid, kreis.version, m.name, pkX, pkM);
    return { kreis_uuid: kreis.uuid, schluessel_version: kreis.version, empfaenger: m.name, art: 'mitglied', ...u };
}

async function kreiseVorbereiten(arbeit: OffeneArbeit, q: PaketQuellen): Promise<{ kreise: Map<string, KreisImBau>; paket: Paket; master: Uint8Array }> {
    const master = await q.quelle.masterKey();
    if (!master) { throw new EinrichtungsFehler('master_key_fehlt'); }
    const kreise = new Map<string, KreisImBau>();
    const paket: Paket = { kreise: [], umschlaege: [] };
    for (const ak of arbeit.kreise) {
        const name = kreisName(ak.ist_privatkreis, ak.wurzel_folder_uuid);
        if (!ak.eingerichtet) {
            const uuid = ak.kreis_uuid ?? q.neueUuid();
            const kreis: KreisImBau = { uuid, version: ak.schluessel_version, k: neuerKreisSchluessel(), neu: true, arbeit: ak };
            kreise.set(name, kreis);
            if (ak.kreis_uuid === null) {
                paket.kreise!.push({ kreis_uuid: uuid, wurzel_folder_uuid: ak.ist_privatkreis ? null : ak.wurzel_folder_uuid });
            }
            for (const m of ak.mitglieder) {
                paket.umschlaege!.push(await mitgliedsUmschlag(kreis, m, q, master));
            }
            continue;
        }
        if (ak.kreis_uuid === null) { continue; }
        const offen = q.baum.kreisSchluessel.get(ak.kreis_uuid);
        if (offen && q.rotieren?.has(ak.kreis_uuid) && ak.schluessel_version === offen.version + 1) {
            kreise.set(name, { uuid: ak.kreis_uuid, version: ak.schluessel_version, k: neuerKreisSchluessel(), neu: false, arbeit: ak });
            continue;
        }
        if (offen && offen.version === ak.schluessel_version) {
            kreise.set(name, { uuid: ak.kreis_uuid, version: offen.version, k: offen.k, neu: false, arbeit: ak });
        }
    }
    return { kreise, paket, master };
}

function kreisFuer(kreise: Map<string, KreisImBau>, istPrivat: boolean | undefined, wurzel: string | null | undefined, version: number | undefined): KreisImBau {
    const k = kreise.get(kreisName(istPrivat, wurzel));
    if (!k || (version !== undefined && k.version !== version)) {
        throw new EinrichtungsFehler('kreisschluessel_fehlt', `Kreis ${kreisName(istPrivat, wurzel)} v${version}`);
    }
    return k;
}

function nameVon(q: PaketQuellen, uuid: string | undefined): string {
    const n = uuid ? q.namen.get(uuid) : undefined;
    if (n === undefined) { throw new EinrichtungsFehler('name_fehlt', `Name von ${uuid}`); }
    return n;
}

/** Paket aus den Aufgaben (6.3 Schritte 3–5). */
export async function bauePaket(arbeit: OffeneArbeit, q: PaketQuellen): Promise<GebautesPaket> {
    if (!normalisierungVerfuegbar().ok) {
        throw new EinrichtungsFehler('normalisierung');
    }
    const { kreise, paket, master } = await kreiseVorbereiten(arbeit, q);
    paket.definitionen = [];
    paket.indizes = [];
    const vorhanden = new Set(paket.umschlaege!.map(u => `${u.kreis_uuid}|${u.empfaenger}`));
    const indexJeEltern = new Map<string, string[]>();

    for (const a of setupAufgaben(arbeit)) {
        if (a.aufgabe === 'umschlag_fehlt' || a.aufgabe === 'umschlag_veraltet') {
            const kreis = kreisFuer(kreise, a.ist_privatkreis, a.wurzel_folder_uuid, a.schluessel_version);
            if (vorhanden.has(`${kreis.uuid}|${a.empfaenger}`)) { continue; }
            const m = kreis.arbeit.mitglieder.find(x => x.name === a.empfaenger);
            if (!m) { throw new EinrichtungsFehler('schluessel_fehlen', `Mitglied ${a.empfaenger} fehlt in kreise`); }
            paket.umschlaege!.push(await mitgliedsUmschlag(kreis, m, q, master));
            vorhanden.add(`${kreis.uuid}|${a.empfaenger}`);
        } else if (a.aufgabe === 'definition_fehlt') {
            const kreis = kreisFuer(kreise, a.ist_privatkreis, a.wurzel_folder_uuid, a.schluessel_version);
            const folder = a.folder_uuid as string;
            const kd = kDef(kreis.k, kreis.uuid, kreis.version);
            const name = nameVon(q, folder);
            const nameCt = await nameVerschluesseln(kd, name, folder, kreis.uuid, kreis.version, a.def_version as number);
            // 2a3e82b7: die Definition wird wieder geöffnet und mit dem Namen verglichen, bevor sie hinausgeht.
            await nameRundlauf(kd, nameCt, name, folder, kreis.uuid, kreis.version, a.def_version as number);
            // Bereits gespeicherte S2-Felder müssen auch bei späterer Vererbungsbestätigung mitkommen.
            const o = q.baum.ordner.find(o => o.uuid === folder);
            let felderCt: string | null = null;
            if (o?.roh.definition?.felder_ct != null) {
                if (!o.definition?.felder) { throw new EinrichtungsFehler('felder_fehlen'); }
                felderCt = await felderBlob(kd, o.definition.felder, folder, kreis.uuid, kreis.version, a.def_version as number);
            }
            paket.definitionen.push({
                folder_uuid: folder,
                kreis_uuid: kreis.uuid,
                kreis_schluessel_version: kreis.version,
                def_version: a.def_version as number,
                name_ct: nameCt,
                felder_ct: felderCt
            });
        } else if (a.aufgabe === 'index_fehlt') {
            const kreis = kreisFuer(kreise, a.eltern_ist_privatkreis, a.eltern_wurzel_folder_uuid, a.schluessel_version);
            const folder = a.folder_uuid as string;
            const eltern = a.parent_uuid ?? null;
            const index = toBase64(blindIndex(kIdx(kreis.k, kreis.uuid, kreis.version), eltern, nameVon(q, folder)));
            paket.indizes.push({ folder_uuid: folder, eltern_kreis_uuid: kreis.uuid, kreis_schluessel_version: kreis.version, name_index: index });
            const schl = `${eltern ?? 'root'}|${index}`;
            indexJeEltern.set(schl, [...(indexJeEltern.get(schl) ?? []), folder]);
        }
    }

    // Lokale Doppelprüfung: neue Indizes untereinander und gegen gespeicherte im selben Elternordner.
    for (const o of q.baum.antwort.ordner) {
        if (o.name_index && o.zustand === 'aktiv' && o.ich_bin_eigentuemer) {
            const schl = `${o.parent_uuid ?? 'root'}|${o.name_index}`;
            if (indexJeEltern.has(schl) && !indexJeEltern.get(schl)!.includes(o.uuid)) {
                indexJeEltern.set(schl, [o.uuid, ...indexJeEltern.get(schl)!]);
            }
        }
    }
    const namensdoppel: string[] = [];
    for (const uuids of indexJeEltern.values()) {
        if (uuids.length > 1) { namensdoppel.push(...uuids.slice(1)); }
    }

    for (const feld of ['kreise', 'umschlaege', 'definitionen', 'indizes'] as const) {
        if ((paket[feld]?.length ?? 0) === 0) { delete paket[feld]; }
    }
    return { paket, namensdoppel };
}

// ============================================================================
// Ablauf
// ============================================================================

export type EinrichtungsStatus = 'nichts' | 'eingerichtet' | 'abgelehnt' | 'ungewiss' | 'fehler' | 'namen_unlesbar';

export interface EinrichtungsErgebnis {
    status: EinrichtungsStatus;
    sendekennung?: string;
    /** lokal erkannte und vom Server gemeldete Namensdoppel */
    namensdoppel: string[];
    /** nur die vom Server markierten (`einrichtung = 'namensdoppel'`) – das zeigt die Leiste (#772157c2 N2) */
    serverNamensdoppel: string[];
    vererbungBestaetigt: string[];
    fehler?: string;
    antwort?: Record<string, unknown>;
    /** beb0a104: eigene Ordner, deren Name für eine Aufgabe gebraucht wird und nicht lesbar ist */
    unlesbar?: string[];
    /** Aufgaben mit `ab_paket` (z. B. `legacy_name`) aus der ersten Lesung, für Folgeschritte */
    spaeter?: Aufgabe[];
}

export interface EinrichtungsAbhaengigkeiten extends Omit<PaketQuellen, 'neueUuid'> {
    anfrage(cmd: 'vault_kreis_offene_arbeit' | 'vault_kreis_einrichten', params: Record<string, unknown>): Promise<Record<string, unknown>>;
    /** Dialog „wer sieht was neu“; `true` nur bei ausdrücklicher Zustimmung */
    bestaetigeVererbung(aufgaben: Aufgabe[]): Promise<boolean>;
    neueUuid(): string;
    /**
     * beb0a104: eigene Ordner, deren Altname nicht zu öffnen ist (und die keine
     * lesbare Definition haben). Braucht eine Aufgabe einen dieser Namen, wird
     * NICHTS gesendet – kein Teilpaket –, und der Aufrufer zeigt die Meldung.
     */
    unlesbar?: Set<string>;
}

const NAMENS_AUFGABEN = new Set(['definition_fehlt', 'index_fehlt']);

/** Ordner, deren unlesbarer Name eine offene Aufgabe blockiert (beb0a104). */
export function blockierteOrdner(arbeit: OffeneArbeit, unlesbar: Set<string> | undefined): string[] {
    if (!unlesbar || unlesbar.size === 0) { return []; }
    const aus = new Set<string>();
    for (const a of setupAufgaben(arbeit)) {
        if (NAMENS_AUFGABEN.has(a.aufgabe) && a.folder_uuid && unlesbar.has(a.folder_uuid)) { aus.add(a.folder_uuid); }
    }
    return [...aus];
}

function alsArbeit(antwort: Record<string, unknown>): OffeneArbeit {
    return {
        aufgaben: (antwort.aufgaben as Aufgabe[] | undefined) ?? [],
        kreise: (antwort.kreise as ArbeitsKreis[] | undefined) ?? [],
        anzahl: Number(antwort.anzahl ?? 0),
        anzahl_spaeter: Number(antwort.anzahl_spaeter ?? 0)
    };
}

/** Kein festes Ergebnis (Abschnitt 2): Ausgang ungewiss, mit derselben Kennung nachfragen. */
export function istUngewiss(antwort: Record<string, unknown> | null): boolean {
    if (antwort === null) { return true; }
    if (antwort.success === true) { return false; }
    const code = Number(antwort.error_code);
    return code === ERROR_CODE_INTERNAL_ERROR || code === 225 || !Number.isFinite(code) || code === 0;
}

async function senden(deps: EinrichtungsAbhaengigkeiten, params: Record<string, unknown>): Promise<Record<string, unknown> | null> {
    try {
        return await deps.anfrage('vault_kreis_einrichten', params);
    } catch (fehler) {
        console.warn('[OrdnerV2] Einrichten: Ausgang ungewiss', fehler);
        return null;
    }
}

export async function richteEin(deps: EinrichtungsAbhaengigkeiten): Promise<EinrichtungsErgebnis> {
    const leer: EinrichtungsErgebnis = { status: 'nichts', namensdoppel: [], serverNamensdoppel: [], vererbungBestaetigt: [] };
    const erste = await deps.anfrage('vault_kreis_offene_arbeit', {});
    if (!erste.success) {
        return { ...leer, status: 'fehler', fehler: String(erste.msg ?? 'offene_arbeit'), antwort: erste };
    }
    let arbeit = alsArbeit(erste);
    leer.spaeter = arbeit.aufgaben.filter(a => Boolean(a.ab_paket));
    const blockiert = blockierteOrdner(arbeit, deps.unlesbar);
    if (blockiert.length > 0) {
        // Kein Teilpaket (Entscheidung 28.11.2026): nichts senden, nichts fragen.
        return { ...leer, status: 'namen_unlesbar', unlesbar: blockiert };
    }
    const vererbung = vererbungsAufgaben(arbeit);
    let zugestimmt = false;
    if (vererbung.length > 0) {
        zugestimmt = await deps.bestaetigeVererbung(vererbung);
        if (zugestimmt) {
            const zweite = await deps.anfrage('vault_kreis_offene_arbeit', {
                vererbung_bestaetigen: vererbung.map(a => a.folder_uuid)
            });
            if (!zweite.success) {
                return { ...leer, status: 'fehler', fehler: String(zweite.msg ?? 'offene_arbeit'), antwort: zweite };
            }
            arbeit = alsArbeit(zweite);
            const spaeter = blockierteOrdner(arbeit, deps.unlesbar);
            if (spaeter.length > 0) {
                return { ...leer, status: 'namen_unlesbar', unlesbar: spaeter };
            }
        }
    }
    if (setupAufgaben(arbeit).length === 0 && !zugestimmt) {
        return leer;
    }

    const { paket, namensdoppel } = await bauePaket(arbeit, deps);
    const sendekennung = deps.neueUuid();
    const params: Record<string, unknown> = { sendekennung, paket };
    if (zugestimmt) {
        // vorschau_stand aus Schritt 1 (die gezeigte Liste), nicht aus dem erneuten Lesen.
        params.vererbung_bestaetigen = vererbung.map(a => ({ folder_uuid: a.folder_uuid, vorschau_stand: a.vorschau_stand }));
    }

    let antwort = await senden(deps, params);
    if (istUngewiss(antwort)) {
        // „Erneut versuchen“: dieselbe Kennung mit denselben Daten (Entscheidung 20).
        antwort = await senden(deps, params);
    }
    if (antwort === null || istUngewiss(antwort)) {
        return { status: 'ungewiss', spaeter: leer.spaeter, sendekennung, namensdoppel, serverNamensdoppel: [], vererbungBestaetigt: [], antwort: antwort ?? undefined };
    }
    if (!antwort.success) {
        return { status: 'abgelehnt', spaeter: leer.spaeter, sendekennung, namensdoppel, serverNamensdoppel: [], vererbungBestaetigt: [], fehler: String(antwort.msg ?? antwort.error_code), antwort };
    }
    const serverDoppel = (antwort.namensdoppel as string[] | undefined) ?? [];
    return {
        status: 'eingerichtet',
        spaeter: leer.spaeter,
        sendekennung,
        namensdoppel: [...new Set([...namensdoppel, ...serverDoppel])],
        serverNamensdoppel: serverDoppel,
        vererbungBestaetigt: (antwort.vererbung_bestaetigt as string[] | undefined) ?? [],
        antwort
    };
}
