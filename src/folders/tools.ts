import { hybridEncapsulate } from '../crypto/hybrid-kem.js';
import { wrapSharedAttachmentKey } from '../crypto/shared-attachment-keys.js';
/** Local zero-knowledge folder tools. Wire payloads are retained unchanged for retries. */
import { randomUUID, createHash, webcrypto } from 'node:crypto';
import { encryptPhpAesGcm, decryptPhpAesGcm } from '../crypto/aes-gcm.js';
import { fromBase64, toBase64, toHex } from '../crypto/encoding.js';
import { deriveFolderKey } from '../crypto/key-derivation.js';
import { packWrappedKeyForRecipient } from '../crypto/wrapped-key-pack.js';
import type { VaultPrivateKeys } from '../crypto/email-decryptor.js';
import { entschluessleOrdnerbaum, bereichsvorgabenFuer, type Ordnerbaum, type OrdnerbaumAntwort, type OrdnerV2, type Schluesselquelle } from './ordner-baum.js';
import { FELDNAMEN, istLeer, leereFelder, felderGleich, kDef, kIdx, blindIndex, nameVerschluesseln, felderVerschluesseln, type OrdnerFelder } from './ordner-krypto.js';
import { baueAnlage, baueBearbeitung, type PflichtEintrag, type SchreibAbhaengigkeiten } from './ordner-schreiben.js';
import { bauePaket, type OffeneArbeit } from './ordner-einrichtung.js';
import { bauePaketAusPflicht, inhaltAusBaum } from './ordner-paket.js';
import { baueVerschiebung } from './ordner-verschieben.js';
import { freigabeVersionen, ursprungsEltern, leseWiederherstellbar, neuerAltname } from './ordner-wiederherstellen.js';
import { ladeWiederherstellbare, oeffneWiederherstellbar, baumMitWiederherstellbaren } from './ordner-wiederherstellbar.js';
import { altnameRundlauf, nameRundlauf, felderRundlauf } from './ordner-rundlauf.js';
import { buildShare } from './share.js';
import { FolderOutbox } from './outbox.js';
type Obj = Record<string, unknown>;
export interface FolderToolDependencies {
    outbox?: FolderOutbox;
    call(name: string, args: Obj): Promise<Obj>;
    masterKey(): Uint8Array | null;
    privateKeys(): VaultPrivateKeys | null;
    publicKeys(): {
        x25519: Uint8Array;
        mlkem: Uint8Array;
    } | null;
    contentKey(email: Obj, attachment?: Obj): Promise<Uint8Array>;
    decryptEmail?(email: Obj): Promise<Obj>;
}
export const FOLDER_READ_TOOLS = ['preview_copy_folder', 'preview_move_folder', 'preview_restore_folder', 'get_folder_definition', 'get_folder_scope_guidance', 'list_recoverable', 'list_deleted_items', 'get_send_status'];
export const FOLDER_WRITE_TOOLS = ['create_folder', 'update_folder', 'move_folder', 'delete_folder', 'undo_delete_folder', 'restore_folder', 'purge_deleted', 'copy_folder_to_own', 'share_folder', 'update_share_permissions', 'revoke_share', 'setup_folder_circles'];
const SERVER_COMMAND:Record<string,string>={create_folder:'vault_folder_create_v2',update_folder:'vault_folder_edit',move_folder:'vault_folder_move',delete_folder:'vault_folder_delete_v2',undo_delete_folder:'vault_folder_undo_delete',restore_folder:'vault_folder_restore',purge_deleted:'vault_deleted_purge',copy_folder_to_own:'vault_folder_copy',share_folder:'vault_folder_share_v2',update_share_permissions:'vault_folder_share_v2',revoke_share:'vault_folder_share_v2',setup_folder_circles:'vault_kreis_einrichten'};
function obj(value: unknown): Obj { if (!value || typeof value !== 'object' || Array.isArray(value))
    throw new Error('Expected object'); return value as Obj; }
function text(value: unknown, field: string): string { if (typeof value !== 'string')
    throw new Error(`${field} must be a string`); return value; }
function canonical(value: unknown): unknown { return Array.isArray(value) ? value.map(canonical) : value && typeof value === 'object' ? Object.fromEntries(Object.entries(value).sort(([a], [b]) => a.localeCompare(b)).map(([k, v]) => [k, canonical(v)])) : value; }
interface Pending {
    employee?: string | null;
    hash: string;
    name: string;
    args: Obj;
    parts?: string;
    result?: Obj;
    copyReady?: boolean;
    /** #422e044b: ciphertext recipient plan survives structural commit and process restart. */
    logicalId?: string;
    moveCapsules?: Obj[];
    moveResult?: Obj;
    moveReady?: boolean;
}
export class FolderTools {
    private pending = new Map<string, Pending>();
    constructor(private deps: FolderToolDependencies) { }
    private master(): Uint8Array { const key = this.deps.masterKey(); if (!key)
        throw new Error('Vault locked: folder operation not sent'); return key; }
    private source(): Schluesselquelle { return { masterKey: async () => this.deps.masterKey(), privateSchluessel: async () => this.deps.privateKeys(), legacyName: async (ct) => new TextDecoder('utf-8', { fatal: true }).decode(await decryptPhpAesGcm(fromBase64(ct), this.master())) }; }
    private writers(): SchreibAbhaengigkeiten { return { neueUuid: (): string => randomUUID(), altVerschluesseln: async (name: string): Promise<string> => toBase64(await encryptPhpAesGcm(new TextEncoder().encode(name), this.master())), altLesen: this.source().legacyName }; }
    private async tree(employee: Obj): Promise<Ordnerbaum> {
        const raw = await this.deps.call('get_folder_tree', employee);
        this.requireSuccess(raw);
        return entschluessleOrdnerbaum(raw as unknown as OrdnerbaumAntwort, this.source());
    }
    private requireSuccess(r: Obj): void { if (r.success === false)
        throw new FolderServerError(r); }
    private folder(tree: Ordnerbaum, uuid: unknown): OrdnerV2 { const f = tree.ordner.find(o => o.uuid === uuid); if (!f)
        throw new Error('Folder not readable'); return f; }
    private fields(args: Obj, base: OrdnerFelder = leereFelder()): OrdnerFelder {
        const f = { ...base, bewusst_leer: [...base.bewusst_leer] };
        for (const k of FELDNAMEN)
            if (k in args)
                f[k] = text(args[k], k);
        if ('bewusst_leer' in args) {
            if (!Array.isArray(args.bewusst_leer) || args.bewusst_leer.some(k => !FELDNAMEN.includes(k as typeof FELDNAMEN[number])))
                throw new Error('Invalid bewusst_leer');
            f.bewusst_leer = [...new Set(args.bewusst_leer)] as OrdnerFelder['bewusst_leer'];
        }
        for (const k of f.bewusst_leer)
            if (!istLeer(f[k]))
                throw new Error(`bewusst_leer requires an empty ${k}`);
        return f;
    }
    async decryptList(raw: Obj): Promise<Obj> {
        if (!Array.isArray(raw.ordner) || !Array.isArray(raw.kreise))
            return raw;
        const tree = await entschluessleOrdnerbaum(raw as unknown as OrdnerbaumAntwort, this.source());
        return {
            ...raw, ordner: tree.ordner.map(f => ({
                ...f.roh, name: f.name, name_status: f.nameQuelle,
                definition: f.definition ? { ...f.definition, felder: f.definition.felder } : null
            })), kreise: tree.antwort.kreise.map(({ umschlag: _secret, historische_umschlaege: _historical, ...k }) => k)
        };
    }
    private async mailList(value: unknown, base64: boolean): Promise<Obj[]> {
        if(!Array.isArray(value))throw new Error('Invalid mail list');
        if(!this.deps.decryptEmail && value.length)throw new Error('Mail decoder unavailable');
        return Promise.all(value.map(async item=>{
            const raw=obj(item),wire={...raw};
            if(base64)for(const key of ['encrypted_subject','encrypted_from','encrypted_to','wrapped_ephemeral_key','ephemeral_key_iv']){
                if(typeof wire[key]==='string'){
                    const bytes=Buffer.from(wire[key] as string,'base64');
                    wire[key]=key==='wrapped_ephemeral_key'&&bytes.toString().startsWith('__')?bytes.toString():bytes.toString('hex');
                }
            }
            return {...raw,...await this.deps.decryptEmail!(wire)};
        }));
    }
    async execute(name: string, args: Obj): Promise<Obj> {
        if(!this.deps.outbox||!FOLDER_WRITE_TOOLS.includes(name))return this.executeUnlocked(name,args);
        const id=typeof args.sendekennung==='string'?args.sendekennung:randomUUID();
        const saved=name==='move_folder'?await this.deps.outbox.load(id):null;
        const lockId=saved&&typeof obj(saved).logicalId==='string'?text(obj(saved).logicalId,'logicalId'):id;
        return this.deps.outbox.locked(lockId,()=>this.executeUnlocked(name,{...args,sendekennung:id}));
    }
    private async executeUnlocked(name: string, args: Obj): Promise<Obj> {
        this.master();
        const employee: Obj = typeof args.employee_uuid === 'string' ? { employee_uuid: args.employee_uuid } : {};
        if (FOLDER_READ_TOOLS.includes(name) && name !== 'preview_restore_folder' && name !== 'preview_move_folder') {
            const savedMove = name==='get_send_status' ? this.pending.get(String(args.sendekennung)) ?? await this.deps.outbox?.load(String(args.sendekennung)) : null;
            const move = savedMove && obj(savedMove).name==='move_folder' ? obj(savedMove) : null;
            const r = await this.deps.call(name, move ? {...args,sendekennung:obj(move.args).sendekennung} : args);
            if (r.success === false)
                return r;
            if (name === 'get_folder_scope_guidance') {
                const t = await entschluessleOrdnerbaum(r as unknown as OrdnerbaumAntwort, this.source());
                return { ...await this.decryptList(r), bereichsvorgaben: bereichsvorgabenFuer(t, text(args.folder_uuid, 'folder_uuid')) };
            }
            if (name === 'list_recoverable') {
                const t = await this.tree(employee);
                const rows = leseWiederherstellbar(r).ordner;
                return { ...r, ordner: await Promise.all(rows.map(o => oeffneWiederherstellbar(o, t, this.source().legacyName))), mails: await this.mailList(r.mails,true) };
            }
            if(name==='get_send_status'&&r.befehl==='vault_folder_copy'&&r.status==='fest'&&obj(r.ergebnis).success===true) {
                const saved=this.pending.get(String(args.sendekennung))??await this.deps.outbox?.load(String(args.sendekennung));
                if(!saved||obj(saved).copyReady!==true)return {...r,success:false,error_code:225,nacharbeit_erforderlich:true,message:'Server copy finished; recipient access is not confirmed. Resume copy_folder_to_own with this sendekennung.'};
            }
            if(name==='get_send_status'&&r.befehl==='vault_folder_move'&&r.status==='fest'&&obj(r.ergebnis).success===true&&move?.moveReady!==true)
                return {...r,success:false,error_code:225,nacharbeit_erforderlich:true,message:'Move committed; resume move_folder with the original sendekennung to finish recipient access.'};
            if(name==='list_deleted_items'){const list=obj(r.mail_liste);return {...await this.decryptList(r),mail_liste:{...list,emails:await this.mailList(list.emails,false)}};}
            return this.decryptList(r);
        }
        const id = typeof args.sendekennung === 'string' ? args.sendekennung : randomUUID();
        if (!/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(id))
            throw new Error('sendekennung must be UUIDv4');
        const hash = createHash('sha256').update(JSON.stringify(canonical({ name, args: { ...args, sendekennung: undefined,aufsichts_begruendung:undefined } }))).digest('hex');
        let cached = this.pending.get(id);
        if(!cached&&this.deps.outbox){
            const saved=await this.deps.outbox.load(id);
            if(saved!==null){
                const row=obj(saved);
                if(typeof row.hash!=='string'||typeof row.name!=='string'||!row.args||typeof row.args!=='object')throw new Error('Invalid persisted folder operation');
                cached=row as unknown as Pending;this.pending.set(id,cached);
            }
        }
        if (cached) {
            if ((cached.employee??null)!==(employee.employee_uuid??null) || cached.name!==name || (Object.keys(args).some(key=>!['sendekennung','employee_uuid','aufsichts_begruendung'].includes(key)) && cached.hash !== hash))
                return { success: false, error_code: 224, msg: 'SENDEKENNUNG_KONFLIKT', sendekennung: id };
            if (cached.result && (name!=='copy_folder_to_own'||cached.copyReady===true) && (name!=='move_folder'||cached.moveReady===true))
                return cached.result;
            if(name==='copy_folder_to_own')cached.result=undefined;
            return this.send(cached, id, employee);
        }
        // A caller supplied retry after process restart: consult the durable server ledger first.
        if (typeof args.sendekennung === 'string') {
            const st = await this.deps.call('get_send_status', { ...employee, sendekennung: id });
            this.requireSuccess(st);
            if (st.bekannt === true) {
                const action:Record<string,string>={share_folder:'erteilen',update_share_permissions:'aendern',revoke_share:'entziehen'};
                const result=st.ergebnis&&typeof st.ergebnis==='object'?obj(st.ergebnis):{};
                if(st.befehl!==SERVER_COMMAND[name] || Object.keys(args).some(key=>!['sendekennung','employee_uuid','aufsichts_begruendung'].includes(key))
                    || (action[name]&&result.aktion!==undefined&&result.aktion!==action[name]))
                    return {success:false,error_code:224,sendekennung:id,message:'Cannot verify this request against the original after restart; query get_send_status, or resume the original tool using only sendekennung'};
                if(st.status==='fest'&&name==='move_folder'&&result.success===true)
                    return {...result,success:false,error_code:225,nacharbeit_erforderlich:true,sendekennung:id,message:'Move follow-up is unavailable locally; restore the original folder outbox before resuming.'};
                if(st.status==='fest'&&name==='copy_folder_to_own'){
                    try{await this.resumeCopy(obj(st.ergebnis),employee);const recovered:Pending={hash,name,employee:typeof employee.employee_uuid==='string'?employee.employee_uuid:null,args:{sendekennung:id},copyReady:true,result:{...obj(st.ergebnis),sendekennung:id}};this.pending.set(id,recovered);await this.deps.outbox?.save(id,recovered);}
                    catch(error){return {success:false,error_code:11,status:'ungewiss',nacharbeit_erforderlich:true,sendekennung:id,message:'Server copy finished; recipient access is incomplete',cause:error instanceof Error?error.message:'Unknown failure'};}
                }
                if(st.status==='fest'&&name==='share_folder'){
                    try {await this.resumeMailKeys(obj(st.ergebnis),employee);}
                    catch(error){return {success:false,error_code:11,status:'ungewiss',sendekennung:id,message:'Share saved; existing mail keys still need to be transferred',cause:error instanceof Error?error.message:'Unknown failure'};}
                }
                return st.status === 'fest' ? { ...obj(st.ergebnis), sendekennung: id, sendekennung_bekannt: true } : { ...st, sendekennung: id };
            }
        }
        let tree = await this.tree(employee);
        let wire: Obj = { ...employee, sendekennung: id };
        let parts: string | undefined;
        let moveCapsules: Obj[] | undefined;
        const plainFields = ['name', ...FELDNAMEN, 'bewusst_leer'];
        if (name === 'create_folder') {
            wire = { ...wire, ...(await baueAnlage(tree, { name: text(args.name, 'name'), elternUuid: args.parent_uuid == null ? null : text(args.parent_uuid, 'parent_uuid'), felder: this.fields(args), color: args.color as string | undefined, sendekennung: id }, this.writers())).params };
            if(typeof args.parent_uuid==='string'&&this.folder(tree,args.parent_uuid).roh.ich_bin_eigentuemer){
                const shares=await this.deps.call('list_folders',employee);this.requireSuccess(shares);
                const outgoing=obj(shares.shared_folders).outgoing;
                if(!Array.isArray(outgoing))throw new Error('Inherited recipient list unavailable');
                const recipients=[...new Set(outgoing.map(obj).filter(row=>row.folder_uuid===args.parent_uuid).map(row=>text(row.recipient_username,'recipient')))];
                wire.kapseln=await this.folderCapsules(text(wire.folder_uuid,'folder_uuid'),text(args.name,'name'),recipients);
            }
        }
        else if (name === 'update_folder') {
            const f = this.folder(tree, args.folder_uuid);
            if (!f.definition?.felder)
                throw new Error('Definition fields not readable');
            const version = Number(args.erwartete_def_version);
            if (!Number.isInteger(version) || version < 1)
                throw new Error('erwartete_def_version required');
            if (version !== f.roh.def_version)
                return { success: false, error_code: 208, aktuell: { ...f.definition, name: f.name }, sendekennung: id };
            const fields = this.fields(args, f.definition.felder);
            const newName = 'name' in args ? text(args.name, 'name') : f.name;
            if (newName !== f.name || !felderGleich(fields, f.definition.felder))
                wire = { ...wire, ...(await baueBearbeitung(tree, f, { name: newName, felder: fields, basisName: f.name, basisFelder: f.definition.felder, basisDefVersion: version, sendekennung: id }, this.writers())).params };
            else
                wire = { ...wire, folder_uuid: f.uuid, erwartete_def_version: version };
            if ('color' in args)
                wire.color = text(args.color, 'color');
        }
        else if (name === 'move_folder' || name === 'preview_move_folder') {
            wire = { ...wire, ...baueVerschiebung(tree, this.folder(tree, args.folder_uuid), args.ziel_parent_uuid == null ? null : text(args.ziel_parent_uuid, 'ziel_parent_uuid'), id) };
            const preview=await this.deps.call('preview_move_folder',wire);this.requireSuccess(preview);
            if(name==='preview_move_folder')return preview;
            if(!Array.isArray(preview.vorschau)||typeof preview.vorschau_stand!=='string')throw new Error('Invalid move preview');
            if(preview.vorschau.length && args.vorschau_stand!==preview.vorschau_stand)
                return {success:false,error_code:'FOLDER_CONFIRMATION_REQUIRED',message:'Confirm the listed permission changes before moving',vorschau:preview.vorschau,vorschau_stand:preview.vorschau_stand,sendekennung:id};
            wire.vorschau_stand=preview.vorschau_stand;
            moveCapsules=await this.moveCapsules(tree,preview.vorschau);
            wire.paket={kapseln:moveCapsules};
        }
        else if (name === 'delete_folder') {
            const preview = await this.deps.call('preview_delete_folder', { ...employee, folder_uuid: args.folder_uuid });
            this.requireSuccess(preview);
            if (args.preview_only === true)
                return preview;
            wire = { ...wire, folder_uuid: args.folder_uuid, erwartet: preview.erwartet };
        }
        else if (name === 'undo_delete_folder')
            wire = { ...wire, loeschung_uuid: args.loeschung_uuid };
        else if (name === 'purge_deleted')
            wire = { ...wire, umfang: args.umfang, ...(args.umfang === 'alles' ? { stand_token: args.stand_token } : { auswahl: args.auswahl }) };
        else if (name === 'setup_folder_circles') {
            const confirmations = args.vererbung_bestaetigen;
            if (confirmations !== undefined && !Array.isArray(confirmations))
                throw new Error('vererbung_bestaetigen must be an array');
            const roots = Array.isArray(confirmations) ? confirmations.map(c => text(obj(c).folder_uuid, 'folder_uuid')) : [];
            const rotations=args.rotieren===undefined?tree.antwort.kreise.filter(c=>c.rotation_faellig===true).map(c=>c.kreis_uuid):args.rotieren;
            if(!Array.isArray(rotations)||rotations.some(v=>typeof v!=='string'))throw new Error('rotieren must be a list of circle UUIDs');

            const work = await this.deps.call('get_folder_circle_work', { ...employee, ...(roots.length ? { vererbung_bestaetigen: roots } : {}),...(rotations.length?{rotieren:rotations}:{}) });
            this.requireSuccess(work);
            const built = await bauePaket(work as unknown as OffeneArbeit, { rotieren:new Set(rotations as string[]),baum: tree, quelle: this.source(), namen: new Map(tree.ordner.filter(f => !f.altnameUnlesbar && f.nameQuelle !== 'ausstehend').map(f => [f.uuid, f.name])), empfaengerSchluessel: n => this.recipient(n), neueUuid: (): string => randomUUID() });
            wire = { ...wire, paket: built.paket, ...(rotations.length?{rotieren:rotations}:{}), ...('vererbung_bestaetigen' in args ? { vererbung_bestaetigen: args.vererbung_bestaetigen } : {}) };
        }
        else if (name === 'restore_folder' || name === 'preview_restore_folder') {
            if (args.quelle === 'wiederherstellbar') {
                const recovered = await ladeWiederherstellbare(p => this.deps.call('list_recoverable', { ...p, ...employee }));
                tree = baumMitWiederherstellbaren(tree, await Promise.all(recovered.ordner.map(f => oeffneWiederherstellbar(f, tree, this.source().legacyName))));
            }
            if (!Array.isArray(args.auswahl))
                throw new Error('auswahl required');
            const selection = args.auswahl.map(v => { const a = obj(v); return a.art === 'ordner' ? { art: 'ordner', uuid: a.uuid, erwartete_struct_version: a.erwartete_struct_version ?? this.folder(tree, a.uuid).roh.struct_version } : a; });
            wire = { ...wire, quelle: args.quelle, auswahl: selection, ziel: args.ziel, freigaben: args.freigaben, erwartete_freigabe_versionen: freigabeVersionen(tree), paket: {} };
            if (typeof args.neuer_name === 'string') {
                const selected = selection.filter(a => a.art === 'ordner');
                if (selected.length !== 1)
                    throw new Error('neuer_name requires exactly one folder');
                wire.neuer_name = { legacy_encrypted_name: await neuerAltname(args.neuer_name, String(selected[0].uuid), this.writers()) };
            }
        }
        else if (['share_folder', 'update_share_permissions', 'revoke_share'].includes(name)) {
            wire = { ...wire, ...await buildShare(name, args, tree, { call: this.deps.call, master: () => this.master(), recipient: n => this.recipient(n) }) };
        }
        else if (name === 'copy_folder_to_own') {
            const preview=await this.deps.call('preview_copy_folder',{...employee,quelle_folder_uuid:args.quelle_folder_uuid,ziel_parent_uuid:args.ziel_parent_uuid??null});this.requireSuccess(preview);
            if(!Array.isArray(preview.zugriff)||typeof preview.vorschau_stand!=='string')throw new Error('Invalid copy preview');
            if(preview.zugriff.length&&args.vorschau_stand!==preview.vorschau_stand)
                return {success:false,error_code:'FOLDER_CONFIRMATION_REQUIRED',message:'Confirm the listed recipients before copying',zugriff:preview.zugriff,vorschau_stand:preview.vorschau_stand,sendekennung:id};
            parts = await this.copyPayload(tree, args, employee,preview);
            wire = { ...wire };
        }
        else
            throw new Error('Unknown folder tool');
        if(name==='restore_folder'||name==='preview_restore_folder') {
            const preview=await this.deps.call('preview_restore_folder',wire);this.requireSuccess(preview);
            if(name==='preview_restore_folder')return preview;
            if(Array.isArray(preview.vorschau)&&preview.vorschau.length>0&&args.vorschau_stand!==preview.vorschau_stand){
                return {success:false,error_code:'FOLDER_CONFIRMATION_REQUIRED',message:'Confirm the listed recipients before restoring',vorschau:preview.vorschau,vorschau_stand:preview.vorschau_stand,sendekennung:id};
            }
            wire.vorschau_stand=preview.vorschau_stand;
        }
        for (const p of plainFields)
            if (p in wire)
                throw new Error(`Refusing plaintext ${p}`);
        const pending: Pending = { hash, name, args: wire, parts, logicalId:id, moveCapsules, employee:typeof employee.employee_uuid==='string'?employee.employee_uuid:null };
        this.pending.set(id, pending);
        let result = await this.send(pending, id, employee);
        // A changed payload is a NEW send identifier. Keep the initial identifier mapped to this logical operation.
        for (let round = 0; round < 3 && result.error_code === 222 && ['move_folder', 'restore_folder'].includes(name); round++) {
            const missing = Array.isArray(result.fehlt) ? result.fehlt as PflichtEintrag[] : [];
            if (!missing.length)
                break;
            const newId = randomUUID();
            const renamed = typeof args.neuer_name === 'string' ? args.neuer_name : null;
            const packageData = await bauePaketAusPflicht(missing, { baum: tree, masterKey: async () => this.master(), inhalt: u => { const content = inhaltAusBaum(tree, u); return content && renamed && Array.isArray(args.auswahl) && args.auswahl.some(v => obj(v).art === 'ordner' && obj(v).uuid === u) ? { ...content, name: renamed } : content; }, elternNachher: u => this.parentAfter(tree, u, name, args), empfaengerSchluessel: n => this.recipient(n) });
            pending.args = { ...pending.args, sendekennung: newId, paket: { ...packageData, ...(pending.moveCapsules ? {kapseln:pending.moveCapsules} : {}) } };
            pending.result = undefined;
            pending.parts = undefined;
            result = await this.send(pending, id, employee);
        }
        return result;
    }
    private parentAfter(tree: Ordnerbaum, uuid: string, name: string, args: Obj): string | null {
        const f = this.folder(tree, uuid);
        if (name === 'move_folder' && uuid === args.folder_uuid)
            return args.ziel_parent_uuid as string | null;
        if (name === 'restore_folder' && Array.isArray(args.auswahl) && args.auswahl.some(v => obj(v).uuid === uuid)) {
            const target = obj(args.ziel);
            if (target.modus === 'oberste_ebene')
                return null;
            if (target.modus === 'gewaehlt')
                return target.parent_uuid as string;
            return ursprungsEltern(f);
        }
        return f.roh.parent_uuid;
    }
    private async recipient(name: string): Promise<{
        x25519_public_key: string;
        mlkem_public_key: string;
    }> {
        const r = await this.deps.call('get_recipient_keys', { recipient_username: name });
        this.requireSuccess(r);
        // get_recipient_keys returns base64; get_vault_keys uses hex.
        const decode = (v: unknown): Uint8Array => { const s = text(v, 'public key'); return Buffer.from(s, 'base64'); };
        return { x25519_public_key: toBase64(decode(r.x25519_public_key)), mlkem_public_key: toBase64(decode(r.mlkem_public_key)) };
    }
    private async send(pending: Pending, logicalId: string, employee: Obj): Promise<Obj> {
        const id = text(pending.args.sendekennung, 'sendekennung');
        try {
            const command: Record<string, string> = { copy_folder_to_own: 'vault_folder_copy', move_folder: 'vault_folder_move', restore_folder: 'vault_folder_restore', setup_folder_circles: 'vault_kreis_einrichten' };
            if (pending.parts === undefined && pending.args.paket && command[pending.name]) {
                const { paket, vererbung_bestaetigen, rotieren } = pending.args;
                const data = JSON.stringify({ paket, ...(vererbung_bestaetigen !== undefined ? { vererbung_bestaetigen } : {}), ...(rotieren !== undefined ? { rotieren } : {}) });
                if (Buffer.byteLength(data) > 1048576) {
                    pending.parts = data;
                    const { paket: _p, ...rest } = pending.args;
                    pending.args = rest;
                }
            }
            await this.savePending(logicalId,pending);
            let completedCopy:Obj|undefined;
            if(pending.name==='copy_folder_to_own'){const status=await this.deps.call('get_send_status',{...employee,sendekennung:id});this.requireSuccess(status);if(status.bekannt===true){if(status.status!=='fest')return {...status,success:false,error_code:225,sendekennung:id};completedCopy=obj(status.ergebnis);}}
            let completedMove=pending.moveResult;
            if(pending.name==='move_folder'&&!completedMove){
                const status=await this.deps.call('get_send_status',{...employee,sendekennung:id});this.requireSuccess(status);
                if(status.bekannt===true){
                    if(status.status!=='fest')return {success:false,error_code:225,sendekennung:logicalId,nacharbeit_erforderlich:true};
                    completedMove=obj(status.ergebnis);
                }
            }
            if (pending.parts !== undefined && !completedCopy && !completedMove) {
                const bytes = Buffer.from(pending.parts);
                const total = Math.ceil(bytes.length / 1048576);
                for (let i = 0; i < total; i++) {
                    const part = bytes.subarray(i * 1048576, (i + 1) * 1048576);
                    const r = await this.deps.call('upload_folder_part', { ...employee, sendekennung: id, befehl: command[pending.name], teil_nr: i + 1, teile_gesamt: total, teil_hash: createHash('sha256').update(part).digest('hex'), daten: part.toString('base64') });
                    this.requireSuccess(r);
                }
            }
            let r = completedMove ?? completedCopy ?? await this.deps.call(pending.name, pending.args);
            if(r.error_code===208&&pending.name==='update_folder'){
                const latest=await this.deps.call('get_folder_definition',{...employee,folder_uuid:pending.args.folder_uuid});
                if(latest.success===true){const opened=await this.decryptList(latest);const rows=opened.ordner as Obj[];if(rows.length===1)r={...r,aktuell:{def_version:rows[0].def_version,definition:rows[0].definition,name:rows[0].name}};}
            }
            if(r.success===true&&pending.name==='move_folder') {
                pending.moveResult=r;
                await this.savePending(logicalId,pending);
                await this.finishMove(pending,employee);
                pending.moveReady=true;
            }
            if (r.success === true && pending.name === 'share_folder')
                await this.rewrapSharedMails(pending.args, employee);
            if(r.success===true&&pending.name==='copy_folder_to_own') {
                if(typeof r.kopie_uuid!=='string') {await this.savePending(logicalId,pending);return {...r,success:false,error_code:225,sendekennung:id,message:'Copy accepted; wait for fixed server status and resume this tool'};}
                await this.resumeCopy(r,employee);pending.copyReady=true;
            }
            const result = { ...r, sendekennung: id, ...(logicalId !== id ? { vorbereitungs_sendekennung: logicalId } : {}) };
            if (r.success === true || (typeof r.error_code === 'number' && ![11, 208, 225].includes(r.error_code)))
                {pending.result = result;if(r.success===true){pending.parts=undefined;pending.args={sendekennung:id};}}
            await this.savePending(logicalId,pending);
            return result;
        }
        catch (error) {
            if (error instanceof FolderServerError)
                return { ...error.result, sendekennung: id, ...(pending.moveResult ? {nacharbeit_erforderlich:true} : {}) };
            return { success: false, error_code: 11, status: 'ungewiss', sendekennung: id, ...(['copy_folder_to_own','move_folder'].includes(pending.name)?{nacharbeit_erforderlich:true}:{}), message: 'Folder operation did not finish; retry with the same sendekennung', cause: error instanceof Error ? error.message : 'Unknown failure', ...(logicalId !== id ? { vorbereitungs_sendekennung: logicalId } : {}) };
        }
    }
    private async savePending(logicalId:string,pending:Pending):Promise<void>{
        const original=pending.name==='move_folder'?pending.logicalId??logicalId:logicalId;
        await this.deps.outbox?.save(original,pending);
        const id=text(pending.args.sendekennung,'sendekennung');
        if(pending.name==='move_folder'){
            this.pending.set(original,pending);this.pending.set(id,pending);
            if(id!==original)await this.deps.outbox?.save(id,pending);
        }
    }
    private async moveCapsules(tree:Ordnerbaum,changes:unknown[]):Promise<Obj[]>{
        const capsules:Obj[]=[],seen=new Set<string>();
        for(const value of changes){
            const change=obj(value);
            if(change.nachher_stufe===null)continue;
            if(!['readonly','schreiben','bearbeiten','vollzugriff'].includes(String(change.nachher_stufe)))throw new Error('Invalid move recipient level');
            const folder=text(change.folder_uuid,'folder_uuid'),person=text(change.empfaenger,'recipient');
            if(!person.trim())throw new Error('Invalid move recipient');
            const f=this.folder(tree,folder),content=inhaltAusBaum(tree,folder);
            if(!f.roh.ich_bin_eigentuemer||!content)throw new Error('Moved folder must be owned and readable');
            const identity=folder+'|'+person;if(seen.has(identity))continue;seen.add(identity);
            const [capsule]=await this.folderCapsules(folder,content.name,[person]);
            capsules.push({...capsule,folder_uuid:folder});
        }
        return capsules;
    }
    private async finishMove(pending:Pending,employee:Obj):Promise<void>{
        if(!Array.isArray(pending.moveCapsules))throw new Error('Move recipient plan unavailable');
        if(Number(pending.moveResult?.kapseln_ausstehend??0)!==0)throw new Error('Moved folder keys are incomplete');
        if(!pending.moveCapsules.length)return;
        const response=await this.deps.call('list_folders',employee);this.requireSuccess(response);
        const outgoing=obj(response.shared_folders).outgoing;
        if(!Array.isArray(outgoing))throw new Error('Moved folder recipients unavailable');
        for(const value of pending.moveCapsules){
            const capsule=obj(value),folder=text(capsule.folder_uuid,'folder_uuid'),person=text(capsule.empfaenger,'recipient');
            if(!outgoing.some(value=>{const row=obj(value);return row.folder_uuid===folder&&row.recipient_username===person;}))throw new Error('Moved folder recipient no longer available');
            await this.rewrapSharedMails({person,kapseln:[{folder_uuid:folder}]},employee);
        }
    }
    private async mailIndex(folder: string, employee: Obj): Promise<string[]> {
        const response=await this.deps.call('get_folder_mail_index',{...employee,folder_uuid:folder});this.requireSuccess(response);
        if(!Array.isArray(response.uuids)||response.uuids.some(v=>typeof v!=='string')||response.total!==response.uuids.length)throw new Error('Incomplete folder mail snapshot');
        return response.uuids as string[];
    }
    private async resumeMailKeys(result: Obj, employee: Obj): Promise<void> {
        if(result.success!==true||result.mail_schluessel==null)return;
        const followup=obj(result.mail_schluessel);
        if(!Array.isArray(followup.ordner)||typeof followup.person!=='string')throw new Error('Invalid share continuation');
        await this.rewrapSharedMails({person:followup.person,kapseln:followup.ordner.map(folder_uuid=>({folder_uuid}))},employee);
    }
    private async resumeCopy(result:Obj,employee:Obj):Promise<void>{
        if(result.success!==true)return;
        if(!Array.isArray(result.zugriff))throw new Error('Copy recipient list unavailable');
        if(result.zugriff.length===0)return;
        const tree=await this.tree(employee),root=this.folder(tree,result.kopie_uuid),selected=new Set([root.uuid]);
        for(let changed=true;changed;){changed=false;for(const f of tree.ordner){if(f.roh.parent_uuid&&selected.has(f.roh.parent_uuid)&&!selected.has(f.uuid)){selected.add(f.uuid);changed=true;}}}
        if(selected.size!==result.ordner||tree.ordner.some(f=>selected.has(f.uuid)&&!f.roh.ich_bin_eigentuemer))throw new Error('Copied subtree changed before recipient setup');
        for(const person of result.zugriff)await this.rewrapSharedMails({person:text(obj(person).name,'recipient'),kapseln:[...selected].map(folder_uuid=>({folder_uuid}))},employee);
    }
    private async rewrapSharedMails(args: Obj, employee: Obj): Promise<void> {
        const capsules=Array.isArray(args.kapseln)?args.kapseln:[];
        for(const capsule of capsules){
            const folder=text(obj(capsule).folder_uuid,'folder_uuid');
            const folderKey=await deriveFolderKey(this.master(),folder);
            const aes=await webcrypto.subtle.importKey('raw',folderKey,'AES-GCM',false,['encrypt']);
            const uuids=await this.mailIndex(folder,employee);
            for(let offset=0;offset<uuids.length;offset+=50){
                const keys:Obj[]=[];
                for(const uuid of uuids.slice(offset,offset+50)){
                    const email=await this.deps.call('read_email',{...employee,email_uuid:uuid,mark_read:false});this.requireSuccess(email);
                    const contentKey=await this.deps.contentKey(email);
                    const nonce=webcrypto.getRandomValues(new Uint8Array(12));
                    const wrapped=await webcrypto.subtle.encrypt({name:'AES-GCM',iv:nonce},aes,contentKey);
                    const attachmentKeys:Obj[]=[];
                    for(const value of Array.isArray(email.attachments)?email.attachments:[]) {
                        const attachment=obj(value);
                        const key=await this.deps.contentKey(email,attachment);
                        attachmentKeys.push(await wrapSharedAttachmentKey(key,folderKey,uuid,text(attachment.uuid,'attachment_uuid')));
                    }
                    keys.push({email_uuid:uuid,rewrapped_key:toBase64(new Uint8Array(wrapped)),key_nonce:toBase64(nonce),attachment_keys:attachmentKeys});
                }
                const result=await this.deps.call('store_folder_mail_keys',{...employee,folder_uuid:folder,recipient_username:args.person,keys});this.requireSuccess(result);
                if(Number(result.stored??0)+Number(result.unchanged??0)!==keys.length||Number(result.invalid??0)!==0||Number(result.failed??0)!==0)throw new Error('Incomplete shared attachment key upload');
            }
        }
    }
    private async folderCapsules(folder:string,displayName:string,recipients:string[]):Promise<Obj[]>{
        const capsules:Obj[]=[],folderKey=await deriveFolderKey(this.master(),folder);
        for(const name of recipients){
            const pk=await this.recipient(name),kem=await hybridEncapsulate(fromBase64(pk.x25519_public_key),fromBase64(pk.mlkem_public_key));
            const nonce=webcrypto.getRandomValues(new Uint8Array(12)),displayNonce=webcrypto.getRandomValues(new Uint8Array(12));
            const aes=await webcrypto.subtle.importKey('raw',kem.sharedSecret,'AES-GCM',false,['encrypt']);
            capsules.push({empfaenger:name,encrypted_folder_key:toBase64(new Uint8Array(await webcrypto.subtle.encrypt({name:'AES-GCM',iv:nonce},aes,folderKey))),x25519_ephemeral:toBase64(kem.x25519Ciphertext),mlkem_ciphertext:toBase64(kem.mlKemCiphertext),key_nonce:toBase64(nonce),encrypted_display_name:toBase64(new Uint8Array(await webcrypto.subtle.encrypt({name:'AES-GCM',iv:displayNonce},aes,new TextEncoder().encode(displayName)))),display_name_nonce:toBase64(displayNonce)});
        }
        return capsules;
    }
    private async copyPayload(tree: Ordnerbaum, args: Obj, employee: Obj, preview:Obj): Promise<string> {
        const source = this.folder(tree, args.quelle_folder_uuid);
        const target = args.ziel_parent_uuid == null ? null : this.folder(tree, args.ziel_parent_uuid);
        if (target && !target.roh.ich_bin_eigentuemer)
            throw new Error('Copy destination must be owned by you');
        const circle = tree.antwort.kreise.find(k => k.kreis_uuid === preview.kreis_uuid);
        const parentCircle=tree.antwort.kreise.find(k=>k.kreis_uuid===preview.eltern_kreis_uuid);
        const parentKey=parentCircle?tree.kreisSchluessel.get(parentCircle.kreis_uuid):undefined;
        const key = circle ? tree.kreisSchluessel.get(circle.kreis_uuid) : undefined;
        const publicKeys = this.deps.publicKeys();
        if (!circle || !key || !parentCircle || !parentKey || !publicKeys || key.version!==preview.kreis_schluessel_version || parentKey.version!==preview.eltern_kreis_schluessel_version)
            throw new Error('Copy target keys unavailable or changed');
        const rows: Obj[] = [{ t: 'kopf', quelle_folder_uuid: source.uuid, ziel_parent_uuid: target?.uuid ?? null, erwartete_freigabe_version_ziel: preview.freigabe_version, vorschau_stand:preview.vorschau_stand, target_x25519_public_key: toHex(publicKeys.x25519), target_mlkem_public_key: toHex(publicKeys.mlkem), employee_uuid: employee.employee_uuid ?? null }];
        if(!Array.isArray(preview.quelle_ordner)||preview.quelle_ordner.some(u=>typeof u!=='string')||!preview.quelle_ordner.includes(source.uuid))throw new Error('Invalid readable copy source');
        const uuids = preview.quelle_ordner as string[];
        const map = new Map(uuids.map(u => [u, randomUUID()]));
        for (const uuid of uuids) {
            const f = this.folder(tree, uuid);
            const content = inhaltAusBaum(tree, uuid);
            if (!content)
                throw new Error('Copy source definition unreadable');
            const fresh = map.get(uuid)!;
            const parent = uuid === source.uuid ? null : map.get(f.roh.parent_uuid ?? '') ?? null;
            const kd = kDef(key.k, circle.kreis_uuid, key.version);
            const indexCircle=uuid===source.uuid?parentCircle:circle,indexKey=uuid===source.uuid?parentKey:key;
            const capsules=await this.folderCapsules(fresh,content.name,(preview.zugriff as Obj[]).map(person=>text(person.name,'recipient')));
            rows.push({ t: 'ordner', kapseln:capsules, quelle_uuid: uuid, neue_uuid: fresh, neue_parent_uuid: parent, legacy_encrypted_name: await this.writers().altVerschluesseln(content.name), definition: { name_ct: await nameVerschluesseln(kd, content.name, fresh, circle.kreis_uuid, key.version, 1), felder_ct: content.felder ? await felderVerschluesseln(kd, content.felder, fresh, circle.kreis_uuid, key.version, 1) : null, kreis_uuid: circle.kreis_uuid, kreis_schluessel_version: key.version }, name_index: { wert: toBase64(blindIndex(kIdx(indexKey.k,indexCircle.kreis_uuid,indexKey.version), parent ?? target?.uuid ?? null, content.name)), kreis_uuid:indexCircle.kreis_uuid, kreis_schluessel_version:indexKey.version } });
        }
        for (const row of rows.slice(1)) {
            const uuid = text(row.neue_uuid, 'neue_uuid'), sourceFolder = this.folder(tree, row.quelle_uuid);
            const content = inhaltAusBaum(tree, sourceFolder.uuid);
            if (!content)
                throw new Error('Copy source unreadable');
            const definition = obj(row.definition), kd = kDef(key.k, circle.kreis_uuid, key.version);
            await altnameRundlauf(text(row.legacy_encrypted_name, 'legacy_encrypted_name'), content.name, uuid, this.source().legacyName);
            await nameRundlauf(kd, text(definition.name_ct, 'name_ct'), content.name, uuid, circle.kreis_uuid, key.version, 1);
            if (content.felder)
                await felderRundlauf(kd, definition.felder_ct as string | null, content.felder, uuid, circle.kreis_uuid, key.version, 1);
        }
        for (const uuid of uuids) {
            for(const mailUuid of await this.mailIndex(uuid,employee)){
                const mail=await this.deps.call('read_email',{...employee,email_uuid:mailUuid,mark_read:false});this.requireSuccess(mail);
                const mailKey=await this.deps.contentKey(mail),attachments:Obj[]=[];
                for(const value of Array.isArray(mail.attachments)?mail.attachments:[]){
                    const attachment=obj(value);
                    if(attachment.wrapped_ephemeral_key){
                        let attachmentKey:Uint8Array;
                        try{attachmentKey=await this.deps.contentKey(mail,attachment);}
                        catch{continue;} // Der Server zählt anhang_ohne_schluessel; nie einen falschen Schlüssel verpacken.
                        attachments.push({quelle_uuid:attachment.uuid,wrapped_key:toBase64(await packWrappedKeyForRecipient(attachmentKey,publicKeys.x25519,publicKeys.mlkem))});
                    }
                }
                rows.push({t:'mail',quelle_uuid:mailUuid,neue_uuid:randomUUID(),ordner:map.get(uuid),wrapped_key:toBase64(await packWrappedKeyForRecipient(mailKey,publicKeys.x25519,publicKeys.mlkem)),anhaenge:attachments});
            }
        }
        return rows.map(r => JSON.stringify(r)).join('\n');
    }
}
export class FolderServerError extends Error {
    constructor(readonly result: Obj) { super(String(result.msg ?? result.message ?? result.error_code)); }
}
