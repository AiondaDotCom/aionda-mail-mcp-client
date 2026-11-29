import { randomUUID, webcrypto } from 'node:crypto';
import { fromBase64, toBase64 } from '../crypto/encoding.js';
import { hybridEncapsulate } from '../crypto/hybrid-kem.js';
import { deriveFolderKey } from '../crypto/key-derivation.js';
import type { Ordnerbaum } from './ordner-baum.js';
import { bauePaketAusPflicht, inhaltAusBaum } from './ordner-paket.js';
import type { PflichtEintrag } from './ordner-schreiben.js';
import { schluesselFingerabdruck } from './ordner-krypto.js';
type Obj = Record<string, unknown>;
interface Deps {
    call(name: string, args: Obj): Promise<Obj>;
    master(): Uint8Array;
    recipient(name: string): Promise<{
        x25519_public_key: string;
        mlkem_public_key: string;
    }>;
}
export async function buildShare(name: string, args: Obj, tree: Ordnerbaum, deps: Deps): Promise<Obj> {
    const action = name === 'share_folder' ? 'erteilen' : name === 'revoke_share' ? 'entziehen' : 'aendern';
    const params: Obj = { folder_uuid: args.folder_uuid, person: args.person, aktion: action, ...(action !== 'entziehen' ? { stufe: args.stufe } : {}), ...(args.employee_uuid ? { employee_uuid: args.employee_uuid } : {}) };
    const preview = await deps.call('preview_folder_share', params);
    if (preview.success === false)
        throw new Error(`Share preview refused: ${preview.error_code}`);
    const circles: Array<{
        kreis_uuid: string;
        wurzel_folder_uuid: string | null;
    }> = [];
    const created = new Map<string, string>();
    const circle = (uuid: unknown, privat: unknown, root: unknown): string => {
        if (typeof uuid === 'string')
            return uuid;
        const key = privat ? '' : String(root);
        let id = created.get(key);
        if (!id) {
            id = randomUUID();
            created.set(key, id);
            circles.push({ kreis_uuid: id, wurzel_folder_uuid: privat ? null : String(root) });
        }
        return id;
    };
    if (!Array.isArray(preview.pflicht))
        throw new Error('Missing share package requirements');
    const requirements = (preview.pflicht as PflichtEintrag[]).map(e => e.art === 'index'
        ? { ...e, eltern_kreis_uuid: circle(e.eltern_kreis_uuid, e.eltern_ist_privatkreis, e.eltern_wurzel_folder_uuid) }
        : { ...e, kreis_uuid: circle(e.kreis_uuid, e.ist_privatkreis, e.wurzel_folder_uuid) });
    const fingerprints = new Map<string, string>();
    for (const c of (preview.kreise ?? []) as Array<{
        mitglieder: Array<{
            name: string;
            schluessel_fp: string | null;
        }>;
    }>)
        for (const m of c.mitglieder)
            if (m.schluessel_fp)
                fingerprints.set(m.name, m.schluessel_fp);
    const recipient = async (who: string): Promise<{x25519_public_key:string;mlkem_public_key:string}> => { const k = await deps.recipient(who); const fp = fingerprints.get(who); if (!fp || fp !== schluesselFingerabdruck(fromBase64(k.x25519_public_key), fromBase64(k.mlkem_public_key)))
        throw new Error('Recipient keys changed'); return k; };
    const packet = await bauePaketAusPflicht(requirements.filter(e => e.art !== 'kreis'), { baum: tree, masterKey: async () => deps.master(), inhalt: u => inhaltAusBaum(tree, u), elternNachher: u => tree.ordner.find(f => f.uuid === u)?.roh.parent_uuid ?? null, empfaengerSchluessel: recipient });
    const result: Obj = { ...params, erwartete_freigabe_version: preview.erwartete_freigabe_version, paket: { ...packet, ...(circles.length ? { kreise: circles } : {}) } };
    if (action === 'erteilen') {
        const pk = await recipient(String(args.person));
        const capsules: Obj[] = [];
        for (const uuid of (preview.kapsel_ordner ?? []) as string[]) {
            const key = await deriveFolderKey(deps.master(), uuid);
            const kem = await hybridEncapsulate(fromBase64(pk.x25519_public_key), fromBase64(pk.mlkem_public_key));
            const nonce = webcrypto.getRandomValues(new Uint8Array(12));
            const aes = await webcrypto.subtle.importKey('raw', kem.sharedSecret, 'AES-GCM', false, ['encrypt']);
            const ct = new Uint8Array(await webcrypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, aes, key));
            capsules.push({ folder_uuid: uuid, encrypted_folder_key: toBase64(ct), x25519_ephemeral: toBase64(kem.x25519Ciphertext), mlkem_ciphertext: toBase64(kem.mlKemCiphertext), key_nonce: toBase64(nonce) });
            if (uuid === args.folder_uuid) {
                const folder = tree.ordner.find(f => f.uuid === uuid);
                if (!folder || folder.nameQuelle === 'ausstehend')
                    throw new Error('Share name not readable');
                const displayNonce = webcrypto.getRandomValues(new Uint8Array(12));
                result.encrypted_display_name = toBase64(new Uint8Array(await webcrypto.subtle.encrypt({ name: 'AES-GCM', iv: displayNonce }, aes, new TextEncoder().encode(folder.name))));
                result.display_name_nonce = toBase64(displayNonce);
            }
        }
        result.kapseln = capsules;
        if (args.vererbung_bestaetigen !== undefined)
            result.vererbung_bestaetigen = args.vererbung_bestaetigen;
    }
    return result;
}
