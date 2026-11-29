import { sharedAttachmentKey, type AttachmentFolderKey, type SharedAttachmentFields } from './shared-attachment-keys.js';
/**
 * Anhang entschlüsseln (get_attachment), im Speicher.
 *
 * Eine Stelle für Proxy (stdio, schreibt danach auf die Platte) und
 * Bibliothek (AiondaMailClient, gibt die Bytes zurück).
 */
import { decryptFieldBytes, resolveContentKey } from './email-decryptor.js';
import type { VaultPrivateKeys } from './email-decryptor.js';
import { fromHex } from './encoding.js';
import type { DecryptedAttachment } from '../types/email.js';

export interface DecryptedAttachmentWithEmail extends DecryptedAttachment {
    /** UUID der Mail, zu der der Anhang gehört */
    emailUuid: string;
}

/**
 * @param sharedKeyForEmail liefert für eine Mail aus einem geteilten Ordner
 *        den Mail-Schlüssel des Eigentümers (sonst null).
 * @throws bei jedem Fehlschlag – kein Rückfall auf Geheimtext.
 */
export async function decryptAttachmentRecord(
    att: Record<string, unknown>,
    masterKey: Uint8Array,
    privateKeys: VaultPrivateKeys,
    sharedKeyForEmail: (emailUuid: string) => Promise<Uint8Array | null> = async () => null,
    folderKeyFor: AttachmentFolderKey = async () => null
): Promise<DecryptedAttachmentWithEmail> {
    // Current guest records use an authenticated, attachment-specific envelope.
    // Owner KEM and derived-key records retain their existing path.
    const specific = att.requires_folder_key === true || att.attachment_key_material != null;
    let { key: decryptionKey, clientEncrypted } = att.requires_folder_key === true
        ? {key: await sharedAttachmentKey(att as unknown as SharedAttachmentFields,folderKeyFor),clientEncrypted:false}
        : await resolveContentKey(
        att.wrapped_ephemeral_key as string,
        att.email_uuid as string,
        masterKey,
        privateKeys
    );
    const decryptAttField = (hex: string): Promise<Uint8Array> =>
        decryptFieldBytes(fromHex(hex), decryptionKey, clientEncrypted);

    // Compatibility for older servers without explicit attachment material.
    // Never downgrade an authenticated v1 record after a decryption failure.
    if (att.encrypted_filename) {
        try {
            await decryptAttField(att.encrypted_filename as string);
        } catch (ownKeyError) {
            if (specific) throw ownKeyError;
            const sharedKey = await sharedKeyForEmail(att.email_uuid as string);
            if (!sharedKey) throw ownKeyError;
            decryptionKey = sharedKey;
            clientEncrypted = true;
        }
    }

    let filename = 'attachment';
    if (att.encrypted_filename) {
        filename = new TextDecoder().decode(await decryptAttField(att.encrypted_filename as string));
    }
    let mimetype = 'application/octet-stream';
    if (att.encrypted_mimetype) {
        mimetype = new TextDecoder().decode(await decryptAttField(att.encrypted_mimetype as string));
    }
    const content = att.encrypted_content
        ? await decryptAttField(att.encrypted_content as string)
        : new Uint8Array(0);

    return {
        uuid: att.uuid as string,
        emailUuid: att.email_uuid as string,
        filename,
        mimetype,
        sizeBytes: content.length,
        content,
    };
}
