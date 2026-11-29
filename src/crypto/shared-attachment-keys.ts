import { webcrypto } from 'node:crypto';
import { fromBase64, toBase64 } from './encoding.js';
import { decryptAesGcm } from './aes-gcm.js';
export interface AttachmentKeyMaterial {version:1;rewrapped_key:string;key_nonce:string;verpackt_mit_folder_uuid:string}
export interface SharedAttachmentFields {uuid:string;email_uuid?:string;requires_folder_key?:boolean;uses_email_key?:boolean;attachment_key_material?:AttachmentKeyMaterial|null;folder_key_material?:Omit<AttachmentKeyMaterial,'version'>|null}
export type AttachmentFolderKey = (folderUuid:string,requiresShared:boolean)=>Promise<Uint8Array|null>;
export function attachmentKeyAad(email:string,attachment:string):Uint8Array {
 const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
 if(!uuid.test(email)||!uuid.test(attachment))throw new Error('Invalid attachment identity');
 return new TextEncoder().encode(`aionda_shared_attachment_key_v1|${email}|${attachment}`);
}
export async function wrapSharedAttachmentKey(key:Uint8Array,folderKey:Uint8Array,email:string,attachment:string):Promise<{attachment_uuid:string;rewrapped_key:string;key_nonce:string}> {
 if(key.length!==32||folderKey.length!==32)throw new Error('Invalid attachment key length');
 const nonce=webcrypto.getRandomValues(new Uint8Array(12));
 const aes=await webcrypto.subtle.importKey('raw',folderKey,'AES-GCM',false,['encrypt']);
 const wrapped=await webcrypto.subtle.encrypt({name:'AES-GCM',iv:nonce,additionalData:attachmentKeyAad(email,attachment)},aes,key);
 return {attachment_uuid:attachment,rewrapped_key:toBase64(new Uint8Array(wrapped)),key_nonce:toBase64(nonce)};
}
export async function sharedAttachmentKey(att:SharedAttachmentFields,folderKeyFor:AttachmentFolderKey):Promise<Uint8Array> {
 const specific=att.attachment_key_material;
 const material=specific??(att.uses_email_key===true?att.folder_key_material:null);
 if(!material)throw new Error('Attachment key pending');
 if(specific&&specific.version!==1)throw new Error('Unsupported attachment key version');
 const cipher=fromBase64(material.rewrapped_key),nonce=fromBase64(material.key_nonce);
 if(cipher.length!==48||nonce.length!==12)throw new Error('Invalid attachment envelope length');
 const aad=specific?attachmentKeyAad(att.email_uuid??'',att.uuid):undefined;
 const key=await folderKeyFor(material.verpackt_mit_folder_uuid,att.requires_folder_key===true);
 if(!key||key.length!==32)throw new Error('Attachment folder key missing');
 return decryptAesGcm(cipher,key,nonce,aad);
}
