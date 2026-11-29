/** Existing escrow v2 and audit-reason v1 formats; all plaintext stays local. */
import {webcrypto,createHash} from 'node:crypto';
import {hybridDecapsulate,hybridEncapsulate} from '../crypto/hybrid-kem.js';
import {decryptAesGcm,decryptPhpAesGcm} from '../crypto/aes-gcm.js';
import {fromBase64,fromHex,toBase64} from '../crypto/encoding.js';
import type {VaultPrivateKeys} from '../crypto/email-decryptor.js';
type Obj=Record<string,unknown>;
export interface SupervisionReason {kategorie:string;text:string}
export function reasonInput(value:unknown):SupervisionReason{
    if(!value||typeof value!=='object')throw new Error('aufsichts_begruendung with kategorie and text is required');
    const r=value as Obj;
    if(typeof r.kategorie!=='string'||!['VERTRETUNG','AUSSCHEIDEN','TODESFALL','PRUEFUNG','RECHTSSTREIT','AUFSICHT_KI','SONSTIGES','ERMITTLUNG'].includes(r.kategorie)||typeof r.text!=='string'||[...r.text.trim()].length<10||Buffer.byteLength(r.text.trim())>4068)throw new Error('Invalid supervision reason');
    return {kategorie:r.kategorie,text:r.text.trim()};
}
async function seal(key:Uint8Array,plain:Uint8Array,aad:string):Promise<Uint8Array>{
    const nonce=webcrypto.getRandomValues(new Uint8Array(12));
    const aes=await webcrypto.subtle.importKey('raw',key,'AES-GCM',false,['encrypt']);
    const ct=new Uint8Array(await webcrypto.subtle.encrypt({name:'AES-GCM',iv:nonce,additionalData:new TextEncoder().encode(aad)},aes,plain));
    return new Uint8Array(Buffer.concat([nonce,ct.slice(-16),ct.slice(0,-16)]));
}
async function wrap(key:Uint8Array,aad:string,publicKeys:Obj):Promise<string>{
    const kem=await hybridEncapsulate(fromBase64(String(publicKeys.x25519_pub)),fromBase64(String(publicKeys.mlkem_pub)));
    return toBase64(new TextEncoder().encode(JSON.stringify({v:1,x25519:toBase64(kem.x25519Ciphertext),mlkem:toBase64(kem.mlKemCiphertext),k:toBase64(await seal(kem.sharedSecret,key,aad))})));
}
export async function encryptReason(info:Obj,employee:string,action:string,input:SupervisionReason|null):Promise<Obj>{
    if(info.company_uuid===null)return {};
    if(!input)throw new Error('aufsichts_begruendung is required for this company');
    const company=String(info.company_uuid),archive=info.archive_keys as Obj;
    if(!archive||createHash('sha3-256').update(fromBase64(String(archive.x25519_pub))).digest('hex')!==archive.fingerprint)throw new Error('Archive key fingerprint mismatch');
    const key=webcrypto.getRandomValues(new Uint8Array(32));
    try{
        const result:Obj={reason_category:input.kategorie,reason_ciphertext:toBase64(await seal(key,new TextEncoder().encode(input.text),`aionda-audit-reason-v1|${company}|${action}`)),reason_wrapped_key:await wrap(key,`aionda-audit-reason-key-v1|${company}|${action}`,archive),reason_key_fingerprint:archive.fingerprint};
        if(info.target_kind==='MENSCH')result.reason_wrapped_key_employee=await wrap(key,`aionda-audit-reason-key-employee-v1|${company}|${action}|${employee}`,info.target_public_keys as Obj);
        return result;
    }finally{key.fill(0);}
}
export async function openEmployeeKeys(data:Obj,owner:VaultPrivateKeys):Promise<{master:Uint8Array;privateKeys:VaultPrivateKeys;publicKeys:{x25519:Uint8Array;mlkem:Uint8Array}}>{
    const blob=fromBase64(String(data.wrapped_master_key));
    if(blob.length<35+1568+28+32||blob[0]!==2||((blob[33]<<8)|blob[34])!==1568)throw new Error('Invalid escrow v2 blob');
    const secret=await hybridDecapsulate(blob.slice(1,33),blob.slice(35,1603),owner.x25519PrivateKey,owner.mlKemPrivateKey);
    const vault=await decryptPhpAesGcm(blob.slice(1603),secret);
    const master=data.escrow_kind==='human'?vault:new Uint8Array(await webcrypto.subtle.digest('SHA-256',vault));
    if(master.length!==32||!['human','ai'].includes(String(data.escrow_kind)))throw new Error('Invalid escrow key kind');
    const encrypted=fromHex(String(data.encrypted_private_key));
    const raw=data.private_key_layout==='webcrypto'?await decryptAesGcm(encrypted,master,fromHex(String(data.private_key_iv))):data.private_key_layout==='php'?await decryptPhpAesGcm(encrypted,master):null;
    if(!raw||raw.length!==3200)throw new Error('Employee private key bundle invalid');
    return {master,privateKeys:{x25519PrivateKey:raw.slice(0,32),mlKemPrivateKey:raw.slice(32)},publicKeys:{x25519:fromHex(String(data.x25519_public_key)),mlkem:fromHex(String(data.mlkem_public_key))}};
}

/** Audit object key is independently encrypted for company and employee. */
export async function auditMailKey(info:Obj,audit:string,uuid:string,key:Uint8Array,master:Uint8Array):Promise<Obj>{
    if(key.length!==32||Buffer.from(key).equals(Buffer.from(master)))throw new Error('Never archive the vault master key');
    const archive=info.archive_keys as Obj;
    const aad=`aionda-audit-objkey-v1|${String(info.company_uuid)}|${audit}|EMAIL|${uuid}`;
    return {object_type:'EMAIL',object_uuid:uuid,archive_fp:archive.fingerprint,
        archive:await wrap(key,`${aad}|archive`,archive),employee:await wrap(key,`${aad}|employee`,info.target_public_keys as Obj)};
}
