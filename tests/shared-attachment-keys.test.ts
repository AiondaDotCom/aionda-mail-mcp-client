import {afterEach,expect,it,vi} from 'vitest';
import {McpDecryptingProxy} from '../src/proxy';
import {decryptEmail} from '../src/crypto/email-decryptor';
import {decryptAttachmentRecord} from '../src/crypto/attachment-decryptor';
import {wrapSharedAttachmentKey,sharedAttachmentKey} from '../src/crypto/shared-attachment-keys';
import {encryptPhpAesGcm} from '../src/crypto/aes-gcm';
import {toHex} from '../src/crypto/encoding';
import {packWrappedKeyHex} from '../src/crypto/wrapped-key-pack';
import {fakeServer,incomingShare,kemEmail,makeVault,rewrapForFolder,rnd,unlock} from './helpers/vault';
import {FolderTools} from '../src/folders/tools';
const mail='11111111-1111-4111-8111-111111111111',att='22222222-2222-4222-8222-222222222222',folder='33333333-3333-4333-8333-333333333333';
afterEach(()=>{vi.unstubAllGlobals();vi.restoreAllMocks();});
async function fixture(){
 const owner=await makeVault(),guest=await makeVault(),folderKey=rnd(32),key=rnd(32);
 const base=await kemEmail(owner,mail,{subject:'Shared mail',from:'sender',to:'recipient'});
 const envelope=await wrapSharedAttachmentKey(key,folderKey,mail,att);
 const field=async(s:string)=>toHex(await encryptPhpAesGcm(new TextEncoder().encode(s),key));
 const attachment={uuid:att,email_uuid:mail,wrapped_ephemeral_key:await packWrappedKeyHex(key,owner.publicKeys.x25519,owner.publicKeys.mlkem),ephemeral_key_iv:'00'.repeat(12),requires_folder_key:true,uses_email_key:false,attachment_key_material:{...envelope,version:1 as const,verpackt_mit_folder_uuid:folder},encrypted_filename:await field('independent.txt'),encrypted_mimetype:await field('text/plain'),encrypted_content:await field('separate bytes'),size_bytes:14};
 const email={...base.email,folder_uuid:folder,...await rewrapForFolder(base.mailKey,folderKey),attachments:[attachment]};
 const share=await incomingShare(guest,folderKey,{folder_uuid:folder});
 const proxy=new McpDecryptingProxy({endpoint:'https://example.test',apiKey:'fixture',vaultKey:'fixture'});unlock(proxy,guest);
 const calls=fakeServer(name=>name==='list_folders'?{shared_folders:{incoming:[share]}}:email);
 return{owner,guest,folderKey,key,attachment,email,proxy,calls};
}
it('proxy normal read metadata and download use independent AAD-bound key',async()=>{
 const f=await fixture();const read=await f.proxy.decryptEmailRecord(f.email);expect(read.attachments?.[0].filename).toBe('independent.txt');const download=await f.proxy.decryptAttachmentContent(f.attachment);expect(new TextDecoder().decode(download.content)).toBe('separate bytes');expect(f.calls.filter(c=>c.name==='read_email')).toHaveLength(0);
});
it('specific bad identity, malformed envelope and missing share never fall back to mail key',async()=>{
 const f=await fixture();for(const attachment of [{...f.attachment,uuid:mail},{...f.attachment,attachment_key_material:{...f.attachment.attachment_key_material,key_nonce:'AA=='}},{...f.attachment,attachment_key_material:{...f.attachment.attachment_key_material,verpackt_mit_folder_uuid:att}}]){await expect(f.proxy.decryptAttachmentContent(attachment)).rejects.toThrow();}
});
it('legacy envelope requires explicit identical-key proof on current server',async()=>{
 const f=await fixture();const legacy=await rewrapForFolder(f.key,f.folderKey);const a={...f.attachment,attachment_key_material:null,uses_email_key:true,folder_key_material:{...legacy,verpackt_mit_folder_uuid:folder}};
 expect((await f.proxy.decryptAttachmentContent(a)).filename).toBe('independent.txt');await expect(f.proxy.decryptAttachmentContent({...a,uses_email_key:false})).rejects.toThrow('Attachment key pending');
});
it('owner KEM path and plain crypto functions preserve independent keys',async()=>{
 const f=await fixture();const own={...f.attachment,requires_folder_key:false};expect((await decryptAttachmentRecord(own,f.owner.masterKey,f.owner.privateKeys)).filename).toBe('independent.txt');expect((await decryptEmail({...f.email,attachments:[own]},f.owner.masterKey,f.owner.privateKeys)).attachments?.[0].filename).toBe('independent.txt');
});
it('folder followup uploads each real attachment key and rejects incomplete acknowledgement',async()=>{
 const f=await fixture();const calls:{name:string;args:Record<string,unknown>}[]=[];
 let incomplete=false;
 const tools=new FolderTools({masterKey:()=>f.owner.masterKey,privateKeys:()=>f.owner.privateKeys,publicKeys:()=>f.owner.publicKeys,decryptEmail:async e=>e,contentKey:async(_m,a)=>a?f.key:rnd(32),call:async(name,args)=>{calls.push({name,args});if(name==='get_folder_mail_index')return{success:true,uuids:[mail],total:1};if(name==='read_email')return{success:true,...f.email};return{success:true,stored:incomplete?0:1};}});
 const run=(tools as unknown as {rewrapSharedMails(a:Record<string,unknown>,e:Record<string,unknown>):Promise<void>}).rewrapSharedMails.bind(tools);
 await run({person:'guest',kapseln:[{folder_uuid:folder}]},{});const sent=(calls.find(c=>c.name==='store_folder_mail_keys')!.args.keys as {attachment_keys:Record<string,unknown>[]}[])[0].attachment_keys[0];
 const {deriveFolderKey}=await import('../src/crypto/key-derivation');const k=await deriveFolderKey(f.owner.masterKey,folder);
 expect(await sharedAttachmentKey({uuid:att,email_uuid:mail,requires_folder_key:true,attachment_key_material:{...sent,version:1,verpackt_mit_folder_uuid:folder} as typeof f.attachment.attachment_key_material},async()=>k)).toEqual(f.key);
 incomplete=true;await expect(run({person:'guest',kapseln:[{folder_uuid:folder}]},{})).rejects.toThrow('Incomplete shared attachment key upload');
});
it('typed library without proxy resolves specific keys from live-shaped shares and rejects absent grants',async()=>{
 const f=await fixture();const {AiondaMailClient}=await import('../src/client');const share=await incomingShare(f.guest,f.folderKey,{folder_uuid:folder});let grants=[share];
 const client=new AiondaMailClient({apiKey:'tma_test',vaultKey:toHex(f.guest.masterKey),vaultPrivateKeys:toHex(new Uint8Array([...f.guest.privateKeys.x25519PrivateKey,...f.guest.privateKeys.mlKemPrivateKey]))});
 const raw=client as unknown as {serverTool:(n:string)=>Promise<unknown>};raw.serverTool=async n=>n==='list_folders'?{shared_folders:{incoming:grants}}:n==='read_email'?f.email:f.attachment;
 expect((await client.getAttachmentDecrypted(att)).filename).toBe('independent.txt');expect((await client.readEmailDecrypted(mail)).attachments?.[0].filename).toBe('independent.txt');grants=[];await expect(client.getAttachmentDecrypted(att)).rejects.toThrow('Attachment folder key missing');await expect(client.readEmailDecrypted(mail)).rejects.toThrow('Shared folder key missing');
});
it('proxy copy/share content-key builder opens specific guest material and rejects owner master-key material',async()=>{
 const f=await fixture();const p=f.proxy as unknown as {folderTools():{deps:{contentKey:(m:Record<string,unknown>,a?:Record<string,unknown>)=>Promise<Uint8Array>;decryptEmail:(m:Record<string,unknown>)=>Promise<Record<string,unknown>>}}};
 expect(await p.folderTools().deps.contentKey(f.email,f.attachment)).toEqual(f.key);
 const summary=await p.folderTools().deps.decryptEmail(f.email);expect(summary.subject).toBe('Shared mail');
 const own=new McpDecryptingProxy({endpoint:'https://example.test',apiKey:'fixture',vaultKey:'fixture'});unlock(own,f.owner);const o=own as unknown as typeof p;
 expect(await o.folderTools().deps.contentKey({uuid:mail,wrapped_ephemeral_key:f.attachment.wrapped_ephemeral_key},{...f.attachment,requires_folder_key:false})).toEqual(f.key);
 await expect(o.folderTools().deps.contentKey({uuid:mail,wrapped_ephemeral_key:'__MASTER_KEY_ENCRYPTED__'})).rejects.toThrow('Master-key encrypted');
});
it('normal proxy read route uses specific metadata callback and direct crypto refuses missing folder callback',async()=>{
 const f=await fixture();const {toolCall,payloadOf}=await import('./helpers/vault');expect(payloadOf(await f.proxy.handleRequest(toolCall('read_email',{email_uuid:mail}))).attachments).toMatchObject([{filename:'independent.txt'}]);
 await expect(decryptAttachmentRecord(f.attachment,f.guest.masterKey,f.guest.privateKeys)).rejects.toThrow('Attachment folder key missing');
 await expect(decryptEmail(f.email,f.owner.masterKey,f.owner.privateKeys)).rejects.toThrow('Attachment folder key missing');
 const malformed={...f.attachment,attachment_key_material:{...f.attachment.attachment_key_material,version:2 as 1}};await expect(sharedAttachmentKey(malformed,async()=>f.folderKey)).rejects.toThrow('Unsupported');
 await expect(wrapSharedAttachmentKey(new Uint8Array(31),f.folderKey,mail,att)).rejects.toThrow('length');await expect(wrapSharedAttachmentKey(f.key,f.folderKey,'invalid',att)).rejects.toThrow('identity');
});
