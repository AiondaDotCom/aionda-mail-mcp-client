import {execFileSync} from 'node:child_process';
import {writeFileSync,unlinkSync,readFileSync} from 'node:fs';
import {randomBytes} from 'node:crypto';
import assert from 'node:assert/strict';
import {McpDecryptingProxy} from '../../dist/esm/proxy.js';
import {packWrappedKeyForRecipient} from '../../dist/esm/crypto/wrapped-key-pack.js';
import {encryptPhpAesGcm} from '../../dist/esm/crypto/aes-gcm.js';
import {deriveFolderKey} from '../../dist/esm/crypto/key-derivation.js';
const container=process.env.SHARED_ATTACHMENT_PHP??'sakt_php';
const prefix='/tmp/sakt-client-';const pause=()=>new Promise(r=>setTimeout(r,100));
const read=name=>JSON.parse(execFileSync('docker',['exec',container,'cat',prefix+name+'.json'],{stdio:['ignore','pipe','ignore']}).toString());
function write(name,data){const path=prefix+name+'-host.json';writeFileSync(path,JSON.stringify(data),{mode:0o600});execFileSync('docker',['cp',path,container+':'+prefix+name+'.json']);unlinkSync(path);}
async function fixture(action,data={}){execFileSync('docker',['exec',container,'rm','-f',prefix+'response.json']);write('request',{action,...data});for(let n=0;n<100;n++){try{return read('response')}catch{await pause()}}throw Error('fixture timeout');}
let f;for(let n=0;n<200;n++){try{f=read('fixture');break}catch{await pause()}}if(!f)throw Error('fixture unavailable');
let requests=0,interruptMailKeys=false;const nativeFetch=globalThis.fetch;globalThis.fetch=(u,a)=>{requests++;if(interruptMailKeys&&String(a.body).includes('store_folder_mail_keys')){interruptMailKeys=false;throw Error('Intentional interruption before key upload');}return nativeFetch(u,{...a,headers:{...a.headers,Host:'dev.mail.aionda.com'}})};
const proxy=role=>{const a=f.accounts[role];const p=new McpDecryptingProxy({endpoint:process.env.SHARED_ATTACHMENT_HTTP??'http://127.0.0.1:28767',apiKey:a.token,vaultKey:''});p.masterKey=Buffer.from(a.master,'base64');p.privateKeys={x25519PrivateKey:Buffer.from(a.keys.x25519PrivateKey,'base64'),mlKemPrivateKey:Buffer.from(a.keys.mlkemPrivateKey,'base64')};p.publicKeys={x25519:Buffer.from(a.keys.x25519PublicKey,'base64'),mlkem:Buffer.from(a.keys.mlkemPublicKey,'base64')};return p;};
const owner=proxy('eig'),guest=proxy('q');
async function call(p,name,args={}){const response=await p.handleRequest({jsonrpc:'2.0',id:requests+1,method:'tools/call',params:{name,arguments:args}});if(response.error)throw Error(JSON.stringify(response.error));const data=JSON.parse(response.result.content[0].text);if(response.result.isError)throw Error(JSON.stringify(data));return data;}
const b64=x=>Buffer.from(x).toString('base64');
try{
 await call(owner,'setup_folder_circles');const source=await call(owner,'create_folder',{name:'Shared attachment source'});f.folder=source.uuid;await call(owner,'share_folder',{folder_uuid:f.folder,person:f.accounts.q.name,stufe:'readonly'});
 const target=await call(owner,'create_folder',{name:'Shared attachment destination'});await call(owner,'share_folder',{folder_uuid:target.uuid,person:f.accounts.q.name,stufe:'readonly'});
 const mailKey=randomBytes(32),attKey=randomBytes(32);
 const fields=async(key,values)=>Object.fromEntries(await Promise.all(Object.entries(values).map(async([k,v])=>[k,b64(await encryptPhpAesGcm(new TextEncoder().encode(v),key))])));
 const seeded=await fixture('seed',{folder:f.folder,mail:{...await fields(mailKey,{encrypted_subject:'Shared independent attachment',encrypted_from:'sender@aionda.com',encrypted_to:'receiver@aionda.com',encrypted_body:'Body uses the mail key'}),wrapped_ephemeral_key:b64(await packWrappedKeyForRecipient(mailKey,owner.publicKeys.x25519,owner.publicKeys.mlkem))},attachment:{...await fields(attKey,{encrypted_filename:'independent.txt',encrypted_mimetype:'text/plain',encrypted_content:'Independent bytes from MCP'}),wrapped_ephemeral_key:b64(await packWrappedKeyForRecipient(attKey,owner.publicKeys.x25519,owner.publicKeys.mlkem))}});f.mail=seeded.mail;f.attachment=seeded.attachment;
 // Actual FolderTools followup, real owner KEM and live MCP reads/writes.
 await owner.folderTools().rewrapSharedMails({person:f.accounts.q.name,kapseln:[{folder_uuid:f.folder}]},{});
 const readMail=await call(guest,'read_email',{email_uuid:f.mail,mark_read:false});assert.equal(readMail.subject,'Shared independent attachment');assert.equal(readMail.attachments[0].filename,'independent.txt');
 const download=await call(guest,'get_attachment',{attachment_uuid:f.attachment});assert.equal(readFileSync(download.file_path,'utf8'),'Independent bytes from MCP');unlinkSync(download.file_path);
 const raw=await guest.callServerTool('read_email',{email_uuid:f.mail,mark_read:false});const mail=JSON.parse(raw.result.content[0].text);
 assert.deepEqual(await guest.folderTools().deps.contentKey(mail,mail.attachments[0]),new Uint8Array(attKey));
 const preview=await call(owner,'preview_copy_folder',{quelle_folder_uuid:f.folder,ziel_parent_uuid:target.uuid});
 const copyArgs={quelle_folder_uuid:f.folder,ziel_parent_uuid:target.uuid,vorschau_stand:preview.vorschau_stand};
 const rawCopy=await owner.handleRequest({jsonrpc:'2.0',id:requests+1,method:'tools/call',params:{name:'copy_folder_to_own',arguments:copyArgs}});const started=JSON.parse(rawCopy.result.content[0].text);assert.equal(started.error_code,225);
 let status;for(let i=0;i<100;i++){const response=await owner.handleRequest({jsonrpc:'2.0',id:requests+1,method:'tools/call',params:{name:'get_send_status',arguments:{sendekennung:started.sendekennung}}});status=JSON.parse(response.result.content[0].text);if(status.status==='fest')break;await pause();}
 assert.equal(status.status,'fest');assert.equal(status.nacharbeit_erforderlich,true);assert.equal(status.success,false);
 interruptMailKeys=true;const interrupted=await owner.handleRequest({jsonrpc:'2.0',id:requests+1,method:'tools/call',params:{name:'copy_folder_to_own',arguments:{sendekennung:started.sendekennung}}});assert.equal(JSON.parse(interrupted.result.content[0].text).error_code,11);assert.equal(interruptMailKeys,false);
 const restarted=proxy('eig');const finished=await call(restarted,'copy_folder_to_own',{sendekennung:started.sendekennung});assert.equal(finished.kopie_uuid,status.ergebnis.kopie_uuid);
 const finalStatus=await call(restarted,'get_send_status',{sendekennung:started.sendekennung});assert.notEqual(finalStatus.nacharbeit_erforderlich,true);
 const copiedList=await call(guest,'list_emails',{folder:'folder:'+finished.kopie_uuid});assert.equal(copiedList.emails.length,1);
 const copied=await call(guest,'read_email',{email_uuid:copiedList.emails[0].uuid,mark_read:false});assert.equal(copied.attachments[0].filename,'independent.txt');const copiedDownload=await call(guest,'get_attachment',{attachment_uuid:copied.attachments[0].uuid});assert.equal(readFileSync(copiedDownload.file_path,'utf8'),'Independent bytes from MCP');unlinkSync(copiedDownload.file_path);
 await fixture('revoke');await assert.rejects(()=>call(guest,'get_attachment',{attachment_uuid:f.attachment}));
 const own=await call(owner,'get_attachment',{attachment_uuid:f.attachment});assert.equal(readFileSync(own.file_path,'utf8'),'Independent bytes from MCP');unlinkSync(own.file_path);
 await fixture('purge');await assert.rejects(()=>call(owner,'get_attachment',{attachment_uuid:f.attachment}));await assert.rejects(()=>call(guest,'get_attachment',{attachment_uuid:f.attachment}));
 write('result',{success:true,requests});console.log('PASS real MCP: separate keys, metadata, guest and owner download, copy content-key path, shared copy with persistent restart followup, revoke/purge; requests='+requests);
}catch(error){write('result',{success:false,error:String(error),requests});throw error;}
