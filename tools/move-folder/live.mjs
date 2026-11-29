import {execFileSync} from 'node:child_process';
import {writeFileSync,unlinkSync,readFileSync} from 'node:fs';
import {randomBytes,randomUUID} from 'node:crypto';
import assert from 'node:assert/strict';
import {McpDecryptingProxy} from '../../dist/esm/proxy.js';
import {packWrappedKeyForRecipient} from '../../dist/esm/crypto/wrapped-key-pack.js';
import {encryptPhpAesGcm} from '../../dist/esm/crypto/aes-gcm.js';
const container=process.env.SHARED_ATTACHMENT_PHP??'sakt_php';
const prefix='/tmp/mcp-move-';const pause=()=>new Promise(r=>setTimeout(r,100));
const read=name=>JSON.parse(execFileSync('docker',['exec',container,'cat',prefix+name+'.json'],{stdio:['ignore','pipe','ignore']}).toString());
function write(name,data){const path=prefix+name+'-host.json';writeFileSync(path,JSON.stringify(data),{mode:0o600});execFileSync('docker',['cp',path,container+':'+prefix+name+'.json']);unlinkSync(path);}
async function fixture(action,data={}){execFileSync('docker',['exec',container,'rm','-f',prefix+'response.json']);write('request',{action,...data});for(let n=0;n<100;n++){try{return read('response')}catch{await pause()}}throw Error('fixture timeout');}
let f;for(let n=0;n<200;n++){try{f=read('fixture');break}catch{await pause()}}if(!f)throw Error('fixture unavailable');
const payload=Buffer.concat([Buffer.from([0,255,128,0]),randomBytes(12017)]);let requestNames=[];let requests=0,interruptMailKeys=false;const nativeFetch=globalThis.fetch;globalThis.fetch=(u,a)=>{requests++;requestNames.push(JSON.parse(a.body).params?.name);if(interruptMailKeys&&String(a.body).includes('store_folder_mail_keys')){interruptMailKeys=false;requests--;throw Error('Intentional interruption before key upload');}return nativeFetch(u,{...a,headers:{...a.headers,Host:'dev.mail.aionda.com'}})};
const proxy=role=>{const a=f.accounts[role];const p=new McpDecryptingProxy({endpoint:process.env.SHARED_ATTACHMENT_HTTP??'http://127.0.0.1:28767',apiKey:a.token,vaultKey:''});p.masterKey=Buffer.from(a.master,'base64');p.privateKeys={x25519PrivateKey:Buffer.from(a.keys.x25519PrivateKey,'base64'),mlKemPrivateKey:Buffer.from(a.keys.mlkemPrivateKey,'base64')};p.publicKeys={x25519:Buffer.from(a.keys.x25519PublicKey,'base64'),mlkem:Buffer.from(a.keys.mlkemPublicKey,'base64')};return p;};
const owner=proxy('eig'),guest=proxy('q');
async function call(p,name,args={}){const response=await p.handleRequest({jsonrpc:'2.0',id:requests+1,method:'tools/call',params:{name,arguments:args}});if(response.error)throw Error(JSON.stringify(response.error));const data=JSON.parse(response.result.content[0].text);if(response.result.isError)throw Error(JSON.stringify(data));return data;}
const b64=x=>Buffer.from(x).toString('base64');
try{
 await call(owner,'setup_folder_circles');const source=await call(owner,'create_folder',{name:'Shared attachment source'});f.folder=source.uuid;
 const target=await call(owner,'create_folder',{name:'Shared attachment destination'});await call(owner,'share_folder',{folder_uuid:target.uuid,person:f.accounts.q.name,stufe:'readonly'});
 const mailKey=randomBytes(32),attKey=randomBytes(32);
 const fields=async(key,values)=>Object.fromEntries(await Promise.all(Object.entries(values).map(async([k,v])=>[k,b64(await encryptPhpAesGcm(typeof v==='string'?new TextEncoder().encode(v):v,key))])));
 const seedData={folder:f.folder,mail:{...await fields(mailKey,{encrypted_subject:'Shared independent attachment',encrypted_from:'sender@aionda.com',encrypted_to:'receiver@aionda.com',encrypted_body:'Body uses the mail key'}),wrapped_ephemeral_key:b64(await packWrappedKeyForRecipient(mailKey,owner.publicKeys.x25519,owner.publicKeys.mlkem))},attachment:{...await fields(attKey,{encrypted_filename:'independent.txt',encrypted_mimetype:'text/plain',encrypted_content:payload}),wrapped_ephemeral_key:b64(await packWrappedKeyForRecipient(attKey,owner.publicKeys.x25519,owner.publicKeys.mlkem))}};const seeded=await fixture('seed',seedData);f.mail=seeded.mail;f.attachment=seeded.attachment;

 const exposed=await owner.handleRequest({jsonrpc:'2.0',id:1,method:'tools/list',params:{}});assert.ok(exposed.result.tools.some(t=>t.name==='move_folder'));
 const ownBefore=await call(owner,'get_attachment',{attachment_uuid:f.attachment});assert.deepEqual(readFileSync(ownBefore.file_path),payload);unlinkSync(ownBefore.file_path);
 const child=await call(owner,'create_folder',{name:'Private nested child',parent_uuid:f.folder});
 const childSeed=await fixture('seed',{...seedData,folder:child.uuid});
 const confirmed=await call(owner,'preview_move_folder',{folder_uuid:f.folder,ziel_parent_uuid:target.uuid});
 const sendId=randomUUID(),requestStart=requestNames.length;interruptMailKeys=true;
 const interrupted=await owner.handleRequest({jsonrpc:'2.0',id:requests+1,method:'tools/call',params:{name:'move_folder',arguments:{folder_uuid:f.folder,ziel_parent_uuid:target.uuid,vorschau_stand:confirmed.vorschau_stand,sendekennung:sendId}}});
 const pending=JSON.parse(interrupted.result.content[0].text);assert.equal(pending.success,false);assert.equal(pending.nacharbeit_erforderlich,true);assert.equal(interruptMailKeys,false);
 const committedMoveCalls=requestNames.filter(n=>n==='move_folder').length;
 const restarted=proxy('eig');const snapshot=await fixture('snapshot');const beforeStatus=requestNames.length;
 const st=await restarted.handleRequest({jsonrpc:'2.0',id:requests+1,method:'tools/call',params:{name:'get_send_status',arguments:{sendekennung:sendId}}});assert.equal(JSON.parse(st.result.content[0].text).nacharbeit_erforderlich,true);assert.deepEqual(requestNames.slice(beforeStatus),['get_send_status']);assert.deepEqual(await fixture('snapshot'),snapshot);
 const moved=await call(restarted,'move_folder',{sendekennung:sendId});assert.equal(requestNames.filter(n=>n==='move_folder').length,committedMoveCalls);
 assert.equal(moved.kapseln_ausstehend,0);
 const finalStatus=await call(restarted,'get_send_status',{sendekennung:sendId});assert.notEqual(finalStatus.nacharbeit_erforderlich,true);
 console.log('MOVE_RESULT',JSON.stringify(moved));console.log('MOVE_SERVER_CALLS',JSON.stringify(requestNames.slice(requestStart)));
 const fresh=proxy('q');
 const response=await fresh.handleRequest({jsonrpc:'2.0',id:requests+1,method:'tools/call',params:{name:'get_attachment',arguments:{attachment_uuid:f.attachment}}});
 const downloaded=JSON.parse(response.result.content[0].text);
 console.log('GUEST_RESULT',JSON.stringify({isError:response.result.isError,error_code:downloaded.error_code,message:downloaded.message,file_path_present:typeof downloaded.file_path==='string',source:f.folder,target:target.uuid,requests}));
 assert.notEqual(response.result.isError,true,'Move reported success but guest cannot decrypt attachment');assert.equal(typeof downloaded.file_path,'string');assert.deepEqual(readFileSync(downloaded.file_path),payload);unlinkSync(downloaded.file_path);
 const nested=await call(fresh,'get_attachment',{attachment_uuid:childSeed.attachment});assert.deepEqual(readFileSync(nested.file_path),payload);unlinkSync(nested.file_path);
 await assert.rejects(()=>call(proxy('r'),'get_attachment',{attachment_uuid:f.attachment}));
 const deniedMove=await fresh.handleRequest({jsonrpc:'2.0',id:requests+1,method:'tools/call',params:{name:'move_folder',arguments:{folder_uuid:child.uuid,ziel_parent_uuid:target.uuid}}});assert.equal(deniedMove.result.isError,true);assert.equal(JSON.parse(deniedMove.result.content[0].text).error_code,210);assert.equal(requestNames.filter(n=>n==='move_folder').length,committedMoveCalls);
 console.log('PASS restart: no repeated move; guest without rights denied; source+child download '+payload.length+' bytes each');
 write('result',{success:true,requests});console.log('PASS moved private folder guest attachment; requests='+requests);
}catch(error){write('result',{success:false,error:String(error),requests});throw error;}
